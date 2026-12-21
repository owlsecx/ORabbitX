from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import List, Tuple

from .audit import audit_target, compute_score
from .ctx_helpers import Ctx
from .erlang import parse_erlang
from .exporters import EXPORTERS
from .hashes import rabbit_hash
from .identity import __version__
from .render import render_report
from .target import build_target
from .ui import err, info, ok, print_header, stamp

_DEMO_VULN_CONF = """# ORabbitX demo — deliberately insecure rabbitmq.conf
listeners.tcp.default = 5672
# no listeners.ssl — plaintext only
loopback_users = none
default_user = guest
default_pass = guest
default_user_tags.administrator = true
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = AMQPLAIN
auth_mechanisms.3 = ANONYMOUS
anonymous_login_user = guest
management.tcp.port = 15672
management.tcp.ip = 0.0.0.0
management.cors.allow_origins.1 = *
mqtt.listeners.tcp.default = 1883
mqtt.allow_anonymous = true
mqtt.default_user = guest
mqtt.default_pass = guest
stomp.listeners.tcp.1 = 61613
stomp.default_user = guest
stomp.implicit_connect = true
ssl_options.verify = verify_none
ssl_options.versions.1 = tlsv1
ssl_options.versions.2 = tlsv1.1
log.console.level = debug
heartbeat = 0
channel_max = 0
vm_memory_high_watermark.relative = 0.9
"""

_DEMO_HARD_CONF = """# ORabbitX demo — hardened rabbitmq.conf
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = {d}/ca.pem
ssl_options.certfile   = {d}/server.pem
ssl_options.keyfile    = {d}/server.key
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
ssl_options.versions.1 = tlsv1.3
ssl_options.versions.2 = tlsv1.2
ssl_options.honor_cipher_order = true
ssl_options.secure_renegotiate = true
loopback_users.guest = true
default_user = svc_broker
default_pass = {pass}
default_user_tags.administrator = false
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
management.ssl.port = 15671
management.ssl.ip   = 127.0.0.1
management.ssl.cacertfile = {d}/ca.pem
management.ssl.certfile   = {d}/server.pem
management.ssl.keyfile    = {d}/server.key
management.ssl.versions.1 = tlsv1.3
management.ssl.versions.2 = tlsv1.2
management.ssl.verify = verify_peer
management.hsts.policy = max-age=31536000; includeSubDomains
management.cors.allow_origins.1 = https://admin.example.internal
heartbeat = 60
channel_max = 128
max_message_size = 134217728
vm_memory_high_watermark.relative = 0.6
disk_free_limit.absolute = 2GB
log.console.level = info
log.file.level = info
"""

_DEMO_PLUGINS = "[rabbitmq_management,rabbitmq_mqtt,rabbitmq_stomp,rabbitmq_prometheus].\n"

_DEMO_EXPECT_VULN: List[Tuple[str, str]] = [
    ("RMQ-001", "guest remote (loopback_users=none)"),
    ("RMQ-002", "loopback_users empty"),
    ("RMQ-003", "default_user=guest"),
    ("RMQ-004", "weak default_pass"),
    ("RMQ-007", "PLAIN over plaintext AMQP"),
    ("RMQ-020", "ANONYMOUS mechanism"),
    ("RMQ-022", "MQTT anonymous"),
    ("RMQ-023", "STOMP implicit_connect / default_user"),
    ("RMQ-030", "plaintext AMQP only"),
    ("RMQ-040", "weak TLS versions"),
    ("RMQ-041", "verify_none"),
    ("RMQ-050", "management over HTTP"),
    ("RMQ-052", "CORS *"),
    ("RMQ-060", "MQTT without TLS"),
    ("RMQ-061", "STOMP without TLS"),
    ("RMQ-070", "cleartext password in definitions"),
    ("RMQ-071", "guest cracked / cleartext"),
    ("RMQ-090", "world-readable erlang cookie"),
]

def _demo_definitions() -> str:
    # guest/guest hash (sha256, known salt) — compute live so it always matches
    guest_hash = rabbit_hash("guest", "sha256", salt=b"\x01\x02\x03\x04")
    admin_hash = rabbit_hash("admin", "sha256", salt=b"\x0a\x0b\x0c\x0d")
    return json.dumps({
        "rabbit_version": "3.13.0",
        "users": [
            {"name": "guest", "password": "guest", "tags": ["administrator"],
             "hashing_algorithm": "rabbit_password_hashing_sha256"},
            {"name": "admin", "password_hash": admin_hash,
             "hashing_algorithm": "rabbit_password_hashing_sha256",
             "tags": ["administrator"]},
            {"name": "app", "password_hash": rabbit_hash("app", "sha256", salt=b"\x11\x22\x33\x44"),
             "hashing_algorithm": "rabbit_password_hashing_sha256", "tags": []},
        ],
        "vhosts": [{"name": "/"}],
        "permissions": [
            {"user": "guest", "vhost": "/", "configure": ".*", "write": ".*", "read": ".*"},
            {"user": "app", "vhost": "/", "configure": ".*", "write": ".*", "read": ".*"},
        ],
        "parameters": [
            {"component": "shovel", "name": "bad", "vhost": "/",
             "value": {"src-uri": "amqp://guest:guest@remote:5672/%2F",
                       "dest-uri": "amqps://u:p@other:5671/%2F?verify=verify_none"}},
        ],
        "global_parameters": [{"name": "cluster_name", "value": "demo-cluster"}],
    }, indent=2)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="orabbitx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        etc = tmp / "etc" / "rabbitmq"
        etc.mkdir(parents=True)
        vuln = etc / "rabbitmq.conf"
        vuln.write_text(_DEMO_VULN_CONF, encoding="utf-8")
        os.chmod(vuln, 0o644)
        (etc / "enabled_plugins").write_text(_DEMO_PLUGINS, encoding="utf-8")
        defs = etc / "definitions.json"
        defs.write_text(_demo_definitions(), encoding="utf-8")
        os.chmod(defs, 0o644)
        cookie = etc / ".erlang.cookie"
        cookie.write_text("secret\n", encoding="utf-8")
        os.chmod(cookie, 0o644)  # deliberately world-readable

        hard_dir = tmp / "hard"
        hard_dir.mkdir()
        for n in ("ca.pem", "server.pem"):
            (hard_dir / n).write_text("-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
                                      encoding="utf-8")
        key = hard_dir / "server.key"
        key.write_text("-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n",
                       encoding="utf-8")
        os.chmod(key, 0o600)
        strong = "Xk9!mQ2$pL7vN4wR8yT1uI0oP3aS6dF"
        hard = hard_dir / "rabbitmq.conf"
        hard.write_text(_DEMO_HARD_CONF.format(d=str(hard_dir), **{"pass": strong}),
                        encoding="utf-8")
        os.chmod(hard, 0o640)
        hcookie = hard_dir / ".erlang.cookie"
        hcookie.write_text(hashlib.sha256(b"demo-hard-cookie").hexdigest(), encoding="utf-8")
        os.chmod(hcookie, 0o400)

        ctx = Ctx(None)
        tv = build_target(ctx, [vuln], [], [], [etc / "enabled_plugins"], [],
                          [defs], [cookie], label="demo-vuln")
        th = build_target(ctx, [hard], [], [], [], [], [], [hcookie], label="demo-hard")
        rv = audit_target(tv)
        rh = audit_target(th)
        if verbose:
            render_report(rv, verbose=False)
            render_report(rh, verbose=False)
        print_header("Self-test verdict")
        got = {f["rule"] for f in rv["findings"]}
        missed = []
        for rid, why in _DEMO_EXPECT_VULN:
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if bad:
            for f in bad:
                err("hardened config false positive: " + f["rule"] + " " + f["title"] +
                    " :: " + f["evidence"])
            missed.append("hardened-fp")
        else:
            ok("hardened rabbitmq.conf: no high/critical findings (grade " +
               rh["score"]["grade"] + ")")
        if rv["score"]["grade"] not in ("E", "F"):
            err("vulnerable config graded " + rv["score"]["grade"] + " (expected E/F)")
            missed.append("grade")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn({"tool": "ORabbitX", "version": __version__, "generated": stamp(True),
                          "root": None, "reports": [rv, rh],
                          "overall": compute_score(rv["findings"] + rh["findings"])})
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        # Erlang parser smoke
        sample = '[{rabbit, [{tcp_listeners, [5672]}, {loopback_users, []},' \
                 ' {ssl_options, [{versions, [\'tlsv1.1\']}]}]}].'
        forms, errs = parse_erlang(sample)
        if forms and not errs:
            ok("Erlang term parser accepted classic rabbitmq.config snippet")
        else:
            err("Erlang parser failed: " + str(errs))
            missed.append("erlang-parser")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
