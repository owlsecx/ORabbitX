from __future__ import annotations

from .presence import path_is_file
import re
from pathlib import Path
from typing import Any, Dict, List

from .config import CONFIG
from .ctx_helpers import is_group_readable, is_world_readable, is_world_writable, mask_secret, mode_str, secret_weakness, shannon_bits
from .data_const import COMMON_PASSWORDS, DEPRECATED_PLUGINS, KNOWN_PREFIXES, _COMMON_COOKIES, _GOOD_TLS_VERSIONS, _WEAK_CIPHER_RE, _WEAK_TLS_VERSIONS
from .hashes import crack_rabbit_hash, guess_algo
from .model import Settings
from .rules_catalog import finding
from .target import Target, auth_mechanisms, collect_listeners, default_pass, default_user, has_ssl_amqp, has_tcp_amqp, is_wildcard_host, listeners_exist, listeners_none, loopback_users, tls_versions

def check_auth(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    mode, users = loopback_users(st)
    du = default_user(st)
    dp = default_pass(st)
    guest_loopback = True  # RabbitMQ default
    if mode == "none":
        guest_loopback = False
        e = st.last("loopback_users") or st.last("loopback_users.none")
        ff.append(finding("RMQ-002", evidence="loopback_users = none",
                          file=e.file if e else "", line=e.line if e else 0))
    elif mode == "list":
        guest_loopback = "guest" in users
        if "guest" not in users and du == "guest":
            e = st.last("loopback_users.guest") or (st.under("loopback_users") or [None])[0]
            ff.append(finding("RMQ-002",
                              evidence="guest not in loopback_users (" + ",".join(users) + ")",
                              file=e.file if e else "", line=e.line if e else 0,
                              title="guest removed from loopback_users"))
    # guest remote
    if du == "guest" and not guest_loopback:
        e = st.last("default_user") or st.last("loopback_users") or st.last("loopback_users.none")
        ff.append(finding("RMQ-001",
                          evidence="default_user=guest, loopback_users empty/none",
                          file=e.file if e else "", line=e.line if e else 0))
    if du == "guest":
        e = st.last("default_user")
        ff.append(finding("RMQ-003", evidence="default_user = guest",
                          file=e.file if e else "(default)", line=e.line if e else 0))
    why = secret_weakness(dp, user=du, min_len=16)
    if why and (st.has("default_pass") or du == "guest"):
        e = st.last("default_pass")
        ff.append(finding("RMQ-004",
                          evidence="default_pass=" + mask_secret(dp) + " (" + why + ")",
                          file=e.file if e else "(default)", line=e.line if e else 0))
    if st.has("default_pass") and st.get("default_pass") != "<encrypted>":
        e = st.last("default_pass")
        ff.append(finding("RMQ-005", evidence="default_pass=" + mask_secret(dp),
                          file=e.file if e else "", line=e.line if e else 0))
    if st.bool("default_user_tags.administrator") is True or (
            not st.has("default_user_tags.administrator") and du == "guest"):
        e = st.last("default_user_tags.administrator")
        ff.append(finding("RMQ-006",
                          evidence="administrator tag on bootstrap user '" + du + "'",
                          file=e.file if e else "(default)", line=e.line if e else 0))
    mechs = auth_mechanisms(st)
    if has_tcp_amqp(st) and any(m in mechs for m in ("PLAIN", "AMQPLAIN")):
        e = st.last("auth_mechanisms") or st.values("auth_mechanisms")[:1]
        e = e[0] if isinstance(e, list) and e else e
        ff.append(finding("RMQ-007",
                          evidence="mechanisms=" + ",".join(mechs) + " on plaintext AMQP",
                          file=e.file if e else "", line=e.line if e else 0))
    if t.plugin_on("rabbitmq_auth_backend_ldap") or t.has_prefix("auth_ldap"):
        use_ssl = st.bool("auth_ldap.use_ssl")
        use_starttls = st.bool("auth_ldap.use_starttls")
        if use_ssl is not True and use_starttls is not True:
            e = st.last("auth_ldap.use_ssl") or st.last("auth_ldap.servers.1")
            ff.append(finding("RMQ-008",
                              evidence="use_ssl=" + str(use_ssl) +
                              " use_starttls=" + str(use_starttls),
                              file=e.file if e else "", line=e.line if e else 0))
    if t.plugin_on("rabbitmq_auth_backend_http") or t.has_prefix("auth_http"):
        for e in st.under("auth_http"):
            if e.value.lower().startswith("http://"):
                ff.append(finding("RMQ-009", evidence=e.key + "=" + e.value,
                                  file=e.file, line=e.line))
    return ff

def check_anonymous(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    mechs = auth_mechanisms(st)
    if "ANONYMOUS" in mechs:
        e = next((x for x in st.values("auth_mechanisms") if x.value.upper() == "ANONYMOUS"), None)
        ff.append(finding("RMQ-020", evidence="auth_mechanisms includes ANONYMOUS",
                          file=e.file if e else "", line=e.line if e else 0))
    alu = st.get("anonymous_login_user")
    if alu and alu.lower() != "none":
        e = st.last("anonymous_login_user")
        ff.append(finding("RMQ-021", evidence="anonymous_login_user=" + alu,
                          file=e.file if e else "", line=e.line if e else 0))
    if t.plugin_on("rabbitmq_mqtt") or t.has_prefix("mqtt"):
        allow = st.bool("mqtt.allow_anonymous")
        # RabbitMQ 3.x default True; 4.x default False — treat missing as True (worse case)
        if allow is not False:
            e = st.last("mqtt.allow_anonymous")
            ff.append(finding("RMQ-022",
                              evidence="mqtt.allow_anonymous=" +
                              ("true" if allow is True else "(default)"),
                              file=e.file if e else "(default)", line=e.line if e else 0))
        mdu = st.get("mqtt.default_user")
        if mdu:
            e = st.last("mqtt.default_user")
            rid = "RMQ-024" if mdu == "guest" else "RMQ-022"
            ff.append(finding(rid, evidence="mqtt.default_user=" + mdu,
                              file=e.file if e else "", line=e.line if e else 0,
                              title=("MQTT default user is guest" if mdu == "guest"
                                     else "MQTT default_user set")))
    if t.plugin_on("rabbitmq_stomp") or t.has_prefix("stomp"):
        sdu = st.get("stomp.default_user")
        if sdu:
            e = st.last("stomp.default_user")
            rid = "RMQ-024" if sdu == "guest" else "RMQ-023"
            ff.append(finding(rid, evidence="stomp.default_user=" + sdu,
                              file=e.file if e else "", line=e.line if e else 0,
                              title=("STOMP default user is guest" if sdu == "guest"
                                     else "STOMP default_user set")))
        if st.bool("stomp.implicit_connect") is True:
            e = st.last("stomp.implicit_connect")
            ff.append(finding("RMQ-023", evidence="stomp.implicit_connect=true",
                              file=e.file if e else "", line=e.line if e else 0))
    if st.bool("ssl_cert_login") is True or st.bool("mqtt.ssl_cert_login") is True:
        verify = (st.get("ssl_options.verify") or "").lower()
        if verify in ("", "verify_none"):
            e = st.last("ssl_options.verify") or st.last("ssl_cert_login")
            ff.append(finding("RMQ-025",
                              evidence="ssl_cert_login with verify=" + (verify or "unset"),
                              file=e.file if e else "", line=e.line if e else 0))
    return ff

def check_listeners(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    tcp = has_tcp_amqp(st)
    ssl = has_ssl_amqp(st)
    if not st.under("listeners"):
        ff.append(finding("RMQ-033", evidence="no listeners.* keys (defaults to 0.0.0.0:5672)"))
    if tcp and not ssl:
        e = (st.values("listeners.tcp") or [None])[0]
        ff.append(finding("RMQ-030",
                          evidence="listeners.tcp present, listeners.ssl absent",
                          file=e.file if e else "(default)", line=e.line if e else 0))
    elif tcp and ssl:
        e = (st.values("listeners.tcp") or [None])[0]
        ff.append(finding("RMQ-031",
                          evidence="both listeners.tcp and listeners.ssl configured",
                          file=e.file if e else "", line=e.line if e else 0))
    elif ssl and listeners_none(st, "listeners.tcp"):
        e = (st.values("listeners.tcp") or [None])[0]
        ff.append(finding("RMQ-034", evidence="listeners.tcp=none, TLS only",
                          file=e.file if e else "", line=e.line if e else 0))
    for pref in ("listeners.tcp", "listeners.ssl"):
        for e, host, port in collect_listeners(st, pref):
            if port is None and e.value.lower() == "none":
                continue
            if is_wildcard_host(host):
                ff.append(finding("RMQ-032",
                                  evidence=e.key + "=" + e.value,
                                  file=e.file, line=e.line))
    return ff

def _check_tls_block(st: Settings, prefix: str, label: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not st.under(prefix) and prefix != "ssl_options":
        return ff
    vers = tls_versions(st, prefix + ".versions" if not prefix.endswith("versions")
                        else prefix)
    # also look at ssl_options.versions when checking the main block
    if prefix == "ssl_options":
        vers = tls_versions(st, "ssl_options.versions")
    weak = [v for v in vers if v in _WEAK_TLS_VERSIONS]
    if weak:
        e = (st.values(prefix + ".versions") or st.values("ssl_options.versions") or [None])[0]
        ff.append(finding("RMQ-040",
                          evidence=label + " versions=" + ",".join(vers),
                          file=e.file if e else "", line=e.line if e else 0))
    if not vers and (st.under(prefix) or has_ssl_amqp(st)):
        ff.append(finding("RMQ-045", evidence=label + " versions not pinned"))
    verify = (st.get(prefix + ".verify") or st.get("ssl_options.verify") or "").lower()
    if verify == "verify_none":
        e = st.last(prefix + ".verify") or st.last("ssl_options.verify")
        ff.append(finding("RMQ-041", evidence=label + " verify=verify_none",
                          file=e.file if e else "", line=e.line if e else 0))
    fail = st.bool(prefix + ".fail_if_no_peer_cert")
    if fail is False:
        e = st.last(prefix + ".fail_if_no_peer_cert")
        ff.append(finding("RMQ-042", evidence=label + " fail_if_no_peer_cert=false",
                          file=e.file if e else "", line=e.line if e else 0))
    for e in st.under(prefix + ".ciphers") + st.values(prefix + ".ciphers"):
        if _WEAK_CIPHER_RE.search(e.value):
            ff.append(finding("RMQ-043", evidence=e.key + "=" + e.value[:80],
                              file=e.file, line=e.line))
    # required files
    if has_ssl_amqp(st) or prefix.startswith("management.ssl") or st.under(prefix):
        for need in ("certfile", "keyfile"):
            k = prefix + "." + need
            if not st.has(k) and not st.has("ssl_options." + need):
                if prefix in ("ssl_options", "management.ssl", "mqtt.ssl_options",
                              "stomp.ssl_options"):
                    ff.append(finding("RMQ-044", evidence=k + " missing"))
    good = (not weak and verify == "verify_peer" and
            (not vers or all(v in _GOOD_TLS_VERSIONS for v in vers)))
    if good and (has_ssl_amqp(st) or st.under(prefix)):
        ff.append(finding("RMQ-048", evidence=label + " verify_peer, modern versions"))
    return ff

def check_tls(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    if has_ssl_amqp(st) or st.under("ssl_options"):
        ff.extend(_check_tls_block(st, "ssl_options", "AMQP TLS"))
    if st.under("management.ssl"):
        ff.extend(_check_tls_block(st, "management.ssl", "management TLS"))
    if st.under("mqtt.ssl_options") or listeners_exist(st, "mqtt.listeners.ssl"):
        ff.extend(_check_tls_block(st, "mqtt.ssl_options" if st.under("mqtt.ssl_options")
                                   else "ssl_options", "MQTT TLS"))
    # key permissions
    for key in ("ssl_options.keyfile", "management.ssl.keyfile", "mqtt.ssl_options.keyfile",
                "stomp.ssl_options.keyfile"):
        e = st.last(key)
        if not e:
            continue
        p = t.ctx.real(e.value) if e.value.startswith("/") else Path(e.value)
        if path_is_file(p) and (is_world_readable(p) or is_group_readable(p)):
            ff.append(finding("RMQ-047",
                              evidence=e.value + " mode " + mode_str(p),
                              file=e.file, line=e.line))
    return ff

def check_management(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    if not (t.plugin_on("rabbitmq_management") or t.has_prefix("management")):
        return ff
    # SSL vs TCP
    has_ssl = bool(st.under("management.ssl")) or st.bool("management.listener.ssl") is True
    has_tcp = bool(st.under("management.tcp")) or st.bool("management.listener.ssl") is False
    # defaults: management.tcp.port = 15672 if plugin on and nothing set
    if not has_ssl and (has_tcp or t.plugin_on("rabbitmq_management")):
        if not st.under("management.ssl"):
            e = st.last("management.tcp.port") or st.last("management.listener.port") or \
                st.last("management.listener.ssl")
            ff.append(finding("RMQ-050",
                              evidence="management UI/API over HTTP (no management.ssl.*)",
                              file=e.file if e else "(default 15672)",
                              line=e.line if e else 0))
    for e in st.under("management.tcp.ip") + st.under("management.ssl.ip") + \
            st.under("management.listener.ip"):
        if is_wildcard_host(e.value):
            ff.append(finding("RMQ-051", evidence=e.key + "=" + e.value,
                              file=e.file, line=e.line))
    if not st.has("management.tcp.ip") and not st.has("management.ssl.ip") and \
            not st.has("management.listener.ip") and t.plugin_on("rabbitmq_management"):
        ff.append(finding("RMQ-051", evidence="management bound to 0.0.0.0 (default)"))
    for e in st.values("management.cors.allow_origins"):
        if e.value.strip() == "*":
            ff.append(finding("RMQ-052", evidence=e.key + "=*",
                              file=e.file, line=e.line))
    to = st.get("management.login_session_timeout")
    if to is not None:
        try:
            if int(to) > 480:
                e = st.last("management.login_session_timeout")
                ff.append(finding("RMQ-053", evidence="timeout=" + to + " minutes",
                                  file=e.file if e else "", line=e.line if e else 0))
        except ValueError:
            pass
    if t.plugin_on("rabbitmq_prometheus") or t.has_prefix("prometheus"):
        if not st.under("prometheus.ssl"):
            e = st.last("prometheus.tcp.port")
            ff.append(finding("RMQ-054",
                              evidence="prometheus over HTTP (default 15692)",
                              file=e.file if e else "(default)", line=e.line if e else 0))
    return ff

def check_plugins(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    plugs = t.effective_plugins()
    if plugs:
        ff.append(finding("RMQ-066", evidence=", ".join(plugs)))
    for p in plugs:
        if p in DEPRECATED_PLUGINS:
            ff.append(finding("RMQ-067", evidence=p + " (" + DEPRECATED_PLUGINS[p] + ")"))
    if "rabbitmq_mqtt" in plugs:
        tcp = listeners_exist(st, "mqtt.listeners.tcp") or (
            not st.under("mqtt.listeners") and True)
        ssl = listeners_exist(st, "mqtt.listeners.ssl")
        if tcp and not ssl:
            if not listeners_none(st, "mqtt.listeners.tcp"):
                e = (st.values("mqtt.listeners.tcp") or [None])[0]
                ff.append(finding("RMQ-060", evidence="mqtt.listeners.tcp only",
                                  file=e.file if e else "(default 1883)",
                                  line=e.line if e else 0))
    if "rabbitmq_stomp" in plugs:
        tcp = listeners_exist(st, "stomp.listeners.tcp") or (
            not st.under("stomp.listeners") and True)
        ssl = listeners_exist(st, "stomp.listeners.ssl")
        if tcp and not ssl and not listeners_none(st, "stomp.listeners.tcp"):
            e = (st.values("stomp.listeners.tcp") or [None])[0]
            ff.append(finding("RMQ-061", evidence="stomp.listeners.tcp only",
                              file=e.file if e else "(default 61613)",
                              line=e.line if e else 0))
    for plug, pref, rule in (
            ("rabbitmq_web_mqtt", "web_mqtt", "RMQ-062"),
            ("rabbitmq_web_stomp", "web_stomp", "RMQ-062")):
        if plug in plugs and not st.under(pref + ".ssl"):
            ff.append(finding(rule, evidence=plug + " without " + pref + ".ssl.port"))
    if "rabbitmq_tracing" in plugs:
        ff.append(finding("RMQ-063", evidence="rabbitmq_tracing enabled"))
    if any(p in plugs for p in ("rabbitmq_shovel", "rabbitmq_federation")):
        ff.append(finding("RMQ-064",
                          evidence=", ".join(p for p in plugs if "shovel" in p or "federation" in p)))
    if any(p.endswith("_management") and p != "rabbitmq_management" for p in plugs):
        extras = [p for p in plugs if p.endswith("_management") and p != "rabbitmq_management"]
        ff.append(finding("RMQ-065", evidence=", ".join(extras)))
    return ff

def _uris_in(obj: Any, out: List[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and ("amqp://" in v or "amqps://" in v):
                out.append(v)
            else:
                _uris_in(v, out)
    elif isinstance(obj, list):
        for x in obj:
            _uris_in(x, out)

def check_definitions(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    do_crack = bool(CONFIG.get("crack_hashes", True))
    for d in t.definitions:
        data = d["data"]
        disp = d["display"]
        path = d["path"]
        users = data.get("users") or []
        perms = data.get("permissions") or []
        topic = data.get("topic_permissions") or []
        params = (data.get("parameters") or []) + (data.get("global_parameters") or [])
        vhosts = data.get("vhosts") or []
        n_admin = 0
        for u in users:
            if not isinstance(u, dict):
                continue
            name = str(u.get("name") or "")
            tags = u.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",")]
            if "administrator" in tags:
                n_admin += 1
            if u.get("password"):
                ff.append(finding("RMQ-070",
                                  evidence="user=" + name + " password=" +
                                  mask_secret(str(u["password"])),
                                  file=disp))
                if name == "guest" and secret_weakness(str(u["password"]), "guest", 16):
                    ff.append(finding("RMQ-071",
                                      evidence="guest cleartext password=" +
                                      mask_secret(str(u["password"])),
                                      file=disp))
            ph = u.get("password_hash") or ""
            algo_name = str(u.get("hashing_algorithm") or
                            data.get("rabbit_version") and "" or "")
            # hashing_algorithm may be global; RabbitMQ 3.6+ stores it per-user
            if not algo_name:
                algo_name = "rabbit_password_hashing_sha256"
            algo = guess_algo(str(ph), algo_name)
            if "md5" in algo_name or algo == "md5":
                ff.append(finding("RMQ-073",
                                  evidence="user=" + name + " algo=" + algo_name,
                                  file=disp))
            if ph and do_crack:
                hit = crack_rabbit_hash(str(ph), algo, name)
                if hit is not None:
                    rid = "RMQ-071" if name == "guest" else "RMQ-072"
                    ff.append(finding(rid,
                                      evidence="user=" + name + " password=" +
                                      mask_secret(hit) + " (offline match)",
                                      file=disp))
                elif name == "guest":
                    ff.append(finding("RMQ-082", evidence="guest present (hash unmatched)",
                                      file=disp))
            elif name == "guest":
                ff.append(finding("RMQ-082", evidence="guest present", file=disp))
            if ph == "" and not u.get("password"):
                ff.append(finding("RMQ-079", evidence="user=" + name + " empty hash",
                                  file=disp))
        if n_admin > 2:
            ff.append(finding("RMQ-074",
                              evidence=str(n_admin) + " administrator accounts",
                              file=disp))
        for p in perms:
            if not isinstance(p, dict):
                continue
            if (p.get("configure") == ".*" and p.get("write") == ".*" and
                    p.get("read") == ".*"):
                uname = str(p.get("user") or "")
                # skip known admins
                is_admin = False
                for u in users:
                    if isinstance(u, dict) and u.get("name") == uname:
                        tags = u.get("tags") or []
                        if isinstance(tags, str):
                            tags = tags.split(",")
                        is_admin = "administrator" in tags
                if not is_admin:
                    ff.append(finding("RMQ-075",
                                      evidence="user=" + uname + " vhost=" +
                                      str(p.get("vhost")) + " configure/write/read=.*",
                                      file=disp))
        for p in topic:
            if not isinstance(p, dict):
                continue
            if p.get("write") == ".*" and p.get("read") == ".*":
                ff.append(finding("RMQ-080",
                                  evidence="user=" + str(p.get("user")) +
                                  " exchange=" + str(p.get("exchange")),
                                  file=disp))
        uris: List[str] = []
        _uris_in(params, uris)
        _uris_in(data.get("policies") or [], uris)
        for uri in uris:
            low = uri.lower()
            if low.startswith("amqp://"):
                ff.append(finding("RMQ-076", evidence=mask_uri(uri), file=disp))
            if "verify=verify_none" in low or "verify_none" in low:
                ff.append(finding("RMQ-077", evidence=mask_uri(uri), file=disp))
            if re.search(r"://[^/@]+:[^/@]+@", uri):
                ff.append(finding("RMQ-078", evidence=mask_uri(uri), file=disp))
        if is_world_readable(path) and (users or uris):
            ff.append(finding("RMQ-100",
                              evidence=disp + " mode " + mode_str(path),
                              file=disp))
        ff.append(finding("RMQ-081",
                          evidence="users=" + str(len(users)) + " vhosts=" + str(len(vhosts)) +
                          " permissions=" + str(len(perms)) + " params=" + str(len(params)),
                          file=disp))
    return ff

def mask_uri(uri: str) -> str:
    return re.sub(r"(://[^:/@]+):([^/@]+)@", r"\1:***@", uri)

def check_cluster(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for disp, path, content in t.cookies:
        if is_world_readable(path) or is_group_readable(path):
            ff.append(finding("RMQ-090",
                              evidence=disp + " mode " + mode_str(path),
                              file=disp))
        why = None
        if len(content) < int(CONFIG.get("min_cookie_len", 20)):
            why = "length " + str(len(content))
        elif content.lower() in _COMMON_COOKIES or content in COMMON_PASSWORDS:
            why = "dictionary value"
        elif shannon_bits(content) < 60:
            why = "low entropy (~" + str(int(shannon_bits(content))) + " bits)"
        if why:
            ff.append(finding("RMQ-091",
                              evidence=disp + " cookie=" + mask_secret(content) + " (" + why + ")",
                              file=disp))
    env = t.env
    if env:
        disp = t.env_file
        if "RABBITMQ_ERLANG_COOKIE" in env:
            val, ln = env["RABBITMQ_ERLANG_COOKIE"]
            ff.append(finding("RMQ-094",
                              evidence="RABBITMQ_ERLANG_COOKIE=" + mask_secret(val),
                              file=disp, line=ln))
        for k in ("RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS", "RABBITMQ_CTL_ERL_ARGS",
                  "SERVER_ADDITIONAL_ERL_ARGS", "RABBITMQ_SERVER_ERL_ARGS"):
            if k in env and "-setcookie" in env[k][0]:
                val, ln = env[k]
                ff.append(finding("RMQ-094", evidence=k + " contains -setcookie",
                                  file=disp, line=ln))
        ssl_dist = False
        for k, (val, ln) in env.items():
            if "inet_tls" in val or "ssl_dist" in val:
                ssl_dist = True
            if "inet_dist_use_interface" in val or k in ("ERL_EPMD_ADDRESS",
                                                        "RABBITMQ_NODE_IP_ADDRESS"):
                if "0.0.0.0" in val or val.strip() in ("", "*"):
                    ff.append(finding("RMQ-093", evidence=k + "=" + val,
                                      file=disp, line=ln))
            if any(tok in k.lower() for tok in ("token", "password", "secret")) and val:
                ff.append(finding("RMQ-095", evidence=k + "=" + mask_secret(val),
                                  file=disp, line=ln))
        if not ssl_dist and any(k for k in env if "CLUSTER" in k or "NODE" in k):
            ff.append(finding("RMQ-092", evidence="no inet_tls / ssl_dist in " + disp,
                              file=disp))
    # cluster_formation tokens in settings
    for e in t.settings.under("cluster_formation"):
        if any(x in e.key for x in ("token", "password", "secret", "acl_token")) and e.value:
            ff.append(finding("RMQ-095", evidence=e.key + "=" + mask_secret(e.value),
                              file=e.file, line=e.line))
    return ff

def check_perms(t: Target) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True):
        return []
    ff: List[Dict[str, Any]] = []
    secret_keys = ("default_pass", "mqtt.default_pass", "stomp.default_pass",
                   "anonymous_login_pass", "auth_ldap.dn", "auth_ldap.password")
    has_secrets = any(t.settings.has(k) for k in secret_keys)
    for disp in t.files:
        # skip definitions (handled there) and cookies (handled there)
        if "definitions" in Path(disp).name or disp.endswith(".erlang.cookie") or \
                Path(disp).name == ".erlang.cookie":
            continue
        # try to find real path via ctx
        p = t.ctx.real(disp) if disp.startswith("/") else Path(disp)
        if not path_is_file(p):
            # try as-is relative to nothing — search entries
            for e in t.settings.entries:
                if e.file == disp:
                    # we don't have the Path; skip
                    break
            continue
        if is_world_writable(p):
            rid = "RMQ-103" if Path(disp).name == "enabled_plugins" else "RMQ-102"
            ff.append(finding(rid, evidence=disp + " mode " + mode_str(p), file=disp))
        if has_secrets and is_world_readable(p) and Path(disp).name != "enabled_plugins":
            ff.append(finding("RMQ-101", evidence=disp + " mode " + mode_str(p), file=disp))
    return ff

def check_hardening(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    for e in st.under("log"):
        if e.key.endswith(".level") and e.value.lower() == "debug":
            ff.append(finding("RMQ-110", evidence=e.key + "=debug",
                              file=e.file, line=e.line))
    hb = st.get("heartbeat")
    if hb == "0":
        e = st.last("heartbeat")
        ff.append(finding("RMQ-111", evidence="heartbeat=0",
                          file=e.file if e else "", line=e.line if e else 0))
    mms = st.get("max_message_size")
    if mms:
        try:
            if int(mms) > 512 * 1024 * 1024:
                e = st.last("max_message_size")
                ff.append(finding("RMQ-112", evidence="max_message_size=" + mms,
                                  file=e.file if e else "", line=e.line if e else 0))
        except ValueError:
            pass
    cm = st.get("channel_max")
    if cm in ("0", "65535"):
        e = st.last("channel_max")
        ff.append(finding("RMQ-113", evidence="channel_max=" + (cm or ""),
                          file=e.file if e else "", line=e.line if e else 0))
    wm = st.get("vm_memory_high_watermark") or st.get("vm_memory_high_watermark.relative")
    if wm:
        try:
            if float(wm) > 0.8:
                e = st.last("vm_memory_high_watermark") or \
                    st.last("vm_memory_high_watermark.relative")
                ff.append(finding("RMQ-114", evidence="vm_memory_high_watermark=" + wm,
                                  file=e.file if e else "", line=e.line if e else 0))
        except ValueError:
            pass
    dfl = st.get("disk_free_limit") or st.get("disk_free_limit.absolute")
    if dfl:
        low = False
        try:
            low = float(dfl) < 50 * 1024 * 1024 and float(dfl) > 0 and not re.search(r"[gGmM][bB]", dfl)
        except ValueError:
            low = bool(re.match(r"^\d+(\.\d+)?[mM][bB]$", dfl) and float(dfl[:-2]) < 50)
        if low:
            e = st.last("disk_free_limit") or st.last("disk_free_limit.absolute")
            ff.append(finding("RMQ-114", evidence="disk_free_limit=" + dfl,
                              file=e.file if e else "", line=e.line if e else 0,
                              title="disk_free_limit dangerously low"))
    return ff

def check_hygiene(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    st = t.settings
    for disp, ln, msg in st.errors:
        ff.append(finding("RMQ-120", evidence=msg[:120], file=disp, line=ln))
    for e in st.entries:
        top = e.key.split(".", 1)[0]
        if top not in KNOWN_PREFIXES and e.source == "conf":
            # allow numbered / plugin-specific
            if top.startswith("rabbitmq_") or top in ("kernel", "lager", "sysmon_handler"):
                continue
            ff.append(finding("RMQ-121", evidence=e.key + "=" + e.value[:60],
                              file=e.file, line=e.line))
    for key, ents in st.duplicates():
        if key.startswith("listeners.") or key.startswith("ssl_options.versions") or \
                key.startswith("auth_mechanisms") or key.startswith("log."):
            continue
        e = ents[-1]
        ff.append(finding("RMQ-122",
                          evidence=key + " set " + str(len(ents)) + " times (last @" +
                          e.loc() + ")",
                          file=e.file, line=e.line))
    if t.conf_present and t.classic_present:
        ff.append(finding("RMQ-125",
                          evidence="both rabbitmq.conf and rabbitmq.config present"))
    summary = ("files=" + str(len(t.files)) + " keys=" + str(len(st.keys())) +
               " plugins=" + str(len(t.effective_plugins())) +
               " definitions=" + str(len(t.definitions)) +
               " cookies=" + str(len(t.cookies)))
    ff.append(finding("RMQ-123", evidence=summary))
    return ff
