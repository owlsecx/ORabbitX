from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_load import load_erlang_config, parse_enabled_plugins, parse_env_conf
from .ctx_helpers import Ctx, read_text
from .data_const import _LOOPBACK_RE, _WILDCARD_IPS
from .model import Entry, Settings, parse_sysctl

class Target:
    def __init__(self, label: str, ctx: Ctx) -> None:
        self.label = label
        self.ctx = ctx
        self.settings = Settings()
        self.plugins: List[str] = []
        self.env: Dict[str, Tuple[str, int]] = {}
        self.env_file: str = ""
        self.definitions: List[Dict[str, Any]] = []  # each: {path, display, data}
        self.cookies: List[Tuple[str, Path, str]] = []  # display, path, content
        self.files: List[str] = []
        self.classic_present = False
        self.conf_present = False
        self.raw_classic: List[Any] = []

    def load_sysctl(self, path: Path) -> None:
        disp = self.ctx.display(path)
        try:
            text = read_text(path)
        except OSError as e:
            self.settings.errors.append((disp, 0, "cannot read: " + str(e)))
            return
        parse_sysctl(text, disp, self.settings)
        self.files.append(disp)
        self.conf_present = True

    def load_classic(self, path: Path, source: str = "classic") -> None:
        disp = self.ctx.display(path)
        try:
            text = read_text(path)
        except OSError as e:
            self.settings.errors.append((disp, 0, "cannot read: " + str(e)))
            return
        _n, forms = load_erlang_config(text, disp, self.settings, source)
        self.files.append(disp)
        if source == "classic":
            self.classic_present = True
            self.raw_classic = forms
        else:
            self.raw_classic.extend(forms)

    def load_plugins(self, path: Path) -> None:
        disp = self.ctx.display(path)
        try:
            text = read_text(path)
        except OSError as e:
            self.settings.errors.append((disp, 0, "cannot read: " + str(e)))
            return
        plugs, errs = parse_enabled_plugins(text)
        for ln, msg in errs:
            self.settings.errors.append((disp, ln, msg))
        self.plugins = plugs
        self.files.append(disp)

    def load_env(self, path: Path) -> None:
        disp = self.ctx.display(path)
        try:
            text = read_text(path)
        except OSError as e:
            self.settings.errors.append((disp, 0, "cannot read: " + str(e)))
            return
        self.env = parse_env_conf(text)
        self.env_file = disp
        self.files.append(disp)

    def load_definitions(self, path: Path) -> None:
        disp = self.ctx.display(path)
        try:
            text = read_text(path)
            data = json.loads(text)
        except (OSError, ValueError) as e:
            self.settings.errors.append((disp, 0, "definitions JSON: " + str(e)))
            return
        if not isinstance(data, dict):
            self.settings.errors.append((disp, 0, "definitions root is not an object"))
            return
        self.definitions.append({"path": path, "display": disp, "data": data})
        self.files.append(disp)

    def load_cookie(self, path: Path) -> None:
        disp = self.ctx.display(path)
        try:
            content = path.read_bytes().decode("utf-8", errors="replace").strip()
        except OSError as e:
            self.settings.errors.append((disp, 0, "cannot read cookie: " + str(e)))
            return
        self.cookies.append((disp, path, content))
        self.files.append(disp)

    # ── helpers into settings ──────────────────────────────────
    def plugin_on(self, name: str) -> bool:
        return name in self.plugins

    def any_plugin(self, *names: str) -> bool:
        return any(n in self.plugins for n in names)

    def has_prefix(self, prefix: str) -> bool:
        return bool(self.settings.under(prefix))

    def effective_plugins(self) -> List[str]:
        # also infer from config keys when enabled_plugins is missing
        inferred = list(self.plugins)
        for pref, plug in (("management.", "rabbitmq_management"),
                           ("mqtt.", "rabbitmq_mqtt"),
                           ("stomp.", "rabbitmq_stomp"),
                           ("web_mqtt.", "rabbitmq_web_mqtt"),
                           ("web_stomp.", "rabbitmq_web_stomp"),
                           ("prometheus.", "rabbitmq_prometheus"),
                           ("auth_ldap.", "rabbitmq_auth_backend_ldap"),
                           ("auth_http.", "rabbitmq_auth_backend_http"),
                           ("auth_oauth2.", "rabbitmq_auth_backend_oauth2"),
                           ("shovel.", "rabbitmq_shovel"),
                           ("federation.", "rabbitmq_federation"),
                           ("stream.", "rabbitmq_stream"),
                           ("tracing.", "rabbitmq_tracing")):
            if self.has_prefix(pref) and plug not in inferred:
                inferred.append(plug)
        return inferred

def build_target(ctx: Ctx, confs: List[Path], classic: List[Path], advanced: List[Path],
                 plugins: List[Path], envs: List[Path], defs: List[Path],
                 cookies: List[Path], label: str) -> Target:
    t = Target(label, ctx)
    for p in confs:
        t.load_sysctl(p)
    for p in classic:
        t.load_classic(p, "classic")
    for p in advanced:
        t.load_classic(p, "advanced")
    for p in plugins:
        t.load_plugins(p)
    for p in envs:
        t.load_env(p)
    for p in defs:
        t.load_definitions(p)
    for p in cookies:
        t.load_cookie(p)
    return t

# ═══════════════════════════════════════════════════════════════
# LISTENER / VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

def parse_listener_value(v: str) -> Tuple[str, Optional[int]]:
    """Return (host, port) from values like '5672', '0.0.0.0:5672', '[::]:5672'."""
    v = v.strip()
    if v.lower() in ("none", "[]", ""):
        return ("", None)
    if v.startswith("[") and "]:" in v:
        host, port = v.rsplit("]:", 1)
        host = host[1:]
        try:
            return (host, int(port))
        except ValueError:
            return (host, None)
    if ":" in v and not v.replace(".", "").isdigit():
        # host:port (IPv4 or hostname)
        host, port = v.rsplit(":", 1)
        try:
            return (host, int(port))
        except ValueError:
            return (v, None)
    try:
        return ("0.0.0.0", int(v))
    except ValueError:
        return (v, None)

def is_wildcard_host(h: str) -> bool:
    return h in _WILDCARD_IPS or h == ""

def is_loopback_host(h: str) -> bool:
    return bool(_LOOPBACK_RE.match(h))

def collect_listeners(st: Settings, prefix: str) -> List[Tuple[Entry, str, Optional[int]]]:
    out = []
    for e in st.values(prefix):
        if e.value.lower() == "none":
            out.append((e, "", None))
            continue
        host, port = parse_listener_value(e.value)
        out.append((e, host, port))
    return out

def listeners_exist(st: Settings, prefix: str) -> bool:
    for e, _h, port in collect_listeners(st, prefix):
        if port is not None or e.value.lower() not in ("none", "[]", ""):
            if e.value.lower() == "none":
                return False
            return True
    return False

def listeners_none(st: Settings, prefix: str) -> bool:
    vals = st.values(prefix)
    return bool(vals) and all(e.value.lower() == "none" for e in vals)

def auth_mechanisms(st: Settings) -> List[str]:
    mechs = []
    for e in st.values("auth_mechanisms"):
        mechs.append(e.value.upper())
    # classic [{auth_mechanisms, ['PLAIN','AMQPLAIN']}] becomes auth_mechanisms.1 etc.
    return mechs or ["PLAIN", "AMQPLAIN"]  # RabbitMQ defaults

def loopback_users(st: Settings) -> Tuple[Optional[str], List[str]]:
    """Return (mode, users). mode is 'none' | 'list' | None(default)."""
    if st.get("loopback_users") == "none" or st.get("loopback_users.none") == "true":
        return "none", []
    users = []
    for e in st.under("loopback_users"):
        rest = e.key[len("loopback_users"):].lstrip(".")
        if not rest or rest == "none":
            continue
        if e.value.lower() in ("true", "yes", "on", "1"):
            users.append(rest)
        elif e.value.lower() in ("false", "no", "off", "0"):
            pass
        else:
            users.append(e.value)
    # also from classic flatten: loopback_users.guest = true
    if users:
        return "list", users
    # presence of key alone
    if st.has("loopback_users") and st.get("loopback_users") not in (None, ""):
        return "list", [st.get("loopback_users") or ""]
    return None, []

def default_user(st: Settings) -> str:
    return st.get("default_user") or "guest"

def default_pass(st: Settings) -> str:
    return st.get("default_pass") or "guest"

def tls_versions(st: Settings, prefix: str = "ssl_options.versions") -> List[str]:
    return [e.value.lower() for e in st.values(prefix)]

def has_tcp_amqp(st: Settings) -> bool:
    if listeners_none(st, "listeners.tcp"):
        return False
    if listeners_exist(st, "listeners.tcp"):
        return True
    # no listeners declared → default plaintext AMQP
    if not st.under("listeners"):
        return True
    return False

def has_ssl_amqp(st: Settings) -> bool:
    return listeners_exist(st, "listeners.ssl")
