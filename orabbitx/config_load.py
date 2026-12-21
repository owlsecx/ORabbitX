from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .erlang import Atom, ErlBin, ErlStr, is_proplist, parse_erlang, scalar_text
from .model import Settings

_APP_PREFIX: Dict[str, str] = {
    "rabbit": "", "rabbitmq_management": "management.", "rabbitmq_management_agent":
    "management_agent.", "rabbitmq_mqtt": "mqtt.", "rabbitmq_stomp": "stomp.",
    "rabbitmq_web_mqtt": "web_mqtt.", "rabbitmq_web_stomp": "web_stomp.",
    "rabbitmq_auth_backend_ldap": "auth_ldap.", "rabbitmq_auth_backend_http": "auth_http.",
    "rabbitmq_auth_backend_oauth2": "auth_oauth2.", "rabbitmq_prometheus": "prometheus.",
    "rabbitmq_shovel": "shovel.", "rabbitmq_federation": "federation.",
    "rabbitmq_stream": "stream.", "kernel": "kernel.", "ssl": "erl_ssl.",
    "rabbitmq_trust_store": "trust_store.", "lager": "lager.", "rabbitmq_tracing": "tracing.",
}

_CLASSIC_RENAME: Dict[str, str] = {
    "tcp_listeners": "listeners.tcp", "ssl_listeners": "listeners.ssl",
    "listener": "listener",
}

def flatten_term(prefix: str, v: Any, st: Settings, file: str, line: int, source: str,
                 depth: int = 0) -> None:
    if depth > 12:
        return
    if is_proplist(v):
        for item in v:
            if isinstance(item, Atom):
                st.add(prefix + str(item), "true", file, line, source)
                continue
            k = str(item[0])
            k = _CLASSIC_RENAME.get(k, k)
            val = item[1] if len(item) == 2 else tuple(item[1:])
            flatten_term(prefix + k + ".", val, st, file, line, source, depth + 1)
        return
    key = prefix.rstrip(".")
    if isinstance(v, list):
        if not v:
            st.add(key, "none", file, line, source)
            return
        if isinstance(v, ErlStr) or (all(isinstance(x, int) for x in v) and
                                     all(32 <= x < 127 for x in v)):
            st.add(key, "".join(chr(x) for x in v) if not isinstance(v, str) else v,
                   file, line, source)
            return
        if key.endswith("loopback_users"):
            for x in v:
                st.add(key + "." + scalar_text(x), "true", file, line, source)
            return
        for i, x in enumerate(v, 1):
            if is_proplist(x):
                flatten_term(key + "." + str(i) + ".", x, st, file, line, source, depth + 1)
            else:
                st.add(key + "." + str(i), scalar_text(x), file, line, source)
        return
    if isinstance(v, dict):
        for mk, mv in v.items():
            flatten_term(prefix + str(mk) + ".", mv, st, file, line, source, depth + 1)
        return
    st.add(key, scalar_text(v), file, line, source)

def load_erlang_config(text: str, display: str, st: Settings, source: str) -> Tuple[int, List[Any]]:
    forms, errors = parse_erlang(text)
    for ln, msg in errors:
        st.errors.append((display, ln, msg))
    n0 = len(st.entries)
    for term, ln in forms:
        if not isinstance(term, list):
            continue
        for app in term:
            if not (isinstance(app, tuple) and len(app) == 2 and isinstance(app[0], Atom)):
                continue
            name = str(app[0])
            pre = _APP_PREFIX.get(name, name + ".")
            flatten_term(pre, app[1], st, display, ln, source)
    # classic management listener → sysctl-ish names
    for e in list(st.entries[n0:]):
        if e.key.startswith("management.listener.ssl_opts."):
            e.key = e.key.replace("management.listener.ssl_opts.", "management.ssl.", 1)
        elif e.key.startswith("mqtt.ssl_listeners"):
            e.key = e.key.replace("mqtt.ssl_listeners", "mqtt.listeners.ssl", 1)
        elif e.key.startswith("stomp.ssl_listeners"):
            e.key = e.key.replace("stomp.ssl_listeners", "stomp.listeners.ssl", 1)
        elif e.key.startswith("auth_ldap.servers.") or e.key.startswith("auth_mechanisms."):
            pass
    return len(st.entries) - n0, [t for t, _ in forms]

def parse_enabled_plugins(text: str) -> Tuple[List[str], List[Tuple[int, str]]]:
    forms, errors = parse_erlang(text)
    plugins: List[str] = []
    for term, _ln in forms:
        if isinstance(term, list):
            for x in term:
                if isinstance(x, (Atom, ErlStr, ErlBin)):
                    plugins.append(str(x))
    if not forms and not errors:
        # bare "plugin1,plugin2" (RABBITMQ_ENABLED_PLUGINS style)
        plugins = [p.strip() for p in re.split(r"[,\s]+", text) if p.strip()]
    return plugins, errors

# ═══════════════════════════════════════════════════════════════
# rabbitmq-env.conf PARSER
# ═══════════════════════════════════════════════════════════════

def parse_env_conf(text: str) -> Dict[str, Tuple[str, int]]:
    out: Dict[str, Tuple[str, int]] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if not m:
            continue
        v = m.group(2).strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        k = m.group(1)
        if not k.startswith("RABBITMQ_") and not k.startswith("ERL_"):
            k = "RABBITMQ_" + k
        out[k] = (v, i)
    return out
