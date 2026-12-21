from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

KNOWN_PREFIXES: Set[str] = set("""
listeners num_acceptors handshake_timeout reverse_dns_lookups loopback_users ssl_options
ssl_handshake_timeout default_user default_pass default_user_tags default_permissions
default_vhost default_users default_limits auth_mechanisms auth_backends anonymous_login_user
anonymous_login_pass password_hashing_module heartbeat frame_max channel_max connection_max
max_message_size vm_memory_high_watermark disk_free_limit log tcp_listen_options
cluster_formation cluster_name cluster_partition_handling proxy_protocol
queue_leader_locator classic_queue stream raft quorum_queue consumer_timeout
management management_agent mqtt stomp web_mqtt web_stomp auth_ldap auth_http auth_oauth2
prometheus shovel federation tracing trust_store peer_discovery feature_flags
""".split())

# Plugins → (category tag, short description)
PLUGIN_INFO: Dict[str, Tuple[str, str]] = {
    "rabbitmq_management":            ("http",   "management UI + HTTP API (15672)"),
    "rabbitmq_prometheus":            ("http",   "Prometheus metrics (15692)"),
    "rabbitmq_mqtt":                  ("proto",  "MQTT 3.1/5 (1883 / 8883)"),
    "rabbitmq_stomp":                 ("proto",  "STOMP (61613 / 61614)"),
    "rabbitmq_web_mqtt":              ("ws",     "MQTT over WebSocket (15675)"),
    "rabbitmq_web_stomp":             ("ws",     "STOMP over WebSocket (15674)"),
    "rabbitmq_amqp1_0":               ("proto",  "AMQP 1.0 (shares AMQP listeners)"),
    "rabbitmq_stream":                ("proto",  "Streams protocol (5552 / 5551)"),
    "rabbitmq_stream_management":     ("http",   "Streams management extension"),
    "rabbitmq_shovel":                ("link",   "Shovel (cross-broker moves)"),
    "rabbitmq_shovel_management":     ("http",   "Shovel management extension"),
    "rabbitmq_federation":            ("link",   "Federation"),
    "rabbitmq_federation_management": ("http",   "Federation management extension"),
    "rabbitmq_tracing":               ("trace",  "Message tracing to files"),
    "rabbitmq_top":                   ("http",   "Erlang process top in UI"),
    "rabbitmq_auth_backend_ldap":     ("auth",   "LDAP auth backend"),
    "rabbitmq_auth_backend_http":     ("auth",   "HTTP auth backend"),
    "rabbitmq_auth_backend_oauth2":   ("auth",   "OAuth 2.0 / JWT auth backend"),
    "rabbitmq_auth_backend_cache":    ("auth",   "auth result cache"),
    "rabbitmq_auth_mechanism_ssl":    ("auth",   "x509 EXTERNAL mechanism"),
    "rabbitmq_trust_store":           ("auth",   "client certificate trust store"),
    "rabbitmq_peer_discovery_k8s":    ("cluster", "K8s peer discovery"),
    "rabbitmq_peer_discovery_consul": ("cluster", "Consul peer discovery"),
    "rabbitmq_peer_discovery_etcd":   ("cluster", "etcd peer discovery"),
    "rabbitmq_peer_discovery_aws":    ("cluster", "AWS peer discovery"),
}

DEPRECATED_PLUGINS: Dict[str, str] = {
    "rabbitmq_management_visualiser": "removed in 3.7",
    "rabbitmq_auth_backend_amqp": "unmaintained",
    "rabbitmq_web_stomp_examples": "demo-only",
    "rabbitmq_web_mqtt_examples": "demo-only",
    "rabbitmq_lvc": "unmaintained",
}

_WEAK_TLS_VERSIONS: Set[str] = {"sslv3", "sslv2", "tlsv1", "tlsv1.1", "tlsv1.0", "ssl3"}
_GOOD_TLS_VERSIONS: Set[str] = {"tlsv1.2", "tlsv1.3"}

_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|EXP-|RC4|DES-CBC|3DES|\bDES\b|_DES_|MD5|ADH|AECDH|"
                             r"anon|PSK-NULL|SEED|IDEA|RC2)", re.I)

_WILDCARD_IPS: Set[str] = {"0.0.0.0", "::", "[::]", "*", "0:0:0:0:0:0:0:0", ""}
_LOOPBACK_RE = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|\[::1\]|localhost)$", re.I)

# Built-in guess list for offline hash checks (never transmitted anywhere).
COMMON_PASSWORDS: List[str] = """
guest admin administrator password passw0rd Password1 password1 rabbit rabbitmq rabbitmq123
changeme changeit secret test test123 123456 12345678 qwerty letmein welcome root toor
default user demo admin123 P@ssw0rd broker amqp mqtt stomp monitor service app
development production staging pass123 rabbit123 guest123 welcome1
""".split()

_COMMON_COOKIES: Set[str] = {"secret", "cookie", "rabbit", "rabbitmq", "erlang", "changeme",
                             "secretcookie", "ABCDEFGHIJKLMNOPQRST", "mycookie", "test"}

HASH_ALGOS: Dict[str, str] = {
    "rabbit_password_hashing_sha256": "sha256",
    "rabbit_password_hashing_sha512": "sha512",
    "rabbit_password_hashing_md5":    "md5",
}
