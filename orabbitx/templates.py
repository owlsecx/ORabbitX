from __future__ import annotations

HARDENED_TEMPLATE = """# ── ORabbitX hardened baseline (RabbitMQ 3.12+ / 4.x) ──
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = /etc/rabbitmq/tls/ca.pem
ssl_options.certfile   = /etc/rabbitmq/tls/server.pem
ssl_options.keyfile    = /etc/rabbitmq/tls/server.key
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
ssl_options.versions.1 = tlsv1.3
ssl_options.versions.2 = tlsv1.2
ssl_options.honor_cipher_order = true
ssl_options.secure_renegotiate = true
loopback_users.guest = true
default_user = svc_broker
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
password_hashing_module = rabbit_password_hashing_sha512
management.ssl.port = 15671
management.ssl.ip   = 127.0.0.1
management.ssl.cacertfile = /etc/rabbitmq/tls/ca.pem
management.ssl.certfile   = /etc/rabbitmq/tls/server.pem
management.ssl.keyfile    = /etc/rabbitmq/tls/server.key
management.ssl.versions.1 = tlsv1.3
management.ssl.versions.2 = tlsv1.2
management.hsts.policy = max-age=31536000; includeSubDomains
management.login_session_timeout = 60
heartbeat = 60
channel_max = 128
max_message_size = 134217728
vm_memory_high_watermark.relative = 0.6
disk_free_limit.absolute = 2GB
log.file.level = info
"""
