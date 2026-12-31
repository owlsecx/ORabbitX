# ORabbitX — Offline RabbitMQ Configuration Auditor
# Read-only auditor for RabbitMQ configs (rabbitmq.conf, advanced.config,
# rabbitmq-env.conf, enabled_plugins, definitions.json): listeners/TLS, the
# guest user and loopback_users, anonymous access, management and plugins,
# definitions (users, permissions, policies, password hashes), the Erlang
# cookie, federation/shovel URIs and file permissions. Includes a stdlib Erlang
# term parser. Severity-graded CWE/ATT&CK findings, a grade, hardening template
# and TXT/MD/JSON/CSV/SARIF export.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
