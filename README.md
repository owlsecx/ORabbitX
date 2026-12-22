<h1 align="center">🦉 ORabbitX</h1>

<p align="center"><b>Offline RabbitMQ Configuration Auditor</b><br/>
listeners · TLS · guest · loopback · anonymous · plugins · definitions · hashes · Erlang cookie · federation · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only brokers and configurations you own or
> are explicitly permitted to assess. ORabbitX is strictly **offline and
> read-only**.

## 📌 Overview

ORabbitX audits **RabbitMQ** configuration entirely offline — `rabbitmq.conf`,
the classic `advanced.config` (Erlang terms), `rabbitmq-env.conf`,
`enabled_plugins` and `definitions.json`. It reviews **listeners and TLS**, the
**guest** user and `loopback_users`, **anonymous** access, the **management**
interface and **plugins**, exported **definitions** (users, permissions,
policies and password hashes), the **Erlang cookie**, **federation / shovel**
URIs, and **file permissions**. A built-in stdlib **Erlang term parser** reads
`advanced.config`, and an offline **hash** check guesses weak definition
passwords. Findings are severity-graded with **CWE** and **MITRE ATT&CK**
context, rolled into a letter grade, and exported to **TXT / MD / JSON / CSV /
SARIF**, with a hardened config template.

## 💭 Why I built this

RabbitMQ ships with footguns that quietly stay in place: `guest/guest` reachable
from off-box, `loopback_users` emptied, TLS misconfigured or absent, the
management UI wide open, a world-readable `.erlang.cookie`, weak password hashes
baked into `definitions.json`. Each lives in a different file and format
(including Erlang terms). I wanted one offline auditor that parses them all,
understands the AMQP/TLS/management footguns, checks the exported definitions
and the cookie, and emits a graded SARIF report.

## ✨ Features

- **Access** — guest user, `loopback_users`, anonymous/auth mechanisms, default credentials
- **Transport** — listeners (AMQP/TLS), TLS versions and ciphers, management interface
- **Definitions** — users, permissions, policies, password-hash algorithm and strength (offline guess)
- **Cluster** — Erlang cookie strength and permissions, federation / shovel URIs
- **Plugins** — risky / deprecated plugin detection
- **Parsers** — `rabbitmq.conf`, Erlang `advanced.config`, env conf, `enabled_plugins`, `definitions.json`
- **Output** — letter grade, hardening template, rule explainer, TXT/MD/JSON/CSV/SARIF, `--fail-on`
- Interactive console TUI and a full non-interactive CLI — offline & read-only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORabbitX.git
cd ORabbitX
pip install .           # installs the `ORabbitX` command
# or: python3 -m orabbitx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
ORabbitX -c /etc/rabbitmq/rabbitmq.conf              # audit a config file
ORabbitX -d definitions.json                         # audit an exported definitions file
ORabbitX -r /etc/rabbitmq --scan                     # discover & audit a directory / this host
ORabbitX -c rabbitmq.conf --sarif -o out.sarif
ORabbitX --template                                  # hardened config template
ORabbitX --list-rules
ORabbitX --demo                                      # built-in self-test
ORabbitX                                              # interactive console
```

## 🗂️ Project layout

A Python package (`orabbitx/`): `identity`, `colours`, `ui`, `config`,
`severity`, `rules_catalog`, `data_const`, `ctx_helpers`, `model`, `erlang`,
`config_load`, `hashes`, `discover`, `target`, `checks`, `audit`, `render`,
`exporters`, `save_export`, `demo`, `templates`, `interactive`, `menu`, `cli`
and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORabbitX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
