from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from .audit import audit_paths, filter_min, worst_severity
from .colours import set_no_color
from .config import CONFIG
from .ctx_helpers import Ctx
from .demo import run_demo
from .exporters import EXPORTERS, _md_esc
from .identity import __version__, __website__
from .render import render_result
from .rules_catalog import RULES
from .severity import SEVERITIES, sev_at_least
from .templates import HARDENED_TEMPLATE

_EPILOG = """examples:
  ORabbitX --conf /etc/rabbitmq/rabbitmq.conf
  ORabbitX --conf rabbitmq.conf --definitions definitions.json
  ORabbitX --root /mnt/image                      discover & audit an offline tree
  ORabbitX --scan                                 discover configs on this host
  ORabbitX --conf rabbitmq.conf --format sarif -o orabbitx.sarif
  ORabbitX --conf rabbitmq.conf --min-severity medium --fail-on high
  ORabbitX --list-rules
  ORabbitX --demo                                 self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    if fmt == "json":
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(14) +
                 r["title"] + ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]"
                               if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ORabbitX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ORabbitX — offline RabbitMQ configuration auditor")
    parser.add_argument("-c", "--conf", metavar="FILE", action="append",
                        help="rabbitmq.conf / rabbitmq.config / advanced.config / enabled_plugins "
                             "(repeatable)")
    parser.add_argument("-d", "--definitions", metavar="FILE", action="append",
                        help="definitions.json export (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover artefacts & resolve paths inside it")
    parser.add_argument("--scan", action="store_true",
                        help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-crack", action="store_true", help="skip offline password-hash guessing")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--template", action="store_true", help="print a hardened config template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"ORabbitX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_crack:
        CONFIG["crack_hashes"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = "json" if args.json else ("sarif" if args.sarif else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.template:
        return _emit(HARDENED_TEMPLATE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    confs: List[Path] = []
    for c in args.conf or []:
        p = ctx.real(c) if (ctx.root and c.startswith("/") and
                            not Path(c).expanduser().exists()) else Path(c).expanduser()
        if not p.is_file():
            print(f"[ERROR] config not found: {c}", file=sys.stderr)
            return 1
        confs.append(p)
    defs: List[Path] = []
    for d in args.definitions or []:
        p = ctx.real(d) if (ctx.root and d.startswith("/") and
                            not Path(d).expanduser().exists()) else Path(d).expanduser()
        if not p.is_file():
            print(f"[ERROR] definitions not found: {d}", file=sys.stderr)
            return 1
        defs.append(p)

    root_scan = bool(args.root or args.scan)
    if not confs and not defs and not root_scan:
        parser.print_help()
        return 0

    result = audit_paths(confs, defs, ctx, root_scan=root_scan)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
