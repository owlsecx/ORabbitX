from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_paths, filter_min
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .ctx_helpers import Ctx
from .demo import run_demo
from .discover import discover
from .identity import __author__, __version__, __website__
from .render import render_findings, render_result, top_actions
from .rules_catalog import RULES
from .save_export import _safe_name, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .templates import HARDENED_TEMPLATE
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not path_is_file(p):
        err("Not a file: " + str(p))
        return None
    return p

def _run_and_show(confs: List[Path], defs: List[Path], ctx: Ctx,
                  root_scan: bool = False, label: str = "") -> None:
    res = audit_paths(confs, defs, ctx, root_scan=root_scan)
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_conf() -> None:
    print_header("Audit a RabbitMQ configuration file")
    hint("rabbitmq.conf (new-style) or rabbitmq.config (classic). Includes advanced.config.")
    p = _ask_path("Path to config file")
    if p:
        _run_and_show([p], [], Ctx(None), label=_safe_name(str(p)))

def module_audit_definitions() -> None:
    print_header("Audit a definitions.json export")
    hint("Checks cleartext passwords, weak hashes, guest, shovel/federation URIs.")
    p = _ask_path("Path to definitions.json")
    if p:
        _run_and_show([], [p], Ctx(None), label=_safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    info("Discovering RabbitMQ artefacts ...")
    found = discover(ctx.root or p)
    total = sum(len(v) for v in found.values())
    if not total:
        warn("No RabbitMQ configs found under " + str(p))
    else:
        for kind, paths in found.items():
            for f in paths:
                ok(kind + ": " + ctx.display(f))
    _run_and_show([], [], ctx, root_scan=True, label=_safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc/rabbitmq, /var/lib/rabbitmq, ... Read-only.")
    ctx = Ctx(None)
    found = discover(Path("/"))
    total = sum(len(v) for v in found.values())
    if not total:
        warn("No RabbitMQ configuration found on this host.")
    else:
        for kind, paths in found.items():
            for f in paths:
                ok(kind + ": " + str(f))
    _run_and_show([], [], ctx, root_scan=True, label="localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)
    print()
    info(str(len(RULES)) + " rules.")

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "rabbitmq-hardened.conf")

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of ORabbitX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "orabbitx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k in ("min_severity",):
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ORabbitX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: configuration files are only read, never modified.")
    hint("Erlang term parser covers the data subset used by rabbitmq.config / advanced.config.")
    hint("Audit only systems you own or are authorised to assess.")
