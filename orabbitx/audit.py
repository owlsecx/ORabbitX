from __future__ import annotations

from .presence import path_is_dir, path_is_file
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .checks import check_anonymous, check_auth, check_cluster, check_definitions, check_hardening, check_hygiene, check_listeners, check_management, check_perms, check_plugins, check_tls
from .colours import C
from .ctx_helpers import Ctx
from .discover import discover
from .identity import __version__
from .rules_catalog import finding
from .severity import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .target import Target, auth_mechanisms, build_target, default_user, has_tcp_amqp, loopback_users
from .ui import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def summary_of(t: Target) -> Dict[str, Any]:
    st = t.settings
    tcp = [e.value for e in st.values("listeners.tcp")]
    ssl = [e.value for e in st.values("listeners.ssl")]
    mode, users = loopback_users(st)
    return {
        "files": t.files,
        "default_user": default_user(st),
        "loopback_users": "none" if mode == "none" else (users or "(default: guest)"),
        "listeners.tcp": tcp or ("(default 5672)" if has_tcp_amqp(st) else "none"),
        "listeners.ssl": ssl or "none",
        "auth_mechanisms": auth_mechanisms(st),
        "plugins": t.effective_plugins(),
        "management_tls": bool(st.under("management.ssl")),
        "definitions": [d["display"] for d in t.definitions],
        "cookies": [c[0] for c in t.cookies],
    }

def audit_target(t: Target) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    for fn in (check_auth, check_anonymous, check_listeners, check_tls, check_management,
               check_plugins, check_definitions, check_cluster, check_perms, check_hardening,
               check_hygiene):
        try:
            ff.extend(fn(t))
        except Exception as e:
            ff.append(finding("RMQ-124", title="Internal check error",
                              evidence=type(e).__name__ + ": " + str(e),
                              file=t.label, severity="info"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": t.label, "summary": summary_of(t),
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
        "files": t.files,
    }

def group_discovered(found: Dict[str, List[Path]], ctx: Ctx) -> List[Target]:
    """Group artefacts that share a parent directory into targets."""
    buckets: Dict[str, Dict[str, List[Path]]] = {}

    def bucket_for(p: Path) -> str:
        parent = p.parent
        # conf.d → parent of conf.d
        if parent.name == "conf.d":
            parent = parent.parent
        return str(parent)

    empty = {"conf": [], "classic": [], "advanced": [], "plugins": [], "env": [],
             "definitions": [], "cookie": []}
    for kind, paths in found.items():
        if kind == "other":
            continue
        key_kind = {"conf": "conf", "classic": "classic", "advanced": "advanced",
                    "plugins": "plugins", "env": "env", "definitions": "definitions",
                    "cookie": "cookie"}[kind]
        for p in paths:
            b = bucket_for(p)
            buckets.setdefault(b, {k: list(v) for k, v in empty.items()})[key_kind].append(p)
    targets = []
    for b, arts in sorted(buckets.items()):
        label = ctx.display(Path(b)) if ctx.root else b
        targets.append(build_target(ctx, arts["conf"], arts["classic"], arts["advanced"],
                                    arts["plugins"], arts["env"], arts["definitions"],
                                    arts["cookie"], label=label))
    return targets

def audit_paths(conf_files: List[Path], def_files: List[Path], ctx: Ctx,
                root_scan: bool = False) -> Dict[str, Any]:
    reports = []
    if root_scan and ctx.root:
        found = discover(ctx.root)
        for t in group_discovered(found, ctx):
            reports.append(audit_target(t))
    elif root_scan:
        found = discover(Path("/"))
        for t in group_discovered(found, ctx):
            reports.append(audit_target(t))
    else:
        # build a single target from explicit files
        confs, classic, advanced, plugins, envs, defs, cookies = [], [], [], [], [], [], []
        for p in conf_files:
            n = p.name.lower()
            if n == "rabbitmq.config":
                classic.append(p)
            elif n == "advanced.config":
                advanced.append(p)
            elif n == "enabled_plugins":
                plugins.append(p)
            elif "env" in n:
                envs.append(p)
            elif n == ".erlang.cookie" or n.endswith(".erlang.cookie"):
                cookies.append(p)
            else:
                confs.append(p)
                # auto-load siblings
                sib = p.parent
                for s in ("advanced.config", "enabled_plugins", "rabbitmq-env.conf",
                          "rabbitmq.config"):
                    sp = sib / s
                    if path_is_file(sp):
                        if s == "advanced.config":
                            advanced.append(sp)
                        elif s == "enabled_plugins":
                            plugins.append(sp)
                        elif s == "rabbitmq-env.conf":
                            envs.append(sp)
                        elif s == "rabbitmq.config":
                            classic.append(sp)
                confd = sib / "conf.d"
                if path_is_dir(confd):
                    confs.extend(sorted(confd.glob("*.conf")))
                for c in (sib / ".erlang.cookie",
                          Path("/var/lib/rabbitmq/.erlang.cookie")):
                    cp = ctx.real(str(c)) if c.is_absolute() else c
                    if path_is_file(cp):
                        cookies.append(cp)
        defs = list(def_files)
        # also pick definitions next to conf
        for p in confs:
            for dname in ("definitions.json", "definitions.file.json"):
                dp = p.parent / dname
                if path_is_file(dp) and dp not in defs:
                    defs.append(dp)
        label = ctx.display(confs[0]) if confs else (
            ctx.display(defs[0]) if defs else "rabbitmq")
        t = build_target(ctx, confs, classic, advanced, plugins, envs, defs, cookies, label)
        reports.append(audit_target(t))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "ORabbitX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
