from __future__ import annotations

from .presence import path_is_dir
import os
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config import CONFIG

_CONF_NAMES: Set[str] = {
    "rabbitmq.conf", "rabbitmq.config", "advanced.config", "enabled_plugins",
    "rabbitmq-env.conf", "definitions.json", "definitions.file.json",
}
_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "var/lib", "home", "root",
                                "data")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__",
                        "snap", "containers", "docker", "podman"}

def looks_like_rabbit_conf(p: Path) -> bool:
    name = p.name.lower()
    if name in _CONF_NAMES or name.endswith(".erlang.cookie") or name == ".erlang.cookie":
        return True
    if name.endswith(".conf") and "rabbit" in name:
        return True
    if name.endswith(".config") and "rabbit" in name:
        return True
    if "definitions" in name and name.endswith(".json"):
        return True
    return False

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    """Find RabbitMQ artefacts under an offline root (or /)."""
    lim = limit or int(CONFIG.get("max_files", 400))
    depth = int(CONFIG.get("max_depth", 8))
    found: Dict[str, List[Path]] = {"conf": [], "classic": [], "advanced": [],
                                    "plugins": [], "env": [], "definitions": [],
                                    "cookie": [], "other": []}
    roots = []
    for d in _WALK_DIRS:
        rr = root / d if str(root) != "/" else Path("/") / d
        if path_is_dir(rr):
            roots.append(rr)
    if not roots:
        roots = [root]
    seen: Set[str] = set()
    count = 0

    def add(kind: str, p: Path) -> None:
        nonlocal count
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in seen:
            return
        seen.add(key)
        found[kind].append(p)
        count += 1

    for base in roots:
        for dirpath, dirnames, filenames in os.walk(base):
            # prune
            rel = Path(dirpath)
            try:
                depth_now = len(rel.relative_to(root).parts)
            except ValueError:
                depth_now = len(Path(dirpath).parts)
            if depth_now > depth:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            for fn in filenames:
                if count >= lim:
                    return found
                p = Path(dirpath) / fn
                low = fn.lower()
                if low == "rabbitmq.conf" or (low.endswith(".conf") and "rabbitmq" in low
                                              and "env" not in low and low != "advanced.conf"):
                    add("conf", p)
                elif low == "rabbitmq.config":
                    add("classic", p)
                elif low == "advanced.config":
                    add("advanced", p)
                elif low == "enabled_plugins":
                    add("plugins", p)
                elif low in ("rabbitmq-env.conf", "rabbitmq-env"):
                    add("env", p)
                elif "definitions" in low and low.endswith(".json"):
                    add("definitions", p)
                elif low == ".erlang.cookie" or low.endswith(".erlang.cookie"):
                    add("cookie", p)
                elif looks_like_rabbit_conf(p):
                    add("other", p)
    # also catch conf.d fragments next to rabbitmq.conf
    for p in list(found["conf"]):
        confd = p.parent / "conf.d"
        if path_is_dir(confd):
            for f in sorted(confd.glob("*.conf")):
                add("conf", f)
    return found
