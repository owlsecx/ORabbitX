from __future__ import annotations

import math
import os
import stat
from pathlib import Path
from typing import Dict, Optional

from .config import CONFIG
from .data_const import COMMON_PASSWORDS

class Ctx:
    """Resolution of absolute paths inside an offline --root tree."""

    def __init__(self, root: Optional[str]) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str) -> Path:
        pp = Path(os.path.expanduser(p)) if not self.root else Path(p)
        if self.root and pp.is_absolute():
            return self.root / str(pp).lstrip("/")
        return pp

    def display(self, p: Path) -> str:
        if self.root:
            try:
                return "/" + str(p.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(p)
        return str(p)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].rjust(4, "0")

def read_text(p: Path, limit: int = 8 * 1024 * 1024) -> str:
    with open(p, "rb") as f:
        data = f.read(limit)
    return data.decode("utf-8", errors="replace")

def mask_secret(s: str) -> str:
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * min(10, len(s) - 4) + s[-2:]

def shannon_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())
    return h * len(s)

def secret_weakness(secret: str, user: str = "", min_len: int = 16) -> Optional[str]:
    if not secret:
        return "empty"
    low = secret.lower()
    if user and low in (user.lower(), user.lower() + "123", user.lower() * 2):
        return "derived from the user name"
    if secret in COMMON_PASSWORDS or low in {x.lower() for x in COMMON_PASSWORDS}:
        return "common / default password"
    if len(set(secret)) <= 2:
        return "repeated characters"
    if len(secret) < min_len:
        return "shorter than " + str(min_len) + " characters"
    if shannon_bits(secret) < 48:
        return "low entropy (~" + str(int(shannon_bits(secret))) + " bits)"
    return None
