from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

class Entry:
    __slots__ = ("key", "value", "file", "line", "source")

    def __init__(self, key: str, value: str, file: str, line: int, source: str) -> None:
        self.key = key
        self.value = value
        self.file = file
        self.line = line
        self.source = source

    def loc(self) -> str:
        return self.file + (":" + str(self.line) if self.line else "")

    def to_dict(self) -> Dict[str, Any]:
        return {"key": self.key, "value": self.value, "file": self.file,
                "line": self.line, "source": self.source}

class Settings:
    """Ordered multimap of flattened sysctl-style keys → values."""

    def __init__(self) -> None:
        self.entries: List[Entry] = []
        self.errors: List[Tuple[str, int, str]] = []

    def add(self, key: str, value: Any, file: str, line: int, source: str) -> None:
        self.entries.append(Entry(key.strip(), str(value).strip(), file, line, source))

    def last(self, key: str) -> Optional[Entry]:
        for e in reversed(self.entries):
            if e.key == key:
                return e
        return None

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        e = self.last(key)
        return e.value if e else default

    def has(self, key: str) -> bool:
        return self.last(key) is not None

    def bool(self, key: str) -> Optional[bool]:
        v = self.get(key)
        if v is None:
            return None
        lv = v.lower()
        if lv in ("true", "yes", "on", "1"):
            return True
        if lv in ("false", "no", "off", "0"):
            return False
        return None

    def under(self, prefix: str) -> List[Entry]:
        p = prefix + "."
        seen: Dict[str, Entry] = {}
        for e in self.entries:
            if e.key.startswith(p) or e.key == prefix:
                seen[e.key] = e
        return list(seen.values())

    def values(self, prefix: str) -> List[Entry]:
        """Values of `prefix`, `prefix.N` / `prefix.name` (one level), last-wins per key."""
        out = []
        for e in self.under(prefix):
            rest = e.key[len(prefix):].lstrip(".")
            if "." in rest:
                continue
            out.append(e)
        return out

    def keys(self) -> List[str]:
        out: List[str] = []
        for e in self.entries:
            if e.key not in out:
                out.append(e.key)
        return out

    def duplicates(self) -> List[Tuple[str, List[Entry]]]:
        groups: Dict[str, List[Entry]] = {}
        for e in self.entries:
            if e.source == "conf":
                groups.setdefault(e.key, []).append(e)
        return [(k, v) for k, v in groups.items() if len(v) > 1]

# ═══════════════════════════════════════════════════════════════
# rabbitmq.conf (new-style, cuttlefish / sysctl) PARSER
# ═══════════════════════════════════════════════════════════════

_SYSCTL_RE = re.compile(r"^\s*([A-Za-z0-9_][A-Za-z0-9_.\-$]*)\s*=\s*(.*?)\s*$")

def _uncomment(line: str) -> str:
    """Cut a comment; a value in single quotes may contain the sign."""
    quoted = False
    for i, ch in enumerate(line):
        if ch == "'":
            quoted = not quoted
        elif ch == "#" and not quoted:
            return line[:i]
    return line


def parse_sysctl(text: str, display: str, st: Settings) -> int:
    n = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = _uncomment(raw).strip()
        if not line:
            continue
        m = _SYSCTL_RE.match(line)
        if not m:
            st.errors.append((display, i, line[:80]))
            continue
        val = m.group(2)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        st.add(m.group(1), val, display, i, "conf")
        n += 1
    return n
