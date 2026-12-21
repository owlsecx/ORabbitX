from __future__ import annotations

import base64
import hashlib
import os
from typing import List, Optional, Set, Tuple

from .data_const import COMMON_PASSWORDS, HASH_ALGOS

def rabbit_hash(password: str, algo: str = "sha256", salt: Optional[bytes] = None) -> str:
    if salt is None:
        salt = os.urandom(4)
    h = hashlib.new(algo, salt + password.encode("utf-8")).digest()
    return base64.b64encode(salt + h).decode("ascii")

def decode_rabbit_hash(b64: str, algo: str) -> Optional[Tuple[bytes, bytes]]:
    try:
        raw = base64.b64decode(b64.strip(), validate=True)
    except (ValueError, TypeError):
        return None
    dl = hashlib.new(algo).digest_size
    if len(raw) != 4 + dl:
        return None
    return raw[:4], raw[4:]

def guess_algo(b64: str, declared: str) -> str:
    algo = HASH_ALGOS.get(declared or "", "")
    if algo:
        return algo
    try:
        raw = base64.b64decode(b64.strip(), validate=True)
    except (ValueError, TypeError):
        return "sha256"
    return {20: "md5", 36: "sha256", 68: "sha512"}.get(len(raw), "sha256")

def verify_rabbit_hash(b64: str, algo: str, candidate: str) -> bool:
    d = decode_rabbit_hash(b64, algo)
    if not d:
        return False
    salt, digest = d
    return hashlib.new(algo, salt + candidate.encode("utf-8")).digest() == digest

def crack_rabbit_hash(b64: str, algo: str, user: str, extra: Optional[List[str]] = None
                      ) -> Optional[str]:
    if decode_rabbit_hash(b64, algo) is None:
        return None
    cands: List[str] = []
    if user:
        cands += [user, user.lower(), user + "123", user + "1", user * 2, user.capitalize(),
                  user + "!", user + "2024", user + "2025", user + "2026"]
    cands += COMMON_PASSWORDS + list(extra or [])
    seen: Set[str] = set()
    for c in cands:
        if c in seen:
            continue
        seen.add(c)
        if verify_rabbit_hash(b64, algo, c):
            return c
    return None
