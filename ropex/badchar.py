"""Bad-character checking."""

from __future__ import annotations

import re


def parse_badchars(s: str) -> set:
    if not s:
        return set()
    tokens = re.findall(r"(?:0x|\\x)?([0-9a-fA-F]{2})", s)
    if not tokens:
        raise ValueError("could not parse bad chars from %r" % s)
    return {int(t, 16) for t in tokens}


def dword_bytes(v: int) -> list:
    v &= 0xFFFFFFFF
    return [(v >> (8 * i)) & 0xFF for i in range(4)]


def dword_has_bad(v: int, bad: set) -> bool:
    if not bad:
        return False
    return any(b in bad for b in dword_bytes(v))


def bad_offsets(buf: bytes, bad: set) -> list:
    """Return (offset, byte) for each bad byte in buf."""
    return [(i, b) for i, b in enumerate(buf) if b in bad]


def check_value(v: int, bad: set) -> list:
    """Bad bytes in a dword, as (byte_index, byte_value)."""
    return [(i, b) for i, b in enumerate(dword_bytes(v)) if b in bad]
