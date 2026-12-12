"""Gadget dump parsing (ropper / rp++ / ROPgadget) and instruction parsing."""

from __future__ import annotations

import re

from .model import Gadget, Insn

# A gadget line:  0xADDR : insns ; ...
GADGET_RE = re.compile(r"^\s*(0x[0-9a-fA-F]+)\s*:\s*(.+?)\s*$")

# Lines we never try to parse (banners / summaries / info).
_IGNORE_RE = re.compile(
    r"^(Gadgets?|Unique gadgets|Total gadgets|\d+ gadgets found|"
    r"\[INFO\]|\[WARNING\]|\[ERROR\]|Loading|Parsing|Waiting|"
    r"====+|----+|Searching|.*gadgets? found|"
    r"0x[0-9a-fA-F]+: \s*$)$",
    re.I,
)

# 8/16-bit registers we don't model; treated as clobbers.
_SUBREG = re.compile(r"^(al|ah|bl|bh|cl|ch|dl|dh|ax|bx|cx|dx|si|di|sp|bp)$", re.I)

# Size / segment prefixes to strip from operands.
_PREFIX = re.compile(
    r"\b(byte|word|dword|qword|fword|tbyte|xmmword|mmword|ptr|short|near|far|offset|cs|ds|es|fs|gs|ss)\b",
    re.I,
)


def split_operands(s: str) -> list:
    """Split an operand list on commas, ignoring commas inside brackets."""
    out, depth, cur = [], 0, []
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [o for o in out if o]


def parse_insn(text: str) -> Insn | None:
    t = text.strip()
    if not t:
        return None
    parts = t.split(None, 1)
    mnemonic = parts[0].lower()
    operands = tuple(split_operands(parts[1])) if len(parts) > 1 else ()
    return Insn(text=t, mnemonic=mnemonic, operands=operands)


def parse_insns(blob: str) -> list:
    out = []
    for part in blob.split(";"):
        p = part.strip()
        if not p:
            continue
        insn = parse_insn(p)
        if insn is not None:
            out.append(insn)
    return out


def _imm(text: str) -> int | None:
    t = text.strip()
    try:
        v = int(t, 0)
    except ValueError:
        return None
    return v & 0xFFFFFFFF


def classify_operand(op: str):
    """Return (kind, ...) for an operand:
    ("reg", name) ("imm", v) ("mem", base, disp) ("reg8", name) ("other", raw)."""
    raw = op.strip()
    cleaned = re.sub(_PREFIX, " ", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    m = re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)", cleaned, re.I)
    if m:
        return ("reg", m.group(1).lower())
    if _SUBREG.fullmatch(cleaned):
        return ("reg8", cleaned.lower())

    m = re.fullmatch(r"([+-]?)(0x[0-9a-f]+|\d+)", cleaned, re.I)
    if m:
        v = _imm(cleaned)
        if v is not None:
            return ("imm", v)

    if cleaned.startswith("[") and cleaned.endswith("]"):
        inner = cleaned[1:-1].strip()
        return ("mem", *_parse_mem(inner))

    return ("other", cleaned)


def _parse_mem(inner: str):
    inner = re.sub(r"\s+", " ", inner).strip()
    # scaled index forms like [eax + ecx*4] -> base = first reg, disp None
    if "*" in inner:
        m = re.match(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)", inner, re.I)
        return (m.group(1).lower() if m else None, None)
    m = re.fullmatch(
        r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*([+-])\s*(0x[0-9a-f]+|\d+)", inner, re.I
    )
    if m:
        base = m.group(1).lower()
        disp = _imm(m.group(3))
        disp = disp if m.group(2) == "+" else (-disp) & 0xFFFFFFFF
        return (base, disp)
    m = re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)", inner, re.I)
    if m:
        return (m.group(1).lower(), 0)
    v = _imm(inner)
    if v is not None:
        return (None, v)
    return (None, None)


def parse_dump(path, module: str = "") -> list:
    gadgets = []
    seen = set()
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            m = GADGET_RE.match(line)
            if not m:
                continue
            if _IGNORE_RE.match(line.strip()):
                continue
            addr = int(m.group(1), 16)
            insns = parse_insns(m.group(2))
            if not insns:
                continue
            key = (addr, tuple(i.text for i in insns))
            if key in seen:
                continue
            seen.add(key)
            gadgets.append(Gadget(addr=addr, insns=insns, module=module))
    return gadgets


def parse_lines(lines, module: str = "") -> list:
    gadgets = []
    seen = set()
    for line in lines:
        m = GADGET_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        insns = parse_insns(m.group(2))
        if not insns:
            continue
        key = (addr, tuple(i.text for i in insns))
        if key in seen:
            continue
        seen.add(key)
        gadgets.append(Gadget(addr=addr, insns=insns, module=module))
    return gadgets
