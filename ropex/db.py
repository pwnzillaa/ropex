"""Gadget database and semantic search."""

from __future__ import annotations

import re

from .badchar import dword_has_bad
from .effects import (
    analyze, derefs_to, is_clean, last_arith, moves_to, side_effect_score,
)
from .model import GPRS, REGS


class GadgetDB:
    def __init__(self, gadgets=None):
        self.gadgets = list(gadgets or [])
        self._by_addr = {}
        for g in self.gadgets:
            self._by_addr.setdefault(g.addr, []).append(g)

    def __len__(self):
        return len(self.gadgets)

    def __iter__(self):
        return iter(self.gadgets)

    def gadgets_at(self, addr):
        return self._by_addr.get(addr, [])


def _set_matches(fx, dst, src):
    if src == "*":
        return fx.prov.get(dst) != dst          # dst written from anything
    if dst == "*":
        return any(fx.prov.get(r) == src and r != src for r in GPRS)  # some other reg ends as src
    return moves_to(fx, dst, src)


def _write_matches(fx, base, value, disp):
    for b, d, v, bt in fx.writes:
        if b == base and d == disp and bt == base:
            if value == "*":
                if v in REGS:          # source is a register (not imm/mem)
                    return True
            elif v == value:
                return True
    return False


def _arith_matches(fx, mn, dst, src):
    la = last_arith(fx, dst)
    if la is None or la[0] != mn:
        return False
    if src == "*":
        return la[1] in REGS          # source is a register (not imm)
    return la[1] == src


def search(db, *, set_=(), load=(), arith=(), const_=(), write=(), pop=(),
           push=(), preserve=(), regex=None, badchars=(), module=None, max_insns=None,
           clean=False, require_ret=True, limit=0):
    """Semantic gadget search.

    set_   : list[(dst, src)]      prov[dst] == src  (src may be '*' wildcard)
    load   : list[(dst, base, d)]  dst = [base + d]
    arith  : list[(mn, dst, src)]  last arith on dst is (mn, src)  (src may be None)
    const_ : list[(dst, v)]        dst = <immediate> (v None = any immediate)
    write  : list[(base, value, d)]  [base + d] = value
    pop    : list[reg]             reg popped from the chain
    push   : list[reg]             reg pushed (reg order = push order)
    preserve: list[reg]            reg unchanged (esp = no stack adjust)
    """
    bad = set(badchars)
    rx = re.compile(regex, re.I) if regex else None
    hits = []
    for g in db:
        if bad and dword_has_bad(g.addr, bad):
            continue
        if module and g.module != module:
            continue
        if max_insns is not None and len(g.insns) > max_insns:
            continue
        if rx and not rx.search(g.text):
            continue
        fx = analyze(g)
        if require_ret and fx.control != "ret":
            continue
        if clean and not is_clean(fx):
            continue
        if any(not _set_matches(fx, d, s) for d, s in set_):
            continue
        if any(not derefs_to(fx, d, b, disp) for d, b, disp in load):
            continue
        if any(not _arith_matches(fx, mn, d, s) for mn, d, s in arith):
            continue
        for d, v in const_:
            if fx.prov.get(d) != "imm":
                break
            if v is not None and not any(dd == d and vv == v for dd, vv, _ in fx.consts):
                break
        else:
            if any(not _write_matches(fx, b, v, disp) for b, v, disp in write):
                continue
            if "*" in pop and not fx.pops:
                continue
            if any(r not in fx.pops for r in pop if r != "*"):
                continue
            if "*" in push and not fx.pushes_at:
                continue
            if any(not any(p == r for p, _ in fx.pushes_at) for r in push if r != "*"):
                continue
            if "esp" in preserve and (fx.esp_modified or fx.ret_n != 0):
                continue
            if any(fx.prov.get(r) != r for r in preserve if r != "esp"):
                continue
            hits.append(g)
    hits.sort(key=lambda g: (side_effect_score(analyze(g)), len(g.insns), g.addr))
    return hits if not limit else hits[:limit]
