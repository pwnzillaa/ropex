"""ropex command-line interface."""

from __future__ import annotations

import argparse
import re
import sys

from . import __version__
from .badchar import bad_offsets, check_value, parse_badchars
from .db import GadgetDB, search
from .effects import analyze
from .model import GPRS, REGS
from .parse import parse_dump

_REG = set(REGS)

_HL = "\033[1;33m"
_RESET = "\033[0m"


def _match_indices(g, fx, set_, load, arith, const_, write, pop, push, regex):
    """Instruction indices that produced the matched effects."""
    idxs = set()
    for dst, src in set_:
        if src == "*":
            if fx.prov.get(dst) != dst and dst in fx.prov_at:
                idxs.add(fx.prov_at[dst])
        elif dst == "*":
            for r in GPRS:
                if fx.prov.get(r) == src and r != src and r in fx.prov_at:
                    idxs.add(fx.prov_at[r])
        else:
            if fx.prov.get(dst) == src and dst in fx.prov_at:
                idxs.add(fx.prov_at[dst])
    for dst, base, disp in load:
        for d, b, dd, i in fx.derefs_at:
            if d == dst and b == base and dd == disp:
                idxs.add(i)
    for mn, dst, src in arith:
        for m, d, s, i in fx.arith_at:
            if m == mn and d == dst and (s == src or (src == "*" and s in _REG)):
                idxs.add(i)
    for dst, v in const_:
        for d, vv, i in fx.consts:
            if d == dst and (v is None or vv == v):
                idxs.add(i)
    for base, value, disp in write:
        for b, dd, v, i in fx.writes_at:
            if b == base and dd == disp and (v == value or (value == "*" and v in _REG)):
                idxs.add(i)
    for r in pop:
        for reg, i in fx.pops_at:
            if r == "*" or reg == r:
                idxs.add(i)
    for r in push:
        for p, i in fx.pushes_at:
            if r == "*" or p == r:
                idxs.add(i)
    if regex:
        rx = re.compile(regex, re.I)
        for i, insn in enumerate(g.insns):
            if rx.search(insn.text):
                idxs.add(i)
    return idxs


def _highlight_text(g, idxs, color=True):
    parts = []
    for i, insn in enumerate(g.insns):
        t = insn.text
        if i in idxs:
            t = ("%s%s%s" % (_HL, t, _RESET)) if color else (">>> %s <<<" % t)
        parts.append(t)
    return "; ".join(parts)


def _load_db(args):
    gadgets = parse_dump(args.dump, module=getattr(args, "module", "") or "")
    return GadgetDB(gadgets)


def _badchars(args):
    return parse_badchars(getattr(args, "badchars", ""))


def _split_assign(s):
    if "=" not in s:
        raise ValueError("expected DST=SRC, got %r" % s)
    lhs, rhs = s.split("=", 1)
    return lhs.strip(), rhs.strip()


def _parse_set(s):
    dst, src = _split_assign(s)
    if dst not in _REG or (src not in _REG and src != "*"):
        raise ValueError("--set needs DST=SRC|*, got %r" % s)
    return (dst, src)


def _parse_assign(s):
    """--set DST=REG|*|imm|0xVALUE -> ("reg", dst, src) or ("imm", dst, value)."""
    dst, rhs = _split_assign(s)
    if dst not in _REG and dst != "*":
        raise ValueError("--set needs REG=..., got %r" % s)
    if rhs == "*":
        return ("reg", dst, "*")
    if rhs.lower() in _REG:
        return ("reg", dst, rhs.lower())
    if rhs.lower() == "imm":
        return ("imm", dst, None)
    try:
        return ("imm", dst, int(rhs, 0) & 0xFFFFFFFF)
    except ValueError:
        raise ValueError("--set needs DST=SRC|*|imm|0xVALUE, got %r" % s)


def _reg(s):
    r = s.strip().lower()
    if r not in _REG:
        raise ValueError("expected a register, got %r" % s)
    return r


def _parse_load(s):
    dst, rhs = _split_assign(s)
    m = re.fullmatch(r"\[(\w+)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]", rhs)
    if not m:
        raise ValueError("--load needs REG=[BASE] or REG=[BASE+DISP], got %r" % s)
    base = m.group(1).lower()
    disp = 0
    if m.group(2):
        disp = int(m.group(3), 0)
        if m.group(2) == "-":
            disp = (-disp) & 0xFFFFFFFF
    return (dst, base, disp)


def _parse_write(s):
    lhs, val = _split_assign(s)
    m = re.fullmatch(r"\[(\w+)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]", lhs)
    if not m or (val != "*" and val not in _REG):
        raise ValueError("--write needs [BASE]=REG|* or [BASE+DISP]=REG|*, got %r" % s)
    base = m.group(1).lower()
    disp = 0
    if m.group(2):
        disp = int(m.group(3), 0)
        if m.group(2) == "-":
            disp = (-disp) & 0xFFFFFFFF
    return (base, val, disp)


def cmd_search(args):
    db = _load_db(args)
    bad = _badchars(args)
    set_, load, arith, const_, write, pop, push, preserve = [], [], [], [], [], [], [], []
    for s in args.set or []:
        kind, a, b = _parse_assign(s)
        if kind == "reg":
            set_.append((a, b))
        else:
            const_.append((a, b))
    for s in args.load or []:
        load.append(_parse_load(s))
    for s in args.add or []:
        arith.append(("add", *_parse_set(s)))
    for s in args.sub or []:
        arith.append(("sub", *_parse_set(s)))
    for s in args.xor or []:
        arith.append(("xor", *_parse_set(s)))
    for s in args.and_ or []:
        arith.append(("and", *_parse_set(s)))
    for s in args.or_ or []:
        arith.append(("or", *_parse_set(s)))
    for r in args.not_ or []:
        arith.append(("not", _reg(r), None))
    for r in args.neg or []:
        arith.append(("neg", _reg(r), None))
    for r in args.inc or []:
        arith.append(("inc", _reg(r), None))
    for r in args.dec or []:
        arith.append(("dec", _reg(r), None))
    for s in args.write or []:
        write.append(_parse_write(s))
    for r in args.pop or []:
        r = r.strip().lower()
        if r != "*" and r not in _REG:
            raise ValueError("--pop needs a register or *, got %r" % r)
        pop.append(r)
    for r in args.push or []:
        r = r.strip().lower()
        if r != "*" and r not in _REG:
            raise ValueError("--push needs a register or *, got %r" % r)
        push.append(r)
    for p in args.preserve or []:
        for r in p.split(","):
            r = r.strip().lower()
            if r not in _REG:
                raise ValueError("--preserve needs a register, got %r" % r)
            preserve.append(r)

    hits = search(
        db, set_=set_, load=load, arith=arith, const_=const_, write=write, pop=pop,
        push=push, regex=args.regex, badchars=bad, module=args.module, max_insns=args.max_insns,
        clean=args.clean, require_ret=not args.no_ret, preserve=preserve,
        limit=args.limit,
    )
    for g in hits:
        fx = analyze(g)
        idxs = _match_indices(g, fx, set_, load, arith, const_, write, pop, push, args.regex)
        print("0x%08x: %s" % (g.addr, _highlight_text(g, idxs, color=not args.no_color)))
    print("[*] %d result(s) from %d gadgets" % (len(hits), len(db)), file=sys.stderr)
    return 0


def cmd_info(args):
    db = _load_db(args)
    addr = int(args.addr, 0) & 0xFFFFFFFF
    gs = db.gadgets_at(addr)
    if not gs:
        print("[-] no gadget at 0x%08x" % addr)
        return 1
    for g in gs:
        fx = analyze(g)
        notes = {}
        for reg, i in fx.pops_at:
            notes.setdefault(i, []).append("%s = [esp]" % reg)
        for d, b, dd, i in fx.derefs_at:
            notes.setdefault(i, []).append("%s = [%s%+d]" % (d, b or "", dd))
        for b, dd, v, i in fx.writes_at:
            notes.setdefault(i, []).append("[%s%+d] = %s" % (b or "", dd, v))
        for mn, d, s, i in fx.arith_at:
            notes.setdefault(i, []).append("%s %s %s" % (mn, d, s or ""))
        for d, v, i in fx.consts:
            notes.setdefault(i, []).append("%s = 0x%x" % (d, v))
        print("0x%08x:" % g.addr)
        for i, insn in enumerate(g.insns):
            note = " ; ".join(notes[i]) if i in notes else ""
            print("  %-42s%s" % (insn.text, ("# " + note) if note else ""))
        print("  control: %s%s" % (fx.control, (" (ret %d)" % fx.ret_n) if fx.ret_n else ""))
        clob = [r for r, p in fx.prov.items() if p == "clobber"]
        if clob:
            print("  clobbers: %s" % ", ".join(clob))
        print("  operands: %d dword(s), ret-pad: %d dword(s)" % (fx.chain_pops, fx.ret_n // 4))
    return 0


def cmd_badchar(args):
    bad = _badchars(args)
    if args.scan:
        with open(args.scan, "rb") as fh:
            buf = fh.read()
        offs = bad_offsets(buf, bad)
        if not offs:
            print("[*] no bad chars in %s (%d bytes)" % (args.scan, len(buf)))
        else:
            for off, b in offs:
                print("[!] +0x%04x: 0x%02x" % (off, b))
            print("[*] %d bad byte(s) in %s" % (len(offs), args.scan), file=sys.stderr)
        return 0 if not offs else 1
    if args.bytes:
        raw = args.bytes.replace(" ", "")
        buf = bytes.fromhex(raw)
        offs = bad_offsets(buf, bad)
        for off, b in offs:
            print("[!] +0x%02x: 0x%02x" % (off, b))
        print("[*] %d bad byte(s) in %d byte(s)" % (len(offs), len(buf)), file=sys.stderr)
        return 0 if not offs else 1
    # a value
    v = int(args.value, 0) & 0xFFFFFFFF
    bads = check_value(v, bad)
    if bads:
        print("[!] 0x%08x has bad bytes: %s" % (v, ", ".join("0x%02x @ byte %d" % (b, i) for i, b in bads)))
        return 1
    print("[*] 0x%08x is clean" % v)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="ropex", description="x86 ROP gadget finder & chain helper")
    p.add_argument("--version", action="version", version="ropex %s" % __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def dump_args(sp, module=False):
        sp.add_argument("dump", help="gadget dump file")
        if module:
            sp.add_argument("--module", help="filter gadgets by module tag")

    s = sub.add_parser("search", help="find gadgets by effect")
    dump_args(s, module=True)
    s.add_argument("--set", action="append", help="DST=SRC (e.g. eax=esi)")
    s.add_argument("--load", action="append", help="DST=[SRC] (e.g. eax=[eax])")
    s.add_argument("--add", action="append", help="DST=SRC (last arith add)")
    s.add_argument("--sub", action="append", help="DST=SRC (last arith sub)")
    s.add_argument("--xor", action="append", help="DST=SRC (last arith xor)")
    s.add_argument("--and", dest="and_", action="append", help="DST=SRC (last arith and)")
    s.add_argument("--or", dest="or_", action="append", help="DST=SRC (last arith or)")
    s.add_argument("--not", dest="not_", action="append", help="REG (last arith not)")
    s.add_argument("--neg", action="append", help="REG (last arith neg)")
    s.add_argument("--inc", action="append", help="REG (last arith inc)")
    s.add_argument("--dec", action="append", help="REG (last arith dec)")
    s.add_argument("--write", action="append", help="[DST]=SRC|* (e.g. [ecx]=eax)")
    s.add_argument("--pop", action="append", help="REG|* popped from the chain")
    s.add_argument("--push", action="append", help="REG|* pushed (e.g. --push esp)")
    s.add_argument("--preserve", action="append", help="REG must be unchanged (esp = no stack adjust)")
    s.add_argument("--regex", help="regex matched against gadget text")
    s.add_argument("-b", "--badchars", default="", help="bad chars, e.g. 00,0a,0d")
    s.add_argument("--max-insns", type=int, default=None)
    s.add_argument("--clean", action="store_true", help="plain ret (no ret N)")
    s.add_argument("--no-ret", action="store_true", help="include gadgets that don't end in ret")
    s.add_argument("--no-color", action="store_true", help="disable ANSI highlighting")
    s.add_argument("--limit", type=int, default=0, help="0 = all")
    s.set_defaults(func=cmd_search)

    i = sub.add_parser("info", help="describe one gadget")
    dump_args(i)
    i.add_argument("addr", help="gadget address (0x...)")
    i.set_defaults(func=cmd_info)

    b = sub.add_parser("badchar", help="check a value/bytes/file for bad chars")
    b.add_argument("value", nargs="?", help="dword value (0x...)")
    b.add_argument("--bytes", help="hex string to check, e.g. 41424300")
    b.add_argument("--scan", help="file of bytes to check")
    b.add_argument("-b", "--badchars", default="", help="bad chars, e.g. 00,0a,0d")
    b.set_defaults(func=cmd_badchar)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as e:
        print("[-] %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
