"""Per-gadget effect analysis: what each register ends up holding, what the
gadget pops / writes / dereferences, and its stack/return behavior.

Each effect also records the *instruction index* that produced it, so the CLI
can highlight the exact matching instruction in search results.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import REGS, Gadget
from .parse import classify_operand

_PARENT = {
    "al": "eax", "ah": "eax", "ax": "eax",
    "bl": "ebx", "bh": "ebx", "bx": "ebx",
    "cl": "ecx", "ch": "ecx", "cx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx",
    "si": "esi", "di": "edi", "sp": "esp", "bp": "ebp",
}

_FLAGS_ONLY = {
    "cmp", "test", "sahf", "lahf", "clc", "stc", "cmc", "cld", "std",
    "nop", "pushf", "popf", "pushfd", "popfd",
}

@dataclass
class Fx:
    prov: dict = field(default_factory=dict)     # reg -> provenance tag
    pops: list = field(default_factory=list)     # regs popped, in order
    writes: list = field(default_factory=list)   # (base, disp, value_tag, base_tag)
    derefs: list = field(default_factory=list)   # (dst, base, disp, base_tag)
    arith: list = field(default_factory=list)    # (mnemonic, dst, src_reg_or_None)
    consts: list = field(default_factory=list)   # (dst, imm_value, insn_idx) for mov reg, imm
    pushes: list = field(default_factory=list)   # registers pushed (None = imm), in order
    ret_n: int = 0
    control: str | None = None
    esp_modified: bool = False
    chain_pops: int = 0
    # instruction index that produced each effect (for highlighting)
    prov_at: dict = field(default_factory=dict)
    pops_at: list = field(default_factory=list)
    derefs_at: list = field(default_factory=list)
    writes_at: list = field(default_factory=list)
    arith_at: list = field(default_factory=list)
    pushes_at: list = field(default_factory=list)  # (reg_or_None, idx)

    @property
    def stack_junk(self) -> int:
        return len(self.pops) + self.ret_n // 4


def _prov(op, prov):
    kind = op[0]
    if kind == "reg":
        return prov.get(op[1], "clobber")
    if kind == "imm":
        return "imm"
    if kind == "mem":
        return "mem"
    return "clobber"


def analyze(gadget: Gadget) -> Fx:
    fx = Fx()
    prov = {r: r for r in REGS}
    fx.prov = prov
    prov_at = {}
    fx.prov_at = prov_at
    runtime = []

    def set_prov(r, tag, idx):
        prov[r] = tag
        prov_at[r] = idx

    for i, insn in enumerate(gadget.insns):
        mn = insn.mnemonic
        ops = [classify_operand(o) for o in insn.operands]

        if mn in ("ret", "retn"):
            fx.control = "ret"
            fx.ret_n = ops[0][1] if (ops and ops[0][0] == "imm") else 0
            break
        if mn == "retf":
            # far return: pops EIP *and* CS -> not usable in a near-ROP chain
            fx.control = "retf"
            fx.ret_n = ops[0][1] if (ops and ops[0][0] == "imm") else 0
            break
        if mn.startswith("j") or mn in ("jecxz", "jcxz", "loop", "loope", "loopne"):
            fx.control = "jmp"
            break
        if mn in ("call", "leave", "int", "int3"):
            fx.control = mn
            break
        if mn == "pop":
            if ops and ops[0][0] == "reg":
                r = ops[0][1]
                if r == "esp":
                    fx.esp_modified = True
                if runtime:
                    set_prov(r, runtime.pop(), i)
                else:
                    set_prov(r, "stack", i)
                    fx.chain_pops += 1
                fx.pops.append(r)
                fx.pops_at.append((r, i))
            continue
        if mn == "push":
            if ops and ops[0][0] == "reg":
                if ops[0][1] == "esp":
                    fx.esp_modified = True
                runtime.append(prov.get(ops[0][1], "clobber"))
                fx.pushes.append(ops[0][1])
                fx.pushes_at.append((ops[0][1], i))
            elif ops and ops[0][0] == "imm":
                runtime.append("imm")
                fx.pushes.append(None)
                fx.pushes_at.append((None, i))
            continue
        if mn == "mov" and len(ops) == 2:
            dst, src = ops
            if dst[0] == "reg":
                if dst[1] == "esp":
                    fx.esp_modified = True
                if src[0] == "mem" and src[1]:
                    base_tag = prov.get(src[1], "clobber")
                    fx.derefs.append((dst[1], src[1], src[2] or 0, base_tag))
                    fx.derefs_at.append((dst[1], src[1], src[2] or 0, i))
                elif src[0] == "imm":
                    fx.consts.append((dst[1], src[1] & 0xFFFFFFFF, i))
                set_prov(dst[1], _prov(src, prov), i)
            elif dst[0] == "mem":
                base = dst[1]
                disp = dst[2] or 0
                base_tag = prov.get(base, "clobber") if base else "imm"
                value_tag = _prov(src, prov)
                fx.writes.append((base, disp, value_tag, base_tag))
                fx.writes_at.append((base, disp, value_tag, i))
            elif dst[0] == "reg8":
                p = _PARENT.get(dst[1])
                if p in prov:
                    set_prov(p, "clobber", i)
            continue
        if mn == "xchg" and len(ops) == 2 and ops[0][0] == "reg" and ops[1][0] == "reg":
            a, b = ops[0][1], ops[1][1]
            if a == "esp" or b == "esp":
                fx.esp_modified = True
            if a in prov and b in prov:
                prov[a], prov[b] = prov[b], prov[a]
                prov_at[a] = prov_at[b] = i
            continue
        if mn == "lea" and len(ops) == 2 and ops[0][0] == "reg":
            if ops[0][1] == "esp":
                fx.esp_modified = True
            set_prov(ops[0][1], "arith", i)
            fx.arith.append(("lea", ops[0][1], ops[1][1] if (ops[1][0] == "mem" and ops[1][1]) else None))
            fx.arith_at.append(("lea", ops[0][1], ops[1][1] if (ops[1][0] == "mem" and ops[1][1]) else None, i))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "adc", "sbb") and len(ops) == 2:
            if ops[1][0] == "imm" and (ops[1][1] & 0xFFFFFFFF) in (0, 0xFFFFFFFF) and mn in ("add", "sub", "xor", "or"):
                continue
            if ops[0][0] == "reg":
                if ops[0][1] == "esp":
                    fx.esp_modified = True
                set_prov(ops[0][1], "arith", i)
                src = ops[1][1] if ops[1][0] == "reg" else None
                fx.arith.append((mn, ops[0][1], src))
                fx.arith_at.append((mn, ops[0][1], src, i))
            elif ops[0][0] == "reg8":
                p = _PARENT.get(ops[0][1])
                if p in prov:
                    set_prov(p, "clobber", i)
            continue
        if mn in ("inc", "dec", "neg", "not") and ops and ops[0][0] == "reg":
            if ops[0][1] == "esp":
                fx.esp_modified = True
            set_prov(ops[0][1], "arith", i)
            fx.arith.append((mn, ops[0][1], None))
            fx.arith_at.append((mn, ops[0][1], None, i))
            continue
        if mn in _FLAGS_ONLY:
            continue
        if mn in ("aaa", "aas", "daa", "das", "aam", "aad", "cbw", "cwde"):
            set_prov("eax", "clobber", i)
            continue
        if mn in ("cdq", "cwd"):
            set_prov("eax", "clobber", i)
            set_prov("edx", "clobber", i)
            continue
        # anything else clobbers the registers it mentions
        for op in ops:
            if op[0] == "reg":
                set_prov(op[1], "clobber", i)
            elif op[0] == "reg8":
                p = _PARENT.get(op[1])
                if p in prov:
                    set_prov(p, "clobber", i)

    return fx


# ---- effect predicates ----

def moves_to(fx: Fx, dst: str, src: str) -> bool:
    return fx.prov.get(dst) == src


def last_arith(fx: Fx, dst: str):
    for m, d, s in reversed(fx.arith):
        if d == dst:
            return (m, s)
    return None


def derefs_to(fx: Fx, dst: str, base: str, disp=0) -> bool:
    return any(d == dst and b == base and dd == disp for d, b, dd, _ in fx.derefs)


def is_clean(fx: Fx) -> bool:
    """Ends in a plain `ret` (no `ret N`). Use `--preserve esp` for "no esp write"."""
    return fx.control == "ret" and fx.ret_n == 0


def side_effect_score(fx: Fx) -> int:
    n = fx.stack_junk
    n += fx.ret_n > 0
    n += 2 * sum(1 for v in fx.prov.values() if v == "clobber")
    if fx.control != "ret":
        n += 10
    return n
