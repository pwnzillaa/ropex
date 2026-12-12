"""Data model: instructions and gadgets."""

from __future__ import annotations

from dataclasses import dataclass

# 32-bit general purpose registers (x86). esp is handled specially.
GPRS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")

# All registers incl. esp, for provenance/effect tracking and filters.
REGS = GPRS + ("esp",)


@dataclass
class Insn:
    text: str
    mnemonic: str
    operands: tuple = ()

    def __repr__(self):
        if self.operands:
            return "%s %s" % (self.mnemonic, ", ".join(self.operands))
        return self.mnemonic


@dataclass
class Gadget:
    addr: int
    insns: list
    module: str = ""

    @property
    def text(self) -> str:
        return "; ".join(i.text for i in self.insns)

    def __repr__(self):
        return "0x%08x: %s" % (self.addr, self.text)
