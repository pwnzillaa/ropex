"""Tests for ropex core: parsing, effects, semantic search, bad chars."""

import unittest

from ropex.badchar import check_value, parse_badchars
from ropex.db import GadgetDB, search
from ropex.effects import analyze, derefs_to, moves_to
from ropex.model import Gadget
from ropex.parse import parse_insns, parse_lines


def _g(addr, text):
    return Gadget(addr=addr, insns=parse_insns(text), module="t.dll")


class TestParse(unittest.TestCase):
    def test_line(self):
        gs = parse_lines(["0x401000: pop eax; ret;"])
        self.assertEqual(len(gs), 1)
        self.assertEqual(gs[0].text, "pop eax; ret")

    def test_trailing_semicolon(self):
        gs = parse_lines(["0x401000 : mov eax, esi ; ret ;", "0x401004: ret 4;"])
        self.assertEqual(len(gs), 2)


class TestEffects(unittest.TestCase):
    def test_moves_to(self):
        fx = analyze(_g(0x1000, "mov eax, esi; ret"))
        self.assertTrue(moves_to(fx, "eax", "esi"))

    def test_deref(self):
        fx = analyze(_g(0x1000, "mov eax, dword ptr [eax]; ret"))
        self.assertTrue(derefs_to(fx, "eax", "eax", 0))

    def test_ret_n(self):
        fx = analyze(_g(0x1000, "pop eax; ret 4"))
        self.assertEqual(fx.ret_n, 4)

    def test_retf_control(self):
        fx = analyze(_g(0x1000, "pop edx; retf"))
        self.assertEqual(fx.control, "retf")


class TestSearch(unittest.TestCase):
    def _db(self):
        return GadgetDB([
            _g(0x62501234, "mov eax, esi; pop esi; ret"),
            _g(0x62501238, "pop ecx; ret"),
            _g(0x6250123c, "sub eax, ecx; pop ebx; ret"),
            _g(0x62501240, "mov dword ptr [ecx], eax; ret"),
            _g(0x62501244, "mov eax, dword ptr [eax]; ret"),
        ])

    def test_set(self):
        db = self._db()
        hits = search(db, set_=[("eax", "esi")])
        self.assertEqual([g.addr for g in hits], [0x62501234])

    def test_write(self):
        db = self._db()
        hits = search(db, write=[("ecx", "eax", 0)])
        self.assertEqual([g.addr for g in hits], [0x62501240])

    def test_pop(self):
        db = self._db()
        hits = search(db, pop=["ecx"])
        self.assertEqual([g.addr for g in hits], [0x62501238])

    def test_badchar_filter(self):
        db = self._db()
        hits = search(db, pop=["ecx"], badchars=[0x38])
        self.assertEqual(hits, [])

    def test_preserve(self):
        db = GadgetDB([
            _g(0x62501234, "mov esi, dword ptr [eax]; ret"),
            _g(0x62501238, "mov esi, dword ptr [eax]; pop ecx; ret"),
            _g(0x6250123c, "mov esi, dword ptr [eax]; add ecx, ebx; ret"),
        ])
        hits = search(db, load=[("esi", "eax", 0)], preserve=["ecx"])
        self.assertEqual([g.addr for g in hits], [0x62501234])

    def test_preserve_esp(self):
        db = GadgetDB([
            _g(0x62501234, "pop eax; ret"),
            _g(0x62501238, "pop eax; add esp, 0xc; ret"),
            _g(0x6250123c, "pop eax; ret 4"),
        ])
        hits = search(db, pop=["eax"], preserve=["esp"])
        self.assertEqual([g.addr for g in hits], [0x62501234])

    def test_esp_as_register(self):
        db = GadgetDB([
            _g(0x62501234, "xchg esp, eax; ret"),
            _g(0x62501238, "mov esp, eax; ret"),
            _g(0x6250123c, "mov eax, esp; ret"),
        ])
        hits = search(db, set_=[("esp", "eax")])
        self.assertEqual(sorted(g.addr for g in hits), [0x62501234, 0x62501238])
        # xchg also leaves eax = old esp; --preserve esp narrows to the pure mov
        hits = search(db, set_=[("eax", "esp")])
        self.assertEqual(sorted(g.addr for g in hits), [0x62501234, 0x6250123c])
        hits = search(db, set_=[("eax", "esp")], preserve=["esp"])
        self.assertEqual([g.addr for g in hits], [0x6250123c])
        self.assertEqual(search(db, pop=["esp"]), [])

    def test_wildcard_set(self):
        db = GadgetDB([
            _g(0x62501234, "mov eax, esi; ret"),
            _g(0x62501238, "xchg esp, eax; ret"),
            _g(0x6250123c, "pop eax; ret"),
        ])
        self.assertEqual([g.addr for g in search(db, set_=[("esp", "*")])], [0x62501238])
        self.assertEqual([g.addr for g in search(db, set_=[("*", "esi")])], [0x62501234])

    def test_push(self):
        db = GadgetDB([
            _g(0x62501234, "push esp; ret"),
            _g(0x62501238, "pop eax; ret"),
        ])
        self.assertEqual([g.addr for g in search(db, push=["esp"])], [0x62501234])

    def test_pop_wildcard(self):
        db = GadgetDB([
            _g(0x62501234, "mov eax, esi; ret"),
            _g(0x62501238, "pop eax; ret"),
            _g(0x6250123c, "push esp; pop esi; ret"),
        ])
        # pop * = pops at least one register
        self.assertEqual(sorted(g.addr for g in search(db, pop=["*"])), [0x62501238, 0x6250123c])
        # push * = pushes at least one register
        self.assertEqual([g.addr for g in search(db, push=["*"])], [0x6250123c])

    def test_write_wildcard(self):
        db = GadgetDB([
            _g(0x62501234, "mov dword ptr [eax], ecx; ret"),
            _g(0x62501238, "mov dword ptr [eax], 0x41414141; ret"),
            _g(0x6250123c, "mov dword ptr [ecx], eax; ret"),
        ])
        # * = any *register*, not immediate
        self.assertEqual([g.addr for g in search(db, write=[("eax", "*", 0)])], [0x62501234])
        self.assertEqual([g.addr for g in search(db, write=[("eax", "ecx", 0)])], [0x62501234])

    def test_retf_excluded(self):
        db = GadgetDB([
            _g(0x62501234, "pop edx; ret"),
            _g(0x62501238, "pop edx; retf"),
        ])
        self.assertEqual([g.addr for g in search(db, pop=["edx"])], [0x62501234])
        self.assertEqual(sorted(g.addr for g in search(db, pop=["edx"], require_ret=False)),
                         [0x62501234, 0x62501238])

    def test_arith_wildcard(self):
        db = GadgetDB([
            _g(0x62501234, "sub eax, ecx; ret"),
            _g(0x62501238, "sub eax, 0x10; ret"),
        ])
        # * = any register, not immediate
        self.assertEqual([g.addr for g in search(db, arith=[("sub", "eax", "*")])], [0x62501234])


class TestBadchar(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_badchars("00,0a,0d"), {0x00, 0x0A, 0x0D})

    def test_check(self):
        # 0x100 -> bytes [0x00, 0x01, 0x00, 0x00]; bad bytes at 0, 2, 3
        self.assertEqual(check_value(0x00000100, {0x00}), [(0, 0x00), (2, 0x00), (3, 0x00)])


if __name__ == "__main__":
    unittest.main()
