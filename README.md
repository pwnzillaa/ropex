# ropex

A dependency-free **x86 (32-bit) ROP gadget finder and helper** for OSED prep.
It parses ropper / rp++ (Maybe, haven't tested yet) / ROPgadget dumps and lets you find gadgets by their
*semantic effect*, describe a gadget, and check bad characters.

> ropex is a **helper, not an exploit tool**. It finds and describes gadgets and
> checks your work — it never selects gadgets to reach a goal, never fills
> operands, and never emits a chain. You stay the author of every dword.

---

## Installation

**Requirements:** Python 3.8+ (stdlib only — no `pip install`, no dependencies).

```powershell
git clone <your-repo-url> ropex
cd ropex
python -m ropex --version
```

Verify it works:

```powershell
python -m unittest discover -s tests
```

That's it — no virtualenv, no requirements.txt, no build step.

---

## Usage

```
python -m ropex <command> <dump> [options]
```

`<dump>` is the text output of **ropper** / **rp++** / **ROPgadget**:

```
0x5051cbb6: mov dword ptr [esi], eax; ret;
```

### Commands

| Command | What it does |
|---|---|
| `search` | find gadgets by effect (see filters below) |
| `info`   | describe one gadget, instruction by instruction |
| `badchar`| check a dword / hex bytes / file for bad chars |

### `search` — find gadgets by effect

```powershell
# a clean copy esi -> eax
python -m ropex search dump.txt --set eax=esi --clean -b "00,0a,0d"

# a deref that leaves ecx untouched and doesn't touch esp
python -m ropex search dump.txt --load "esi=[eax]" --preserve ecx --preserve esp

# a memory write [esi] = eax
python -m ropex search dump.txt --write "[esi]=eax"

# a pivot (esp written from anything)
python -m ropex search dump.txt --set "esp=*" --clean

# an anchor: push esp ... pop esi ... ret
python -m ropex search dump.txt --push esp --pop esi --clean
```

The matching instruction is **highlighted** in the output (disable with `--no-color`).

#### Effect filters (all ANDed, repeatable)

```
--set    DST=SRC        eax = esi            (SRC: REG | * | imm | 0xVALUE)
--load   DST=[SRC]      eax = [eax]          (deref)
--write  [DST]=SRC      [esi] = eax          (memory store; SRC may be *)
--add    DST=SRC        eax += ebp           (last arith)
--sub    DST=SRC        eax -= ebp
--xor    DST=SRC        eax ^= ebp
--and    DST=SRC        eax &= ebp
--or     DST=SRC        eax |= ebp
--not    REG            ~eax
--neg    REG            -eax
--inc    REG            eax++
--dec    REG            eax--
--pop    REG|*          pops REG (or any)
--push   REG|*          pushes REG (or any)
--preserve REG          REG unchanged (esp = no stack adjust)
--regex  PATTERN        regex on gadget text
```

#### Other filters

```
-b, --badchars CHARS    reject addresses containing bad bytes
--module NAME           only gadgets tagged with this module
--max-insns N           at most N instructions
--clean                 plain `ret` (no `ret N`; `retf` is always excluded)
--no-ret                include gadgets that don't end in a near `ret`
--limit N               0 = all
--no-color              disable ANSI highlighting
```

#### Wildcards

- `*` in `--set` = any register source (`eax=*`) or any destination (`*=esi`).
- `*` in `--write` = any **register** value (not immediate).
- `*` in `--add/sub/xor/and/or` = any register source (not immediate).
- `*` in `--pop`/`--push` = at least one pop/push.

`esp` and `ebp` are first-class registers — usable in any filter.

### `info` — describe one gadget

```powershell
python -m ropex info dump.txt 0x5051cbb6
```

```
0x5051cbb6:
  mov dword ptr [esi], eax   # [esi+0] = eax
  ret
  control: ret
  operands: 0 dword(s), ret-pad: 0 dword(s)
```

### `badchar` — check bad chars

```powershell
python -m ropex badchar 0x00000100 -b "00,0a,0d"     # a dword
python -m ropex badchar --bytes 41424300 -b "00"     # hex string
python -m ropex badchar --scan sc.bin -b "00,0a,0d"  # a file
```

---

## Gotchas

- `--set eax=esp` also matches `xchg esp, eax` (eax ends up holding old esp) — add `--preserve esp` for a pure `mov eax, esp`.
- `--clean` = plain near `ret` (no `ret N`). For "no esp write" use `--preserve esp`. `retf` gadgets are never returned (far returns need a code-segment and break near-ROP chains).
- Bad-char filtering applies to gadget **addresses**; operand values are checked separately by `badchar`.
- Quote `-b "00,0a,0d"` in PowerShell — unquoted commas split into separate args.

---

## Tests

```powershell
python -m unittest discover -s tests
```
