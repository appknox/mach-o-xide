# `machoxide.rizin`: the Rizin command map

`machoxide.rizin.RzCore` stands in for the `RzCore` class of Rizin's Python
bindings (`import rizin`) for code that opens one Mach-O, runs `aa` or `aaa`
and reads JSON commands through `cmd_str`. This page lists what each command
answers, where the answer comes from, and how it can differ from Rizin 0.9.0.

## Session

| Call | Rizin | `machoxide.rizin` |
|---|---|---|
| `RzCore()` | new core, no file | same |
| `file_open_load(path)` | `True` for any readable file (raw bytes when not an executable format), `False` when the file can't be opened | `True` for a readable thin or fat Mach-O, `False` otherwise (missing file, not a Mach-O, truncated header) |
| `cmd_str("e key=value")` | sets the config variable, prints nothing | records the value, returns `""`; no setting changes the analysis |
| `cmd_str("e key")` | prints the value | the recorded value and a newline, or `""` when it was never set |
| `cmd_str("aa")`, `cmd_str("aaa")` | runs the analysis, prints progress on stderr | records the level, returns `""`; the work happens on the first command that needs it, once per binary |
| any other attribute | the bindings' method | raises `NotImplementedError` naming it |
| any other command | Rizin's output | raises `NotImplementedError` naming it |

Levels only rise: `aaa` after `aa` answers from the `aaa` function set; `aa`
after `aaa` keeps it. (Rizin adds functions on every pass, so repeating `aa`
after `aaa` can add a few more in Rizin.)

Addresses after `@` are integers (`0x…` or decimal) or the exact name of a
function in the `aaa` function set. Rizin's other seek expressions (flags,
arithmetic, `$$`), command chaining (`;`), grep (`~`) and pipes are not
parsed and raise `NotImplementedError`.

Output is compact JSON followed by a newline, as Rizin prints it; strings are
written as UTF-8 rather than `\u` escapes. Callers that `json.loads` the text
get the same values whichever way it was escaped.

## Commands

| Command | Before `aa`/`aaa` or with no file | After | Native method |
|---|---|---|---|
| `aflj` | `"[]\n"` | every function of the current level | `MachO.rz_aflj(profile="aa" or "aaa")` |
| `afbj @ a` | `None` | basic blocks of the function starting at `a`, in address order; `None` when no function starts there | `MachO.rz_afbj(a, profile=…)` |
| `afij @ a` | `"[]\n"` | the functions whose blocks contain `a` (from the `aaa` set) | `MachO.rz_afij(a)` |
| `pdfj @ a` | `None` | disassembly of the function holding `a` (from the `aaa` set), with each op's `xrefs_to`; `None` when none does | `MachO.rz_pdfj(a, xrefs=True)` |
| `axtj @ a` | `"[]\n"` | code references to `a`, sorted by `from` | `MachO.rz_axtj(a)` |
| `icj` | `None` with no file | Objective-C classes (and, for C++ binaries, the classes derived from symbol names) | `MachO.rz_icj()` |
| `iij` | `None` with no file | imports | `MachO.rz_iij()` |
| `izzj` | `None` with no file | every string in the file | `MachO.rz_izzj()` |

`icj`, `iij` and `izzj` don't depend on the analysis level, as in Rizin.

## Fields

Records carry the keys Rizin prints that describe the binary. Keys that
describe Rizin's own analysis state and that no consumer read when this was
measured are left out:

- `aflj` / `afij`: `offset`, `name`, `size`, `realsz`, `noreturn`, `cc`,
  `loops`, `bits`, `type`, `nbbs`, `edges`, `ebbs`, `nargs`, `signature`,
  `minbound`, `maxbound`. Not provided: `cost`, `is-pure`, `indegree`,
  `outdegree`, `nlocals`, `stackframe`, `stackvars`, `regvars`, `codexrefs`,
  `dataxrefs`.
- `izzj`: `vaddr`, `paddr`, `size`, `length`, `section`, `type`, `string`.
  Not provided: `blocks` (Unicode block names of wide strings).
- `pdfj` ops: `offset`, `size`, `bytes`, `opcode`, `disasm`, `family`,
  `type`, `type_num`, `type2_num`, `jump`, `fail`, `ptr`, `val`, `refptr`,
  `fcn_addr`, `fcn_last`, `reloc`, `xrefs_to`. `disasm` is the plain
  instruction text (`opcode`); Rizin's substitutes flag names and applies
  `asm.parser`. Not provided: `esil`, `flags`, `comment`, `xrefs_from`.
- `afbj`, `axtj`, `icj`, `iij`: every key Rizin prints for Mach-O arm64
  input.

## Where answers differ from Rizin

These are deliberate: each is a case where Rizin's answer is wrong for the
binary, and the parity scripts (`scripts/*_compare.py`) classify every such
difference rather than count it as a miss.

- **Functions that are data.** Rizin's `aa`/`aaa` also make functions out of
  bytes that are not code: the Mach-O header and padding, `__const`, unwind
  and exception tables, Swift metadata, and the zero or `udf` padding that
  `analysis.nopskip` slides onto. Those are not listed. Functions in
  `__stub_helper` (the lazy-binding helpers) are real code and are listed.
- **References.** `axtj` lists only references an instruction actually
  computes (`adrp`/`add`/`ldr`/`adr` pairs, branches, emulated computed
  branches). Rizin's arm64 emulation also reports references through
  registers whose value it cannot know; those are not reproduced.
- **Strings.** Rizin splits the file into per-CPU intervals for `izzj`, so
  its output depends on the host's CPU count and is empty for files larger
  than 10 MiB per CPU. The whole file is scanned in one pass instead.
  `MachO.rz_izzj(interval=n)` reproduces a given split for verification.
- **Encrypted code.** FairPlay-encrypted ranges (`LC_ENCRYPTION_INFO` with
  `cryptid` set) aren't disassembled, so they contribute no functions or
  references; Rizin's functions there are ciphertext decoded as
  instructions.
- **Fat files.** Strings in fat files carry their real section label where
  Rizin leaves it blank, and an arm64 slice is analysed even when another
  slice is encrypted (Rizin refuses the whole file).
- **Determinism.** `analysis.timeout` and every other `e` setting are
  recorded but ignored: the analysis always runs to completion, so the same
  binary gives the same answer on every run and every host. Rizin stops at
  its timeout, so its function count on large binaries varies from run to
  run.
