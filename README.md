# mach-o-xide

A fast, memory-bounded drop-in replacement for the parts of
[Rizin](https://github.com/rizinorg/rizin) that static analysis of iOS apps
needs: function analysis (`aa` / `aaa`), basic blocks, disassembly,
cross-references, strings, imports and Objective-C classes of arm64 Mach-O
binaries. Written in Rust, with a Python package (`machoxide`, via PyO3).

**Output matches Rizin 0.9.0** (the development snapshot near commit
`181c74f`) command for command: `aflj`, `afbj`, `afij`, `pdfj`, `axtj`,
`icj`, `iij` and `izzj` return Rizin's JSON records, keys and order, except
where Rizin's answer is wrong for the binary (data analysed as code,
references through registers it can't know, strings dropped by its per-CPU
split). Those differences are listed below and in
[`docs/rizin-api-map.md`](docs/rizin-api-map.md).

## Why

Rizin's `aaa` analyses the whole program up front, single-threaded, and
keeps every analysis object in memory. On large iOS apps that takes many
minutes and several GiB per binary, and with an `analysis.timeout` the
result depends on how far it got.

mach-o-xide reads the file through a read-only memory map and builds each
index once, in parallel across binaries and across cores: symbols, chained
fixups and binds, Objective-C metadata, strings, a reference index from a
linear sweep, functions and their control-flow graphs. Indexes are compact
arrays owned by Rust; Python gets plain values built for each query. The
analysis always runs to completion, so the same binary gives the same answer
on every run and every host.

Measured on the 211 unencrypted binaries of the parity set below (Apple
M3 Pro, 11 cores), each in a fresh process: Rizin's load, `aaa`, `iij`,
`icj`, `izzj`, `aflj` and sampled `axtj`, against mach-o-xide's open,
`aflj`, `izzj`, `icj`, `iij` and full reference index:

| | Rizin 0.9.0 | mach-o-xide |
|---|---|---|
| All 211 binaries, one after another | 2,812 s | 13.1 s |
| Largest (281 MiB main executable) | 1,393 s, 6.55 GiB peak | 5.8 s, 2.80 GiB peak |
| Median binary | | 13× faster, 4.9× less peak memory |

Run `spike stats <binary>` to measure your own.

## Install

Prebuilt wheels (Linux x86_64/aarch64 manylinux, macOS arm64/x86_64; abi3,
Python 3.10+) and an sdist are attached to each
[GitHub release](https://github.com/appknox/mach-o-xide/releases), with a
`SHA256SUMS` file:

```sh
gh release download v0.1.3 -R appknox/mach-o-xide -p '*.whl' -p SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
pip install mach_o_xide-*.whl
```

From source (Rust 1.85+ for edition 2024, and maturin):

```sh
pip install "maturin>=1.15,<2"
cd python && maturin develop --release     # into the active venv
```

There are no runtime dependencies; Rizin itself is not needed.

## Usage

### As Rizin

Code written against Rizin's Python bindings switches by changing the
import:

| Rizin bindings | mach-o-xide |
|---|---|
| `import rizin` | `from machoxide import rizin` |
| `rizin.RzCore()` | `rizin.RzCore()` |
| `core.file_open_load(path)` | `core.file_open_load(path)` |
| `core.cmd_str("e analysis.timeout=60")` | accepted and recorded (no setting changes the analysis) |
| `core.cmd_str("aa")` / `("aaa")` | sets the analysis level |
| `core.cmd_str("aflj")`, `("afbj @ 0x…")`, `("afij @ …")`, `("pdfj @ …")`, `("axtj @ …")`, `("icj")`, `("iij")`, `("izzj")` | the same JSON text |

```python
import json
from machoxide import rizin

core = rizin.RzCore()
core.cmd_str("e analysis.timeout=60")
core.file_open_load("Payload/App.app/App")
core.cmd_str("aa")
for fn in json.loads(core.cmd_str("aflj")):
    blocks = json.loads(core.cmd_str(f"afbj @ {fn['offset']}") or "[]")
    print(fn["name"], fn["cc"], len(blocks))
```

Before `aa`/`aaa`, the function commands answer as Rizin's do (`[]`, or
`None` where Rizin prints nothing). Any command or `RzCore` attribute that
is not provided raises `NotImplementedError` naming it, so nothing fails
silently; `machoxide.rizin.COMMANDS` lists what is answered. The full
command map, with what each answers before analysis and how it can differ,
is in [`docs/rizin-api-map.md`](docs/rizin-api-map.md).

### Native API

Below the drop-in, the same answers come as Python values, without JSON:

```python
import machoxide

m = machoxide.MachO.open("Payload/App.app/App")   # thin or fat Mach-O
m.rz_aflj(profile="aaa")       # [{offset, name, size, cc, nbbs, ...}], as aflj
m.rz_afbj(addr, profile="aa")  # basic blocks of the function at addr
m.rz_afij(addr), m.rz_pdfj(addr), m.rz_axtj(addr)
m.rz_icj(), m.rz_iij(), m.rz_izzj()
```

`profile="aa"` reproduces Rizin's `aa` alone (run to completion), the
default `"aaa"` its full analysis.

For tools that query the same binary many times, `rz_strings()`,
`rz_functions()` and `rz_classes()` return Rust-held tables (built once per
binary) with row access and native filters, so a query returns indices
instead of building a Python object per row:

| Table | Rows | Queries |
|---|---|---|
| `RzStrings` | `(string, vaddr, paddr, section, length, type, size)` | `search(needle)`, `candidates(needles, ignore_case)`, `near(addr, window, by_vaddr)`, `in_sections(labels, unlabelled)`, `section_labels()` |
| `RzFunctions` | `(offset, name, size, cc, nbbs, nargs)` | `named(name)`, `search_ci(needle)`, `candidates(...)`, `covering(addr)`, `filtered(min_size=, max_size=, min_cc=, max_cc=, min_nbbs=, max_nbbs=)` |
| `RzClasses` | `(classname, [method, ...])` | `candidates(...)` |

Each has `rows(start, stop)`, `rows_at(indices)`, `len()` and
`memory_bytes()`.

`MachO` also answers format questions directly, as properties (`header`,
`slices`, `segments`, `sections`, `load_commands`, `dylibs`, `rpaths`,
`uuid`, `build_version`, `encrypted`, `encryption_info`, `code_signature`,
`uses_chained_fixups`, `file_size`, `stats`) and methods (`section_bytes(name)`, `symbols()`,
`imports()`, `objc_classes()`, `strings()`, `string_xrefs()`,
`xrefs_to()`, `xrefs_from()`, `import_xrefs()`, `callers()`,
`functions()`, `basic_blocks()`, `complexity()`, `disassemble()`, plus
byte access (`read_range`, `find_bytes`, `contains_ascii_ci`) and
`prewarm()` to build every index ahead of the first query.

`machoxide.Ipa(path)` opens an IPA without extracting it:
`main_executable()`, `macho_targets()` (every Mach-O in the bundle),
`binary(rel)` (a `MachO`, built once and shared), `index_all()` (index and
prewarm every target in parallel; one bad binary never fails the rest),
`files()`, `read(rel)`.

Threads: parallel builds run on rayon's global pool, sized by
`RAYON_NUM_THREADS`, else the available CPUs. Long native calls release the
GIL. On Linux with glibc, memory freed by a finished build is handed back to
the OS (`malloc_trim`), so resident memory stays close to what the indexes
hold.

## Differences from Rizin

Each is a case where Rizin's answer is wrong for the binary; the parity
scripts classify every such difference instead of counting it as a miss.

- **Functions that are data.** Rizin also makes functions out of bytes that
  are not code: the Mach-O header and padding, `__const`, unwind and
  exception tables, Swift metadata, and the zero or `udf` padding
  `analysis.nopskip` slides onto. These are not listed. Functions in
  `__stub_helper` (lazy-binding helpers) are real code and are listed.
- **References.** `axtj` lists only references an instruction actually
  computes (`adrp`/`add`/`ldr`/`adr` pairs, branches, emulated computed
  branches); register state is invalidated on every write, so a stale page
  address never becomes a reference. Rizin's arm64 emulation also reports
  references through registers whose value it can't know.
- **Strings.** Rizin scans for strings in per-CPU intervals, so `izzj`
  depends on the host's CPU count and is empty once the file exceeds
  10 MiB per CPU. The whole file is scanned in one pass instead
  (`rz_izzj(interval=n)` reproduces a given split for verification).
- **Fat files.** Strings carry their real section label where Rizin leaves
  it blank, and the arm64 slice is analysed even when another slice is
  encrypted (Rizin refuses the whole file).
- **Determinism.** `analysis.timeout` and the other `e` settings are
  recorded but don't change the analysis: it always runs to completion.
- **Encrypted code.** FairPlay-encrypted ranges (`LC_ENCRYPTION_INFO` with
  `cryptid` set) aren't disassembled: Rizin's functions there are
  ciphertext decoded as instructions.
- **Record keys.** Keys that describe Rizin's internal analysis state
  (`aflj`'s `cost`, `is-pure`, `indegree`/`outdegree`, `nlocals`,
  `stackframe`, `stackvars`, `regvars`, `codexrefs`, `dataxrefs`; `izzj`'s
  `blocks`; `pdfj`'s `esil`, `flags`, `comment`, `xrefs_from`) are not
  provided, and `pdfj`'s `disasm` is the plain instruction text.
- **Scope.** arm64 and arm64e Mach-O only, the commands above only. No
  ESIL, debugging, patching, decompilers, or other architectures and
  formats.

## How parity is tested

Rizin is the oracle, and it is run as a black box: its output under fixed
settings is recorded once, and mach-o-xide is diffed against the recording.

- **Goldens** (`scripts/rizin_golden.py`, `rizin_golden_aa.py`): in an
  environment with Rizin's bindings, record `iij`, `icj`, `izzj` and `aflj`
  in full and `afij`, `afbj`, `pdfj` and `axtj` by deterministic sampling,
  after `aaa` or `aa`. Goldens and the binaries they describe stay local
  (`testdata/` is gitignored); no third-party binary is in the repository.
- **Comparators**: `scripts/golden_compare.py` (`izz`, `iij`, `icj`, record
  by record and field by field), `afl_compare.py` (function recall by name
  family, then exact-match rates of every field on functions both list),
  `aa_compare.py` (the `aa` profile), `axt_compare.py` (each Rizin
  reference not reported is classified by why it is not real; anything
  unexplained counts against recall), `pdf_compare.py` (op lists and every
  op field).
- **Live parity**: `scripts/parity_rizin.py dump` records Rizin's answers in
  an environment with its bindings, and `compare` diffs them in one with
  mach-o-xide, for binaries that have no golden.
- **CI** (`.github/workflows/ci.yml`): `cargo test` and `clippy -D warnings`
  on Linux and macOS, and a wheel smoke test (`python/tests/smoke.py`) that
  builds a synthetic arm64 Mach-O in memory and checks the native API, the
  table filters and every `machoxide.rizin` command against it.

Results on 247 binaries (main executables, frameworks and extensions of
several iOS apps; Objective-C, Swift and C++; thin and fat), against
Rizin's `aaa`:

| Command | Agreement |
|---|---|
| `izzj` | all 3,013,584 strings, every field; 77,342 strings in fat binaries carry a section label where Rizin's is blank |
| `iij` | 78,132 of 78,212 imports exact; the rest are 80 Swift symbols in one binary that Rizin leaves mangled |
| `icj` | 25,453 of 25,536 classes exact, same class order on 246 of 247 binaries; the rest are classes decoded from encrypted or corrupt metadata |
| `aflj` | 99.17% of Rizin's 2,580,274 functions in code (210 unencrypted binaries); name 99.99%, size 99.36%, cc 99.41%, nbbs 99.55% exact where both list a function; 11,679 extra functions, nearly all Objective-C methods and stubs Rizin misses. Rizin's 71,582 functions in data are excluded by design |
| `afij` | same function set at 5,805 of 6,015 sampled addresses |
| `pdfj` | same op offsets on 2,283 of 2,292 sampled functions; `offset`, `bytes`, `opcode`, `type`, `jump`, `fail`, `ptr`, `val` exact on 99.99% or more of 59,437 ops |
| `axtj` | 3,717,570 of Rizin's 3,849,892 references; of the rest, all but 10 are classified as not real (an immediate or stack offset taken as an address, registers Rizin's emulation can't know, data decoded as code); type and order 100% on matched references |

The other 37 binaries are FairPlay-encrypted. Rizin disassembles the
ciphertext into functions; mach-o-xide doesn't analyse encrypted ranges, so
their function and reference lists are empty, while strings, imports and
classes still come from the parts that aren't encrypted.

## Limits on hostile input

Binaries are untrusted input: a malformed file must produce an error
(`MachOError`), never a panic, a hang or an unbounded allocation. Fat
headers are capped at 64 slices, load commands and sections at 65,536,
symbols at 2^24, imports and exports at 2^22, Objective-C classes at 2^20
(2^22 methods in all), strings at 2^25, IPA entries at 2^20 and 2 GiB each.
`spike fuzz` mutates real binaries (headers, load commands, random bytes,
truncation) and runs each through every index, with overflow checks on:

```sh
cargo build --profile fuzz -p machoxide-spike
./target/fuzz/spike fuzz <macho> <iterations> [seed]
```

## Layout

| Path | What |
|---|---|
| `core/` | Rust library (`machoxide-core`): fat/thin Mach-O, load commands, symbols, chained fixups and binds, Objective-C metadata, strings, code signature, reference index, functions and CFGs, disassembly, IPA access; `core/src/rizin/` renders Rizin's commands |
| `python/` | PyO3 extension and the `machoxide` package (`machoxide.rizin` is the drop-in) |
| `spike/` | CLI: `stats`, `ipa`, `dis`, Rizin-format dumps (`rzafl`, `rzaa`, `rzafb`, `rzaxt`, `rzpdf`, `izz`, `icj`), `fuzz` |
| `scripts/` | Rizin golden recorders, comparators, Unicode table generator, wheel licence check |
| `vendor/cpp_demangle/` | C++ demangler, vendored and modified for Rizin's output (see `vendor/cpp_demangle/Cargo.toml`) |

```sh
cargo build --release
./target/release/spike stats path/to/binary      # build every index, print timings and counts
cargo test --release
cargo clippy --workspace --all-targets -- -D warnings
```

Releases: pushing a `v*` tag that equals the workspace version builds the
wheels and sdist, smoke-tests each wheel on its platform and attaches them
with `SHA256SUMS` to the GitHub release (`.github/workflows/release.yml`).

## License

Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

mach-o-xide reproduces the observable output of Rizin (LGPL-3.0) without
using its source: the Rizin-compatible modules are clean-room
implementations written from behavioural specifications of Rizin's output.
It includes a port of libdemangle's Swift demangler (MIT), a modified copy
of [cpp_demangle](https://github.com/gimli-rs/cpp_demangle) (MIT or
Apache-2.0), and Unicode data (Unicode License v3); see `NOTICE`. It is not
affiliated with or endorsed by the Rizin project.
