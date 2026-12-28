# Compile test (Mac / CI)

The app translates on-device; iOS has no clang, so the first real
compile happens off-device. "100% coverage, 0 unimplemented" means
every instruction was translated — not that it was translated
correctly, compiles, links, or boots. This is the checklist that
turns coverage into evidence.

## 1. Export

BUILD writes one bundle: Files → AppleX360 →
`<Title>-<Region>-compile-export/` with `lifted.h`, `lifted-*.c`
(500 units/chunk, ~122 × ~3 MB at Deadpool scale), `runtime.c`,
`hle.c`, `basefile.pe`, `default.xex`, both manifests (SHA-256
per file), `Guest.entitlements`, `BUILD-README.md`. Copy the whole
folder to Mac/CI. Never commit it: lifted C is the user's game
code. Package with `tools/package_guest_ipa.sh` (docs/PACKAGE.md).

## 2. Prep (seconds, before the burn)

```sh
python3 -m x360.compile_prep --export /path/to/export --sample 3
```

Verifies export-manifest SHA-256 per file (partial/corrupt copy
out of Files caught here), compile-manifest chunk list == disk
(contiguous `lifted-0.c..lifted-(N-1).c`, byte counts match),
`basefile.pe` is MZ, `runtime.c` defines `applex360_boot`, host
facts (cc / xcodegen / iOS-compile possible), then syntax-only
compiles a spread of chunks + `runtime.c` + `hle.c`. Prints the
exact next commands. Passing = ready to *attempt* the compile
test — not compiled, booted, or playable. `--skip-hashes` is
faster and weaker; `--json-out FILE` saves the report.

## 3. Compile

```sh
sh tools/compile_lifted.sh --dir /path/to/export --jobs 8 --opt 1
```

Parallel, resumable (up-to-date objects skipped), keeps going past
failures and prints the first failing files + log head. Per-file
logs in `logs/`, objects in `obj/`. `-O1` default: `-O2` on literal
translation is slow/memory-hungry for little gain. `--weak-stubs`
is bring-up only (log + return 0), never a release claim.

CI shape (GitHub macOS runner, export as artifact/secret — never in
the repo): checkout → download export → `compile_lifted.sh` →
upload `logs/` on failure. Expect tens of minutes for Deadpool;
the resume skip makes re-runs cheap.

## 4. Link + headless boot

```sh
sh tools/compile_lifted.sh --dir /path/to/export --jobs 8 --opt 1 \
  --link /path/to/export/guest-headless
/path/to/export/guest-headless /path/to/export/basefile.pe
```

Host `--link` also compiles `tools/headless_main.c` (the objects
alone have no `main`; `--no-main` opts out, iOS `--link` archives
objects only and never includes it). The harness loads
`basefile.pe`, sets `$APPLEX360_GAME_DIR` to the export folder
(or argv[2]), and calls `applex360_boot`. Link errors name the
missing `sub_XXXXXXXX` / HLE symbols — that list is the next
work queue, in order. Boot headless with crash diag on
(default): first fault prints guest VA, nearest `sub_`, and the
indirect-call trace. Fix the first divergence, re-run; harvest
unresolved targets into `profiles/*.hints.json`. A loud-stub
abort is expected first evidence, not a failure of the test —
and a weak-stub boot is never a playable claim.

## 5. Instruction correctness

`tests/test_instruction_reference.py` lifts tiny guest functions,
compiles and runs the C, and checks registers/CR/XER against PPC
reference values (rlwinm wrap mask, rlwimi insert, addic./subfic
carry, cmpi vs cmpli, srawi/extsb/mulhw, bdnz + bctr jump table,
fadds rounding, VMX BE lane order). Run before trusting a boot:

```sh
python3 -m unittest discover -s tests
```

Known approximations to watch when a boot diverges: FP estimates
(exact 1/x etc., not bit-exact), FPSCR rounding/exceptions, XER
OV/SO, VMX denormal flush, `vpkd3d128`/`vrlimi128` mask semantics,
stack-arg offset `r1+0x50`, physical address = guest VA.

## 6. iOS memory

Guest shell needs Extended Virtual Addressing + Increased Memory
Limit entitlements (`guest/Guest.entitlements`); the external
signer must keep both or the 4 GiB reservation breaks silently.
Verify on a real signed guest build before claiming boot.
