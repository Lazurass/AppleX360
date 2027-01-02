# Native link design (`arm64.o` → guest)

Status: **Build A + B landed (generic guest runtime/HLE in the
template + on-device `GuestCode.dylib` linker + package
injection), not boot-proven.** Compile stays orange and
packages stay `playable: false` until a signed guest IPA actually
boots to its first stub/crash-diag line. Nothing here is a playable
claim.

## Where we are

The ARM64 backend emits `arm64.o`: one `__TEXT,__text` section, only
`ARM64_RELOC_BRANCH26` extern relocations, no data/GOT/literal
relocs. Defined: `_sub_XXXXXXXX` per function + interior-entry
wrappers. Undefined: `_ppc_call_indirect`, `_ppc_trap`, and external
`_sub_*` targets (HLE import thunks + unresolved stubs).

Deadpool beta-79: 100% native, 0 unsupported, `arm64.o` 121,894,686
bytes, text 114,252,136 bytes, max branch delta 114,051,080 (fits
±128 MiB, out-of-range 0), 430,436 relocs. After the parallel
global-wrapper fix, external `_sub_*` should be only HLE thunks +
unresolved stubs (~782 + 259). The on-device `[link]` log is the
proof of the link, not this document.

## Link proof (landed earlier)

Every compile measures, in both mirrors
(`x360/arm64.py: write_macho_object` stats `link_proof`,
`Arm64Backend.swift` result + `arm64-manifest.json:linkProof`,
logged as `[link] proof: ...`): total BRANCH26 relocations, how many
resolve to a defined `_sub_*`, how many hit the two runtime hooks,
how many distinct external `_sub_*` symbols remain, `textBytes`,
worst internal branch delta, out-of-range count vs the BL/B range
(`-128MiB .. +128MiB-4`). Deadpool fit then; beta-99's per-body interior jump tables pushed
__text past BL/B reach, so beta-100 far relocs refused to link and
packaging fell back to export-only (missing GuestCode.dylib). The
linker now inserts long-branch trampoline islands at defined-symbol
boundaries (adrp/add/br x16, LR preserved, dispatch remapped);
in-range relocs still patch direct.

## Build A — generic runtime/HLE into the guest template (CI)

Per-title-independent C in `guest/`: PPCContext + BE load/store,
reserve/commit/load, crash diag, `ppc_call_indirect` (calls `sub_`
with `x2 = target`), `ppc_trap`, HLE core behind a name→impl
registry. The guest `dlopen`s `Frameworks/GuestCode.dylib` at boot,
resolves the three exports below, and fills the hook slots — no
`LC_LOAD_DYLIB` editing of the template executable, so the template
stays title-agnostic and verifiable. (Guest-runtime side is owned
by the parallel guest work; this document fixes the contract both
sides use.)

Rejected: grafting code into the guest executable (header padding
not guaranteed, `__LINKEDIT`/fixups/signature rewrite, template
becomes per-title, zero benefit over the dylib).

## Build B — on-device `GuestCode.dylib` linker (landed)

`ios/Sources/AppleX360/GuestLinker.swift`, mirrored byte-for-byte
by `x360/link.py` (+ `tests/test_link.py` parse-back tests). Runs
in the build pipeline right after the ARM64 backend, **only when
unsupported == 0**; otherwise it is skipped loudly (BRK traps must
not ship as linked code) and the package stays export-only. Stale
`GuestCode.dylib`/`imports.bin` from a previous build are cleared
before Compile, and any link failure removes the destination, so a
stale dylib can never be packaged for the wrong title/build.

The linker hand-writes an `MH_DYLIB` (arm64) with **zero undefined
symbols**: no `LC_SYMTAB`, no `LC_DYLD_INFO`/bind opcodes, no
chained fixups. It streams the ~122 MB text in 1 MiB chunks
(preflight free-space check), patching every BRANCH26 in place and
preserving the BL vs B opcode bit:

- internal defined target → direct delta, or via the nearest
  trampoline island when outside ±128 MiB;
- `_ppc_call_indirect` / `_ppc_trap` → hook veneers (below);
- external `_sub_<addr>` → one 4-byte stub per distinct symbol,
  tail `B` to the external hook veneer (`x2` already holds the
  guest address from the call site; `x0`/`x1`/`x2`/`x30`
  untouched).

A bad object (bad magic/filetype, non-`__text` section, unknown
undefined symbol, non-BRANCH26 or non-branch reloc, duplicate
reloc/symbol) fails loudly with a reason; no partial dylib.

Layout (vmaddr base 0, segments 16K page-aligned):

- `__TEXT` (r-x): mach header + load commands + `__text` (object
  text, then 3 hook veneers, `applex360_set_runtime_hooks`,
  external stubs);
- `__DATA` (rw): 3 hook slots (u64, null until the guest fills
  them), `applex360_title_info`, dispatch table;
- `__LINKEDIT` (r): the export trie only.

Load commands: 3× `LC_SEGMENT_64`, `LC_ID_DYLIB`
(`@rpath/GuestCode.dylib`), `LC_BUILD_VERSION` (iOS 17), `LC_UUID`
(deterministic per title), `LC_DYLD_EXPORTS_TRIE`. Flags `MH_NOUNDEFS | MH_DYLDLINK |
MH_TWOLEVEL`.

After writing, the linker **parse-back verifies** the file before
presenting it as linked: `MH_DYLIB`, segment protections/alignment,
no undefined-symbol machinery, export trie resolves all 3 symbols
to the right offsets, `title_info` fields, dispatch strictly
sorted with in-`__TEXT` offsets, hook slots null. Only then is the
temp file moved to `Documents/GuestCode.dylib` (0755).

Log lines:

```
[link] GuestCode.dylib linked: N bytes, dispatch D, external stubs E, relocs patched R, max branch delta M — zero undefined symbols, parse-back verified
[link] imports.bin: C imports (F functions, V variables) -> Documents/imports.bin
[compile] Compile stays orange: linked but not boot-proven — playable:false until the signed guest boots to its first stub/crash-diag line. No fake green.
```

Skip/failure variants say so plainly. At unsupported == 0 a link
or imports failure now STOPs packaging instead of downgrading to
export-only; export-only remains only for unsupported > 0.

### Fixed contract (guest runtime uses the same)

Native sub ABI: `void sub(ctx x0, base x1, uint32 target x2)`.
Call/tail sites already set `x2 = target`.

Exports (Mach-O names carry the leading underscore; `dlsym` the
bare names):

- `applex360_title_info` (`__DATA`): struct of 6× u32
  `{magic = 0x41583336 ('AX36'), version = 2, entry, imageBase,
  dispatchCount, externalCount}`.
- `applex360_dispatch_table` (`__DATA`): `dispatchCount` entries
  `{u32 guestAddr, u32 endGuestAddr, u64 textOffset}` (endGuestAddr = body end for range dispatch, 0 for wrappers), sorted by
  `guestAddr`, one per defined `_sub_` (functions + wrappers);
  `textOffset` is relative to the mach-header base, so the guest
  calls `dylibBase + textOffset` with `x2 = guestAddr`.
- `applex360_set_runtime_hooks(const void *hooks[3])` (`__text`):
  copies the 3 pointers into the `__DATA` hook slots; a null
  `hooks` pointer traps (`brk #0x360`).

Hook order (fixed): `call_indirect(ctx, base, u32 target)`,
`trap(ctx, base, u32 pc, u32 word)`,
`external(ctx, base, u32 guestAddr)`. Each hook veneer loads its
slot (`adrp`+`ldr` into `x16`), `cbz` → `brk #0x360` if the slot
is still null, else `br x16` — preserving `x0`–`x3` and `x30`.

### `imports.bin` format

Written by the builder from the HLE import parse to
`Documents/imports.bin`, packaged as `GameData/imports.bin`.
Format is the guest runtime's (`guest/README.md`, parser
`ax360rt_runtime.c`, writer mirrors `GuestLinker.writeImportsBin`
/ `x360/link.py: write_imports_bin` /
`tools/sync_guest_runtime.py: build_imports_bin` — byte-identical).
All integers little-endian:

- header (32 bytes): `{char magic[4] = "AXIM", u32 version = 1,
  u32 count, u32 entrySize = 32, u32 stringTableOffset,
  u32 stringTableSize, u32 reserved, u32 reserved}`;
- `count` entries (32 bytes each), sorted strictly by thunk
  (duplicate thunks deduped, function/non-empty-name wins):
  `{u32 thunk, u32 ordinal, u32 flags (bit0 = isFunction),
  u32 libraryOffset, u32 libraryLength, u32 nameOffset,
  u32 nameLength, u32 reserved}` — `thunk` is the guest VA of
  the function thunk / variable slot, `name` is the known export
  name or empty (never guessed), `library` is e.g.
  `xboxkrnl.exe` / `xam.xex`;
- string table: NUL-terminated printable-ASCII strings; offsets
  relative to the table start, lengths exclude the NUL.

If there is no HLE result, no `imports.bin` is written and the log
says the package has no import table.

### Package injection

`OnDevicePackage` injects `Frameworks/GuestCode.dylib` (0755,
size-verified staged, required in the zip entry list) and
`GameData/imports.bin` when present in Documents. The exported
manifest gains `linked: true/false`, `guestCode`,
`guestCodeBytes`, `importsBin`, and honest `compile` /
`signatureNote` wording (contains linked guest code, sign
externally incl. the nested dylib, keep both entitlements, not
boot-proven); `signature` stays `adhoc-export`, `playable` stays
false. Without a dylib it is the previous export-only package
(`linked: false`). The compile-export bundle also carries
`GuestCode.dylib` + `imports.bin` when present (game code — never
commit).

## Risks / unknowns

1. **External signer handling of a nested `Frameworks/*.dylib`** —
   the #1 on-device unknown; standard location + `dlerror()`
   surfacing in the guest is the mitigation. If the signer strips
   or refuses the nested dylib, boot fails loudly, not silently.
2. Dyld rejecting a hand-crafted dylib — mitigated by parse-back
   verification in the linker and `llvm-objdump --exports-trie`
   in tests; final proof is `dlopen` on device after signing.
3. Branch range — trampoline islands cover text past ±128 MiB;
   a reloc whose nearest defined-symbol boundary is itself out of
   reach still fails loudly rather than mis-branching.
4. Device storage/memory: ~122 MB `arm64.o` + ~122 MB dylib +
   store-only-zip IPA means several hundred MB transient in
   Documents. The link streams and preflights free space;
   deleting `arm64.o` after a verified package is future work.
5. Hook-slot contract drift between builder and guest — fixed
   above; any change must land on both sides together.

## Compile green?

Not at 0 unsupported, and not merely when linked. Compile flips
green only after Lazura's signed guest IPA boots to the first loud
stub / crash-diag line. `playable` stays false until gameplay
evidence, much later.
