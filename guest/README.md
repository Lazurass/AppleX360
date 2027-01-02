# AppleX360 guest app shell (template)

Template for the unsigned guest IPA AppleX360 packages per game.
**Not a runnable game yet — `playable: false`.** The generic
runtime/HLE (Build A, `docs/LINK.md`) is always linked into the
template; compiled guest code arrives separately as
`Frameworks/GuestCode.dylib` from the on-device linker (Build B).
Compile stays orange until a signed guest IPA boots on device to
its first loud stub / crash-diag line. The shell says all of this
honestly on screen; nothing fakes a boot.

## Generic runtime (`Sources/Guest/Runtime/`)

Title-agnostic C runtime, symbols prefixed `ax360rt_` so it
coexists with the Mac-route generated `runtime.c`/`hle.c` objects
(`applex360_boot` / `ppc_call_indirect` / `applex360_hle_init`)
when `tools/package_guest_ipa.sh` links those into the same
executable. Only shared names are the weak GPU hooks
(`applex360_gpu_draw/present/resolve`, `applex360_shader_loaded`),
which `GuestRaster.swift` overrides strongly.

- `ax360rt.h` — `PPCContext` at the exact Translator/ARM64-backend
  offsets (static-asserted: `lr` 2560, `ctr` 2568, `cr` 2576,
  `xer` 2580, `fpscr` 2584, `vscr` 2588, `sr` 2592, `msr` 2656,
  reservation 2664/2672/2680, size 2688), big-endian guest
  load/store helpers, the dylib contract, boot status codes.
- `ax360rt_runtime.c` — boot: `dlopen` the dylib, validate title
  info against the PE in `GameData/basefile.pe` (parsed generically,
  no per-title table), parse `GameData/imports.bin`, set runtime
  hooks, reserve the full 4 GiB guest space `PROT_NONE`,
  commit+copy PE sections (BSS zero), HLE init (heap, stack `r1`,
  PCR `r13`, variable-import slots), dispatch the guest entry.
  Indirect calls binary-search the dispatch table; import thunks
  reached indirectly route to HLE; unknown targets abort loudly
  with crash diag (fault, guest VA, section, nearest dispatch
  symbol, indirect-call trace). Traps log-and-continue.
  Unresolved HLE externals abort loudly — no fake returns.
  `APPLEX360_WEAK_STUBS=1` is the single bring-up exception:
  unresolved externals log + return 0, loudly logged at boot;
  unknown indirect targets still abort.
- `ax360rt_hle.c` — **generated, do not edit.** The HLE core from
  `ios/Sources/AppleX360/Hle.swift` (`APPLEX360_HLE_CORE_BEGIN/END`)
  plus a name→`hle_impl_*` registry (2,315 implementations).
  Regenerate with `python3 tools/sync_guest_runtime.py` after any
  core change; `tests/test_guest_runtime.py` fails on drift. The
  only adaptations are documented symbol renames (`ax360rt_*`).

Boot return codes (`ax360rt_boot`, surfaced by `GuestBoot` with
`ax360rt_last_error()`, incl. `dlerror()` text): `0` entry
returned, `-1` no dylib (runtime-no-code), `-2` dlopen failed,
`-3` bad/missing title info or dispatch table, `-4` 4 GiB
reservation failed, `-5` PE parse/commit/load failed, `-6`
imports.bin missing/malformed, `-7` boot already ran, `-8` bad
arguments. Log lines are prefixed `[applex360] boot:`.

`GuestBoot.swift` distinguishes **bare-template** (no basefile, no
dylib), **runtime-no-code** (basefile packaged, dylib absent —
honest STOP), and **code-present** (dylib + basefile + imports.bin
packaged). It sets `$APPLEX360_GAME_DIR` to `GameData/` and boots
on a background thread. Mac route: with no dylib but Mac-linked
`applex360_boot` present, boot uses that symbol instead.

## GuestCode.dylib contract (fixed)

Native sub ABI: `void sub(ctx x0, base x1, uint32 target x2)`.
The dylib has zero undefined symbols and exports exactly:

- `applex360_title_info` — `{uint32 magic=0x41583336; uint32
  version=2; uint32 entry; uint32 imageBase; uint32 dispatchCount;
  uint32 externalCount;}`. `entry`/`imageBase` must match the PE.
- `applex360_dispatch_table` — `dispatchCount` entries
  `{uint32 guestAddr; uint32 reserved; uint64 textOffset;}` sorted
  strictly by `guestAddr`; `textOffset` is relative to the dylib
  mach-header base (runtime adds `dladdr` `dli_fbase`).
- `applex360_set_runtime_hooks(const AppleX360RuntimeHooks*)` —
  hooks in this order: `call_indirect(ctx, base, target)`,
  `trap(ctx, base, pc, word)`, `external(ctx, base, guestAddr)`.

## GameData/imports.bin format (builder-written)

Little-endian throughout. Writer/reader helper:
`tools/sync_guest_runtime.py` (`build_imports_bin` /
`write_imports_bin` / `parse_imports_bin`, CLI:
`sync_guest_runtime.py imports IN.json OUT.bin`).

Header, 32 bytes:

| offset | type | field |
|---|---|---|
| 0 | char[4] | magic `"AXIM"` |
| 4 | u32 | version = 2 |
| 8 | u32 | count (≤ 65536) |
| 12 | u32 | entrySize = 32 |
| 16 | u32 | stringTableOffset (from file start) |
| 20 | u32 | stringTableSize |
| 24 | u32 | reserved = 0 |
| 28 | u32 | reserved = 0 |

Then `count` entries, 32 bytes each, **sorted strictly ascending
by thunkAddress, no duplicates**:

| offset | type | field |
|---|---|---|
| 0 | u32 | thunkAddress (guest VA: function thunk / variable slot) |
| 4 | u32 | ordinal |
| 8 | u32 | flags (bit 0 = isFunction; other bits must be 0) |
| 12 | u32 | libraryOffset (from string table start) |
| 16 | u32 | libraryLength (bytes, excluding NUL; non-empty) |
| 20 | u32 | nameOffset (from string table start) |
| 24 | u32 | nameLength (0 = unknown name) |
| 28 | u32 | reserved = 0 |

Then the string table at `stringTableOffset`: concatenated
NUL-terminated printable-ASCII strings; the byte at
`offset+length` must be the NUL. Function imports resolve by
`name` against the HLE registry at boot (unknown/empty name or no
implementation = loud stub); variable imports get their slot
patched with a zeroed 0x100-byte guest object.

## Shell

Raster/fetch shell is real: `GuestRaster.swift` overrides the weak
hle hooks (shader MSL cache by hash, draw + resolve queues, present
descriptor), `MetalGuestView` compiles VS/PS pipelines from cached
MSL, encodes queued draws when pipeline + guest-memory buffer
succeed (skips counted), uploads per-draw per-stage uniforms from
each draw's constant snapshot (VS ALU window to the vertex buffer,
PS window to fragment, bool/loop/fetch shared), uploads textures
from each draw's fetch-constant snapshot (`GuestTexture.swift`:
tiled untile + DXT decode, authored mip chains incl. packed tails
+ cube faces, content-hash cache over all faces/levels —
unsupported slots bind a placeholder and are counted; tfetch
1D/2D/cube sample bound arrays), renders draws into cached host
EDRAM MRT color+depth targets (keyed by RB_COLOR_INFO/RB_DEPTH_INFO
base + format, RB_SURFACE_INFO pitch/MSAA; every RT with a nonzero
RB_COLOR_MASK nibble, MRT shader variants) with per-RT
RB_BLENDCONTROL0-3 blend + mask nibbles in the pipeline, cull
mode/front facing, alpha-test discard, per-fetch sampler array
(clamp/filters/aniso/LOD/border; halfway/mirror-border/LOD-bias
counted approximations), and RB_DEPTHCONTROL/RB_STENCILREFMASK
depth-stencil state (unknown blend factor/op or color format =
skipped + counted), executes draws/resolves in guest issue order
(resolve copies the EDRAM target into the tiled guest dest, then
clears color/depth when asked; depth-source and non-8_8_8_8 dest
counted skipped), and presents tiled frontbuffers untiled (linear
assumed BGRA8). Guest viewport (PA_CL_VPORT_*/VTE) and window
scissor (PA_SC_WINDOW_*) apply per draw (inexpressible/empty
skipped + counted, unset = full target counted); RT height is
max(present, scissor bottom, viewport bottom) else 720. Screen
scissor is not captured yet, tfetch filter overrides are not
decoded, and EDRAM tile aliasing across pitch/MSAA views is not
modelled.

Also in the template:

- Play start screen — title, honest boot status, big Play button
  (boots bring-up code; status pill + Play again on STOP), Edit
  layout and Settings. Boot status refreshes while boot runs.
- Touch controls overlay — Xbox 360 layout (A/B/X/Y, LB/RB, LT/RT,
  sticks, D-pad, Back/Start/Guide), customizable opacity, layout
  editor with drag-to-move every control (sticks/triggers too,
  offsets accumulate across drags, Reset/Done), layout persisted
  per game. The flat-image loader copies a section's present raw
  prefix and zero-fills a truncated tail (Deadpool .reloc runs
  past EOF in basefile.pe; rejecting it was boot code -5).
- Graphics settings — resolution scale, FPS cap, MSAA, texture
  filtering; persisted per game (`GameSettings`, UserDefaults JSON).
- Controller support — GameController framework (MFi / Xbox /
  PlayStation pads), polled into the same `PadState` as touch.
- Per-game settings saved in the guest app, keyed by title ID.

Build (Mac/CI only, like the builder IPA):

```sh
cd guest && xcodegen generate
xcodebuild -project Guest.xcodeproj -scheme Guest \
  -sdk iphoneos -configuration Release CODE_SIGNING_ALLOWED=NO build
```

XcodeGen `sources: Sources/Guest` picks up `Runtime/*.c` in the
target; Swift calls `ax360rt_boot` via `@_silgen_name` (no bridging
header). Package stage (`tools/package_guest_ipa.sh`,
docs/PACKAGE.md) copies this shell, optionally links the compiled
lifted/runtime/hle objects (`-all_load`, Mac route), injects
`GameData/basefile.pe` + BUILD-MANIFEST + entitlements, and zips
`Payload/Guest.app` into an unsigned IPA. The on-device route
additionally injects `Frameworks/GuestCode.dylib` +
`GameData/imports.bin`. Signing stays external; loud stubs abort
at boot by design.

## Entitlements (load-bearing)

`Guest.entitlements` declares **Extended Virtual Addressing** +
**Increased Memory Limit** — required for the runtime's 4 GiB guest
address-space reservation and to stop iOS jetsamming the guest on
4 GB-RAM devices. Unsigned builds don't embed entitlements, so the
external signer **must keep both** when signing, and must also
sign the nested `Frameworks/GuestCode.dylib`; a signer that strips
entitlements or skips the nested dylib breaks boot (surfaced via
the `-4` reserve / `-2` dlopen boot codes + `dlerror()`).

Honest minimums (until measured on device): iOS 17+, 4 GB RAM min /
6 GB recommended, several GiB free storage for game data + lifted
objects. Not yet verified on a real guest build — no game runs yet,
`playable: false`.
