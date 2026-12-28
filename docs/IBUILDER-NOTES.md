# iBuilder strategies (Absenti/iBuilder, MIT)

Read 2026-12-28: README, `docs/ARCHITECTURE.md`,
`docs/reference/assemble-sign-pack.md`. iBuilderNX builds Switch
dumps into native iOS apps **on-device, no PC, no JIT**. MIT, so
strategies (and code, with attribution) are fair game; nothing
here is copied code, the design is reimplemented for AppleX360.

## The core trick — and why it only half-transfers

iBuilder **never compiles**. Switch code is already ARM64, so it
*rewrites* the native modules (`ibuilder-rewrite` + A64 encoder),
*grafts* them onto a **prebuilt engine host dylib**
(`host-prebuilt.dylib`, built on a Mac in CI), assembles one
Mach-O framework from scratch (`ibuilder-macho`, streaming,
pre-sized output, checks before anything is written), signs it
**in-process ad hoc** (`ibuilder-sign`: CodeDirectory v0x20400,
SHA-256, 4 KiB pages, header written last so an interrupted run
never leaves a header pointing at a missing blob), then either
`dlopen`s it in-process (needs the user's signing identity via
zsign + Keychain `.p12`) or exports it.

Xbox 360 code is PowerPC: there is no native module to rewrite.
Our equivalent of "no compiler on device" is a **direct ARM64
backend** in the translator (emit ARM64 machine code + Mach-O
object/framework ourselves) instead of C + clang. That is the
real Compile-stage unlock and it is *not* built yet — Compile
stays orange until it exists and boots. Everything below that
does not depend on it is applied now.

## Applied now (`ios/Sources/AppleX360/OnDevicePackage.swift`)

- **Exported-player IPA layout**: guest IPA = prebuilt player
  shell (our `guest/` template, embedded by CI as
  `GuestTemplate.app`) + `GameData/basefile.pe` +
  `ExportedGame/manifest.json` + `ExportedGame/documents/` seed.
  Own bundle ID per title (`com.lazura.applex360.guest.<titleid>`),
  game name stamped into Info.plist, `AX360ExportedGame` flag —
  the shell becomes that game's player because the manifest
  exists (theirs: `ExportedGame/manifest.tsv`).
- **Atomic staging**: package in `.package-staging-<titleid>`,
  verify, then move into place. A failed/cancelled package
  leaves the previous IPA untouched ("a build that is cancelled
  or fails leaves the playable game as it was").
- **Ad-hoc-export stamp**: no signing identity ⇒
  `signature=adhoc-export`, export-only, never claimed bootable;
  the install-time signer (SideStore/AltStore/LiveContainer)
  re-signs and must keep both entitlements
  (extended-virtual-addressing + increased-memory-limit — same
  load-bearing entitlement they warn about).
- **Verify before ready** (their `verify-ipa.sh` gate): one
  `.app`, Info.plist parses, executable present, no
  `_CodeSignature`/provisioning, archive contains the required
  entries — checked before the IPA replaces the old one.
- **Seed documents never overwrite**: first-launch seed copies
  only files not already in Documents, so updates keep
  saves/settings (their install-over, don't-delete rule).
- **Streaming, memory-flat packaging**: store-method ZIP writer
  streams in 1 MiB chunks with CRC pass + copy pass; memory does
  not grow with game size (their assembler: 195 MB framework in
  ~3 MiB RSS). Refuses >4 GiB entries loudly (no ZIP64 yet).

If no guest template is embedded, Package stops loudly with the
exact reason and the Mac/CI route — no fake IPA. The embed is
now scripted (`tools/embed_guest_template.sh`: build guest/,
verify + taint-guard, strip signature, provenance stamp,
atomic copy to `AppleX360.app/GuestTemplate.app`, verify);
only the workflow edit remains (exact snippet in
docs/PACKAGE.md, signed-in browser route).

## Steal next (not yet applied)

- **Prebuilt host graft**: ship runtime/HLE/GPU as one prebuilt
  dylib in the builder; per-game build only produces the
  translated-code piece and grafts it on. Needs the ARM64
  backend + a Mach-O assembler (plan-then-write, checks first,
  partial output removed on failure, output==input refused).
- **In-process ad-hoc signer** for the grafted framework so the
  guest can `dlopen` in-process; with a user `.p12` (zsign-style,
  Keychain identity) it becomes Play, without it export-only.
  Ad-hoc alone does not bind Info.plist/entitlements — the
  signer seam (`CodeSigner` swap point) is the design to copy.
- **Run markers / resumable queue**: pipeline owns stage order,
  run markers, timing and memory/thermal gates; result codes
  distinguish ok / no-shader-library / not-assembled / stopped-
  on-purpose (next launch continues) / cancelled / paused. A
  build that is not assembled+signed is never stamped ready.
  Pause/resume/queue builds; per-stage checkpoints on disk.
- **Shader prebuild + late translate**: every shader built
  before first launch by default; one the game creates later is
  translated while playing, then kept in the on-device cache.
  (Ours: IM_LOAD capture + MSL skeleton; cache + prebuild next.)
- **Byte-identical oracle tests**: each stage's output compared
  byte-for-byte against a reference implementation; fixture
  tests SKIP loudly when inputs are absent, unit tests always
  run. (Ours: instruction reference tests; extend to package
  layout + signer.)
- **SideStore/AltStore source** (`apps.json`) so updates install
  in place and keep saves/keys; release pipeline bumps the
  source, engine host updates as signed packs (their `hc-ota`
  Ed25519 profile/host packs — ours could ship profile packs).
- **Device gate**: refuse Build/Play below the real floor
  (theirs iOS 26 + Metal 4/A14) while still installing lower;
  probe GPU capabilities at boot and set host switches
  (theirs: BC textures CPU fallback) instead of assuming.
- **Direct-archive reading**: read the dump in place by extents
  instead of extracting everything (theirs RomFS.img; ours:
  XDVDFS file reads on demand for GameData beyond default.xex).
- **Allocator returns big blocks to the kernel** and no
  fork/exec/embedded interpreter on-device; diagnostics folder
  + build-times log the user can send (ours: crash log + log
  export; add per-stage timings).

## Honest ceiling

Even with all of the above, Deadpool is not playable until:
ARM64 backend (or Mac/CI compile) + raster/fetch + remaining
HLE. iBuilder's chain works because the CPU code is already
native and the engine host is years of HLE; the packaging/signing
half is what transfers today, and that half is now in.
