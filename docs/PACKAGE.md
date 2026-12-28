# Guest IPA packaging

BUILD on-device ends with a **compile-export bundle** in
Files → AppleX360 → `<Title>-<Region>-compile-export/` (hardlinked
chunks, SHA-256 per file in `export-manifest.json`, `BUILD-README.md`
with exact commands), and — when CI has embedded the guest shell
as `GuestTemplate.app` — an **on-device unsigned guest IPA**
(`<Title>-unsigned.ipa` in Files → AppleX360) packaged by
`OnDevicePackage.swift` using iBuilder's exported-player layout
(prebuilt shell + GameData + ExportedGame manifest/seed, atomic
staging, verify-before-ready, `signature=adhoc-export` stamp;
see docs/IBUILDER-NOTES.md). Without the template, Package stops
loudly and the Mac/CI route below is the way.

## Embedding the template in CI (the missing step)

`tools/embed_guest_template.sh` does everything except the
workflow edit (workflow files need the signed-in browser
route): builds `guest/` unsigned, verifies the shell (plist,
executable + exec bit, guest bundle id, **no game code/data
inside** — it ships in every builder IPA), strips signature /
provisioning, stamps `AX360Template.json` (commit,
`playable:false`, `compiled_guest_code:false`), copies
atomically to `AppleX360.app/GuestTemplate.app`, and verifies
the embedded copy. `--verify-only` checks an existing embed;
`--guest-app PREBUILT.app` skips xcodebuild (Linux-testable);
`--dry-run` prints the plan.

Exact workflow change (`.github/workflows/build-ipa.yml`):
add `guest/**` and `tools/embed_guest_template.sh` to the push
paths (else guest-shell changes never rebuild the template),
and insert before **Package IPA** (full prep, acceptance
checks, failure table, and rollback: docs/WORKFLOW-EMBED.md —
edit the remote file in place; the local workflow copy is
stale and must not be pasted over it):

```yaml
      - name: Embed guest template
        run: |
          APP="ios/DerivedData/Build/Products/Release-iphoneos/AppleX360.app"
          test -d "$APP"
          sh tools/embed_guest_template.sh --builder-app "$APP"
          sh tools/embed_guest_template.sh --builder-app "$APP" --verify-only
          du -sh "$APP/GuestTemplate.app"
```

Plus a verify-in-IPA step after **Package IPA** (exact zip
entries for the template's `Info.plist`, `AX360Template.json`,
and `Guest` executable; snippet in docs/WORKFLOW-EMBED.md).

Risks to verify on the first embedded build, honestly: the
external signer must preserve the nested `GuestTemplate.app`
(some signers strip/resign nested bundles — if it vanishes,
Package falls back to the loud STOP / Documents drop-in), and
the builder IPA grows by the guest shell size. The template is
the bare shell: no `applex360_boot`, packaged IPAs stay
`playable:false` until Compile lands. iOS has no clang,
so **compile** still runs on Mac/CI (or a future direct ARM64
backend). **Packaged ≠ playable** — raster/fetch and remaining HLE
are not built; loud stubs abort at boot by design.

## One command (Mac/CI)

```sh
tools/package_guest_ipa.sh \
  --export /path/to/Deadpool-USA-compile-export \
  --out ~/Guest-unsigned.ipa \
  --title Deadpool --bundle-id com.lazura.applex360.guest.415608ec
```

What it does, in order, stopping loudly at any failure:

1. Validates the export bundle (all chunks the manifest lists,
   `runtime.c`, `hle.c`, `basefile.pe`) — partial copies refused.
2. Compiles lifted C for iOS: `compile_lifted.sh --ios`
   (arm64, iOS 17 SDK, parallel/resumable, flags-stamped objects).
3. Builds the guest shell (`guest/`, XcodeGen + xcodebuild,
   unsigned) with every object linked `-all_load`, title/bundle ID
   stamped into the staged copy only.
4. Injects `GameData/basefile.pe` (+ `--game-data DIR` tree),
   `BUILD-MANIFEST.json` (honest status, `playable: false`),
   `AppleX360.entitlements`; strips any `_CodeSignature` /
   provisioning profile.
5. Zips `Payload/Guest.app` → unsigned IPA, verifies structure
   (one app, plist parses, executable exec-bit, no signature),
   prints size + SHA-256.

Options: `--weak-stubs` (bring-up only), `--skip-compile` (reuse
`obj/`), `--app PREBUILT.app` (package only; works on Linux),
`--dry-run`, `--force`. The script refuses `--out` inside the repo:
the IPA contains game code/data and must never be committed.

## Sign

External signer, and it **must keep both entitlements**
(Extended Virtual Addressing + Increased Memory Limit) or the
4 GiB guest reservation breaks silently. The guest shell's
"Boot guest" button resolves `applex360_boot` via dlsym: absent =
honest STOP, present = bring-up boot with crash diag. GameData is
read-only inside the bundle for now; HLE writes there fail loudly
until a Documents copy lands.

## Python pipeline

`x360/pipeline.py` compile/package stages complete only on
evidence: export bundle + one object per chunk/runtime/hle for
compile; a `Guest.app` in the workdir for package (produces
`Guest-unsigned.ipa` via `x360/package.py`). Otherwise they stop
with the exact Mac/CI command. Tests: `tests/test_package.py`
(synthetic export/app; no game code).
