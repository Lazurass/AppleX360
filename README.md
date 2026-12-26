<p align="center"><img src="assets/logo-rounded.png" width="260" alt="AppleX360 logo"></p>

<h1 align="center">AppleX360 - Xbox 360 on iPhone</h1>

<p align="center">Your Xbox 360 dump, native on iPhone. Recomp, not emulator.</p>

<p align="center"><a href="https://github.com/Lazurass/AppleX360/releases">Releases</a> · <a href="https://github.com/Lazurass/AppleX360/issues">Issues</a></p>

**Your Xbox 360 dump, native on iPhone.**

An **iPhone/iPad app that builds Xbox 360 games**: pick a dump you own from
Files, and the app runs the pipeline on-device — lift its Xenon PowerPC code
to native ARM64 (ahead of time, no JIT, no emulator core), translate Xenos
GPU work to Metal, and export an unsigned iOS guest app + data folder.
Signing stays in your external app, because iOS won't let an app sign or
install another app itself — no Apple ID inside.

> Status: **early scaffold.** The builder UI, dump inspector, pipeline state
> machine, exact-profile format, and iOS guest shell are here and tested.
> The decrypt / lift / compile stages are **not built yet** and fail loudly
> instead of faking a build. No game runs today.

## Pipeline

`inspect → extract → verify → decrypt → lift → compile → package` (resumable)

1. **Inspect** — identify the dump: XEX2 executable, XGD/XDVDFS disc image,
   ISO9660 image, or GOD container (CON/LIVE/PIRS).
2. **Extract** — pull `default.xex` and game data out of the image.
3. **Verify** — hash the executable and match it against an exact profile
   in `profiles/`. Unknown build = stop. Profiles are per exact game build,
   the same way static-recompilation projects (e.g. XenonRecomp-based ports)
   pin one title/version at a time.
4. **Decrypt** — unpack the XEX (bring your own dump; no keys or game data
   are included in this repo, ever).
5. **Lift** — Xenon PPC64 (big-endian, VMX128) → ARM64 native code.
6. **Compile** — build the iOS guest: recompiled code + kernel/XAM HLE
   runtime + Xenos→Metal translation, iOS 17+.
7. **Package** — unsigned guest `.ipa` + data folder out. Sign externally.

## The app

`ios/` is the builder: SwiftUI, iPhone + iPad, iOS 17+. GitHub Actions
(`.github/workflows/build-ipa.yml`) builds an unsigned IPA on a macOS
runner; sideload/sign it with your own tool. In the app: **Inspect ISO** →
pick your dump from Files → **BUILD GAME** → export the unsigned guest +
data folder for external signing.

A desktop companion with the same UI lives in `web/` for development:

```sh
python3 server.py          # http://127.0.0.1:8765
```

## CLI

```sh
python3 -m x360.pipeline inspect path/to/default.xex
python3 -m x360.pipeline build   path/to/game.iso --profile profiles/<game>.json
python3 -m unittest discover -s tests
```

## Rules

- Bring your own dump. This repo contains no games, keys, firmware, or
  copyrighted assets.
- Exact profiles only. A profile matches one verified executable hash.
- Never fake a stage: unimplemented stages stop the pipeline with a clear
  log line.

See `docs/ROADMAP.md` for the stage-by-stage plan.
