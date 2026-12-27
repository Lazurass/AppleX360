# Roadmap

Static recompilation is per-title work. Each stage lands only when it does
the real thing — no fake stages, no "games run" claims before they do.

1. **Inspect** ✅ XEX2 / XGD-XDVDFS / ISO9660 / GOD identification, builder
   UI, resumable pipeline, exact-profile format, iOS guest shell.
2. **Extract** 🚧 XDVDFS directory walk + `default.xex` extraction done
   (Python + Swift, tested on synthetic image); full data extraction
   and GOD container unpack next.
3. **Decrypt** — XEX unpack (bring your own dump; no keys in-repo).
4. **Lift** — Xenon PPC64 BE + VMX128 → ARM64 AOT, function-boundary
   analysis driven by the exact profile.
5. **Runtime HLE** 🚧 XEX import parsing (0x103FF) + loud named
   ordinal stubs (`hle.c`) + guest shell template (`guest/`) done;
   real kernel/XAM implementations, threads, XMA audio next.
6. **GPU** — Xenos shader/command translation to Metal.
7. **Compile + package** — unsigned guest IPA + data folder out, sign
   externally, iOS 17+.

First target profile gets picked only after stages 2–3 work on a real dump.

Guest app (the IPA AppleX360 produces) must ship with:
- Touch controls overlay (customizable layout/opacity, Xbox 360 layout)
- Graphics settings (resolution scale, FPS cap, MSAA, texture filtering)
- Controller support (MFi/Xbox/PlayStation pads)
- Per-game settings saved in the guest app
