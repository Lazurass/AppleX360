# Third-party notices / license rules

- ReXGlue runtime/SDK: BSD-3-Clause. Vendorable with upstream copyright
  notice + license text retained verbatim at vendoring time (M1+; nothing
  vendored in M0).
- XeniOS: BSD-3-Clause. Same rule.
- MoltenVK: Apache-2.0. Same rule.
- `rexglue` codegen tool: GPL-2.0-or-later (binutils disassembler).
  Build tool only — never vendored into this repo or shipped in the app;
  generated titles do not link it.
- ibuhs/SleepingDogsiOS and PortLibrary/Deadpool-iOS: no blanket license
  detected (only upstream notices). Their shell, metal-driver glue,
  overlay/settings and game fixes are NOT copied here — rewritten our own.
  Runtime patches derived from ReXGlue retain upstream BSD-3 notice.
- Generated C++ from a user's dump is a game derivative: private builds
  only, never committed or published.
