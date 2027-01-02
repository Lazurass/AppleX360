# Metal bridge glue (our own)

Original AppleX360 code connecting the guest shell to the Xenos Metal
driver dylib. Written from the public recipe only — no ibuhs/PortLibrary
glue copied (unlicensed; see `../NOTICES.md`). Upstream pieces stay
upstream: ReXGlue 0.13.1 runtime + XeniOS `0761cac` Metal renderer,
both BSD-3-Clause, built in the user's private CI, notices retained.

- `include/applex360/metal_bridge.h` — C ABI: create/resize/next
  texture/present, loud error strings, frame counter (real presents,
  not a cap — FPS pill reads this).
- `src/metal_bridge.mm` — MTLDevice/queue/CAMetalLayer ownership.
  Driver renders into the drawable texture; we present.
- Shader pipelines: driver-side synchronous compile on miss + prebuild
  store at launch (research recipe); bridge never blocks on compile.

Honest state: bridge compiles only on macOS/iOS SDK (private CI);
interface to the driver dylib is our ABI above, proven at M2 device
boot, not before. `playable:false`.
