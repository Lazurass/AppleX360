# AppleX360 guest app shell (template)

Template for the unsigned guest IPA AppleX360 will package per game.
**Not a runnable game yet**: no compiled lifted code is linked in
the bare template. Raster/fetch shell is real: `GuestRaster.swift`
overrides the weak hle.c hooks (shader MSL cache by hash, draw +
resolve queues, present descriptor), `MetalGuestView` compiles
VS/PS pipelines from cached MSL, encodes queued draws when
pipeline + guest-memory buffer succeed (skips counted), uploads
per-draw per-stage uniforms from each draw's constant snapshot
(VS ALU window to the vertex buffer, PS window to fragment,
bool/loop/fetch shared), uploads textures from each draw's
fetch-constant snapshot
(`GuestTexture.swift`: tiled untile + DXT decode, authored mip
chains incl. packed tails + cube faces, content-hash cache
over all faces/levels — unsupported slots bind a placeholder
and are counted; tfetch 1D/2D/cube sample bound arrays), renders draws into a cached host EDRAM
MRT color+depth targets (keyed by RB_COLOR_INFO/RB_DEPTH_INFO
base + format, RB_SURFACE_INFO pitch/MSAA; every RT with a
nonzero RB_COLOR_MASK nibble, MRT shader variants) with
per-RT RB_BLENDCONTROL0-3 blend + mask nibbles in the
pipeline, cull mode/front facing, alpha-test discard,
per-fetch sampler array (clamp/filters/aniso/LOD/border;
halfway/mirror-border/LOD-bias counted approximations), and
RB_DEPTHCONTROL/RB_STENCILREFMASK depth-stencil
state (unknown blend factor/op or color format = skipped +
counted), executes draws/resolves in guest issue order
(resolve copies the EDRAM target into the tiled guest dest,
then clears color/depth when asked; depth-source and
non-8_8_8_8 dest counted skipped), and presents tiled
frontbuffers untiled (linear assumed BGRA8). Guest viewport
(PA_CL_VPORT_*/VTE) and window scissor (PA_SC_WINDOW_*) apply
per draw (inexpressible/empty skipped + counted, unset =
full target counted); RT height is max(present, scissor
bottom, viewport bottom) else 720. Screen scissor is not
captured yet, tfetch filter overrides are not decoded, and
EDRAM tile
aliasing across pitch/MSAA views is not modelled.
The shell is honest about that on screen.

Ships in the template:

- Touch controls overlay — Xbox 360 layout (A/B/X/Y, LB/RB, LT/RT,
  sticks, D-pad, Back/Start/Guide), customizable opacity, edit mode
  with drag-to-move buttons, layout persisted per game.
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

Package stage (`tools/package_guest_ipa.sh`, docs/PACKAGE.md)
copies this shell, links the compiled lifted/runtime/hle objects
(`-all_load`), injects `GameData/basefile.pe` + BUILD-MANIFEST +
entitlements, and zips `Payload/Guest.app` into an unsigned IPA.
Signing stays external. "Boot guest" resolves `applex360_boot`
via dlsym — absent in the bare template (honest STOP), present
once packaged with objects; loud stubs abort by design.

## Entitlements (load-bearing)

`Guest.entitlements` declares **Extended Virtual Addressing** +
**Increased Memory Limit** — required for the runtime's 4 GiB guest
address-space reservation and to stop iOS jetsamming the guest on
4 GB-RAM devices. Unsigned builds don't embed entitlements, so the
external signer **must keep both** when signing; a signer that
strips them breaks boot silently.

Honest minimums (until measured on device): iOS 17+, 4 GB RAM min /
6 GB recommended, several GiB free storage for game data + lifted
objects. Not yet verified on a real guest build — no game runs yet.
