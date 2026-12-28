# AppleX360 guest app shell (template)

Template for the unsigned guest IPA AppleX360 will package per game.
**Not a runnable game yet**: no compiled lifted code is linked in
the bare template. Raster/fetch shell is real: `GuestRaster.swift`
overrides the weak hle.c hooks (shader MSL cache by hash, draw
queue, present descriptor), `MetalGuestView` compiles VS/PS
pipelines from cached MSL, encodes queued draws when pipeline +
guest-memory buffer succeed (skips counted), and blits the
frontbuffer as linear BGRA8. EDRAM resolve, tiled untile and
texture upload from fetch constants are not built — a tiled
frontbuffer will look wrong, and placeholder textures bind until
upload lands. The shell is honest about that on screen.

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
