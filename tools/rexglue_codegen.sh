#!/bin/sh
# AppleX360 M1 codegen pipeline — runs ONLY in the user's PRIVATE repo.
#
# Inputs (private repo checkout):
#   game/default.xex          user's own dump executable (never public)
#   game/manifest.toml        from rexglue/tools/auto_manifest.py
#   game/profile.json
#   rexglue/PINS.toml         pinned toolchain (public, copied in)
# Output: build/Guest-unsigned.ipa (private artifact; generated C++ is a
# game derivative and must never be committed or published).
#
# Toolchain proof wiring (verified from public sources 2027-01-02):
#   - ReXGlue tag is v0.13.1 (ibuhs ports + Deadpool-iOS BUILD.md clone
#     --branch v0.13.1); released SDK libs target macOS, runtime is
#     built from source for iPhoneOS.
#   - Codegen CLI: `rexglue codegen <manifest.toml>` (docs.rexglue.com,
#     Deadpool-iOS BUILD.md). Tool = prebuilt 0.13.1 mac-arm64 SDK
#     bin/rexglue (source build needs LunarG Vulkan SDK on macOS).
#   - Runtime iOS targets: rexapp rexxam rexxbdm rexfilesystem rexapu
#     rexhid rexui rexgpu-xenos-vulkan (+ -sdl3 variants).
# Every unproven stage fails loudly. playable:false until M2 device boot.
# Invoke as: sh tools/rexglue_codegen.sh
set -eu
cd "$(dirname "$0")/.."

fail() { echo "::error::rexglue_codegen: $1"; exit 1; }

# Run a stage, tee output to a log; on failure emit the tail as
# ::error:: annotations so the cause is visible without log access
# (private run #20: configure failed, annotation hid the reason).
run_logged() {
  _label="$1"; shift
  _log="build/logs/$(echo "$_label" | tr ' /' '__').log"
  mkdir -p build/logs
  echo "== $_label =="
  if "$@" >"$_log" 2>&1; then
    tail -5 "$_log"
  else
    # Tail alone hid the cause in run #27 (174/868 compile error sat
    # far above the last lines). Emit FAILED/error lines with context
    # first (capped), then the tail.
    {
      grep -B2 -A6 -E 'FAILED:|error:|fatal error:|undefined reference|CMake Error' \
        "$_log" | head -80
      echo "--- tail ---"
      tail -20 "$_log"
    } | while IFS= read -r _line; do
      _esc=$(printf '%s' "$_line" | sed 's/%/%25/g; s/\r/%0D/g')
      echo "::error::$_label: $_esc"
    done
    fail "$_label failed (errors above)"
  fi
}

XEX="${XEX:-game/default.xex}"
PROFILE="${PROFILE:-game/profile.json}"
MANIFEST="${MANIFEST:-game/manifest.toml}"
[ -f "$XEX" ] || fail "missing $XEX (user supplies own dump in private repo)"
[ -f "$PROFILE" ] || fail "missing $PROFILE (run auto_manifest first)"
[ -f "$MANIFEST" ] || fail "missing $MANIFEST (run auto_manifest first)"
[ -f rexglue/PINS.toml ] || fail "missing rexglue/PINS.toml"

echo "== verify inputs =="
python3 rexglue/tools/verify_inputs.py --xex "$XEX" --profile "$PROFILE"

echo "== pinned toolchain =="
# Pins are data; script refuses to float to latest (0.16.1 breaks recipe).
grep -q 'sdk_version = "0.13.1"' rexglue/PINS.toml || fail "ReXGlue pin != 0.13.1; re-prove recipe before bumping"
grep -q 'tag = "v0.13.1"' rexglue/PINS.toml || fail "ReXGlue tag pin != v0.13.1"
command -v git >/dev/null || fail "git required"
command -v cmake >/dev/null || fail "cmake required (macOS runner)"
command -v ninja >/dev/null || fail "ninja required (macOS runner)"
command -v xcrun >/dev/null || fail "Xcode required (macOS runner)"

mkdir -p build/toolchain
SRC=build/toolchain/rexglue-sdk
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch v0.13.1 --recurse-submodules \
    https://github.com/rexglue/rexglue-sdk "$SRC" \
    || fail "cannot fetch pinned ReXGlue v0.13.1"
fi
# Pin guard: checkout must actually be the v0.13.1 tag, never floating.
git -C "$SRC" describe --tags --exact-match >/dev/null 2>&1 \
  || fail "rexglue-sdk checkout is not exactly at a tag; refusing floating toolchain"

# XeniOS Metal driver REMOVED (Claude pivot 2027-01-02):
# rexgpu-xenos-vulkan + MoltenVK only.

echo "== rexglue tool (GPL build tool only, never shipped) =="
# Ports use the PREBUILT 0.13.1 macOS ARM64 SDK (bin/rexglue), not a
# source build: building the tool needs the LunarG Vulkan SDK on macOS
# (docs.rexglue.com) which runners lack — private run #20 configure
# failure. Asset verified via GitHub API 2027-01-02.
if [ -z "${REXGLUE_TOOL:-}" ]; then
  SDKZIP=build/toolchain/rexglue-sdk-0.13.1-mac-arm64.zip
  if [ ! -f "$SDKZIP" ]; then
    curl -fL -o "$SDKZIP" \
      https://github.com/rexglue/rexglue-sdk/releases/download/v0.13.1/rexglue-sdk-0.13.1-mac-arm64.zip \
      || fail "cannot download prebuilt ReXGlue 0.13.1 mac-arm64 SDK"
  fi
  rm -rf build/toolchain/rexglue-sdk-prebuilt
  mkdir -p build/toolchain/rexglue-sdk-prebuilt
  unzip -q "$SDKZIP" -d build/toolchain/rexglue-sdk-prebuilt \
    || fail "cannot unzip prebuilt ReXGlue SDK"
  REXGLUE_TOOL=$(find build/toolchain/rexglue-sdk-prebuilt \
    -path '*/bin/rexglue' -type f | head -1)
  [ -n "$REXGLUE_TOOL" ] || fail "prebuilt SDK has no bin/rexglue"
  chmod +x "$REXGLUE_TOOL"
  REXGLUE_TOOL="$PWD/$REXGLUE_TOOL"
  xattr -dr com.apple.quarantine build/toolchain/rexglue-sdk-prebuilt 2>/dev/null || true
fi
[ -x "$REXGLUE_TOOL" ] || fail "REXGLUE_TOOL not executable: $REXGLUE_TOOL"
"$REXGLUE_TOOL" --version 2>&1 | grep -q "0.13.1" \
  || fail "rexglue tool version != 0.13.1; refusing unpinned codegen"

echo "== codegen =="
mkdir -p build/generated
# Manifest paths are relative to the manifest; stage xex beside it.
mkdir -p build/generated/input
cp "$XEX" build/generated/input/default.xex
cp "$MANIFEST" build/generated/manifest.toml
run_logged "rexglue codegen" sh -c 'cd build/generated && "$1" codegen manifest.toml' _ "$REXGLUE_TOOL"
ls build/generated/generated/default/*.cpp >/dev/null 2>&1 \
  || ls build/generated/generated/*.cpp >/dev/null 2>&1 \
  || ls build/generated/*.cpp >/dev/null 2>&1 \
  || fail "codegen produced no generated C++ under build/generated"

echo "== MoltenVK 1.4.2 iOS =="
# Verified tar layout (inspected 2027-01-02, private run #23): entries
# are MoltenVK/MoltenVK/static/MoltenVK.xcframework/ios-arm64/
# libMoltenVK.a — two levels deeper than first assumed. Locate the
# static ios-arm64 slice via find, never a guessed fixed path.
find_moltenvk() {
  find build/toolchain/moltenvk -type f \
    -path '*/static/MoltenVK.xcframework/ios-arm64/libMoltenVK.a' \
    2>/dev/null | head -1
}
if [ -z "${MOLTENVK_IOS:-}" ]; then
  MOLTENVK_IOS=$(find_moltenvk)
  if [ -z "$MOLTENVK_IOS" ]; then
    mkdir -p build/toolchain/moltenvk
    curl -fL -o build/toolchain/MoltenVK-ios.tar \
      https://github.com/KhronosGroup/MoltenVK/releases/download/v1.4.2/MoltenVK-ios.tar \
      || fail "MoltenVK 1.4.2 download failed; set MOLTENVK_IOS manually"
    tar -xf build/toolchain/MoltenVK-ios.tar -C build/toolchain/moltenvk \
      || fail "MoltenVK tarball extract failed; set MOLTENVK_IOS manually"
    MOLTENVK_IOS=$(find_moltenvk)
  fi
  [ -n "$MOLTENVK_IOS" ] \
    || fail "MoltenVK tar has no static ios-arm64 libMoltenVK.a under build/toolchain/moltenvk"
  MOLTENVK_IOS="$PWD/$MOLTENVK_IOS"
  echo "MoltenVK static slice: $MOLTENVK_IOS"
fi
[ -f "$MOLTENVK_IOS" ] || fail "MOLTENVK_IOS not a file: $MOLTENVK_IOS"
# Dynamic MoltenVK (patch 0004 dlopens it at runtime). Verified tar
# layout 2027-01-02: MoltenVK/MoltenVK/dynamic/MoltenVK.xcframework/
# ios-arm64/MoltenVK.framework/MoltenVK (framework binary, no .dylib).
find_moltenvk_dynamic() {
  find build/toolchain/moltenvk -type f \
    -path '*/dynamic/MoltenVK.xcframework/ios-arm64/MoltenVK.framework/MoltenVK' \
    2>/dev/null | head -1
}
MOLTENVK_DYNAMIC=$(find_moltenvk_dynamic)
[ -n "$MOLTENVK_DYNAMIC" ] \
  || fail "MoltenVK tar has no dynamic ios-arm64 MoltenVK.framework/MoltenVK"
MOLTENVK_DYNAMIC="$PWD/$MOLTENVK_DYNAMIC"
MOLTENVK_FRAMEWORK=$(dirname "$MOLTENVK_DYNAMIC")
[ -f "$MOLTENVK_FRAMEWORK/Info.plist" ] \
  || fail "MoltenVK.framework has no Info.plist: $MOLTENVK_FRAMEWORK"
echo "MoltenVK dynamic framework: $MOLTENVK_FRAMEWORK"
# Apply our own runtime patches if present (BSD-3 upstream, notices kept).
# Patch path MUST be absolute: $SRC is build/toolchain/rexglue-sdk, so
# "../../$p" resolves under build/, not the repo root — private run #25
# "patch does not apply" was really "patch file not found there", even
# though the same patch passed git apply --check from the repo root.
ROOT_DIR=$(pwd -P)
# $SRC must be its own checkout, not a dir inside the outer repo —
# otherwise git apply would target the wrong tree/index.
[ -e "$SRC/.git" ] || fail "runtime SRC is not its own git checkout: $SRC"
for p in "$ROOT_DIR"/rexglue/patches/*.patch; do
  [ -e "$p" ] || break
  if git -C "$SRC" apply --reverse --check "$p" >/dev/null 2>&1; then
    echo "runtime patch already applied, skipping: $p"
    continue
  fi
  mkdir -p build/logs
  _plog="build/logs/patch-$(basename "$p").log"
  if ! git -C "$SRC" apply --check --verbose "$p" >"$_plog" 2>&1; then
    {
      echo "patch: $p"
      git --version
      echo "SRC HEAD: $(git -C "$SRC" rev-parse HEAD 2>&1)"
      git -C "$SRC" status --porcelain=v1
      cat "$p"
      tail -30 "$_plog"
    } | while IFS= read -r _line; do
      _esc=$(printf '%s' "$_line" | sed 's/%/%25/g; s/\r/%0D/g')
      echo "::error::runtime patch: $_esc"
    done
    fail "runtime patch does not apply: $p (diagnostics above)"
  fi
  git -C "$SRC" apply "$p" || fail "runtime patch failed: $p"
  echo "runtime patch applied: $p"
done
IOS_SDK=$(xcrun --sdk iphoneos --show-sdk-path)
# Claude pivot: NO separate runtime build. Guest configure carries ALL
# runtime iOS flags; add_subdirectory(SDK) builds runtime+generated.
# Dylibs land in <sdk>/out/ios-arm64 (REX_OUTPUT_DIR), NOT out/build/.
echo "== compile guest (rexgpu-xenos-vulkan + MoltenVK) =="
GEN_DIR="$PWD/build/generated/generated/default"
[ -f "$GEN_DIR/sources.cmake" ] || fail "codegen produced no $GEN_DIR/sources.cmake"
if [ -n "${GUEST_BUILD_CMD:-}" ]; then
  sh -c "$GUEST_BUILD_CMD" || fail "guest compile failed (GUEST_BUILD_CMD)"
else
  run_logged "guest configure" cmake -S rexglue/guest-app -B build/guest -G Xcode \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
    -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_MACOSX_BUNDLE=OFF -DREXGLUE_BUILD_TESTS=OFF \
    -DREXGLUE_ENABLE_TRACY=OFF -DIconv_IS_BUILT_IN=OFF \
    -DIconv_LIBRARY="$IOS_SDK/usr/lib/libiconv.tbd" \
    -DREXGLUE_IOS_MOLTENVK_LIBRARY="$MOLTENVK_IOS" \
    -DGENERATED_DIR="$GEN_DIR" \
    -DREXSDK_DIR="$PWD/$SRC"
  run_logged "guest compile" cmake --build build/guest --config Release -- -sdk iphoneos CODE_SIGNING_ALLOWED=NO
  APP=$(find build/guest -name 'Guest.app' -maxdepth 4 | head -1)
  [ -n "$APP" ] || fail "guest compile produced no Guest.app"
  mkdir -p build/Payload && rm -rf build/Payload/Guest.app
  cp -R "$APP" build/Payload/Guest.app
  # Package: SDK dylibs from out/ios-arm64 + dynamic MoltenVK.
  FW=build/Payload/Guest.app/Frameworks
  mkdir -p "$FW"
  ls "$SRC"/out/ios-arm64/*.dylib >/dev/null 2>&1 \
    || fail "no SDK dylibs in $SRC/out/ios-arm64 (REX_OUTPUT_DIR)"
  cp "$SRC"/out/ios-arm64/*.dylib "$FW/"
  [ -f "$FW/librexgpu-xenos-vulkan.dylib" ] \
    || fail "librexgpu-xenos-vulkan.dylib missing from Frameworks"
  # Preserve complete embedded framework (iOS supported packaging);
  # NEVER rename framework binary to standalone .dylib. External
  # signer must sign MoltenVK.framework together with Guest.app.
  rm -rf "$FW/MoltenVK.framework"
  cp -R "$MOLTENVK_FRAMEWORK" "$FW/MoltenVK.framework"
  [ -x "$FW/MoltenVK.framework/MoltenVK" ] \
    || fail "embedded MoltenVK.framework/MoltenVK missing/not executable"
  # Binary audit (GPT P1): arch/platform/deps/undefined/entry symbols.
  for bin in build/Payload/Guest.app/Guest "$FW"/*.dylib "$FW/MoltenVK.framework/MoltenVK"; do
    echo "== audit $bin =="; file "$bin"; lipo -info "$bin" || true
    otool -L "$bin"
  done
  otool -l build/Payload/Guest.app/Guest | grep -A2 LC_RPATH || true
  nm -u build/Payload/Guest.app/Guest > build/logs/guest-undefined.txt || true
  grep -E 'SDL_|_main|ReXTitleEntry' build/logs/guest-undefined.txt || true
  nm build/Payload/Guest.app/Guest 2>/dev/null | grep -E ' T _main|ReXTitleEntry' \
    || echo "::warning::entry symbol _main/ReXTitleEntry not in nm (stripped?)"
  # Every @rpath library referenced must ride in Frameworks.
  for bin in build/Payload/Guest.app/Guest "$FW"/*.dylib "$FW/MoltenVK.framework/MoltenVK"; do
    for lib in $(otool -L "$bin" | awk '{print $1}' | grep '^@rpath/' || true); do
      case "$lib" in
        @rpath/MoltenVK.framework/*) [ -f "$FW/MoltenVK.framework/MoltenVK" ] || fail "otool: $bin needs $lib" ;;
        *) [ -f "$FW/$(basename "$lib")" ] || fail "otool: $bin needs $lib, missing from Frameworks" ;;
      esac
    done
  done
  # Entitlements proof in bundle source (signer must preserve both).
  grep -q extended-virtual-addressing rexglue/guest-app/Guest.entitlements \
    && grep -q increased-memory-limit rexglue/guest-app/Guest.entitlements \
    || fail "Guest.entitlements missing required entitlement"
  ( cd build && zip -qry Guest-unsigned.ipa Payload ) || fail "IPA packaging failed"
fi
[ -f build/Guest-unsigned.ipa ] || fail "guest compile produced no build/Guest-unsigned.ipa"
ls -l build/Guest-unsigned.ipa
echo "M1 guest IPA built (private, unsigned, playable:false until device boot)"
