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

# Pinned XeniOS commit is NOT on the default branch's history (proven
# 2027-01-02: not an ancestor of HEAD), so a plain clone may not contain
# it and `checkout <sha>` fails. Fetch the exact SHA from GitHub instead
# (fetch-by-SHA verified working), shallow, then verify HEAD == pin.
XENIOS_PIN=0761cac73829cbb7dc2b85ba4060fe01e6d4bb27
if [ ! -d build/toolchain/XeniOS/.git ]; then
  mkdir -p build/toolchain/XeniOS
  git -C build/toolchain/XeniOS init -q \
    || fail "cannot init XeniOS checkout"
  git -C build/toolchain/XeniOS remote add origin \
    https://github.com/xenios-jp/XeniOS \
    || fail "cannot add XeniOS remote"
fi
if [ "$(git -C build/toolchain/XeniOS rev-parse HEAD 2>/dev/null)" != "$XENIOS_PIN" ]; then
  git -C build/toolchain/XeniOS fetch --depth 1 origin "$XENIOS_PIN" \
    || fail "cannot fetch pinned XeniOS commit $XENIOS_PIN"
  git -C build/toolchain/XeniOS checkout -q -f FETCH_HEAD \
    || fail "cannot checkout pinned XeniOS commit"
fi
[ "$(git -C build/toolchain/XeniOS rev-parse HEAD)" = "$XENIOS_PIN" ] \
  || fail "XeniOS checkout != pin; refusing floating driver"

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
# Verified recipe flags (no iOS preset/toolchain file at v0.13.1):
# tests/Tracy off, bundle off, SDK libiconv, MoltenVK cache var
# (added by our runtime patch 0002-ios-moltenvk-static; run #26).
run_logged "runtime iOS configure" cmake -S "$SRC" -B "$SRC/out/build/ios-arm64" -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  -DCMAKE_MACOSX_BUNDLE=OFF -DREXGLUE_BUILD_TESTS=OFF \
  -DREXGLUE_ENABLE_TRACY=OFF -DIconv_IS_BUILT_IN=OFF \
  -DIconv_LIBRARY="$IOS_SDK/usr/lib/libiconv.tbd" \
  -DREXGLUE_IOS_MOLTENVK_LIBRARY="$MOLTENVK_IOS"
run_logged "runtime iOS build" cmake --build "$SRC/out/build/ios-arm64" --parallel 3 \
  --target rexapp rexxam rexxbdm rexfilesystem rexapu rexhid rexui \
           rexgpu-xenos-vulkan rexapu-sdl3 rexhid-sdl3 rexui-sdl3

echo "== XeniOS Metal driver + our glue =="
# Our own bridge glue: rexglue/metal-glue (original; ibuhs/PortLibrary
# glue unlicensed, never copied). Driver dylib built from pinned BSD-3
# XeniOS 0761cac in private CI, or supplied prebuilt.
if [ -n "${LOCAL_TITLE_METAL_DRIVER:-}" ]; then
  [ -f "$LOCAL_TITLE_METAL_DRIVER" ] \
    || fail "LOCAL_TITLE_METAL_DRIVER not a file: $LOCAL_TITLE_METAL_DRIVER"
  METAL_DRIVER="$LOCAL_TITLE_METAL_DRIVER"
  echo "using prebuilt Metal driver: $METAL_DRIVER"
elif [ -n "${XENIOS_BUILD:-}" ] && [ -d "$XENIOS_BUILD" ]; then
  # Verified output: local/xenios-gpu/ios/librexgpu-xenos-metal.dylib
  METAL_DRIVER=$(find "$XENIOS_BUILD" -name 'librexgpu-xenos-metal.dylib' | head -1)
  [ -n "$METAL_DRIVER" ] || fail "XENIOS_BUILD has no librexgpu-xenos-metal.dylib (build XeniOS 0761cac per docs/REXGLUE-BUILD-RESEARCH.md)"
  echo "using XeniOS Metal driver: $METAL_DRIVER"
elif [ "${BUILD_XENIOS_DRIVER:-1}" = "1" ]; then
  # Our own driver build script (pinned BSD-3 XeniOS); loud on failure.
  # Driver stdout = dylib path only; annotations go to stderr log.
  # Capturing via $(...) swallowed ::error:: lines (run #28). Redirect
  # to files, re-emit annotations to step stdout on failure.
  mkdir -p build/logs
  if ! sh tools/build_xenios_driver.sh build/toolchain/XeniOS \
      >build/logs/xenios-driver.out 2>build/logs/xenios-driver.err; then
    grep '^::error::' build/logs/xenios-driver.err || tail -30 build/logs/xenios-driver.err
    fail "XeniOS Metal driver build failed (tools/build_xenios_driver.sh)"
  fi
  METAL_DRIVER=$(tail -1 build/logs/xenios-driver.out)
  [ -f "$METAL_DRIVER" ] || fail "driver script produced no dylib: $METAL_DRIVER"
else
  fail "no Metal driver: set LOCAL_TITLE_METAL_DRIVER or XENIOS_BUILD (pinned XeniOS 0761cac, Release Ninja arm64, iOS 26 Metal)"
fi
cmake -S rexglue/metal-glue -B build/metal-glue -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  || fail "metal-glue configure failed"
cmake --build build/metal-glue --parallel 3 || fail "metal-glue build failed"

echo "== compile guest =="
if [ -n "${GUEST_BUILD_CMD:-}" ]; then
  sh -c "$GUEST_BUILD_CMD" || fail "guest compile failed (GUEST_BUILD_CMD)"
else
  # Our guest-app CMake: generated C++ + runtime + driver + glue, -O1.
  run_logged "guest-app configure" cmake -S rexglue/guest-app -B build/guest -G Xcode \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
    -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 \
    -DGENERATED_DIR="$PWD/build/generated" \
    -DREXGLUE_RECOMP_OPTIMIZATION=O1 \
    -DREXGLUE_IOS_BUILD="$PWD/$SRC/out/build/ios-arm64" \
    -DMETAL_DRIVER="$PWD/$METAL_DRIVER" \
    -DMOLTENVK_IOS="$MOLTENVK_IOS"
  run_logged "guest compile" cmake --build build/guest --config Release -- -sdk iphoneos CODE_SIGNING_ALLOWED=NO
  APP=$(find build/guest -name 'Guest.app' -maxdepth 4 | head -1)
  [ -n "$APP" ] || fail "guest compile produced no Guest.app"
  mkdir -p build/Payload && rm -rf build/Payload/Guest.app
  cp -R "$APP" build/Payload/Guest.app
  ( cd build && zip -qry Guest-unsigned.ipa Payload ) || fail "IPA packaging failed"
fi
[ -f build/Guest-unsigned.ipa ] || fail "guest compile produced no build/Guest-unsigned.ipa"
ls -l build/Guest-unsigned.ipa
echo "M1 guest IPA built (private, unsigned, playable:false until device boot)"
