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
#     Deadpool-iOS BUILD.md). Tool built via cmake --preset mac-arm64.
#   - Runtime iOS targets: rexapp rexxam rexxbdm rexfilesystem rexapu
#     rexhid rexui rexgpu-xenos-vulkan (+ -sdl3 variants).
# Every unproven stage fails loudly. playable:false until M2 device boot.
# Invoke as: sh tools/rexglue_codegen.sh
set -eu
cd "$(dirname "$0")/.."

fail() { echo "::error::rexglue_codegen: $1"; exit 1; }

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

if [ ! -d build/toolchain/XeniOS/.git ]; then
  git clone https://github.com/xenios-jp/XeniOS build/toolchain/XeniOS \
    || fail "cannot fetch XeniOS"
  git -C build/toolchain/XeniOS checkout 0761cac73829cbb7dc2b85ba4060fe01e6d4bb27 \
    || fail "cannot checkout pinned XeniOS commit"
fi

echo "== build rexglue tool (GPL build tool only, never shipped) =="
if [ -z "${REXGLUE_TOOL:-}" ]; then
  cmake -S "$SRC" --preset mac-arm64 \
    || fail "rexglue tool configure failed (preset mac-arm64)"
  cmake --build "$SRC/out/build/mac-arm64" --target install --parallel 3 \
    || fail "rexglue tool build/install failed"
  REXGLUE_TOOL="$SRC/out/install/mac-arm64/bin/rexglue"
fi
[ -x "$REXGLUE_TOOL" ] || fail "REXGLUE_TOOL not executable: $REXGLUE_TOOL"
"$REXGLUE_TOOL" --version 2>&1 | grep -q "0.13.1" \
  || fail "rexglue tool version != 0.13.1; refusing unpinned codegen"

echo "== codegen =="
mkdir -p build/generated
# Manifest paths are relative to the manifest; stage xex beside it.
cp "$XEX" build/generated/default.xex
cp "$MANIFEST" build/generated/manifest.toml
( cd build/generated && "../../$REXGLUE_TOOL" codegen manifest.toml ) \
  || fail "rexglue codegen failed (manual functions may be needed for this title)"
ls build/generated/generated >/dev/null 2>&1 \
  || ls build/generated/*.cpp >/dev/null 2>&1 \
  || fail "codegen produced no generated C++ under build/generated"

echo "== build runtime for iPhoneOS arm64 =="
[ -n "${MOLTENVK_IOS:-}" ] || fail "MOLTENVK_IOS unset: set path to MoltenVK 1.4.2 static ios-arm64/libMoltenVK.a"
[ -f "$MOLTENVK_IOS" ] || fail "MOLTENVK_IOS not a file: $MOLTENVK_IOS"
# Apply our own runtime patches if present (BSD-3 upstream, notices kept).
for p in rexglue/patches/*.patch; do
  [ -e "$p" ] || break
  git -C "$SRC" apply --check "../../$p" || fail "runtime patch does not apply: $p"
  git -C "$SRC" apply "../../$p" || fail "runtime patch failed: $p"
done
cmake -S "$SRC" -B "$SRC/out/build/ios-arm64" -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  || fail "runtime iOS configure failed"
cmake --build "$SRC/out/build/ios-arm64" --parallel 3 \
  --target rexapp rexxam rexxbdm rexfilesystem rexapu rexhid rexui \
           rexgpu-xenos-vulkan rexapu-sdl3 rexhid-sdl3 rexui-sdl3 \
  || fail "runtime iOS build failed"

echo "== XeniOS Metal driver =="
# Own glue rewrite pending (ibuhs/PortLibrary glue is unlicensed for
# copying). Accept a prebuilt driver dylib, else fail loudly.
if [ -n "${LOCAL_TITLE_METAL_DRIVER:-}" ]; then
  [ -f "$LOCAL_TITLE_METAL_DRIVER" ] \
    || fail "LOCAL_TITLE_METAL_DRIVER not a file: $LOCAL_TITLE_METAL_DRIVER"
  echo "using prebuilt Metal driver: $LOCAL_TITLE_METAL_DRIVER"
elif [ -n "${XENIOS_BUILD:-}" ] && [ -d "$XENIOS_BUILD/obj/iOS" ]; then
  fail "XeniOS libs present but AppleX360 Metal bridge glue not yet written (own rewrite, M1 proof); refusing to copy unlicensed glue or fake driver"
else
  fail "no Metal driver: set LOCAL_TITLE_METAL_DRIVER to librexgpu-xenos-metal.dylib built from pinned XeniOS 0761cac (Release Ninja arm64, iOS 26 Metal), or GUEST_BUILD_CMD for Vulkan-only"
fi

echo "== compile guest =="
if [ -z "${GUEST_BUILD_CMD:-}" ]; then
  fail "GUEST_BUILD_CMD unset: guest app CMake project (generated C++ + runtime + driver, -O1 iPhoneOS arm64) is M1 proof wiring still to land; refusing to fake a guest IPA"
fi
sh -c "$GUEST_BUILD_CMD" || fail "guest compile failed"
[ -f build/Guest-unsigned.ipa ] || fail "guest compile produced no build/Guest-unsigned.ipa"
ls -l build/Guest-unsigned.ipa
echo "M1 guest IPA built (private, unsigned, playable:false until device boot)"
