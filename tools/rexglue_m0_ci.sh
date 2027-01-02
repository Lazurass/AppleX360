#!/bin/sh
# ReXGlue graft M0 CI: toolchain proof only. No game code, no generated
# code, no title hardcode. Runs Python tests + builds the generic shell
# IPA (unsigned). Invoke as: sh tools/rexglue_m0_ci.sh
set -eu
cd "$(dirname "$0")/.."

# Surface failures as GitHub annotations (logs API is not always readable).
fail_with() {
  echo "::error title=M0 CI failure::$1"
  grep -E "^(FAIL|ERROR): |error:|AssertionError|FAILED|Ran [0-9]+ tests" "$2" \
    | head -40 | while IFS= read -r line; do
    echo "::error::$line"
  done
  grep -A 12 -E "^(FAIL|ERROR): " "$2" | head -60 \
    | while IFS= read -r line; do
    echo "::error::$line"
  done
  exit 1
}

echo "== python tests =="
python3 --version
if ! python3 -m unittest discover -s tests > /tmp/m0-tests.log 2>&1; then
  cat /tmp/m0-tests.log
  fail_with "python tests failed" /tmp/m0-tests.log
fi
tail -5 /tmp/m0-tests.log

echo "== shell build =="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
APP="build/AppleX360Shell.app"
mkdir -p "$APP" build/Payload
if ! xcrun swiftc -sdk "$SDK" -target arm64-apple-ios18.0 -parse-as-library \
  -O -o "$APP/AppleX360Shell" rexglue/shell/ShellApp.swift \
  > /tmp/m0-swiftc.log 2>&1; then
  cat /tmp/m0-swiftc.log
  fail_with "swiftc shell build failed" /tmp/m0-swiftc.log
fi
cp rexglue/shell/Info.plist "$APP/Info.plist"
cp rexglue/shell/Shell.entitlements build/Shell.entitlements
rm -rf build/Payload/AppleX360Shell.app
cp -R "$APP" build/Payload/
(cd build && zip -qry AppleX360Shell-unsigned.ipa Payload)
ls -l build/AppleX360Shell-unsigned.ipa
echo "M0 shell IPA OK (unsigned, game-free, playable:false)"
