#!/bin/sh
# ReXGlue graft M0 CI: toolchain proof only. No game code, no generated
# code, no title hardcode. Runs Python tests + builds the generic shell
# IPA (unsigned). Invoke as: sh tools/rexglue_m0_ci.sh
set -eu
cd "$(dirname "$0")/.."

echo "== python tests =="
python3 -m unittest discover -s tests

echo "== shell build =="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
APP="build/AppleX360Shell.app"
mkdir -p "$APP" build/Payload
xcrun swiftc -sdk "$SDK" -target arm64-apple-ios18.0 -parse-as-library \
  -O -o "$APP/AppleX360Shell" rexglue/shell/ShellApp.swift
cp rexglue/shell/Info.plist "$APP/Info.plist"
cp rexglue/shell/Shell.entitlements build/Shell.entitlements
rm -rf build/Payload/AppleX360Shell.app
cp -R "$APP" build/Payload/
(cd build && zip -qry AppleX360Shell-unsigned.ipa Payload)
ls -l build/AppleX360Shell-unsigned.ipa
echo "M0 shell IPA OK (unsigned, game-free, playable:false)"
