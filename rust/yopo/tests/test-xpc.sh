#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
app=${1:?usage: test-xpc.sh path/to/Yopo.app}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cp -R "$app" "$scratch/Yopo.app"
service="$scratch/Yopo.app/Contents/XPCServices/local.yopo.rust.parser.xpc"
clang -Wall -Werror -O1 tests/xpc-service.c -o "$service/Contents/MacOS/parser"
clang -Wall -Werror -O1 tests/xpc-client.c src/xpc.c -o "$scratch/Yopo.app/Contents/MacOS/yopo-rs"
codesign --force --options runtime --sign - --identifier local.yopo.rust.parser --entitlements parser.entitlements "$service" >/dev/null 2>&1
codesign --force --options runtime --sign - --entitlements sandbox.entitlements "$scratch/Yopo.app" >/dev/null 2>&1
"$scratch/Yopo.app/Contents/MacOS/yopo-rs"
echo "XPC timeout, concurrency and recovery hold."

# Use the production service loop and watchdog, with a deliberately hung handler.
clang -Wall -Werror -O1 tests/xpc-watchdog-service.c src/xpc.c -o "$service/Contents/MacOS/parser"
clang -Wall -Werror -O1 tests/xpc-watchdog-client.c src/xpc.c -o "$scratch/Yopo.app/Contents/MacOS/yopo-rs"
codesign --force --options runtime --sign - --identifier local.yopo.rust.parser --entitlements parser.entitlements "$service" >/dev/null 2>&1
codesign --force --options runtime --sign - --entitlements sandbox.entitlements "$scratch/Yopo.app" >/dev/null 2>&1
"$scratch/Yopo.app/Contents/MacOS/yopo-rs"
echo "Recovery after watchdog termination holds."
