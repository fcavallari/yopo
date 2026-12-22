#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -fobjc-arc -framework AppKit -framework Foundation -lcurl \
  -Wl,-sectcreate,__TEXT,__info_plist,Info.plist tests/observation-native.m -o target/observation-native
codesign --force --sign - --identifier local.yopo.rust --entitlements sandbox.entitlements target/observation-native
