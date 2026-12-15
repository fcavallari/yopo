#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -fobjc-arc -framework AppKit -framework UserNotifications -framework UniformTypeIdentifiers -framework Foundation -framework QuartzCore -framework Security -lcurl \
  -Wl,-sectcreate,__TEXT,__info_plist,Info.plist tests/window.m -o target/window-test
codesign --force --sign - --identifier local.yopo.rust --entitlements sandbox.entitlements target/window-test
