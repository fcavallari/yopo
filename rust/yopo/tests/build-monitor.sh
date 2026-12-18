#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo rustc --release --offline --locked --lib --crate-type staticlib
clang -Wl,-sectcreate,__TEXT,__info_plist,Info.plist -Wall -Werror -fobjc-arc -O2 -framework AppKit -framework UserNotifications \
    -framework UniformTypeIdentifiers -framework Security -framework QuartzCore -lcurl -lxml2 \
    tests/monitor-native.m target/release/libyopo_rs.a -o target/monitor-test
clang -Wl,-sectcreate,__TEXT,__info_plist,Info.plist -Wall -Werror -fobjc-arc -O2 -framework AppKit -framework UniformTypeIdentifiers \
    tests/monitor-idle.m -o target/monitor-idle
for test in monitor-test monitor-idle; do
    codesign --force --sign - --identifier local.yopo.rust --entitlements sandbox.entitlements "target/$test"
done
