#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Keep local paths out of release diagnostics and embedded source locations.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/build --remap-path-prefix=$PWD=/src/yopo"
cargo build --release --locked
codesign --force --sign - --identifier local.yopo.rust --entitlements sandbox.entitlements target/release/yopo-rs
codesign --verify --strict target/release/yopo-rs

app=target/release/Yopo.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" target/Yopo.iconset
clang -fobjc-arc -framework AppKit make-icon.m -o target/make-icon
target/make-icon target/Yopo.iconset
iconutil -c icns target/Yopo.iconset -o "$app/Contents/Resources/Yopo.icns"
cp ../../LICENSE ../../NOTICE ../../THIRD_PARTY_NOTICES "$app/Contents/Resources/"
cp Info.plist "$app/Contents/Info.plist"
cp target/release/yopo-rs "$app/Contents/MacOS/yopo-rs"
codesign --force --sign - --entitlements sandbox.entitlements "$app"
codesign --verify --strict "$app"
