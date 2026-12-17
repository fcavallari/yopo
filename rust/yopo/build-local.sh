#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Keep local paths out of release diagnostics and embedded source locations.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/build --remap-path-prefix=$PWD=/src/yopo"
cargo build --release --locked

# Ad hoc by default. Set YOPO_SIGN_IDENTITY to a Developer ID Application
# identity to produce a signature Gatekeeper can check.
identity="${YOPO_SIGN_IDENTITY:--}"
sign() {
    if [ "$identity" = - ]; then
        codesign --force --options runtime --sign - "$@"
    else
        codesign --force --options runtime --timestamp --sign "$identity" "$@"
    fi
}

app=target/release/Yopo.app
service="$app/Contents/XPCServices/local.yopo.rust.parser.xpc"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$service/Contents/MacOS" target/Yopo.iconset
clang -fobjc-arc -framework AppKit make-icon.m -o target/make-icon
target/make-icon target/Yopo.iconset
iconutil -c icns target/Yopo.iconset -o "$app/Contents/Resources/Yopo.icns"
cp ../../LICENSE ../../NOTICE ../../THIRD_PARTY_NOTICES "$app/Contents/Resources/"
cp Info.plist "$app/Contents/Info.plist"
cp target/release/yopo-rs "$app/Contents/MacOS/yopo-rs"
cp parser-Info.plist "$service/Contents/Info.plist"
cp target/release/parser "$service/Contents/MacOS/parser"

# The parser must stay free of the libraries that give the app its reach.
if otool -L "$service/Contents/MacOS/parser" | grep -Eq 'libcurl|AppKit|libxml2\.2\.dylib.*curl|UserNotifications'; then
    echo "The parser helper links a library it must not load." >&2
    exit 1
fi

# Inside out: the helper first, with the sandbox as its only entitlement.
sign --identifier local.yopo.rust.parser --entitlements parser.entitlements "$service"
sign --entitlements sandbox.entitlements "$app"
codesign --verify --strict --deep "$app"
