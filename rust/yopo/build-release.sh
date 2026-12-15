#!/bin/sh
set -eu
cd "$(dirname "$0")"

command -v cargo-audit >/dev/null 2>&1 || {
    echo "Install cargo-audit before building a release." >&2
    exit 1
}

version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Info.plist)
package_version=$(cargo pkgid | sed 's/.*#//; s/^.*@//')
[ "$version" = "$package_version" ] || {
    echo "Cargo and Info.plist versions differ: $package_version / $version" >&2
    exit 1
}
[ "$(uname -m)" = arm64 ] || {
    echo "This release script currently packages Apple Silicon only." >&2
    exit 1
}

mkdir -p target
python3 generate-notices.py > target/THIRD_PARTY_NOTICES
cmp ../../THIRD_PARTY_NOTICES target/THIRD_PARTY_NOTICES || {
    echo "Review dependency changes and regenerate THIRD_PARTY_NOTICES." >&2
    exit 1
}
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit --file Cargo.lock
sh build-local.sh

app=target/release/Yopo.app
codesign --verify --strict --verbose=2 "$app"
codesign -dv "$app" 2>&1 | grep -q 'Signature=adhoc' || {
    echo "The app is not signed ad hoc." >&2
    exit 1
}
"$app/Contents/MacOS/yopo-rs" --help 2>&1 | grep -q 'App Sandbox for inspection: active' || {
    echo "The signed app did not start with App Sandbox active." >&2
    exit 1
}

archive="target/release/Yopo-$version-macos-arm64.zip"
ditto -c -k --keepParent "$app" "$archive"
unzip -tq "$archive" >/dev/null
for document in LICENSE NOTICE THIRD_PARTY_NOTICES; do
    unzip -p "$archive" "Yopo.app/Contents/Resources/$document" | cmp "../../$document" -
done
shasum -a 256 "$archive"
echo "Ad hoc signed and sandboxed. This ZIP is not notarized; macOS may require Open Anyway."
