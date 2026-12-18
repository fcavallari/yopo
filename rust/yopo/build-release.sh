#!/bin/sh
set -eu
cd "$(dirname "$0")"

for tool in cargo-audit cargo-deny; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "Install $tool before building a release." >&2
        exit 1
    }
done

version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Info.plist)
package_version=$(cargo pkgid | sed 's/.*#//; s/^.*@//')
[ "$version" = "$package_version" ] || {
    echo "Cargo and Info.plist versions differ: $package_version / $version" >&2
    exit 1
}
helper_version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' parser-Info.plist)
[ "$version" = "$helper_version" ] || {
    echo "App and parser helper versions differ: $version / $helper_version" >&2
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
cargo deny check
sh tests/test-memory-ceiling.sh
sh build-local.sh

app=target/release/Yopo.app
if [ -z "${YOPO_SIGN_IDENTITY:-}" ]; then
    codesign -dv "$app" 2>&1 | grep -q 'Signature=adhoc' || {
        echo "The app is not signed ad hoc." >&2
        exit 1
    }
fi

archive="target/release/Yopo-$version-macos-arm64.zip"
package() {
    rm -f "$archive"
    ditto -c -k --keepParent "$app" "$archive"
}
package
if [ -n "${YOPO_SIGN_IDENTITY:-}" ] && [ -n "${YOPO_NOTARY_PROFILE:-}" ]; then
    # Apple checks the ZIP. The ticket is stapled to the app, so package again.
    xcrun notarytool submit "$archive" --keychain-profile "$YOPO_NOTARY_PROFILE" --wait
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    spctl --assess --type execute --verbose=2 "$app"
    package
    note="Signed with a Developer ID, notarized and stapled."
elif [ -n "${YOPO_SIGN_IDENTITY:-}" ]; then
    note="Signed with a Developer ID. Not notarized: set YOPO_NOTARY_PROFILE."
else
    note="Ad hoc signed and sandboxed. This ZIP is not notarized; macOS may require Open Anyway."
fi
unzip -tq "$archive" >/dev/null
for document in LICENSE NOTICE THIRD_PARTY_NOTICES; do
    unzip -p "$archive" "Yopo.app/Contents/Resources/$document" | cmp "../../$document" -
done
# The checksum sits next to the ZIP so a release can publish both.
(cd target/release && shasum -a 256 "$(basename "$archive")" > "$(basename "$archive").sha256")
cat "$archive.sha256"
echo "$note"
