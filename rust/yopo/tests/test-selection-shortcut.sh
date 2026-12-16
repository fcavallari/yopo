#!/bin/sh
# Opt-in integration test with a running /Applications/Yopo.app and an empty editor.
set -eu
cd "$(dirname "$0")/.."
test -d /Applications/Yopo.app
mkdir -p target
for kind in plain rich; do
    bundle="$PWD/target/YopoShortcut-$kind.app"
    mkdir -p "$bundle/Contents/MacOS"
    cat > "$bundle/Contents/Info.plist" <<EOF
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.yopo.tests.shortcut.$kind</string>
<key>CFBundleExecutable</key><string>ShortcutTest</string>
<key>CFBundleName</key><string>YopoShortcut-$kind</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
EOF
    clang -Wall -Werror -fobjc-arc -framework AppKit tests/selection-shortcut.m -o "$bundle/Contents/MacOS/ShortcutTest"
    codesign -fs - "$bundle"
    log="$PWD/target/shortcut-$kind.log"
    : > "$log"
    open -n -W --stdout "$log" "$bundle"
    cat "$log"
    grep -q 'text shortcut passed' "$log"
done
