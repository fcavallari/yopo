#!/bin/sh
# Checks whether a built Yopo.app holds the Ficus observation panel. Builds
# made with YOPO_FICUS_OBSERVATION=1 must hold it; all others must not.
set -eu
app=${1:?usage: test-observation-flag.sh path/to/Yopo.app present|absent}
expect=${2:?usage: test-observation-flag.sh path/to/Yopo.app present|absent}
bin="$app/Contents/MacOS/yopo-rs"
fail() {
    echo "$1" >&2
    exit 1
}
case "$expect" in
present | absent) ;;
*) fail "Expected 'present' or 'absent', got '$expect'." ;;
esac
[ -f "$bin" ] || fail "No app binary at $bin."

class=absent
LC_ALL=C grep -a -q FicusObservationPanel "$bin" && class=present

# Clang stores the menu title as UTF-16 because of the ellipsis, so compare
# bytes. The ellipsis also tells it apart from the panel's window title.
hex() { od -An -v -tx1 | tr -s ' \n' '  '; }
title_bytes=$(printf 'Ficus Observation\342\200\246' | iconv -f UTF-8 -t UTF-16LE | hex)
title=absent
hex <"$bin" | grep -F -q -- "$title_bytes" && title=present

echo "Class FicusObservationPanel: $class"
echo "Menu title \"Ficus Observation…\": $title"
[ "$class" = "$expect" ] || fail "The panel class is $class, expected $expect."
[ "$title" = "$expect" ] || fail "The menu title is $title, expected $expect."
echo "Ficus observation panel is $expect as expected."
