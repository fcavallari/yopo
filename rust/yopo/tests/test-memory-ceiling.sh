#!/bin/sh
# The parser helper must exit with status 5 once it passes its memory ceiling,
# and must not when it stays under it.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -Wall -Werror -O1 tests/memory-ceiling.c src/xpc.c -o target/memory-ceiling

target/memory-ceiling 8 || {
    echo "A small allocation tripped the memory ceiling." >&2
    exit 1
}
status=0
target/memory-ceiling 256 || status=$?
[ "$status" = 5 ] || {
    echo "Expected exit status 5 past the ceiling, got $status." >&2
    exit 1
}
echo "Memory ceiling holds."
