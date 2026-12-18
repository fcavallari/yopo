#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -Wall -Werror -O1 tests/helper-sandbox.c src/xpc.c -o target/helper-sandbox
status=0
target/helper-sandbox || status=$?
[ "$status" = 4 ] || { echo "Expected sandbox refusal (4), got $status" >&2; exit 1; }
echo "Helper rejects missing sandbox."
