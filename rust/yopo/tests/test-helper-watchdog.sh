#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -Wall -Werror -O1 tests/helper-watchdog.c src/xpc.c -o target/helper-watchdog
target/helper-watchdog
echo "Independent helper watchdogs hold."
