#!/bin/sh
# Builds and runs the three benchmarks. Usage: bench/run.sh [seconds per run]
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d)
secs=${1:-2}
blood build milenage-bench -o "$out/blood" --release >/dev/null
clang -O3 -Wall -o "$out/c" bench/c/bench.c
if [ "$(uname -m)" = arm64 ]; then
    clang -O3 -Wall -DTUNED -o "$out/ct" bench/c/bench.c milenage-hw/aes_hw.c
fi
(cd bench/go && go build -o "$out/go" .)
echo "== Blood"; "$out/blood" "$secs"
echo "== C (CommonCrypto)"; "$out/c" "$secs"
[ -x "$out/ct" ] && { echo "== C-tuned"; "$out/ct" "$secs"; }
echo "== Go"; "$out/go" "$secs"
