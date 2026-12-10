#!/bin/sh
# Rust vs Python-model equivalence: export traces from the reference model, replay them in Rust.
# Usage: ci/clock_equiv.sh [first_seed] [count] [days]
set -eu
FIRST="${1:-0}"; COUNT="${2:-40}"; DAYS="${3:-12}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
i="$FIRST"; end=$((FIRST + COUNT))
while [ "$i" -lt "$end" ]; do
  python3 -I model/clock_model.py export v110 "$i" "$DIR/trace-$i.json" "$DAYS" >/dev/null
  i=$((i + 1))
done
TRACE_DIR="$DIR" cargo test -p relay-clock --test clock_equiv -- --ignored --nocapture
