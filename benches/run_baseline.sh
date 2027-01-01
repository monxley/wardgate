#!/bin/sh
# Build a release binary and write benches/results/baseline.json.
set -eu
ROOT="$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build --release --locked
mkdir -p benches/results
python3 benches/harness.py \
  --wardgate "$ROOT/target/release/wardgate" \
  --samples "${WARDGATE_BENCH_SAMPLES:-400}" \
  --warmup "${WARDGATE_BENCH_WARMUP:-40}" \
  --out "$ROOT/benches/results/baseline.json"
