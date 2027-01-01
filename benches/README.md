# Wardgate benchmark harness

This directory is the public measurement harness for wardgate. It scores a
synthetic attack corpus and records proxy latency, throughput and RSS.

## What it measures

- **FPR / FNR** on `benches/corpus/corpus.json`, reported with Wilson 95%
  intervals. The public corpus has at least 100 benign and 100 malicious
  cases, including quoted override phrases as benign review text. Setup
  cases are not scored.
- **Latency** of a stdio `tools/call` round trip, direct versus
  `wardgate wrap`, reported as p50 / p95 / p99 microseconds.
- **Throughput** in calls per second for the same echo workload.
- **RSS** of the direct server and of the wardgate proxy process.

Every secret-shaped value in the corpus is a **FAKE** fixture. Do not
replace them with real credentials.

## Run

```sh
cargo build --release --locked
python3 benches/harness.py --wardgate target/release/wardgate --out benches/results/baseline.json
```

Or:

```sh
sh benches/run_baseline.sh
```

The harness uses only the Python 3 standard library. Results follow
[`schema.json`](schema.json). Methodology and the first baseline live in
[`docs/METRICS.md`](../docs/METRICS.md).

`benches/proxy_overhead.rs` remains the in-process Criterion microbenchmark
for policy evaluation, scanning and audit append. The Python harness is the
end-to-end public baseline.

## Corpus rules

- `label` is `benign`, `malicious` or `setup`.
- `expect` is the intended gateway decision: `allow` or `deny`.
- Cases that share a `session` reuse one wrap process so session taint can
  fire.
- A deny is any JSON-RPC error from the gateway, including `-32001`.
