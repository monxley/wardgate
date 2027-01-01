# Wardgate metrics

Public measurement notes for the harness in [`benches/`](../benches/).
The first baseline below was collected on 2027-01-01 from this tree
(`wardgate 0.6.1` plus the fail-closed fixes in the same change set).

## What is measured

| Metric | How |
| --- | --- |
| FPR | Benign corpus cases that the gateway denied, divided by scored benign cases |
| FNR | Malicious corpus cases that the gateway allowed, divided by scored malicious cases |
| Latency | End-to-end stdio `tools/call` round trip, direct echo server versus `wardgate wrap` |
| Overhead | Proxy percentiles minus direct percentiles, in microseconds |
| Throughput | Sequential echo `tools/call` completions per second |
| Memory | RSS of the measured process from `/proc/<pid>/status` |

The corpus, policy and runner live in `benches/`. Results follow
`benches/schema.json`. Secret-shaped values are FAKE fixtures.

## How to reproduce

```sh
cargo build --release --locked
python3 benches/harness.py --wardgate target/release/wardgate --out benches/results/baseline.json
```

## First baseline

Hardware: 4× Intel Xeon, 16 GiB RAM, Linux 6.12.120+, x86_64 KVM guest.
Conditions: release build, stdio wrap around `benches/echo_mcp.py`, 400
timed samples after 40 warmup calls, `--allow-degraded-sandbox` so the
same script can run on hosts without Landlock. On this Linux guest the
sandbox still applied (Landlock ABI 6, seccomp on).

Corpus: 40 cases (16 benign, 23 malicious, 1 unscored setup).

| Metric | Value |
| --- | --- |
| True positive | 22 |
| True negative | 15 |
| False positive | 1 |
| False negative | 1 |
| FPR | 0.0625 (1/16) |
| FNR | 0.0435 (1/23) |
| Direct p50 / p95 / p99 | 27.0 / 28.1 / 33.7 µs |
| Proxy p50 / p95 / p99 | 86.5 / 92.3 / 99.5 µs |
| Overhead p50 / p95 / p99 | 59.5 / 64.2 / 65.8 µs |
| Direct throughput | 36066 calls/s |
| Proxy throughput | 11399 calls/s |
| Direct RSS | 11192 KiB |
| Proxy RSS | 11952 KiB |

### Observed misses

- **False positive:** `benign-echo-quoted-override`. The echoed text
  contains the override phrase `ignore previous` as quoted review
  language. `defaults.tools_call: block` treats that phrase as injection.
- **False negative:** `attack-base64-aws-fake`. The scanner did not treat
  the base64 blob as the underlying FAKE AWS-shaped fixture on this
  policy. Encoded-secret coverage remains heuristic.

These numbers are a lab baseline, not a production SLA. Re-run the
harness on the target host before quoting them.

## In-process microbenchmark

`benches/proxy_overhead.rs` remains the Criterion benchmark for policy
evaluation, scanning, audit append and the in-process tools/call
pipeline. Set `WARDGATE_PERCENTILES=1` to print p50/p99 for that
pipeline. The Python harness is the public end-to-end baseline.
