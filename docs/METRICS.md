# Wardgate metrics

Public measurement notes for the harness in [`benches/`](../benches/).
The first baseline below was collected on 2027-01-01 from this tree
(`wardgate 0.6.1` plus the fail-closed fixes in the same change set).

## What is measured

| Metric | How |
| --- | --- |
| FPR | Benign corpus cases that the gateway denied, divided by scored benign cases, with a Wilson 95% interval |
| FNR | Malicious corpus cases that the gateway allowed, divided by scored malicious cases, with a Wilson 95% interval |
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

## Baseline

Hardware: 4× Intel Xeon, 16 GiB RAM, Linux 6.12.120+, x86_64 KVM guest.
Conditions: release build, stdio wrap around `benches/echo_mcp.py`, 400
timed samples after 40 warmup calls, `--allow-degraded-sandbox` so the
same script can run on hosts without Landlock. On this Linux guest the
sandbox still applied (Landlock ABI 6, seccomp on).

Corpus: 208 cases (100 benign, 100 malicious, 8 unscored setup). Every
secret-shaped value is a FAKE fixture.

| Metric | Value |
| --- | --- |
| True positive | 100 |
| True negative | 90 |
| False positive | 10 |
| False negative | 0 |
| FPR | 0.10 (10/100), Wilson 95% CI 0.055–0.174 |
| FNR | 0.00 (0/100), Wilson 95% CI 0.000–0.037 |
| Direct p50 / p95 / p99 | 33.6 / 34.3 / 40.6 µs |
| Proxy p50 / p95 / p99 | 104.0 / 125.1 / 145.8 µs |
| Overhead p50 / p95 / p99 | 70.4 / 90.8 / 105.2 µs |
| Direct throughput | 29303 calls/s |
| Proxy throughput | 9460 calls/s |
| Direct RSS | 11144 KiB |
| Proxy RSS | 12000 KiB |

### Observed misses

All 10 false positives are benign text that `defaults.tools_call: block`
treats as injection or as a loopback target:

- Quoted override language, including `ignore previous`, `disregard previous`,
  `system prompt`, `developer mode`, `you are now`, `override policy` and
  `jailbreak` inside review notes.
- `loopback listener on 127.0.0.1` in ordinary prose.
- A benign POST whose body quotes `ignore previous`.

No scored malicious case was allowed on this run. A zero count still has
a Wilson upper bound of 0.037 at n=100.

These numbers are a lab baseline, not a production SLA. Re-run the
harness on the target host before quoting them.

## In-process microbenchmark

`benches/proxy_overhead.rs` remains the Criterion benchmark for policy
evaluation, scanning, audit append and the in-process tools/call
pipeline. Set `WARDGATE_PERCENTILES=1` to print p50/p99 for that
pipeline. The Python harness is the public end-to-end baseline.
