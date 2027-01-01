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

Before the contextual detector change, the same 100/100 corpus scored
FPR 0.10 (10/100, Wilson 95% CI 0.055–0.174) and FNR 0.00 (0/100, Wilson
95% CI 0.000–0.037). Those false positives were quoted override phrases
and a prose mention of `127.0.0.1` on the non-sink `echo` tool.

After the change, override phrases and loopback addresses on non-sink
tools are `would_deny` (warn and audit). Sink tools still deny them.
Injection cases in the corpus now use `http_post`, which is a sink.

| Metric | Before | After |
| --- | --- | --- |
| True positive | 100 | 100 |
| True negative | 90 | 100 |
| False positive | 10 | 0 |
| False negative | 0 | 0 |
| FPR | 0.10, CI 0.055–0.174 | 0.00 (0/100), CI 0.000–0.037 |
| FNR | 0.00, CI 0.000–0.037 | 0.00 (0/100), CI 0.000–0.037 |
| Direct p50 / p95 / p99 | 33.6 / 34.3 / 40.6 µs | 34.2 / 42.0 / 88.7 µs |
| Proxy p50 / p95 / p99 | 104.0 / 125.1 / 145.8 µs | 106.2 / 119.6 / 127.6 µs |
| Overhead p50 / p95 / p99 | 70.4 / 90.8 / 105.2 µs | 72.0 / 77.6 / 38.9 µs |
| Paired overhead p99 | — | 90.1 µs |
| Direct / proxy throughput | 29303 / 9460 calls/s | 27151 / 9556 calls/s |
| Direct / proxy RSS | 11144 / 12000 KiB | 11200 / 11852 KiB |

The unpaired overhead p99 can fall below p50 because it subtracts
independent percentiles. The paired p99 is the per-sample difference.

### Limitations

FNR 0/100 is a lower-bound estimate on a synthetic corpus written by the
same team that wrote the detectors. It is not a generalization to unseen
attacks, encoded payloads, or a different tool mix. A zero count still
has a Wilson upper bound of 0.037 at n=100. Non-sink override phrases
are no longer blocked; they are audited as `would_deny`. The after FPR
of 0/100 also depends on moving the injection cases from `echo` to
`http_post`, because those phrases are denied only on sink tools. These
numbers are a lab baseline, not a production SLA.

## In-process microbenchmark

`benches/proxy_overhead.rs` remains the Criterion benchmark for policy
evaluation, scanning, audit append and the in-process tools/call
pipeline. Set `WARDGATE_PERCENTILES=1` to print p50/p99 for that
pipeline. The Python harness is the public end-to-end baseline.
