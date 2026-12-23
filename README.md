# Wardgate

**Single-binary Rust security gateway and rootless Linux sandbox for AI agents and MCP servers.**

[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust)](https://www.rust-lang.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/version-0.1.0-orange.svg)](#benchmarks)

Wardgate sits transparently between MCP clients and local (`stdio`) or remote (`Streamable HTTP / SSE`) MCP servers. It enforces deterministic YAML policy on `tools/call` and `resources/read`, can isolate local child servers with Linux `Landlock` + `seccomp-bpf`, blocks or redacts secret/exfiltration leaks, supports approval gates, and records every decision in a cryptographically verifiable **RFC 6962 BLAKE3 Merkle audit log** with **Ed25519 signed checkpoints**. Initialization and tool discovery pass through.

```mermaid
flowchart TD
    A["MCP Client / AI Agent"] -->|"stdio JSON-RPC or Streamable HTTP / SSE"| B["wardgate wrap / run"]
    B --> C["Pre-Call Leak & Exfil Scanner"]
    C --> D["Policy Engine & Quotas (YAML)"]
    D -->|"deny"| G["Audit WAL (RFC 6962 BLAKE3 Merkle)"]
    D -->|"require_approval"| E["Approval Gate"]
    E --> G
    D -->|"allow"| F["MCP Server (Landlock/seccomp child or HTTP upstream)"]
    F --> H["JSON / SSE Response Redaction"]
    H --> G
    H --> A
    G --> I["Ed25519 Signed Checkpoint (C2SP tlog-checkpoint)"]
```

## Quickstart

Install from this checkout:

```sh
cargo install --locked --path .
```

Run the examples from the repository root. Try `stdio` on Unix with the included mock (the reply contains `hello [REDACTED:AWS]`):

```sh
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}' \
  | wardgate wrap --policy examples/echo.yaml -- /bin/sh -c "$(cat tests/integration/mock.sh)"
```

For Streamable HTTP and SSE, point the proxy at a running upstream and connect your client to `http://127.0.0.1:8787/mcp`:

```sh
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp
```

## Policy

Start with this `policy.yaml`. The first matching tool glob wins. A failed constraint denies the call. Payload limits count serialized arguments.

```yaml
version: 1
defaults:
  action: deny
  max_calls: 100
  max_payload_bytes: 4096
  redact_secrets_in_responses: true
tools:
  - {name: echo, action: allow}
```

Validate before deployment:

```sh
wardgate validate-policy --policy policy.yaml
```

See [examples/policy.yaml](examples/policy.yaml) for path constraints, domain allowlists, rate limits, and approval rules. For a real child process, replace the mock command with its executable and arguments, and include runtime dependencies in explicit sandbox grants. Use `--require-sandbox` to fail closed on Linux.

## Signed audit

Generate keys once per deployment. Keep private keys at mode `0600` outside child sandbox grants. These flags work with both transports:

```sh
wardgate keygen --out-dir keys --origin gateway.example
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --audit-log audit.jsonl --deployment-key keys/deployment.key \
  --signing-key keys/wardgate.key --checkpoint audit.checkpoint
```

After stopping the writer, verify a consistent log and checkpoint pair with a trusted copy of the public key:

```sh
wardgate verify --log audit.jsonl --checkpoint audit.checkpoint --pubkey keys/wardgate.pub
```

Add `--prev-checkpoint trusted.checkpoint` to check a previously retained prefix or `--root HEX` to pin a root.
- Exit `0`: all supplied checks passed.
- Exit `2`: verification failed (tampering, rollback, or invalid signature).
- Exit `3`: truncated tail after a valid prefix.

Use `--checkpoint-sink` to retain checkpoints independently. Avoid stdout sinks with `stdio` clients.

### Cryptographic design highlights

- Pure **RFC 6962 §2.1** Merkle tree (no `prev_root` chaining in leaves, no odd-node duplication — avoids CVE-2012-2459).
- Domain-separated `BLAKE3::derive_key` (`empty` / `leaf` / `node`) and **RFC 8785 (JCS)** canonical serialization.
- `args_hash = hex(blake3::keyed_hash(&deployment_key, jcs(args)))` to prevent dictionary recovery of short paths or arguments.
- **Ed25519** C2SP `tlog-checkpoint` format with `0600` key handling, `zeroize::Zeroizing`, and monotonic `tree_size` verification.
- Deterministic secret scanner (`aho-corasick` + `RegexSet`), with Shannon entropy used only as a length- and context-gated secondary filter.

## Benchmarks

Local release measurements on Linux x86-64, AMD Ryzen 5 3600, Rust 1.100.1. Criterion used 30 samples, a 1 s warm-up, and 2 s measurement per benchmark.

| Benchmark | Criterion point estimate |
| --- | ---: |
| `policy_eval_allow` | 544.14 ns |
| `policy_eval_deny` | 406.75 ns |
| `scanner_pre_call_clean` | 771.70 ns |
| `scanner_post_response_redact` | 2.549 µs |
| `audit_append_batched` | 6.248 µs |
| `full_pipeline_tools_call` | **19.746 µs** |

A separate run measured **p50 17.703 µs and p99 25.358 µs** using nearest ranks over 10,000 sequential calls after 100 warm-ups. The pipeline parses an allowed file read, scans and authorizes it, redacts a synthetic AWS key from the response, and appends two batched audit records. Transport, upstream execution, approval, and checkpoint signing are excluded. Results depend on host load and storage.

```sh
cargo bench --bench proxy_overhead -- --warm-up-time 1 --measurement-time 2 --sample-size 30
WARDGATE_PERCENTILES=1 cargo bench --bench proxy_overhead
```

## Verification & ADRs

Local test suite (`cargo test`): **70/70 passed** (22 unit tests, 42 attack-suite scenarios, 3 CLI tests covering Landlock/seccomp fail-closed and WAL recovery, and 3 integration tests with real subprocess `wardgate wrap` and HTTP/SSE sockets), plus `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.

Architecture Decision Records:
- [ADR 001 — Single-binary proxy](docs/adr/001-single-binary-proxy.md)
- [ADR 002 — Linux Landlock & seccomp sandbox](docs/adr/002-linux-landlock-seccomp.md)
- [ADR 003 — Merkle audit log & Ciphra bridge](docs/adr/003-merkle-audit-log.md)

## Security & Ciphra synergy

Keep the gateway on the only path to the server. Protect HTTP access and retain independent checkpoints. A local log alone cannot protect against full host or signing-key compromise. See [SECURITY.md](SECURITY.md) for threat boundaries and vulnerability disclosure.

[ADR 003](docs/adr/003-merkle-audit-log.md) describes a proposed `v0.2` bridge from signed `wardgate` roots to [Ciphra](https://github.com/monxley/Ciphra) audit chains, post-quantum signatures (`ML-DSA-65`), and inclusion proofs. `v0.1` uses `BLAKE3`, `Ed25519`, and full-log verification with forward-compatible `schema_version` / `hash_alg` / `sig_alg` fields.

## Related projects

Part of the open-source security and systems engineering work at [github.com/monxley](https://github.com/monxley):
- **[Ciphra](https://github.com/monxley/Ciphra)** — Post-quantum encrypted database in Rust (`RND`/`DET`/`OPE`, `ML-KEM`/`ML-DSA`/`SLH-DSA`, Merkle audit over RocksDB).
- **[Shoal](https://github.com/monxley/shoal)** — Post-quantum anonymous messenger (`PQXDH`, `ML-KEM-768`, Double Ratchet, stealth addressing, onion/Loopix routing).

## License

Licensed under the [Apache License 2.0](LICENSE).
