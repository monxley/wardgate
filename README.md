# Wardgate

**Single-binary Rust security gateway and rootless Linux sandbox for AI agents and MCP servers.**

[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust)](https://www.rust-lang.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/version-0.2.0-orange.svg)](#benchmarks)

Wardgate sits transparently between MCP clients and local (`stdio`) or remote (`Streamable HTTP / SSE`) MCP servers. It enforces deterministic YAML policy on `tools/call` and `resources/read`, can isolate local child servers with Linux `Landlock` + `seccomp-bpf`, blocks or redacts secret/exfiltration leaks, inspects `tools/list` discovery, supports approval gates and observe-mode rollout, and records every decision in a cryptographically verifiable **RFC 6962 BLAKE3 Merkle audit log** with **Ed25519 signed checkpoints** and optional inclusion proofs.

```mermaid
flowchart TD
    A["MCP Client / AI Agent"] -->|"stdio JSON-RPC or Streamable HTTP / SSE"| B["wardgate wrap / run"]
    B --> C["Pre-Call Leak & Exfil Scanner"]
    C --> D["Policy Engine & Quotas (YAML)"]
    D -->|"deny"| G["Audit WAL (RFC 6962 BLAKE3 Merkle)"]
    D -->|"require_approval"| E["Approval Gate"]
    E --> G
    D -->|"allow"| F["MCP Server (Landlock/seccomp child or HTTP upstream)"]
    F --> H["JSON / SSE Response Redaction & tools/list inspection"]
    H --> G
    H --> A
    G --> I["Ed25519 Signed Checkpoint (C2SP tlog-checkpoint)"]
```

## Quickstart

Install from this checkout:

```sh
cargo install --locked --path .
```

Create a starter policy, then dry-run it before enforcing:

```sh
wardgate init --preset cursor
wardgate wrap --observe --policy policy.yaml -- your-mcp-server
wardgate wrap --policy policy.yaml -- your-mcp-server
```

Presets: `cursor`, `claude-desktop`, `filesystem`, `github`. `init` refuses to overwrite an existing `policy.yaml` unless you pass `--force`.

Run the examples from the repository root. The stdio mock reply contains `hello [REDACTED:AWS]`:

```sh
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}' \
  | wardgate wrap --policy examples/echo.yaml -- /bin/sh -c "$(cat tests/integration/mock.sh)"
```

For Streamable HTTP and SSE, point the proxy at a running upstream and connect your client to `http://127.0.0.1:8787/mcp`. Optional bearer auth is loaded from the environment or a file and is never logged:

```sh
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --auth-token-env WARDGATE_TOKEN
```

## Attack interception demo

These transcripts are from the release binary built in this revision.

Denied `shell_exec` under the default-deny echo policy:

```text
$ echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id"}}}' \
    | wardgate wrap --policy examples/echo.yaml -- /bin/cat
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":1,"jsonrpc":"2.0"}
```

A permitted echo whose mock response contains an AWS key is redacted:

```text
{"id":3,"jsonrpc":"2.0","result":{"content":[{"text":"hello [REDACTED:AWS]","type":"text"}]}}
```

A pre-call secret is blocked before the child sees it:

```text
$ echo '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"AKIAABCDEFGHIJKLMNOP"}}}' \
    | wardgate wrap --policy examples/echo.yaml -- /bin/cat
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":4,"jsonrpc":"2.0"}
```

`--observe` forwards the same denied call and records `observe_deny` in the audit log:

```text
{"id":5,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"shell_exec"}}
```

```json
{"decision":"observe_deny","direction":"request","rule_id":"default","tool_name":"shell_exec"}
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
  tools_list: warn
tools:
  - {name: echo, action: allow}
```

Validate before deployment:

```sh
wardgate validate-policy --policy policy.yaml
```

See [examples/policy.yaml](examples/policy.yaml) for path constraints, domain allowlists, rate limits, and approval rules. For a real child process, replace the mock command with its executable and arguments, and include runtime dependencies in explicit sandbox grants. Use `--require-sandbox` to fail closed on Linux.

`tools_list` accepts `off`, `warn` (default) or `block`. Optional `tools_list_pin` points at a JSON file of previously observed names and descriptions. `--quota-state` persists `max_calls` budgets across restarts.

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
wardgate proof --log audit.jsonl --index 0 --out inclusion.json
wardgate verify-proof --proof inclusion.json
wardgate proof --log audit.jsonl --old-size 1 --out consistency.json
wardgate verify-proof --proof consistency.json
```

Add `--prev-checkpoint trusted.checkpoint` to check a previously retained prefix or `--root HEX` to pin a root.
- Exit `0`: all supplied checks passed.
- Exit `2`: verification failed (tampering, rollback, or invalid signature).
- Exit `3`: truncated tail after a valid prefix.

Use `--checkpoint-sink` to retain checkpoints independently. `--witness URL` posts a JSON receipt that `wardgate verify-witness` can check offline. Avoid stdout sinks with `stdio` clients.

### Cryptographic design highlights

- Pure **RFC 6962 §2.1** Merkle tree (no `prev_root` chaining in leaves, no odd-node duplication — avoids CVE-2012-2459), plus inclusion and consistency proofs.
- Domain-separated `BLAKE3::derive_key` (`empty` / `leaf` / `node`) and **RFC 8785 (JCS)** canonical serialization.
- `args_hash = hex(blake3::keyed_hash(&deployment_key, jcs(args)))` to prevent dictionary recovery of short paths or arguments.
- **Ed25519** C2SP `tlog-checkpoint` format with `0600` key handling, `zeroize::Zeroizing`, and monotonic `tree_size` verification.
- Deterministic secret scanner (`aho-corasick` + `RegexSet`), with Shannon entropy used only as a length- and context-gated secondary filter. Percent, hex and selected base64 payloads are decoded before matching.

## Benchmarks

Local release measurements on Linux x86-64, Rust 1.100.1. Criterion used 30 samples, a 1 s warm-up, and 2 s measurement per benchmark. Host CPU was the cloud runner for this revision, not the v0.1 Ryzen 5 3600 baseline machine.

| Benchmark | v0.1 baseline | This revision |
| --- | ---: | ---: |
| `policy_eval_allow` | 544.14 ns | 2.380 µs |
| `policy_eval_deny` | 406.75 ns | 343.10 ns |
| `scanner_pre_call_clean` | 771.70 ns | 832.51 ns |
| `scanner_post_response_redact` | 2.549 µs | 2.211 µs |
| `audit_append_batched` | 6.248 µs | 5.103 µs |
| `full_pipeline_tools_call` | **19.746 µs** | **19.897 µs** |

A separate run measured **p50 18.989 µs and p99 28.553 µs** using nearest ranks over 10,000 sequential calls after 100 warm-ups. The pipeline parses an allowed file read, scans and authorizes it, redacts a synthetic AWS key from the response, and appends two batched audit records. Transport, upstream execution, approval, and checkpoint signing are excluded.

`policy_eval_allow` now canonicalizes existing path prefixes so a symlink cannot escape an allow glob. Denied paths still fail the lexical glob first. Full-pipeline overhead stays near the v0.1 figure because audit append dominates.

```sh
cargo bench --bench proxy_overhead -- --warm-up-time 1 --measurement-time 2 --sample-size 30
WARDGATE_PERCENTILES=1 cargo bench --bench proxy_overhead
```

## Release binaries

`.github/workflows/release.yml` builds Linux `x86_64` and `aarch64` artifacts plus `SHA256SUMS` when a `v*` tag is pushed. This change does not create tags or publish a GitHub release.

## Verification & ADRs

Local test suite (`cargo test`): **94/94 passed** (30 unit tests, 54 attack-suite scenarios, 5 CLI tests, 3 integration tests, and 2 binary unit tests), plus `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`. `cargo test --features pq-preview` adds the preview signer test.

Architecture Decision Records:
- [ADR 001 — Single-binary proxy](docs/adr/001-single-binary-proxy.md)
- [ADR 002 — Linux Landlock & seccomp sandbox](docs/adr/002-linux-landlock-seccomp.md)
- [ADR 003 — Merkle audit log & Ciphra bridge](docs/adr/003-merkle-audit-log.md)

## Security & Ciphra synergy

Keep the gateway on the only path to the server. Protect HTTP access and retain independent checkpoints. A local log alone cannot protect against full host or signing-key compromise. See [SECURITY.md](SECURITY.md) for threat boundaries and vulnerability disclosure.

[ADR 003](docs/adr/003-merkle-audit-log.md) records the v0.2 proof CLI, optional witness receipts, and the Ciphra / ML-DSA-65 boundary. Production checkpoints remain Ed25519. `wardgate ciphra-bridge` emits a transition record; it does not perform post-quantum signing.

## Related projects

Part of the open-source security and systems engineering work at [github.com/monxley](https://github.com/monxley):
- **[Ciphra](https://github.com/monxley/Ciphra)** — Post-quantum encrypted database in Rust (`RND`/`DET`/`OPE`, `ML-KEM`/`ML-DSA`/`SLH-DSA`, Merkle audit over RocksDB).
- **[Shoal](https://github.com/monxley/shoal)** — Post-quantum anonymous messenger (`PQXDH`, `ML-KEM-768`, Double Ratchet, stealth addressing, onion/Loopix routing).

## License

Licensed under the [Apache License 2.0](LICENSE).
