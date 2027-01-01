# Wardgate

**Single-binary Rust security gateway and rootless Linux sandbox for AI agents and MCP servers.**

[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust)](https://www.rust-lang.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/version-0.6.1-orange.svg)](#benchmarks)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/monxley/wardgate)

**English** · [Русский](README.ru.md)

## Quick start: protect your agent in one command

```sh
curl -fsSL https://raw.githubusercontent.com/monxley/wardgate/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
git clone https://github.com/monxley/wardgate && cd wardgate
./demo/run.sh
```

The installer puts `wardgate`, `wardmem`, and `skill-gate` in `~/.local/bin` after checking each release binary against `SHA256SUMS`. The demo scans a risky skill, lets a scripted agent read a synthetic `.env`, blocks the outbound POST, then records and verifies the decision in wardmem. Details: [demo/README.md](demo/README.md).

`SHA256SUMS` protects download integrity; authenticity currently rests on the monxley GitHub account. Signing of `SHA256SUMS` is planned.

![Wardgate demo: skill-gate flags a webhook helper, the gateway redacts a synthetic dotenv key, blocks exfiltration, and wardmem verifies the audit chain](demo/assets/demo.gif)

Wardgate sits transparently between MCP clients and local (`stdio`) or remote (`Streamable HTTP / SSE`) MCP servers. It enforces deterministic YAML policy on `tools/call` and `resources/read`, can isolate local child servers with Linux `Landlock` + `seccomp-bpf`, blocks or redacts secret/exfiltration leaks, inspects `tools/list` discovery and optional `tools/call` results, correlates response audit events to the originating tool, supports session taint rules, approval gates and observe-mode rollout, and records every decision in a cryptographically verifiable **RFC 6962 BLAKE3 Merkle audit log** with **Ed25519 signed checkpoints** and optional inclusion proofs.

v0.6.0 closes the remaining fail-closed gaps: exact JCS integers, upstream SSRF pinning, an environment allowlist, required Linux sandboxing in enforce mode, Merkle-pinned `tools/list`, strict `inputSchema` checks, approval challenges, IFC escalation and a deterministic output sanitizer. Existing policies that omit the new fields stay valid. Catalog profiles load only through `wardgate init --profile`. See [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md) for guaranteed, best-effort and out-of-scope coverage.

```mermaid
flowchart TD
    A["MCP Client / AI Agent"] -->|"stdio JSON-RPC or Streamable HTTP / SSE"| B["wardgate wrap / run"]
    B --> C["Pre-Call Leak & Exfil Scanner"]
    C --> D["Policy Engine & Quotas (YAML)"]
    D -->|"deny"| G["Audit WAL (RFC 6962 BLAKE3 Merkle)"]
    D -->|"require_approval"| E["Approval Gate"]
    E --> G
    D -->|"allow"| F["MCP Server (Landlock/seccomp child or HTTP upstream)"]
    F --> H["JSON / SSE Response Redaction, tools/list & tools/call inspection"]
    H --> G
    H --> A
    G --> I["Ed25519 Signed Checkpoint (C2SP tlog-checkpoint)"]
```

## Install

From crates.io:

```sh
cargo install wardgate
```

From this checkout:

```sh
cargo install --locked --path .
```

Prebuilt binaries are attached to [GitHub Releases](https://github.com/monxley/wardgate/releases). Download the asset for your platform and verify it against `SHA256SUMS` before use. Existing Linux asset names stay `wardgate-linux-x86_64`, `wardgate-linux-aarch64` and `wardgate-linux-x86_64-musl`.

Linux `x86_64`:

```sh
tag=v0.6.1
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/wardgate-linux-x86_64"
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
chmod +x wardgate-linux-x86_64
./wardgate-linux-x86_64 --version
```

Linux `aarch64` uses `wardgate-linux-aarch64`. The static musl build is `wardgate-linux-x86_64-musl`.

macOS Apple Silicon (`wardgate-macos-aarch64`) and Intel (`wardgate-macos-x86_64`):

```sh
tag=v0.6.1
asset=wardgate-macos-aarch64
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/${asset}"
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/SHA256SUMS"
grep " ${asset}\$" SHA256SUMS | shasum -a 256 -c
chmod +x "${asset}"
"./${asset}" --version
```

Windows `x86_64` (`wardgate-windows-x86_64.exe`), from PowerShell:

```powershell
$tag = "v0.6.1"
$asset = "wardgate-windows-x86_64.exe"
Invoke-WebRequest -Uri "https://github.com/monxley/wardgate/releases/download/$tag/$asset" -OutFile $asset
Invoke-WebRequest -Uri "https://github.com/monxley/wardgate/releases/download/$tag/SHA256SUMS" -OutFile SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern ([regex]::Escape($asset))).Line -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 $asset).Hash.ToLowerInvariant()
if ($expected -ne $actual) { throw "SHA-256 mismatch for $asset" }
.\$asset --version
```

Landlock, seccomp and network-namespace isolation apply only on Linux. On macOS and Windows, `wardgate wrap` in enforce mode needs `--allow-degraded-sandbox` (or `--observe`). Policy reload on `SIGHUP` is Unix-only.

## Quickstart

Create a starter policy, then dry-run it before enforcing:

```sh
wardgate init --preset claude-desktop
wardgate wrap --observe --policy policy.yaml -- your-mcp-server
wardgate wrap --policy policy.yaml -- your-mcp-server
wardgate scaffold --from-tools-json tools-list.json --dir .
wardgate init --profile filesystem
```

Presets: `claude-desktop`, `filesystem`, `github`. `init` refuses to overwrite an existing `policy.yaml` unless you pass `--force`.

Run the examples from the repository root. The stdio mock reply contains `hello [REDACTED:AWS]`:

```sh
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}' \
  | wardgate wrap --policy examples/echo.yaml -- /bin/sh -c "$(cat tests/integration/mock.sh)"
```

For Streamable HTTP and SSE, point the proxy at a running upstream and connect your client to `http://127.0.0.1:8787/mcp`. The default `--listen` address is loopback. `wardgate run` refuses a non-loopback listen address unless bearer auth is configured. Unauthenticated requests must present a loopback `Host` (`127.0.0.1`, `localhost` or `[::1]`, optional valid port; hostnames are case-insensitive). An unauthenticated request whose `Origin` is present and is not a loopback `http`/`https` origin is rejected. Optional bearer auth is loaded from the environment or a file and is never logged:

```sh
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --auth-token-env WARDGATE_TOKEN
```

`--auth-tokens-file` maps hashed or plaintext tokens to a `client_id` for multi-client HTTP deployments. Raw tokens are never logged. Reload a running gateway with `SIGHUP` after editing the policy file; an invalid file leaves the previous policy in place.

## Live Demo (v0.4.1)

These screenshots were captured from the published `v0.4.1` release binary (`wardgate-linux-x86_64`, SHA-256 `7aeb55494b3f580edc71d007c346ce1fc8fdce409fea3c225bb84ffab88b80e2`) against a local `stdio` MCP test server and real `skill-gate` 0.2.0. They remain the latest published-release captures. Secrets in the transcripts are synthetic; `AKIAIOSFODNN7EXAMPLE` is the official AWS documentation example key.

![Release checksums, skill-gate preflight findings, schema_version 2 baseline, and output_drift deny](docs/assets/v0.4.1-01-preflight-and-drift.png)

Checksum verification, `wardgate --version` (`0.4.1`), `preflight` PASS (exit `0`) and BLOCK (exit `20`) with full JSON `findings` such as `SG-INJ-001`, a `schema_version: 2` baseline, and `output_drift` inspecting JSON inside `content[].text`: scalar `uptime_s: 3601` is allowed; extra key `evil_key` and a type change are denied with `-32001`.

![Default sandbox startup, absolute-path errors, and runtime blocks](docs/assets/v0.4.1-02-runtime-blocks.png)

Default-on Linux sandbox startup (`sandbox active (landlock abi=6, seccomp=on)` without `--require-sandbox`), relative-path rejection with `must be an absolute path`, `tools/call` Unicode inspection (`tools_call_unicode`), response redaction (`[REDACTED:AWS]`, `[REDACTED:GITHUB]`) correlated to `"tool_name":"fs_read"`, session taint (`no-exfil-after-secret`), and a secret split across two `note_append` calls (`cross_call_secret`).

![Unanchored verify refusal, checkpoint mismatch, successful verify, and audit summary](docs/assets/v0.4.1-03-audit-verify.png)

Response audit events with originating `tool_name`, unanchored `wardgate verify --log tampered.jsonl` refusing the tamper check (exit `2`), `checkpoint mismatch` against a rewritten log (exit `2`), successful `verify` (`tree_size=... root=...`, exit `0`), and `wardgate audit summary`.

## Policy DX

```sh
wardgate policy test --policy policy.yaml --cases cases.json
wardgate policy explain --policy policy.yaml --tool fs_read --args '{"path":"/srv/data/ok"}'
wardgate policy diff --old policy.yaml --new policy.next.yaml
wardgate pin generate --from tools-list.json --out tools.pin.json
wardgate baseline generate --tool echo --from response.json --out output.baseline.json
wardgate preflight --path ./candidate-skill --fail-on block
wardgate doctor --policy policy.yaml --key keys/wardgate.key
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

Start with this `policy.yaml`. The first matching tool glob wins. A failed constraint denies the call. Payload limits count serialized arguments. A tool glob of `*` and `defaults.action: allow` also match `prompt:<name>` and `completion:<ref>`.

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

See [examples/policy.yaml](examples/policy.yaml) for path constraints, domain allowlists, rate limits, and approval rules. `path_allow`, `path_deny` and sandbox grants must be absolute paths (or a glob starting with `*`, such as `**/.env`). Relative paths such as `repo/README.md` are rejected. Optional `defaults.secret_patterns` and `defaults.secret_allowlist` add custom scanner regexes with length and compile-size limits. For a real child process, replace the mock command with its executable and arguments, and include runtime dependencies in explicit sandbox grants. On Linux, enforce-mode wrap requires Landlock + seccomp and fails closed when those controls are unavailable. Pass `--allow-degraded-sandbox` only when a degraded child is acceptable; the opt-in is logged and counted in metrics. `--observe` keeps the previous warn-and-continue path.

HTTP sessions are created only when the upstream returns `mcp-session-id` for a session-less `initialize`. The client must send that upstream id on later requests. An unknown or expired id returns HTTP 404 and `unknown mcp-session-id; re-initialize`. A 404 does not delete session state. A client that has reached its session cap cannot initialize: the gateway returns HTTP 503 until the client sends DELETE. The stdio session name `default` is not accepted over HTTP. A stateless upstream that never returns `mcp-session-id` cannot be used over HTTP; later requests fail closed with 404. If the upstream returns an id and wardgate cannot record it, the client sees that id once and later requests return 404. That is an availability failure, not a way to reuse a tainted session. Defaults: `--session-ttl-secs 1800`, `--max-sessions 4096`, `--max-sessions-per-client 256`, `--anonymous-session-share 25`. The anonymous cap is exactly that share of `--max-sessions`, and it is not raised to the per-client cap. Without auth, or with one shared bearer token, every caller is client `""` and shares one quota, so any user can saturate the others. Use `--auth-tokens-file` with a separate token per client.

`tools_list` accepts `off`, `warn` (default) or `block`. Optional `tools_list_pin` points at a JSON pin of tool `name`, `description` and `inputSchema` hashes. v0.2 description-only pins still load. `--quota-state` persists `max_calls` budgets and rate-limit buckets across restarts.

v0.4 adds opt-in response controls. Existing policies that omit them keep `tools_call: off` and `output_drift: off`:

```yaml
defaults:
  tools_call: warn          # inspect tools/call results for bidi/zero-width and override phrases
  output_drift: warn        # compare result JSON shape, including JSON objects/arrays serialized in content[].text
  output_baseline: output.baseline.json
  cross_call_scan: true     # detect secrets split across adjacent calls in one session
  session_rules:
    - name: no-exfil-after-secret
      after_tools: ["fs_read*"]
      after_paths: ["**/.env", "**/.ssh/**"]
      after_secret: true
      then_tools: ["http_fetch", "*send*"]
      action: deny
```

`--observe` records would-be `tools_call` or drift blocks as `observe_deny` and still forwards the original response. Session taint lives in memory: closing the session clears it, `SIGHUP` keeps it, and `--quota-state` does not persist it.

v0.5 inspects Unicode with neighbouring-character context so Persian ZWNJ, Indic ZWJ, emoji sequences and ordinary multilingual letters stay quiet, while Trojan Source overrides and ASCII-adjacent joiners still fire. Soft hyphens, a leading BOM, RTL marks and balanced RTL isolates warn instead of blocking. On the 52-sample corpus the v0.4 range check produced **16/32** false positives and **20/20** true positives; v0.5 produced **8/32** warn-or-block false positives, **0/32** block false positives, and **20/20** true positives. Reproduce with `cargo test --locked --test unicode_corpus -- --nocapture`. Configuration, residual risk and per-tool `unicode_check` overrides are in [docs/unicode-multilingual.md](docs/unicode-multilingual.md).

```yaml
defaults:
  tools_call: warn
  unicode_check: inherit
tools:
  - {name: fetch_page, action: allow, unicode_check: warn, unicode_exemptions: [soft_hyphen, bom]}
```

### v0.6.0 scaffold, profiles and runtime pins

`wardgate scaffold` talks to a stdio or HTTP MCP server with `initialize` and `tools/list` only, or reads `--from-tools-json`. It writes a fail-closed policy and a Merkle pin:

```sh
wardgate scaffold --from-tools-json tools-list.json --dir .
```

Sample `tools-pin.json` from that command:

```json
{
  "schema_version": 3,
  "hash_alg": "blake3-derive",
  "tools": {
    "echo": "5eb10d01242cc51fee29dd37993642d9e35f640bb2955c1ed8a412d9849cd4d9",
    "shell_exec": "ba0b47f23ba9f81a8f2d0f65d6328675e7bb2e5acc7cfc04fee2365e05489deb"
  },
  "tools_merkle_root": "fcd7209498039b1edc30798195b9b42583d1450e2d403cc2f5659795d21779ff"
}
```

The generated policy keeps `defaults.action: deny`. Safe tools become `require_approval`. Tools whose schema mentions `command`, `path`, `url` or similar keys stay `deny` with a `# TODO` comment.

Catalog profiles live in `profiles/catalog/` and never load automatically:

```sh
wardgate init --profile filesystem
wardgate profile diff --profile github --policy policy.yaml
```

External profiles cannot loosen `defaults.action`, cannot use `*` allows, and cannot allow `shell` / `exec` / `http` / `fetch` / `webhook` tools. Coverage and residual risk are listed in [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md).

### Egress meter, policy-bound receipts, network isolation and skill lock

Four controls land on top of v0.5.0. Policies that omit the new fields stay valid, and the egress meter stays off until it is enabled.

#### Egress Entropy & Byte-Budget Meter

Enable the meter when high-entropy argument blobs or a per-minute byte budget should quarantine a call. Wardgate concatenates the string leaves of `tools/call` arguments and measures Shannon entropy in bits per byte. Ordinary prose usually sits around 4.0–4.7 bits; base64, keys and compressed dumps sit above 5.5. The recommended ceiling is `max_entropy_bits: 5.5`, which is also the default when `egress_meter: true` and the field is omitted. Samples shorter than `entropy_min_bytes` (default 32) are ignored unless the rolling session window has already grown past that length.

`max_egress_bytes_per_min` counts the same argument bytes per session over a rolling 60-second window. A trip does not forward the call and records `decision: quarantine` with `rule_id` `egress_entropy` or `egress_budget`. The audit event stores the rule, entropy, byte counts and thresholds, but never the raw arguments: they stay a keyed BLAKE3 digest.

#### Policy-Bound Receipts

Each new audit leaf carries `policy_hash = hex(BLAKE3(JCS(compiled policy)))`, so a decision is tied to the exact policy that produced it. Logs written before this field remain verifiable. A signed Policy-Bound Receipt holds `leaf_index`, `tree_size`, the RFC 6962 inclusion path, `policy_hash`, `decision` and `timestamp_ns`.

`--receipt-dir` writes one receipt per audit leaf while the gateway runs, and `wardgate receipt` issues one for an existing leaf afterwards. `wardgate verify-receipt` checks the receipt offline: the Ed25519 signature, the RFC 6962 inclusion proof in \(O(\log n)\), and that `policy_hash` matches the supplied policy. A tampered proof, root or policy hash fails closed.

Checkpoints stay C2SP `tlog-checkpoint` notes signed with Ed25519. `SignatureAlg` names `ed25519` and reserves `ml-dsa-65` for a future audited crate; this build still rejects production `ml-dsa-65` verification.

#### Network namespace isolation

On Linux, `wrap` starts the child in an unprivileged user and network namespace (`CLONE_NEWUSER|CLONE_NEWNET`) unless the policy grants network access, so the default is zero network access. The new namespace starts with no usable interfaces. The child keeps host networking when `sandbox.isolate_network: false`, when `sandbox.tcp_ports` or `sandbox.network_allow` is non-empty, or when any non-deny tool sets `domain_allow` or `network: allow`. Those per-tool grants are evaluated once for the wrapped child, because the namespace is chosen when the child starts, not on each call.

If the kernel or host forbids unprivileged user namespaces, the default mode warns and continues; `--require-sandbox` fails closed. Non-Linux hosts keep the previous warning path.

#### Skill lock admission

`defaults.require_skill_lock: true` loads `skill.lock.json` (or the path in `defaults.skill_lock`) before wrap or run. The manifest carries a BLAKE3 hash of its JCS-canonical body and a `capabilities` list. A missing, tampered or mismatched lock refuses startup. A `tools/call` whose name is not listed in `capabilities` is denied with `rule_id: skill_lock`.

```yaml
defaults:
  egress_meter: true
  max_entropy_bits: 5.5
  max_egress_bytes_per_min: 1048576
  require_skill_lock: true
  skill_lock: skill.lock.json
sandbox:
  isolate_network: true
  network_allow: []
```

Optional static preflight, before wrap or rollout:

```sh
wardgate preflight --path ./candidate-skill --fail-on block
wardgate wrap --preflight ./candidate-skill --policy policy.yaml -- your-mcp-server
```

This execs an installed `skill-gate scan <path> --json`. Wardgate does not bundle Python. A missing binary is an error. The skill-gate JSON report, including `findings`, is printed on stdout for `wardgate preflight` and on stderr for `wrap --preflight`. Exit `0` PASS, `10` WARN, `20` BLOCK and `2` scan error follow skill-gate 0.2.0. `wrap --preflight` refuses to spawn the child on `BLOCK`.


## Signed audit

Generate keys once per deployment. Keep private keys at mode `0600` outside child sandbox grants. These flags work with both transports:

```sh
wardgate keygen --out-dir keys --origin gateway.example
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --audit-log audit.jsonl --deployment-key keys/deployment.key \
  --signing-key keys/wardgate.key --checkpoint audit.checkpoint
```

After stopping the writer, verify a consistent log and checkpoint pair with a trusted copy of the public key. `wardgate verify` requires `--checkpoint` or `--root`; an unanchored log cannot detect rewritten entries. `--allow-unanchored` is structural validation only.

```sh
wardgate verify --log audit.jsonl --checkpoint audit.checkpoint --pubkey keys/wardgate.pub
wardgate proof --log audit.jsonl --index 0 --out inclusion.json
wardgate verify-proof --proof inclusion.json
wardgate proof --log audit.jsonl --old-size 1 --out consistency.json
wardgate verify-proof --proof consistency.json
wardgate wrap --policy policy.yaml --audit-log audit.jsonl --signing-key keys/wardgate.key \
  --checkpoint audit.checkpoint --receipt-dir receipts -- your-mcp-server
wardgate verify-receipt --receipt receipts/00000000000000000001.receipt.json \
  --policy policy.yaml --pubkey keys/wardgate.pub --checkpoint audit.checkpoint
```

```sh
wardgate witness-server --pubkey keys/wardgate.pub --signing-key witness.key --state witness.state
wardgate verify-witness --receipt receipt.json --pubkey keys/wardgate.pub --min-witnesses 1
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --otel-endpoint http://127.0.0.1:4318/v1/logs
wardgate audit summary --log audit.jsonl
wardgate audit export --log audit.jsonl --format sarif
```

Add `--prev-checkpoint trusted.checkpoint` to check a previously retained prefix or `--root HEX` to pin a root.
- Exit `0`: all supplied checks passed.
- Exit `2`: verification failed (tampering, rollback, or invalid signature).
- Exit `3`: truncated tail after a valid prefix.

Use `--checkpoint-sink` to retain checkpoints independently. Repeat `--witness URL` to publish to several endpoints and set `--min-witnesses` for a distinct-receipt quorum. `wardgate verify-witness` rejects duplicate witness identities. Avoid stdout sinks with `stdio` clients.

### Cryptographic design highlights

- Pure **RFC 6962 §2.1** Merkle tree (no `prev_root` chaining in leaves, no odd-node duplication — avoids CVE-2012-2459), plus inclusion and consistency proofs.
- Domain-separated `BLAKE3::derive_key` (`empty` / `leaf` / `node`) and **RFC 8785 (JCS)** canonical serialization.
- `args_hash = hex(blake3::keyed_hash(&deployment_key, jcs(args)))` to prevent dictionary recovery of short paths or arguments.
- **Ed25519** C2SP `tlog-checkpoint` format with `0600` key handling, `zeroize::Zeroizing`, and monotonic `tree_size` verification. This revision signs with `ed25519-dalek` 3.0.0, which resolves `curve25519-dalek` 5.1.0 and closes `RUSTSEC-2026-0620`.
- Deterministic secret scanner (`aho-corasick` + `RegexSet`), with Shannon entropy used only as a length- and context-gated secondary filter. Percent, hex and selected base64 payloads are decoded before matching.

## Benchmarks

Public end-to-end FPR/FNR, latency, throughput and RSS live in [docs/METRICS.md](docs/METRICS.md) and [`benches/`](benches/). A 0/100 false-negative rate on that synthetic corpus is a lower-bound estimate from cases written alongside the detectors, not a claim about unseen attacks. The later 0/100 false-positive rate also depends on moving the injection cases from `echo` to the sink tool `http_post`. The Criterion numbers below are the in-process microbenchmark.

Local release measurements on Linux x86-64, Rust 1.100.1. Criterion used 30 samples, a 1 s warm-up, and 2 s measurement per benchmark. Host CPU was the cloud runner for this revision, not the v0.1 Ryzen 5 3600 baseline machine.

| Benchmark | v0.3.0 | This revision |
| --- | ---: | ---: |
| `policy_eval_allow` | 2.404 µs | 2.402 µs |
| `policy_eval_deny` | 410 ns | 422 ns |
| `scanner_pre_call_clean` | 873 ns | 935 ns |
| `scanner_post_response_redact` | 2.380 µs | 2.532 µs |
| `audit_append_batched` | 4.406 µs | 4.882 µs |
| `full_pipeline_tools_call` | **20.097 µs** | **24.676 µs** |

A separate run measured **p50 21.980 µs and p99 33.141 µs** using nearest ranks over 10,000 sequential calls after 100 warm-ups. The pipeline parses an allowed file read, scans and authorizes it, redacts a synthetic AWS key from the response, and appends two batched audit records. Transport, upstream execution, approval, and checkpoint signing are excluded.

Default v0.4 policies leave `tools_call` and `output_drift` off. The extra full-pipeline cost is response `tool_name` correlation plus the default 64-byte cross-call scan. Audit append still dominates.

```sh
cargo bench --bench proxy_overhead -- --warm-up-time 1 --measurement-time 2 --sample-size 30
WARDGATE_PERCENTILES=1 cargo bench --bench proxy_overhead
```

## Release binaries

`.github/workflows/release.yml` builds Linux `x86_64`, `aarch64` and static `x86_64-unknown-linux-musl` binaries, macOS `aarch64` and `x86_64`, and Windows `x86_64`, plus `SHA256SUMS` covering every asset, when a `v*` tag is pushed and attaches them to the GitHub Release. `.github/workflows/release-dispatch.yml` can upload missing assets to an existing release with `--clobber` and does not create, move or delete tags. This change does not create tags or publish a release.

## Verification & ADRs

Local test suite (`cargo test --locked`): **182/182 passed** (68 unit tests, 94 attack-suite scenarios, 13 CLI tests, 3 integration tests, 2 Unicode corpus tests, and 2 binary unit tests), plus `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`. `cargo test --locked --features pq-preview` adds the preview signer test (**183** with that feature).

Architecture Decision Records:
- [ADR 001 — Single-binary proxy](docs/adr/001-single-binary-proxy.md)
- [ADR 002 — Linux Landlock & seccomp sandbox](docs/adr/002-linux-landlock-seccomp.md)
- [ADR 003 — Merkle audit log & Ciphra bridge](docs/adr/003-merkle-audit-log.md)
- [ADR 004 — v0.3 operations, identity and witness](docs/adr/004-v0.3-operations-identity-witness.md)
- [ADR 005 — v0.4 response integrity, taint and preflight](docs/adr/005-v0.4-response-integrity-taint-preflight.md)
- [ADR 006 — v0.5 contextual Unicode inspection](docs/adr/006-v0.5-contextual-unicode.md)
- [ADR 007 — Egress meter, policy-bound receipts, netns and skill lock](docs/adr/007-egress-receipts-netns-lock.md)
- [Multilingual Unicode inspection](docs/unicode-multilingual.md)

## Security & Ciphra synergy

Keep the gateway on the only path to the server. Protect HTTP access and retain independent checkpoints. `wardgate run` refuses a non-loopback listen address without bearer auth. Unauthenticated loopback requests must send a loopback `Host` and, when `Origin` is present, a loopback `Origin`. A local log alone cannot protect against full host or signing-key compromise. See [SECURITY.md](SECURITY.md) for threat boundaries and vulnerability disclosure.

[ADR 003](docs/adr/003-merkle-audit-log.md) records the v0.2 proof CLI, optional witness receipts, and the Ciphra / ML-DSA-65 boundary. [ADR 004](docs/adr/004-v0.3-operations-identity-witness.md) records policy reload, multi-client identity, schema pins and the first-party witness server. [ADR 005](docs/adr/005-v0.4-response-integrity-taint-preflight.md) records response correlation, output drift, session taint, skill-gate preflight and witness quorum. [ADR 006](docs/adr/006-v0.5-contextual-unicode.md) records contextual Unicode inspection and the multilingual corpus. Production checkpoints remain Ed25519. `wardgate ciphra-bridge` emits a transition record; it does not perform post-quantum signing. Optional `--admin-listen` serves `/healthz`, `/readyz` and `/metrics` off the proxy listener.

## Related projects

Part of the open-source security and systems engineering work at [github.com/monxley](https://github.com/monxley):
- **[Ciphra](https://github.com/monxley/Ciphra)** — Post-quantum encrypted database in Rust (`RND`/`DET`/`OPE`, `ML-KEM`/`ML-DSA`/`SLH-DSA`, Merkle audit over RocksDB).
- **[Shoal](https://github.com/monxley/shoal)** — Post-quantum anonymous messenger (`PQXDH`, `ML-KEM-768`, Double Ratchet, stealth addressing, onion/Loopix routing).
- **[skill-gate](https://github.com/monxley/skill-gate)** — Static preflight scanner for third-party agent skills. Wardgate can invoke it before wrap; it is not a runtime dependency.
- **[wardmem](https://github.com/monxley/wardmem)** — Security-first, local-first shared memory MCP server for AI agents.

## Real-World Usage Examples

The transcripts below were captured from this revision against local test processes. Hashes, signatures and timestamps differ on every run. Keys live in files created by `wardgate keygen`; nothing here is a real credential.

### 1. Wrap an MCP server with the egress entropy meter

`policy.yaml`:

```yaml
version: 1
defaults:
  action: deny
  egress_meter: true
  max_entropy_bits: 5.5
  max_egress_bytes_per_min: 1048576
tools:
  - {name: echo, action: allow}
```

Send one ordinary call and one call whose argument is a high-entropy blob. `/bin/cat` stands in for a stdio MCP server and echoes allowed requests back:

```sh
wardgate keygen --out-dir .
wardgate validate-policy --policy policy.yaml
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello from the agent"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"kQ8vZ2mX9pL4rT7wY1bN6cF3hJ5sD0aG8eU2iO4qW7xR9tK1mP3zV6nB8yC5jH0"}}}' \
  | wardgate wrap --policy policy.yaml --audit-log audit.jsonl \
      --signing-key wardgate.key --deployment-key deployment.key \
      --checkpoint checkpoint --receipt-dir receipts -- /bin/cat
```

Client-visible stdout (the allowed echo comes back, the blob is refused):

```text
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":2,"jsonrpc":"2.0"}
{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"hello from the agent"},"name":"echo"}}
```

Diagnostics on stderr, and the two audit leaves (arguments are stored only as `args_hash`):

```text
INFO wardgate::sandbox: sandbox active (landlock abi=6, seccomp=on, netns=isolated)
WARN wardgate::transport: rule=egress_entropy entropy_bits=5.566 payload_bytes=67 window_bytes=91 max_entropy_bits=Some(5.5) max_egress_bytes_per_min=Some(1048576)
```

```text
seq 1  echo  allow       rule_id=echo
seq 2  echo  quarantine  rule_id=egress_entropy
```

`--receipt-dir receipts` wrote `receipts/00000000000000000001.receipt.json` and `receipts/00000000000000000002.receipt.json`.

### 2. Issue and verify a policy-bound receipt

The receipt for the quarantined leaf:

```json
{
  "schema_version": 1,
  "hash_alg": "blake3",
  "sig_alg": "ed25519",
  "leaf_index": 1,
  "tree_size": 2,
  "leaf_hash": "4442c94ce00e585a7e03b7e4d0071ee21cedb1284fc51cf93272177f2d24fb46",
  "root": "77b363c710fc525d63a9542b87d49316373c8cfa4865d3bb24bd0338067f4f4f",
  "inclusion_proof": [
    "8a5eafdaa08d5546d20938de43fa0c0cabe8288c8c31ef2295fd9523f234ee04"
  ],
  "policy_hash": "4092f0fded3f389df26c50c25602a10d3cdb7275a9508c4b8567ea5522b1f3cd",
  "decision": "quarantine",
  "timestamp_ns": 1798226443473006533,
  "signature": "176e0386d833b5e8…"
}
```

Verify it offline against the policy and the signed checkpoint, then check a policy that differs from the one that produced the decision:

```sh
wardgate verify-receipt --receipt receipts/00000000000000000002.receipt.json \
  --policy policy.yaml --pubkey wardgate.pub --checkpoint checkpoint
# receipt valid leaf_index=1 tree_size=2 policy_hash=4092f0fded3f389df26c50c25602a10d3cdb7275a9508c4b8567ea5522b1f3cd

# Issue a receipt for an existing leaf after the fact:
wardgate receipt --log audit.jsonl --index 1 --policy policy.yaml \
  --signing-key wardgate.key --out leaf1.receipt.json

sed 's/"echo"/"echo2"/' policy.yaml > other.yaml
wardgate verify-receipt --receipt leaf1.receipt.json --policy other.yaml --pubkey wardgate.pub
# receipt verification failed: …   (exit 2)
```

A receipt written by `--receipt-dir` snapshots the tree at the moment its leaf was appended, so an earlier receipt (`tree_size: 1`) does not match the final checkpoint root. Verify earlier receipts without `--checkpoint`, or re-issue them with `wardgate receipt` from the finished log.

### 3. Admit only locked skill capabilities

Wardgate's `skill.lock.json` is its own manifest: `schema_version`, `hash_alg: "blake3"`, `skill`, `capabilities`, and `canonical_hash` = BLAKE3 of the JCS-canonical body. `capabilities` lists the tool names the wrapped server may call.

```json
{
  "schema_version": 1,
  "hash_alg": "blake3",
  "skill": "echo-skill",
  "capabilities": ["echo"],
  "canonical_hash": "d1f6b7f0c097af7eb1e9e7ef43133ee9de13f9752f15e8204f7906d7b3f2529a"
}
```

```yaml
version: 1
defaults:
  action: deny
  require_skill_lock: true
  skill_lock: skill.lock.json
tools:
  - {name: echo, action: allow}
  - {name: shell_exec, action: allow}
```

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id"}}}' \
  | wardgate wrap --policy lock-policy.yaml --audit-log lock-audit.jsonl -- /bin/cat
```

```text
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":2,"jsonrpc":"2.0"}
{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"hi"},"name":"echo"}}
```

`shell_exec` is allowed by the policy but absent from `capabilities`, so the audit leaf records `deny` with `rule_id: skill_lock`. Editing the manifest without recomputing `canonical_hash` refuses startup:

```text
Error: invalid policy lock-policy.yaml

Caused by:
    0: skill lock skill.lock.json failed verification
    1: skill lock canonical hash mismatch
```


## License

Licensed under the [Apache License 2.0](LICENSE).
