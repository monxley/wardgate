# Wardgate

**Single-binary Rust security gateway and rootless Linux sandbox for AI agents and MCP servers.**

[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust)](https://www.rust-lang.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Status](https://img.shields.io/badge/status-v0.1.0--dev-orange.svg)](#roadmap)

Wardgate sits transparently between AI agents (IDE clients, autonomous workflows, orchestration runtimes) and local (`stdio`) or remote (`Streamable HTTP / SSE`) Model Context Protocol (MCP) servers. It enforces deterministic YAML policies, isolates local tool processes with Linux kernel primitives (`Landlock` + `seccomp-bpf`), redacts secret/PII leaks, and records every tool decision in a cryptographically verifiable **RFC 6962 BLAKE3 Merkle audit log** with **Ed25519 signed checkpoints**.

> **Status:** Architecture finalized; `v0.1.0` implementation, attack test suite, and Criterion latency benchmarks are currently in active development.

---

## Why Wardgate

Production AI agents routinely receive direct access to filesystems, internal APIs, SQL databases, and credentials. Existing guardrails are usually heavy SaaS proxies or Python wrappers that add latency, lack OS-level isolation when an MCP server itself is compromised, and write plain text logs that can be silently altered or truncated.

Wardgate is designed around four principles:
- **Zero runtime dependencies:** one statically linkable Rust binary — no Kubernetes, no Docker daemon, no external database required.
- **Fail-closed by default:** `default: deny`, precompiled matchers, and `--require-sandbox` enforcement on Linux.
- **Kernel-enforced isolation:** local `stdio` MCP servers run inside `Landlock` + `seccomp-bpf` without `root`.
- **Verifiable auditability:** tamper-evident RFC 6962 Merkle logs and C2SP-compatible signed checkpoints.

---

## Architecture

```mermaid
flowchart TD
    A["AI Agent / IDE / MCP Client"] -->|"stdio JSON-RPC or Streamable HTTP/SSE"| B["1. Transport Proxy (tokio / hyper)"]
    B --> C["2. Policy Engine & Quotas (YAML -> GlobSet / RegexSet)"]
    C -->|"deny"| F["4. Merkle Audit Log (RFC 6962 + Ed25519 Checkpoint)"]
    C -->|"allow / require_approval"| D["3. Leak & Exfil Scanner (pre-call & post-response)"]
    D -->|"require_approval"| E["Approval Gate (CLI TTY / webhook)"]
    E --> F
    D --> F
    F -->|"local stdio MCP"| G["Linux Sandbox Child Process (Landlock + seccomp-bpf + clean env)"]
    F -->|"remote MCP"| H["Remote HTTP/SSE Upstream (host allowlist + SSRF block + TLS)"]
```

### Core Components

1. **Transport Proxy (`stdio` & `Streamable HTTP / SSE`)**
   Line-delimited JSON-RPC framing for local child servers (`wardgate wrap`) and reverse-proxying for remote MCP servers (`wardgate proxy`) with strict payload caps and timeouts.
2. **Deterministic Policy Engine & Quotas**
   Compiles `policy.yaml` once at startup into `GlobSet`, `RegexSet`, and host/CIDR matchers (`allow`, `deny`, `require_approval`), SSRF private-IP blocking, token-bucket rate limits, and hard per-session call/byte budgets. Target proxy overhead: `p50 < 0.5 ms`, `p99 < 2 ms` *(Criterion benchmarks will be published with `v0.1.0`)*.
3. **Pre-Call & Post-Response Leak / Exfil Scanner**
   Deterministic prefix and pattern detection (`Aho-Corasick` + `RegexSet`, with length/context-gated entropy as a secondary filter to avoid false positives on UUIDs and hashes) for API keys, JWTs, PEM blocks, PII, path traversal (`../`), and URL exfiltration. Sensitive response fragments are redacted before reaching the LLM context (`[REDACTED:SECRET_TYPE]`).
4. **Rootless Linux Kernel Sandbox**
   Applies `Landlock` LSM rules (read-only paths, read-write paths, allowed TCP ports), `seccomp-bpf` syscall filtering (optional shell execution block), and environment scrubbing to local MCP child processes.
5. **Cryptographic Merkle Audit Log (`wardgate verify`)**
   - Pure **RFC 6962** Merkle tree (no `prev_root` chaining inside leaves, no odd-node duplication — avoids CVE-2012-2459).
   - Versioned domain separation via `BLAKE3::derive_key` (`"wardgate v1 audit leaf"`, `"wardgate v1 audit node"`).
   - Canonical event serialization per **RFC 8785 (JCS)**; `args_hash` computed with `BLAKE3::keyed_hash` using a per-deployment key to prevent dictionary recovery of short paths or tokens.
   - **Ed25519 Signed Checkpoints** in C2SP `tlog-checkpoint` format (`origin`, `tree_size`, `root_hash`, `timestamp_ns`) with optional external sink forwarding (`stdout` / `syslog` / `webhook`) and configurable `sync_mode: strict` (`fsync` on `deny` / `require_approval`).
   - Forward-compatible metadata (`schema_version`, `hash_alg: "blake3"`, `sig_alg: "ed25519"`) designed for seamless alignment with [Ciphra](https://github.com/monxley/Ciphra) and post-quantum signatures (`ml-dsa-65`) in `v0.2`.

---

## Example Policy (`policy.yaml`)

```yaml
version: 1

defaults:
  action: deny
  max_calls_per_minute: 60
  max_payload_bytes: 262144
  redact_secrets_in_responses: true

audit:
  path: ./audit.jsonl
  checkpoint_path: ./audit.checkpoint
  sync_mode: strict          # strict | batched

sandbox:
  mode: enforce              # enforce | warn | off
  read_only_paths: ["/usr", "/lib", "/etc/ssl", "./workspace"]
  read_write_paths: ["./workspace/tmp"]
  deny_exec_shells: true
  allowed_tcp_ports: [443]

tools:
  - name: "fs_read*"
    action: allow
    constraints:
      path_allow: ["./workspace/**"]
      path_deny: ["**/.env*", "**/.ssh/**", "**/id_ed25519*"]

  - name: "http_fetch"
    action: allow
    constraints:
      domains_allow: ["api.github.com", "docs.rs"]
      block_private_ips: true

  - name: "sql_query"
    action: require_approval
    constraints:
      arg_regex_deny: "(?i)\\b(DROP|TRUNCATE|ALTER|GRANT)\\b"

  - name: "shell_exec"
    action: deny
```

## Planned CLI Usage (`v0.1.0`)

```bash
# Wrap a local stdio MCP server with policy + Linux sandbox
wardgate wrap --policy ./policy.yaml --require-sandbox -- npx -y @modelcontextprotocol/server-filesystem ./workspace

# Reverse-proxy a remote Streamable HTTP / SSE MCP server
wardgate proxy --policy ./policy.yaml --listen 127.0.0.1:8787 --upstream https://mcp.example.com

# Validate policy syntax and catch overly permissive rules
wardgate validate-policy ./policy.yaml

# Offline integrity verification of audit log against a signed checkpoint
wardgate verify --log ./audit.jsonl --checkpoint ./audit.checkpoint --pubkey ./audit.pub
```

---

## Threat Model & Boundaries

| Threat | Mitigation in `v0.1.0` |
|---|---|
| Prompt injection attempting to read `~/.ssh`, `.env`, `/etc/shadow` | Policy `path_deny` + Linux `Landlock` filesystem restriction at the kernel level |
| Secret exfiltration via `http_fetch`, URL query strings, or encoded payloads | `domains_allow` + private-IP SSRF block + pre-call leak/exfil scanner |
| Tool responses leaking API keys or PII into LLM context | Post-response redaction (`[REDACTED:TYPE]`) before returning to the client |
| Runaway agent loops / budget exhaustion | Token-bucket rate limits + hard per-session call and byte caps |
| Log tampering or silent truncation | RFC 6962 `BLAKE3` Merkle tree + Ed25519 signed checkpoints + strict `fsync` mode |

**Explicit Non-Goals (`v0.1.0`):**
- A local audit log without an external checkpoint anchor (syslog/webhook/remote verifier) cannot defend against an attacker who already holds host root access and the signing key.
- Compromised Linux kernels and hardware side-channel attacks are out of scope.
- Semantic LLM-based prompt classifiers are intentionally excluded from the hot path in `v0.1.0` to keep overhead deterministic and sub-millisecond.

---

## Roadmap

### `v0.1.0` (In Progress)
- [ ] Single-binary `stdio` + `Streamable HTTP / SSE` JSON-RPC proxy
- [ ] YAML Policy Engine (`GlobSet` / `RegexSet`), SSRF guard, quotas, and TTY/webhook approval gate
- [ ] Pre/post secret & PII leak scanner (`Aho-Corasick` + `RegexSet`)
- [ ] Rootless Linux sandbox (`Landlock` + `seccomp-bpf` + clean env)
- [ ] RFC 6962 `BLAKE3` Merkle audit log + Ed25519 C2SP signed checkpoints + `wardgate verify`
- [ ] Reproducible attack & exfiltration test suite (`25+` scenarios) + Criterion `p50`/`p99` benchmarks
- [ ] `SECURITY.md`, Architecture Decision Records (`docs/adr/`), and GitHub Actions CI

### `v0.2.0` (Planned)
- [ ] Post-quantum checkpoint signatures (`ML-DSA-65` / `SLH-DSA`) and native audit sync with [Ciphra](https://github.com/monxley/Ciphra)
- [ ] Standalone CLI inclusion & consistency proof generation/verification
- [ ] External KMS/HSM signing backends and OpenTelemetry metrics export

---

## Related Projects

Part of the open-source security & systems engineering work at [github.com/monxley](https://github.com/monxley):
- **[Ciphra](https://github.com/monxley/Ciphra)** — Post-quantum encrypted database in Rust (`RND`/`DET`/`OPE`, `ML-KEM`/`ML-DSA`/`SLH-DSA`, Merkle audit over RocksDB).
- **[Shoal](https://github.com/monxley/shoal)** — Post-quantum anonymous messenger (`PQXDH`, `ML-KEM-768`, Double Ratchet, stealth addressing, onion/Loopix routing).

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
