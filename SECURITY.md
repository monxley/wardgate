# Security policy

## Threat model

Wardgate assumes that operators control the binary, YAML policy, audit directory, trusted public keys and upstream configuration. Route all client traffic through the gateway. A client with direct upstream access can bypass it.

| Threat | v0.4 control | Residual risk |
| --- | --- | --- |
| Untrusted agent requests a dangerous operation | Default deny, first matching tool rule, argument checks, optional approval and session taint sinks | A permitted tool can misrepresent its behavior. Regexes cannot parse arbitrary SQL or shell syntax. Taint is in-memory and is not restored from `--quota-state`. |
| File traversal or symlink escape | Lexical rejection of `..`, `%`, `\\` and NUL, plus canonicalization of existing prefixes and symlink targets before glob checks | Checks are advisory and race with the child (TOCTOU). Relative paths are denied when constraints apply; `path_allow`, sandbox grants and tool path arguments must be absolute. Bind mounts, `/proc` magic links and namespace changes are out of scope. Landlock remains the enforcement point for wrapped children. |
| Internal URL | Domain globs, private IP checks, decimal/hex host detection, and fail-closed handling of upstream HTTP redirects | Tools can still follow redirects or resolve names after authorization. DNS pinning applies only to the configured gateway upstream, not to tool arguments. |
| Credential exposure | Pre-call scanning of raw, percent-decoded, hex and selected base64 payloads; concatenated argument strings; response redaction; SSE overlap; a 64-byte cross-call window; filtered child environment; optional custom regexes and scoped allowlists | Detection is heuristic. Unknown formats, exotic encodings, secrets split beyond the rolling window or across sessions, and metadata fields can evade it. Observe mode records would-be blocks without enforcing them. Allowlists can hide a real secret if operators suppress too broadly. |
| Tool poisoning on discovery | `tools/list` inspection for bidi/zero-width characters, instruction-override phrases, oversized descriptions and optional pins of name, description and `inputSchema` | Warn mode still forwards the original list. Semantic prompt injection without those signals is not detected. |
| Poisoned or drifting tool results | Opt-in `tools/call` Unicode/override inspection, JSON-shape drift checks (including JSON objects/arrays serialized in `content[].text`), and response audit events that bind the originating `tool_name` when the JSON-RPC id is still in the session map | Heuristics miss semantic injection and can false-positive on quoted override phrases. Shape checks ignore scalar values, so a same-shape payload can still change meaning. Unmatched notifications keep an empty `tool_name`. |
| Unauthenticated HTTP proxy | Optional single bearer token or `--auth-tokens-file` multi-client tokens, compared via hashed constant-time equality and never logged | Default remains open on the listen address. Provide TLS and network controls at the deployment boundary. |
| Resource exhaustion | Session and per-client call budgets, persisted `max_calls` and rate-limit buckets, token buckets, size limits and bounded correlation maps | New sessions and missing state files can replenish budgets. Corrupt quota files fail closed. No host CPU, memory or disk quota is imposed. |
| Compromised local server | Linux Landlock and seccomp applied by default on wrap when the kernel supports them; `--require-sandbox` fails closed instead of degrading | Optional mode can degrade on older or restricted kernels. TCP port rules do not constrain every network protocol or destination. Remote servers run outside this sandbox. |
| Malicious skill or helper before wrap | Optional `skill-gate` preflight with no shell interpolation, cleared environment, timeout and fail-closed exit mapping | Static scanning can be bypassed. A missing scanner is an error only when preflight is requested. Wardgate does not bundle Python. |
| Log editing, deletion or replay | Signed Merkle checkpoints, RFC 6962 inclusion/consistency proofs, optional multi-witness quorum, first-party witness server, pinned public key and prior trusted prefix. `wardgate verify` requires `--checkpoint` or `--root` unless `--allow-unanchored` is set | Unsigned or unanchored history can be replaced. `--allow-unanchored` only checks WAL structure. A crash can lose unsynced events. Witness delivery fails closed but does not prove the gateway saw every operation. Quorum is distinct receipts, not a consensus protocol. |
| Accidental admin exposure | `/healthz`, `/readyz` and `/metrics` bind only on `--admin-listen`, defaulting operators to loopback; non-loopback admin requires bearer auth. Optional OTLP export carries decision metadata only | Metrics and telemetry reveal decision counts. Do not publish the admin listener or collector. |
| Failed policy reload | `SIGHUP` compiles the new YAML before swap; invalid files keep the active policy and record `reload_failed` | Operators must still review diffs. A valid but overly wide policy will load. Session taint survives reload. |

**A local audit log without an external anchor does NOT protect against an attacker with full host or signing-key control.** Retain checkpoints and the trusted verification key independently. An anchor can establish a prior commitment but cannot establish that the gateway observed every operation or that later signatures remain trustworthy after compromise.

Keep HTTP listeners private. Prefer `--auth-token-env`, `--auth-token-file` or `--auth-tokens-file` for `wardgate run`. Treat approval webhooks and witness endpoints as trusted recipients. Restrict access to logs and keys, keep them outside child grants, and use separate signing keys per origin.

## Outside v0.4

Complete prompt-injection prevention, semantic validation of tool behavior, remote execution isolation, distributed quotas and taint, witness consensus, KMS/HSM custody and production ML-DSA-65 signatures are outside this release. The `pq-preview` feature is a deterministic test adapter, not post-quantum cryptography. Ciphra is not linked as a crate; `wardgate ciphra-bridge` only emits a transition record that binds a verified v1 checkpoint.

`tools/call` inspection looks for the same lexical signals as `tools/list`. It does not understand model instructions, hidden chain-of-thought, or payloads that avoid those phrases and code points. Output-drift detection compares JSON shape, not business behavior.

The RustCrypto `ml-dsa` crate implements FIPS 204 ML-DSA-65 but states that it has never been independently audited. v0.4 therefore leaves default builds on Ed25519 + BLAKE3 and continues to reject production `ml-dsa-65` verification.

## Responsible disclosure

Use [GitHub private vulnerability reporting](https://github.com/monxley/wardgate/security/advisories/new) if enabled. Otherwise ask a maintainer for a private channel in a public issue without posting exploit details. Include the affected revision, OS and kernel, a minimal sanitized policy and reproduction, expected behavior and impact. Replace all real credentials and customer data with fixtures. Coordinate publication with maintainers.
