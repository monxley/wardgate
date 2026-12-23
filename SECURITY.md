# Security policy

## Threat model

Wardgate assumes that operators control the binary, YAML policy, audit directory, trusted public keys and upstream configuration. Route all client traffic through the gateway. A client with direct upstream access can bypass it.

| Threat | v0.2 control | Residual risk |
| --- | --- | --- |
| Untrusted agent requests a dangerous operation | Default deny, first matching tool rule, argument checks and optional approval | A permitted tool can misrepresent its behavior. Regexes cannot parse arbitrary SQL or shell syntax. |
| File traversal or symlink escape | Lexical rejection of `..`, `%`, `\\` and NUL, plus canonicalization of existing prefixes and symlink targets before glob checks | Checks are advisory and race with the child (TOCTOU). Relative paths are denied when constraints apply. Bind mounts, `/proc` magic links and namespace changes are out of scope. Landlock remains the enforcement point for wrapped children. |
| Internal URL | Domain globs, private IP checks, decimal/hex host detection, and fail-closed handling of upstream HTTP redirects | Tools can still follow redirects or resolve names after authorization. DNS pinning applies only to the configured gateway upstream, not to tool arguments. |
| Credential exposure | Pre-call scanning of raw, percent-decoded, hex and selected base64 payloads; concatenated argument strings; response redaction; SSE event assembly plus a short overlap window; filtered child environment | Detection is heuristic. Unknown formats, exotic encodings, secrets split across separate calls, and metadata fields can evade it. Observe mode records would-be blocks without enforcing them. |
| Tool poisoning on discovery | `tools/list` inspection for bidi/zero-width characters, instruction-override phrases, oversized descriptions and optional description pins | Warn mode still forwards the original list. Semantic prompt injection without those signals is not detected. |
| Unauthenticated HTTP proxy | Optional bearer token from env or file, compared via hashed constant-time equality and never logged | Default remains open on the listen address. Provide TLS and network controls at the deployment boundary. |
| Resource exhaustion | Session call budgets, optional persistent `max_calls` state, token buckets and size limits | Rate-limit buckets stay in memory. New sessions and missing state files can replenish budgets. No host CPU, memory or disk quota is imposed. |
| Compromised local server | Linux Landlock and seccomp with `--require-sandbox` | Optional mode can degrade. TCP port rules do not constrain every network protocol or destination. Remote servers run outside this sandbox. |
| Log editing, deletion or replay | Signed Merkle checkpoints, RFC 6962 inclusion/consistency proofs, optional witness receipts, pinned public key and prior trusted prefix | Unsigned or unanchored history can be replaced. A crash can lose unsynced events. Witness delivery fails closed but does not prove the gateway saw every operation. |

**A local audit log without an external anchor does NOT protect against an attacker with full host or signing-key control.** Retain checkpoints and the trusted verification key independently. An anchor can establish a prior commitment but cannot establish that the gateway observed every operation or that later signatures remain trustworthy after compromise.

Keep HTTP listeners private. Prefer `--auth-token-env` or `--auth-token-file` for `wardgate run`. Treat approval webhooks and witness endpoints as trusted recipients. Restrict access to logs and keys, keep them outside child grants, and use separate signing keys per origin.

## Outside v0.2

Client identity, complete prompt-injection prevention, semantic validation of tool behavior, remote execution isolation, distributed quotas, witness consensus, KMS/HSM custody and production ML-DSA-65 signatures are outside this release. The `pq-preview` feature is a deterministic test adapter, not post-quantum cryptography. Ciphra is not linked as a crate; `wardgate ciphra-bridge` only emits a transition record that binds a verified v1 checkpoint.

## Responsible disclosure

Use [GitHub private vulnerability reporting](https://github.com/monxley/wardgate/security/advisories/new) if enabled. Otherwise ask a maintainer for a private channel in a public issue without posting exploit details. Include the affected revision, OS and kernel, a minimal sanitized policy and reproduction, expected behavior and impact. Replace all real credentials and customer data with fixtures. Coordinate publication with maintainers.
