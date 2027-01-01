# Wardgate security audit — 2027-01

Audit date: 2027-01-01. Tree: `main` at the start of this change, then the
fail-closed fixes in the same pull request. This document is factual. It
does not claim semantic prompt-injection prevention or complete secret
detection.

## Version state

| Surface | Observed state |
| --- | --- |
| `Cargo.toml` | `0.6.1` |
| Git tags | `v0.6.1` is the newest tag (`9e7a568`) |
| GitHub Releases | `v0.6.1` is published, with Linux, macOS and Windows assets plus `SHA256SUMS` |
| crates.io | `wardgate 0.6.1` is the current published crate |
| `main` after the tag | Two later commits landed: multi-platform release assets, then the bundle installer and demo |
| Open GitHub issues | None |
| Open GitHub pull requests | None |
| Closed pull requests | #1 v0.6.0 fail-closed upgrade, #2 macOS/Windows binaries and crates.io packaging, #3 installer and demo |

`0.6.1` is current. The next version is **0.7.0**. See
[ROADMAP-0.7.md](ROADMAP-0.7.md).

## Scope

Reviewed unsafe defaults, fail-open paths, listen addresses, admin and
control endpoints, default allow lists, degraded-sandbox signalling,
secrets in logs and receipts, installer checksums, workflow permissions
and action pins, and open GitHub issues and pull requests.

Severity: critical, high, medium, low, info.

## Findings

| ID | Severity | Location | Finding | Proposed fix | Fixed in this PR |
| --- | --- | --- | --- | --- | --- |
| A1 | High | `src/transport/mod.rs` | A missing or invalid per-client policy was logged and the client continued under the gateway default policy. Early deny paths also skipped the audit record. | Deny the client, and record `client_policy_unavailable`. | Yes |
| A2 | High | `src/transport/jsonrpc.rs`, `src/transport/mod.rs` | Only `tools/call` and `resources/read` were authorized. Other methods were forwarded with no policy check. | Lifecycle allowlist. Authorize `prompts/get` and `completion/complete` as tools. Deny the rest with an audited JSON-RPC error unless listed in `methods_allow`. | Yes — breaking for non-standard methods |
| A3 | High | `src/init.rs:93-98`, `src/init.rs:114-119` | Starter presets allow `read*`, `list*`, `search*` or `get*` with no `path_allow`. Path checks run only for constrained rules, so a tool such as `read_file` can request an absolute path outside the intended tree. | Ship presets with `path_allow` or `require_approval`. Breaking for existing starter policies. | No — 0.7.0 |
| A4 | Medium | `src/policy/schema.rs:171` | Schema default `redact_secrets_in_responses` is `false`. Pre-call secret hits deny, but tool results are not redacted unless the policy enables it. Init presets and `examples/policy.yaml` already set `true`. | Default the flag to `true`. Breaking for minimal policies that omit it. | No — 0.7.0 |
| A5 | Medium | `src/policy/schema.rs:178` | `tools_list` defaults to `warn`, so a poisoned discovery list is audited and still forwarded. Documented in `SECURITY.md`. | Default enforce profiles to `block`. Breaking. | No — 0.7.0 |
| A6 | Medium | `src/transport/mod.rs:452-458`, `src/transport/mod.rs:663` | `--observe` / `defaults.observe` records would-be denials and still forwards the request. Observe also skips response redaction even when `redact_secrets_in_responses` is true. Documented residual for request enforcement; redaction skip is easy to miss. | Keep observe opt-in. Still redact responses, or refuse `observe` together with redaction. Debatable. | No — 0.7.0 |
| A7 | Medium | `src/policy/engine.rs:206-227` (was fail-open) | Egress meter lock poison returned no trip, so the call continued. | Treat lock failure as a deny trip. | Yes |
| A8 | Medium | `src/policy/engine.rs:228-245` (was fail-open) | CUSUM lock poison returned `false`, so the anomaly gate did not fire. | Treat lock failure as a trip. | Yes |
| A9 | Medium | `src/session.rs` | Session taint lock poison or a full session map returned “not tainted”. A later global overflow flag let one client taint every session. | Key sessions by `(client_id, session_id)`. Taint only the overflowing key. Expire idle sessions. Validate `mcp-session-id`. Keep lock poison fail-closed for the process. | Yes |
| A10 | Medium | `src/ifc.rs`, `src/policy/schema.rs` | Unknown IFC labels silently became `public` / `trusted`. | Reject unknown labels at policy load, and map unknown parse values to `Secret` / `Untrusted`. | Yes |
| A11 | Medium | `src/sandbox/mod.rs` | The child inherited world-writable and relative `PATH` entries. | Strip empty, relative and world-writable entries from the child `PATH`. | Yes |
| A12 | Medium | `src/audit/witness_server.rs` | `witness-server` accepted a non-loopback `--listen` with no bearer auth. | Refuse a non-loopback witness bind. Loopback on a multi-user host is reachable by every local user and is not authentication. | Yes |
| A13 | Medium | `src/main.rs:766-779`, `src/sandbox/mod.rs:70-75` | Degraded sandbox was a `tracing` warning. `--observe` did not increment `wardgate_degraded_sandbox_total`. `/readyz` stayed ready. No dedicated audit decision. | Print a loud `WARNING:` on stderr. Count observe degrade. Later: fail `/readyz` and write an audit event. | Partial — loud warning and metric now; readyz/audit in 0.7.0 |
| A14 | Medium | `src/policy/engine.rs:131-141` | One allowed `domain_allow`, `tcp_ports` or `network_allow` entry restores host networking for the whole wrap child. Documented residual. | Keep netns isolation and mediate egress in the proxy. Design change. | No — 0.7.0 |
| A15 | Medium | `src/approval/mod.rs:164`, `src/approval/mod.rs:246` | Approval TTY prompts and webhook POSTs include raw tool arguments, which can contain secrets. Audit stores `args_hash` only. | Send hashes or redacted previews by default. | No — 0.7.0 |
| A16 | Medium | `install.sh:4`, `install.ps1:3` | Documented install pipes `install.sh` / `install.ps1` from mutable `main`. Release binaries are checksummed; the installer script is not. | Publish the installer as a release asset and pin the documented URL to a tag. | No — 0.7.0 |
| A17 | Medium | `install.sh:186-194`, README | `SHA256SUMS` is fetched over TLS and compared. There is no signature. Authenticity rests on the GitHub account. README already says signing is planned. | Sign `SHA256SUMS` and verify the signature in both installers. | No — 0.7.0 |
| A18 | Medium | `.github/workflows/release-binaries.yml:169-182` | Manual dispatch can `gh release upload --clobber` macOS/Windows assets and `SHA256SUMS` on an existing release. | Disallow clobber, or require a protected environment. | No — 0.7.0 |
| A19 | Low | `src/main.rs:47`, `src/main.rs:746-749` | HTTP proxy defaults to `127.0.0.1:8787`. Non-loopback bind without bearer auth is refused. Loopback without auth remains open. Documented. | Keep loopback default. Optional later: require auth even on loopback. | Already safe default; auth-on-loopback is 0.7.0 |
| A20 | Low | `src/admin.rs:25-28` | Admin `/healthz`, `/readyz` and `/metrics` refuse a non-loopback bind without bearer auth. | Keep. | Already safe |
| A21 | Low | `src/transport/http.rs:217-236` | Host/Origin checks apply only when bearer auth is off. A stolen token on a non-loopback bind skips those checks. | Keep Host allowlists even with auth. | No — 0.7.0 |
| A22 | Low | `src/lock.rs:52-56` | Skill-lock capability `*` admits every tool while the lock still looks verified. | Reject `*` unless an explicit opt-in is set. | No — 0.7.0 |
| A23 | Low | `src/policy/engine.rs:800-820` | Tool URL checks are lexical. DNS is not resolved or pinned for tool arguments. Gateway upstream pinning is separate and fail-closed. Documented. | Optional resolve-and-pin for URL arguments. | No — 0.7.0 |
| A24 | Low | `install.sh:151-173` | Checksum matching now strips CR and requires a 64-hex digest. Empty or malformed sums fail closed. | Keep. | Yes |
| A25 | Low | `install.ps1:56-70`, `install.ps1:83-106` | Latest-tag lookup now stays on HTTPS. Digests must be 64 hex characters. | Keep. | Yes |
| A26 | Low | README badges | README version badge still said `0.6.0` while the crate is `0.6.1`. | Show `0.6.1`. | Yes |
| A27 | Info | `src/main.rs:428-431` | Missing or invalid policy refuses start. | Keep. | Already fail-closed |
| A28 | Info | `src/policy/engine.rs` reload path | Invalid reload keeps the active policy and records `reload_failed`. | Keep. | Already fail-closed |
| A29 | Info | `src/policy/schema.rs:18-22` | Unknown tools default to deny. | Keep. | Already fail-closed |
| A30 | Info | `src/approval/mod.rs:128-130` | Webhook approval without `--approval-key` denies. Unsigned `approved:true` cannot allow. | Optionally refuse start when the webhook is set and the key is missing. | Already fail-closed |
| A31 | Info | `.github/workflows/*.yml` | Workflows default to `contents: read`. Release jobs raise `contents: write`. Actions are pinned by full commit SHA. No `pull_request_target`. | Keep SHA pins. Add environment protection for release clobber. | Pins already present |
| A32 | Info | `Cargo.lock` | Dependencies are crates.io only. No git or path crates. `serde_yaml` is deprecated upstream. | Plan a maintained YAML crate. | No — 0.7.0 |
| A33 | Info | GitHub | No open issues or pull requests at audit time. | None. | n/a |
| A34 | Medium | no role mapping | Wardgate has client tokens and optional per-client policies, but no Owner / Orchestrator / Agent / External Agent / Auditor contract. A token is not a role. | Map principals to the wardmem 0.7 roles and enforce per-role MCP tool rules. Breaking. | No — 0.7.0 |

## Fail-open versus fail-closed

Already fail-closed before this change:

- Invalid policy at start (`src/main.rs:428-431`)
- Failed reload keeps the previous policy
- Unknown tools deny
- Quota lock poison denies
- Corrupt `--quota-state` refuses start
- Audit write failure denies
- Approval timeout, bad signature or missing webhook key denies
- Session rules cannot use `action: allow`
- JSON-RPC batches are rejected
- Non-loopback HTTP and admin binds require bearer auth
- Linux enforce wrap requires the sandbox unless `--observe` or `--allow-degraded-sandbox`

Fixed in this pull request: A1, A2, A7, A8, A9, A10, A11, A12, A13 (warning), A24, A25, A26.

Left for 0.7.0 because they are breaking or debatable: A3, A4, A5, A6, A13 (readyz/audit), A14, A15, A16, A17, A18, A21, A22, A23, A32, A34.

Session identifiers from `mcp-session-id` are now validated and scoped to the client. Overflow or TTL expiry tombstones that key until session DELETE, so the same id cannot return as a clean session. Tombstones have no TTL. If the tombstone table cannot accept a key, the live session stays tainted and `saturated` denies unknown ids until DELETE frees a slot. Each client has a tombstone cap; one client cannot fill the global table alone. The trade-off is that a client which never sends DELETE keeps its tombstones until that per-client cap, and further ids from that client are denied. Loopback listeners remain reachable by every local user on a multi-user host; loopback is not authentication.

## Degraded sandbox

On Linux, enforce-mode `wrap` requires Landlock and seccomp unless
`--allow-degraded-sandbox` or `--observe` is set. macOS and Windows have
no Landlock/seccomp; enforce wrap needs one of those flags.

This change prints:

```text
WARNING: sandbox degraded: <reason>. Child isolation is incomplete. Do not treat this wrap as enforce-mode Linux isolation.
```

`--observe` now also increments `wardgate_degraded_sandbox_total`.
`/readyz` still returns ready. That remaining gap is A13.

## Secrets in logs and receipts

Audit leaves store `args_hash`, not raw arguments. OpenTelemetry export
nulls args. Tokens are not logged. Receipts bind `policy_hash` and the
decision. Residual exposure: approval TTY and webhook payloads (A15),
and observe mode returning unredacted responses (A6).

## Supply chain

- Installers verify release binaries against `SHA256SUMS` over HTTPS.
- `skill-gate` is pinned to a 40-character commit SHA, not a floating tag.
- Default `WARDGATE_VERSION` and `WARDMEM_VERSION` stay `v0.6.1`. `latest` is opt-in.
- Checksums are integrity, not authenticity, until `SHA256SUMS` is signed.
- Workflows pin third-party actions by commit SHA.

## Reviewer attention

1. Method gating now denies unknown methods. Review `methods_allow` and the `prompts/get` tool-name mapping.
2. Starter presets (A3) can allow broad reads without path constraints.
3. Unsigned `SHA256SUMS` and `curl \| sh` from `main` (A16, A17).
4. Release dispatch `--clobber` (A18).
5. Observe mode still forwards denied calls and can skip redaction (A6).
6. Role contract with wardmem 0.7 is planned, not implemented (A34).
7. Baseline FNR includes a base64-encoded FAKE AWS-shaped fixture that the scanner allowed.
