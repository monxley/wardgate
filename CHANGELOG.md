# Changelog

## Unreleased — fail-closed client policies, public metrics, 0.7.0 plan

Safe hardening on top of 0.6.1. Existing YAML stays valid. This change does not create a release tag.

### Fixed

- A missing or invalid per-client policy now denies that client instead of falling back to the gateway default.
- Egress, CUSUM and session-taint lock failures deny or treat the session as tainted.
- Unknown IFC confidentiality or integrity labels are rejected at policy load.
- Wrapped children no longer inherit world-writable or relative `PATH` entries.
- HTTP sessions are admitted only when the upstream opens them. The client must send that upstream `mcp-session-id`. An unknown or expired id returns 404 and does not erase a tombstone. A saturated client gets 503 until DELETE. The stdio name `default` is rejected over HTTP. A stateless upstream that never returns `mcp-session-id` fails closed with 404. If wardgate cannot record an id the upstream already issued, later requests return 404; that is availability, not a clean reuse of the session. The anonymous client is capped at exactly 25% of the global session table.
- Session state is keyed by `(client_id, session_id)`. Overflow or TTL expiry tombstones that key as Secret/Untrusted until the client sends session DELETE. Tombstones have no TTL. If a tombstone cannot be stored, the live session stays tainted in place and the gateway sets `saturated`: unknown ids are denied and audited as `session_state_saturated` until DELETE frees a slot. Each client has a tombstone cap, so one client cannot fill the global table alone. `mcp-session-id` is length- and charset-limited. Activity refreshes the live TTL.
- Unknown IFC labels map to `Secret` / `Untrusted` at parse time as well as being rejected at policy load.
- A client-policy load failure is audited as `client_policy_unavailable`.
- `witness-server` refuses a non-loopback listen address.
- `--allow-degraded-sandbox` and `--observe` print a loud stderr warning. Observe now increments the degraded-sandbox metric.
- Installers reject `SHA256SUMS` entries that are not 64-hex SHA-256 digests.

### Changed

- Unknown JSON-RPC methods are denied by default. The client receives error `-32001` with `method <name> denied by wardgate policy; allow it via methods_allow`, and the denial is audited. Lifecycle methods stay forwarded. A notification with an `id` is a request and is not treated as lifecycle. `prompts/get` is authorized as `prompt:<name>` and `completion/complete` as `completion:<ref>`, so a prompt does not inherit a tool of the same name. List an extra method in `defaults.methods_allow`. Client policies use their own `methods_allow`.
- Override phrases and loopback addresses on non-sink tools are audited as `would_deny` and are not blocked. Sink tools (network, shell, write) still deny them.

### Added

- Security audit: [docs/SECURITY_AUDIT_2027-01.md](docs/SECURITY_AUDIT_2027-01.md).
- 0.7.0 plan: [docs/ROADMAP-0.7.md](docs/ROADMAP-0.7.md).
- Public benchmark harness in `benches/` and [docs/METRICS.md](docs/METRICS.md).

## 0.6.0 — 2026-12-26

Fail-closed security upgrade on top of v0.5.0. Existing YAML that omits the new fields stays valid. Enforce-mode `wrap` now requires the Linux sandbox unless `--allow-degraded-sandbox` or `--observe` is set.

### Fixed

- JCS canonicalization serializes `u64`/`i64` exactly, so `timestamp_ns` values above 2^53 no longer collide.
- HTTP upstream pinning rejects DNS names that resolve to private, loopback, link-local or metadata addresses, and sets connect/request timeouts. Explicit loopback upstreams remain reachable.
- Child environments use an allowlist (`PATH`, `HOME`, `LANG`, `TZ`, `TMPDIR` plus `sandbox.env_passthrough`) and never forward `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH` or `BASH_ENV`.
- Skill lock loading rejects symlink escape and can verify an Ed25519 signature.
- Checkpoint and receipt verification use `verify_strict`.

### Added

- Opt-in `profiles/catalog/*.yaml` with `wardgate init --profile`, `wardgate profile diff` and `tests/profiles_lint.rs`.
- `wardgate scaffold` writes `tools-pin.json` and a default-deny `policy.yaml` from `tools/list` without calling tools.
- Runtime `tools/list` Merkle pinning, strict `inputSchema` checks, approval challenges, a 2D IFC lattice, sliding-window entropy, bit budgets, CUSUM and a deterministic output sanitizer.
- [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md) with guaranteed, best-effort and out-of-scope rows.

## Unreleased — egress meter, policy-bound receipts, netns and skill lock

Standalone security upgrade on top of v0.5.0. Existing YAML that omits the new fields stays valid. This change does not create a release tag.

### Added

- Optional egress meter: Shannon entropy over `tools/call` arguments (`max_entropy_bits`, recommended `5.5`) and a rolling per-minute byte budget (`max_egress_bytes_per_min`). Trips quarantine the call and write a structured audit event without raw secret material.
- `policy_hash` on new audit leaves, signed Policy-Bound Receipts, `--receipt-dir`, `wardgate receipt` and `wardgate verify-receipt`.
- Rootless Linux `CLONE_NEWUSER|CLONE_NEWNET` isolation for wrapped children unless the policy grants network access. Unavailable kernels degrade with a warning unless `--require-sandbox` is set.
- Optional `require_skill_lock` admission check for `skill.lock.json` canonical hashes and declared capabilities.
- `SignatureAlg` names Ed25519 and reserves ML-DSA-65 for a future crate.

## 0.5.0 — 2026-12-24

Contextual Unicode inspection for multilingual MCP traffic, with a published before/after corpus benchmark. Existing v0.1–v0.4 policies remain valid. This change does not create a release tag.

### Added

- Contextual `suspicious_unicode` rules that allow legitimate ZWJ/ZWNJ in Persian, Indic and emoji text while still blocking ASCII-adjacent smuggling, joiner runs, Trojan Source overrides and identifier spoofing.
- Warn-only handling for letter-bounded soft hyphens, a leading BOM, RTL-adjacent LRM/RLM, and balanced RTL bidi isolates.
- `defaults.unicode_check`, `defaults.unicode_exemptions`, and per-tool `unicode_check` / `unicode_exemptions`.
- Multilingual corpus at `tests/fixtures/unicode/corpus.json` and `docs/unicode-multilingual.md` with measured FP/TP counts.

### Fixed

- `scanner::tail_overlap` no longer slices through a multi-byte UTF-8 character when a response contains emoji or other non-ASCII text.

### Measured corpus

On 52 fixtures (32 benign, 20 adversarial): v0.4 range check FP 16/32 and TP 20/20; v0.5 contextual any-finding FP 8/32, block FP 0/32, TP 20/20.

## 0.4.1 — 2026-12-24

Correctness and operator-facing fixes from live v0.4.0 testing. Security defaults stay fail-closed: relative paths remain denied, Linux sandboxing remains on by default, and unanchored audit logs no longer report success.

### Fixed

- `wardgate verify` now requires `--checkpoint` or `--root` by default. Unanchored structural checks need `--allow-unanchored` and cannot detect rewritten entries such as `allow` → `deny`.
- Relative `path_allow` / `path_deny` / sandbox paths and relative tool path arguments keep failing closed, with errors that say the path must be absolute.
- `--require-sandbox` help, docs and startup logs now state that Landlock + seccomp apply by default on Linux when supported; the flag only fails closed when those controls are unavailable.
- `wardgate preflight` and `wrap --preflight` print skill-gate JSON findings and preserve exit codes `0` / `10` / `20` / `2`. `BLOCK` still refuses to spawn the child.
- `output_drift` includes the structural shape of JSON objects or arrays serialized in `content[].text`. Scalar changes stay allowed. New baselines use `schema_version: 2`; version 1 files keep the previous opaque-string shape.

## 0.4.0 — 2026-12-24

Response integrity, session taint, preflight and quorum release. Existing v0.1–v0.3 policies, pins, checkpoints and witness receipts remain valid. Production checkpoints stay Ed25519 + BLAKE3.

### Added

- Response-side audit events correlate the originating `tool_name` from in-flight JSON-RPC ids across stdio, Streamable HTTP and SSE.
- Opt-in `defaults.tools_call` and `defaults.output_drift` modes (`off|warn|block`) plus `wardgate baseline generate|verify`.
- Declarative `defaults.session_rules` for source/sink taint, cleared on session close and kept across `SIGHUP`.
- Cross-call secret scanning over a bounded rolling window (`defaults.cross_call_scan`, default true).
- `wardgate preflight` and wrap/run `--preflight` invoke an installed `skill-gate` without bundling Python.
- Repeatable `--witness` with publish-time `--min-witnesses`, duplicate receipt rejection, and optional distinct `--witness-pubkey` files.
- Opt-in `--otel-endpoint` OTLP/JSON export of decision metadata.

### Compatibility

- v0.3 YAML that omits the new fields keeps previous `tools/call` inspection and drift behavior (`off`).
- Cross-call scanning is enabled by default and can deny a secret split across two consecutive calls that v0.3 would have forwarded.
- Taint state is not written to `--quota-state`.

### Unchanged

- Default builds remain Ed25519 + BLAKE3. `pq-preview` is still a deterministic test adapter, not ML-DSA. Production `ml-dsa-65` stays rejected.

## 0.3.0 — 2026-12-23

Operational, identity, witness and policy-DX release. Existing v0.1/v0.2 logs, checkpoints and YAML policies remain valid. Production checkpoints stay Ed25519 + BLAKE3.

### Added

- `wardgate policy test`, `wardgate policy explain` and `wardgate policy diff`.
- Atomic YAML policy reload on `SIGHUP`. Invalid files leave the active policy in place and emit a `reload_failed` audit event.
- YAML `defaults.secret_patterns` and `defaults.secret_allowlist` with regex size and length limits.
- Optional `--auth-tokens-file` multi-client bearer tokens. Audit entries record `client_id` and never log raw tokens. `--auth-token-env` / `--auth-token-file` stay compatible.
- `--quota-state` now persists rate-limit buckets as well as `max_calls`. Corrupt state files fail closed. Future timestamps do not mint tokens.
- `tools/list` pins cover `name`, `description` and `inputSchema` via JCS + BLAKE3. `wardgate pin generate|verify|update`. v0.2 description-only pins still load.
- `wardgate witness-server` with rollback and equivocation rejection. `wardgate verify-witness --min-witnesses`.
- `wardgate audit summary` and `wardgate audit export --format jsonl|sarif`.
- `wardgate doctor` for Landlock ABI, seccomp, policy validity, `0600` key/state permissions and URL sanity.
- Optional `--admin-listen` for `/healthz`, `/readyz` and Prometheus `/metrics`, isolated from the proxy listener.
- `--log-format text|json`.
- Release workflow publishes Linux `x86_64`/`aarch64`/musl binaries and `SHA256SUMS` on `v*` tags.

### Unchanged

- Default builds remain Ed25519 + BLAKE3. `pq-preview` is still a deterministic test adapter, not ML-DSA. Production `ml-dsa-65` stays rejected.

## 0.2.0

See the v0.2 pull request notes: path confinement, scanner hardening, `tools/list` inspection, optional bearer auth, persistent `max_calls`, Merkle proofs and witness receipts.
