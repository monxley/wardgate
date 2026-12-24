# Changelog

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
