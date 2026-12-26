# Coverage matrix

This matrix states what Wardgate v0.6.0 guarantees, what it only sanitizes or audits, and what stays out of scope. Fail-closed rows link to a concrete test.

## 1. Guaranteed fail-closed

These controls deny or quarantine in `enforce` mode. On Linux, `wrap` also requires Landlock, seccomp and network-namespace isolation unless `--allow-degraded-sandbox` or `--observe` is set.

| Control | Enforcement | Test |
| --- | --- | --- |
| Default deny for unknown tools | Policy engine | [`unknown_tool_default_deny`](../tests/attack_suite/main.rs) |
| Path traversal, dotenv, SSH keys | `path_allow` / `path_deny` plus `file://`, `cwd`, `root`, `uri`, `glob`, `args[]` | [`traversal_parent_slash`](../tests/attack_suite/main.rs), [`collects_file_uri_cwd_root_uri_glob_and_args`](../src/policy/path.rs) |
| SSRF to loopback, RFC1918, metadata | Tool URL checks and HTTP upstream pinning | [`ssrf_cloud_metadata`](../tests/attack_suite/main.rs), [`pinned_client_blocks_rebinding_and_metadata`](../src/transport/http.rs) |
| Secret leakage in arguments | Pre-call scanner | [`leak_aws`](../tests/attack_suite/main.rs) |
| `tools/list` Merkle pin and schema drift | Runtime pin before `tools/call` | [`pin_tools_denies_call_before_tools_list`](../tests/attack_suite/v07.rs), [`tools_list_input_schema_tamper_is_detected`](../tests/attack_suite/v03.rs) |
| Strict `inputSchema` arguments | `src/policy/arg_schema.rs` | [`pinned_schema_rejects_extra_argument`](../tests/attack_suite/v07.rs) |
| Approval binding | Challenge over nonce, expiry, policy, tool and arguments; unsigned webhook replies fail closed | [`webhook`](../src/approval/mod.rs) |
| IFC `Secret ∧ Untrusted → ExternalSink` | Session lattice | [`ifc_secret_untrusted_sink_requires_approval`](../tests/attack_suite/v07.rs) |
| Egress entropy, byte budget, bit budget | Quarantine | [`entropy_meter_quarantines_high_entropy_arguments`](../tests/attack_suite/v06.rs), [`egress_budget_quarantines_minute_overflow`](../tests/attack_suite/v06.rs) |
| CUSUM burst detector | Session circuit breaker | [`cusum_trips_on_burst_rate`](../src/policy/quota.rs) |
| Linux sandbox required in enforce mode | Landlock + seccomp + netns | [`sandbox_paths_and_fail_closed`](../tests/cli.rs) |
| Child environment allowlist | `PATH`, `HOME`, `LANG`, `TZ`, `TMPDIR` plus `env_passthrough` | [`child_env_and_response`](../tests/cli.rs), [`allowlist_drops_injection_and_secrets`](../src/sandbox/mod.rs) |
| Skill lock capability and symlink confinement | Admission check | [`skill_lock_denies_undeclared_tool`](../tests/attack_suite/v06.rs), [`rejects_symlink_escape`](../src/lock.rs) |
| JCS `u64` precision | Exact integer canonicalization | [`large_u64_keeps_distinct_canonical_forms`](../src/audit/jcs.rs) |
| External profile lint | `defaults.action: deny`, no wildcards, no dangerous allows | [`catalog_profiles_are_opt_in_and_strict`](../tests/profiles_lint.rs) |

## 2. Best-effort, sanitize, or audit-only

| Control | Behavior |
| --- | --- |
| Heuristic prompt-injection phrases in `tools/list` and `tools/call` results | Warn or block according to `tools_list` / `tools_call`; phrase lists are incomplete by design |
| Secret redaction in uncommon encodings | Scanner covers the published encodings; novel encodings may pass and are still hashed in the audit log |
| `--observe` | Records would-be denials and forwards the original message |
| `output_drift: warn` | Logs shape drift without replacing the response |
| Output sanitizer | Strips invisible/bidi characters, neutralizes Markdown image/link targets outside `markdown_allow`, and enforces `max_response_bytes` ([`sanitizer_strips_bidi_from_response`](../tests/attack_suite/v07.rs)) |
| Contextual Unicode inspection | Blocks Trojan Source and ASCII-adjacent smuggling; multilingual joiners stay allowed ([`docs/unicode-multilingual.md`](unicode-multilingual.md)) |

## 3. Honest out of scope

| Limit | Why it is out of scope |
| --- | --- |
| Compromised remote HTTP/SSE MCP backend | Wardgate inspects the proxy hop; it cannot attest the upstream process |
| Semantic steganography in ordinary prose | Low-entropy natural language can carry meaning the proxy cannot classify |
| Timing and order channels | A few bits per call can leak through latency or sequence without changing payload bytes |
| LLM context as a black box | Proxy IFC is a conservative upper bound, not a proof of model behavior |
| Hosts without Linux Landlock, seccomp or netns | Non-Linux hosts warn; `--allow-degraded-sandbox` is required to continue in enforce mode |
| Unpinned dynamic runners such as `npx` / `uvx` | The child binary hash is optional; without `binary_sha256` the resolved executable can change between launches |
| Physical access, kernel exploits, `/proc` magic links | Outside the proxy and Landlock threat model |
