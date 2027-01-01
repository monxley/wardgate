# Wardgate 0.7.0 roadmap

Current release: **0.6.1** (`Cargo.toml`, tag `v0.6.1`, GitHub Release
`v0.6.1`, crates.io `0.6.1`). The next version is **0.7.0**.

This document is a plan. It does not cut a tag or publish a crate.
Breaking or debatable items stay here. The accompanying pull request
lands only fail-closed fixes that keep existing policies, `demo/run.sh`,
installers and CI working.

## Goals

1. Fail closed by default on remaining authorization and redaction gaps.
2. Speak the same role contract as wardmem 0.7 so wardgate can sit in
   front of wardmem.
3. Publish public metrics: FPR/FNR, latency overhead, memory, throughput.
4. Keep migration notes for every breaking change.

## Fail-closed defaults planned for 0.7.0

| Change | Why it waits |
| --- | --- |
Must-haves, in review order:

1. **A3.** Starter presets must require `path_allow` or deny. Existing `wardgate init` output changes.
2. **A4.** Response redaction on by default. Minimal policies that omit the flag start redacting.
3. **A5 / A6.** Audit `would_deny` in warn and observe, and print a loud observe banner.
4. **A16–A18.** Sign `SHA256SUMS` with minisign or keyless cosign via GitHub OIDC. Installers verify the signature before hashes. Releases are immutable: no asset overwrite, and dispatch only for new tags.
5. **wardmem 0.7 roles contract.** Check `origin_kind` and namespace at the proxy. This is last because it depends on the wardmem role surface.

Also planned, and not in that must-have order:

| Change | Why it waits |
| --- | --- |
| Default `tools_list: block` in enforce mode | Warn-mode deployments would start denying poisoned discovery |
| `/readyz` fails while the sandbox is degraded unless the operator opted in | Health checks would change. `/readyz` may stay for 0.7.0. |
| Audit event `sandbox_degraded` | New audit decision name |
| Require bearer auth on loopback HTTP | Breaks current local unauthenticated `wardgate run` |
| Observe mode still redacts responses | Changes observe semantics |
| Refuse skill-lock capability `*` | Existing locks that use `*` would fail closed |

Already landed without a version bump: client-policy load failures deny
and are audited as `client_policy_unavailable`, detector lock failures
deny, unknown IFC labels fail closed, child `PATH` drops relative and
world-writable entries, witness-server refuses a non-loopback bind,
degraded sandbox prints a loud warning, installer digests must be 64-hex,
sessions are keyed by `(client_id, session_id)` with TTL and a bounded
`mcp-session-id`, and unknown JSON-RPC methods are denied with an audited
error unless listed in `methods_allow`.

## Roles contract compatible with wardmem 0.7

wardmem 0.7 (`docs/ROLES.md` on `feat/stdio-default-roles`) defines five
roles: Owner, Orchestrator, Agent, External Agent, Auditor.

wardmem rules that wardgate must respect:

- No-token stdio gets **Agent** on the namespace default.
- Agent writes go through quarantine / propose, not direct verified writes.
- **Owner** is granted only by an explicit CLI flag (`--owner`,
  `--trust-local-owner` or `--stdio-role owner`).
- Environment can only **lower** a role, never raise it.
- External Agent cannot use namespace `*`.
- Auditor is read-only.

### Principal mapping

| Wardgate principal | Default role | How Owner is obtained |
| --- | --- | --- |
| Stdio wrap, no token | Agent | Never from env alone. Operator starts wrap with an explicit owner flag that wardgate records and forwards. |
| HTTP request, no bearer token, loopback | Agent | Same as stdio. |
| `--auth-tokens-file` client | Role stored on the client record; missing role infers Agent unless the token is marked owner by the operator | Owner only if the operator set `role: owner` on that client. Env cannot raise it. |
| Single `--auth-token-env` | Agent unless the operator passes an explicit owner flag for that process | CLI flag only |

Environment variables such as `WARDGATE_ROLE=owner` must be ignored or
rejected. A variable may set `agent`, `external_agent` or `auditor`.

### What wardgate enforces on MCP tool calls

Wardgate remains the policy and sandbox gate. When the upstream is
wardmem, it also enforces the role contract before the call is forwarded.

| Role | `tools/call` wardgate forwards | Denied at wardgate |
| --- | --- | --- |
| Owner | All tools the YAML policy allows, including admin tools the policy names | YAML deny, scanner hits, sandbox failure |
| Orchestrator | Read tools, `memory_propose`, `memory_write`, promote/revoke/retract if the policy allows | `memory_export_md`, `memory_reindex`, circuit-breaker bypass, Owner-only admin |
| Agent | Read tools in the configured namespaces; `memory_propose` | `memory_write`, promote/revoke/retract, export, reindex |
| External Agent | Read tools only in explicitly shared namespaces; `memory_propose` (wardmem quarantines) | Namespace `*`, verify, write, promote, admin |
| Auditor | Read, history, `changes_since`, scoped verify | Every write and admin tool |

Wardgate does not replace wardmem authorization. It fails closed if a
lower role attempts a higher-role tool, even when a YAML rule would
otherwise allow the tool name. Direct verified writes from an Agent
session are denied at the gateway so a prompt-injected client cannot
skip quarantine.

Stdio without a token stays Agent. Operators who need Owner start
wardmem with `--owner` and start wardgate with the matching explicit
flag. Combining an owner flag with a lower `--role` fails at start.

## Public metrics

The harness in `benches/` reports:

- FPR and FNR on the synthetic attack corpus
- Proxy p50 / p95 / p99 latency overhead versus a direct echo server
- RSS
- Throughput

See [METRICS.md](METRICS.md). 0.7.0 should re-run the harness after the
breaking default changes and publish the new baseline next to the 0.6.1
numbers.

Target direction, not a promise:

- FNR on the current corpus at or below the 0.6.1 baseline
- FPR no worse than the quoted-override class unless `tools_call` matching
  becomes contextual
- Proxy overhead stays in the same order of magnitude as the first
  baseline on comparable hardware

## Migration notes

1. **Unknown MCP methods.** This change already denies methods outside the
   lifecycle allowlist. Clients that call `resources/subscribe`,
   `sampling/createMessage` or a custom method must list that method in
   `defaults.methods_allow`. The client receives a JSON-RPC error:
   `method <name> denied by wardgate policy; allow it via methods_allow`.
   `prompts/get` and `completion/complete` are authorized like `tools/call`,
   using the prompt or completion name as the tool name. Lifecycle methods
   `initialize`, `ping`, `tools/list`, `resources/list`,
   `resources/templates/list`, `prompts/list` and `logging/setLevel` stay
   forwarded. Spec notifications without an `id` stay forwarded. A
   notification that carries an `id` is denied unless listed in
   `methods_allow`. `prompts/get` is matched as `prompt:<name>` and
   `completion/complete` as `completion:<ref>`.
2. **Response redaction default.** Policies that relied on the schema
   default `false` must set `redact_secrets_in_responses: false`
   explicitly to keep the old behaviour.
3. **`tools_list`.** Enforce deployments that need warn-and-forward must
   set `tools_list: warn`.
4. **Starter presets.** Re-run `wardgate init` or add path constraints
   before pointing a preset at a real filesystem server.
5. **Roles.** No-token sessions become Agent in front of wardmem 0.7.
   Direct `memory_write` from those sessions fails. Use `memory_propose`,
   or start with an explicit Owner flag / Orchestrator token.
6. **Loopback auth.** If 0.7.0 requires a token on loopback, local
   clients must send `Authorization: Bearer …`.
7. **Skill lock `*`.** Replace wildcard capabilities with the tool names
   the child actually serves.
8. **Installer.** After signing lands, verify the signature as well as
   `SHA256SUMS`. Until then, authenticity still rests on the GitHub
   account.

Existing 0.6 YAML that only uses `tools/call` and `resources/read` stays
valid until an operator adopts the new defaults.

## Out of scope for 0.7.0

Semantic understanding of tool behaviour, remote sandboxing of HTTP
upstreams, KMS/HSM custody, production ML-DSA-65, and cutting the
release itself. This plan does not tag or publish 0.7.0.
