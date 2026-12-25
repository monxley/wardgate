# ADR 007 — Egress meter, policy-bound receipts, netns and skill lock

Accepted for the post-v0.5 security upgrade. Existing v0.1–v0.5 YAML that omits the new fields stays valid. The egress meter stays off until `egress_meter` or `max_entropy_bits` is set. Network-namespace isolation applies to `wrap` children unless the policy grants network access.

## Egress entropy and byte budget

`tools/call` arguments are concatenated from string leaves and measured with Shannon entropy \(H(X)\) in bits per byte. Ordinary prose typically sits near 4.0–4.7. High-entropy blobs such as base64, keys and compressed dumps sit above 5.5. When the meter is enabled and `max_entropy_bits` is omitted, the ceiling is 5.5. Samples shorter than `entropy_min_bytes` (default 32) are ignored unless the rolling session window has grown past that length.

`max_egress_bytes_per_min` counts concatenated argument bytes per session over a rolling 60-second window. A trip records `decision: quarantine` with `rule_id` `egress_entropy` or `egress_budget`. Audit details include entropy, byte counts and thresholds. Raw argument material is not written to the WAL; arguments remain a keyed BLAKE3 digest.

## Policy-bound receipts

Each new audit leaf may carry `policy_hash = hex(BLAKE3(JCS(compiled policy)))`. Old logs without the field remain verifiable. A signed Policy-Bound Receipt contains `leaf_index`, `tree_size`, the RFC 6962 inclusion path, `policy_hash`, `decision` and `timestamp_ns`. `wardgate verify-receipt` checks the Ed25519 signature, the inclusion proof in \(O(\log n)\), and that the receipt is bound to the supplied policy. Tampered proofs, roots or policy hashes fail closed.

Checkpoints remain C2SP `tlog-checkpoint` notes signed with Ed25519. `SignatureAlg` names `ed25519` and reserves `ml-dsa-65` for a future audited crate. Production `ml-dsa-65` verification is still rejected.

## Network namespace isolation

On Linux, `wrap` places the child in an unprivileged user and network namespace (`CLONE_NEWUSER|CLONE_NEWNET`) when the policy does not grant network access. Grants are `sandbox.isolate_network: false`, a non-empty `sandbox.tcp_ports` or `sandbox.network_allow`, a tool `domain_allow`, or `network: allow`. The new netns starts with no usable interfaces.

If the kernel or host forbids unprivileged user namespaces, default mode warns and continues. `--require-sandbox` fails closed. Non-Linux hosts keep the previous warning path.

## Skill lock admission

`defaults.require_skill_lock: true` loads `skill.lock.json` (or `defaults.skill_lock`) before wrap or run. The manifest carries a BLAKE3 canonical hash of its JCS body and a capability list. A missing, tampered or mismatched lock refuses startup. A `tools/call` whose name is not in `capabilities` is denied with `rule_id: skill_lock`.
