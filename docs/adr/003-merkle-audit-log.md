# ADR 003 — Merkle audit log

Accepted for wardgate v0.1.0. Updated for v0.2.0 proof, witness and Ciphra-boundary work.

Each newline commits one RFC 8785 canonical JSON entry. Sequence numbers start at one. The timestamp is Unix time in nanoseconds, subject to JCS binary64 rounding. The log stores a keyed BLAKE3 digest of canonical arguments. Provide a persistent deployment key for comparisons across restarts. Without one the process generates a temporary key.

The tree follows RFC 6962 §2.1. It keeps one complete subtree per set bit of the size and folds smaller right subtrees into larger left subtrees. Separate BLAKE3 derivation contexts cover the empty tree, leaves and internal nodes. Entries contain no previous root. A repeated last entry changes the commitment.

Strict mode syncs denials and approval requests. Batched mode syncs dirty data every second. Both modes sync the WAL before publishing a checkpoint, currently on every append when configured. The checkpoint file is atomically replaced. Recovery validates the existing signed prefix before removing an unterminated tail. A malformed complete record stops recovery. A write or publication failure disables further authorizations until restart.

The checkpoint uses the C2SP origin, decimal size and base64 root lines followed by signed schema, algorithm and timestamp extension lines. The note uses the origin as signer name. Its signature block includes the four-byte note key ID. Keep the public key and previous checkpoint independently. Verification without a public key cannot authenticate signatures. Without an independently trusted root or checkpoint, structural validation alone cannot detect a rewritten log. A previous checkpoint also binds the corresponding prefix of the new tree. From v0.4.1, `wardgate verify` requires `--checkpoint` or `--root` unless the operator passes `--allow-unanchored` for structural checks only.

For Ciphra v0.2, dispatch by schema version and algorithm identifiers. Preserve the v1 canonical bytes, key IDs, tree domains and verification path. Introduce any different signing envelope or hash suite under a new version, with a signed transition referencing the last verified v1 checkpoint. Reject unknown suites. No post-quantum signatures, key management service or partial proof interface are part of v0.1.

## Verification contract

For n > 1, split at the largest power of two strictly less than n. Three leaves produce H(H(a,b),c), where a, b and c are leaf hashes. Never duplicate the odd leaf (CVE-2012-2459). Use BLAKE3 `derive_key` with these literal contexts and inputs.

| Context | Input |
| --- | --- |
| `wardgate v1 audit empty` | Empty byte string |
| `wardgate v1 audit leaf` | RFC 8785 JCS entry bytes without the newline |
| `wardgate v1 audit node` | Left and right 32-byte hashes concatenated in order |

JCS uses UTF-16 key ordering, ECMAScript number rendering and minimal escaping. Store `args_hash` as hex of BLAKE3 `keyed_hash(deployment_key, JCS(arguments))` using a separate 32-byte key. This limits offline guessing of short arguments while the key stays private.

Entries and C2SP `tlog-checkpoint` notes carry `schema_version: 1`, `hash_alg: blake3` and `sig_alg: ed25519`. Ed25519 signs the checkpoint body including its extensions. Verify against a pinned public key. An unterminated WAL tail with an otherwise valid, matching prefix yields exit 3. A corrupt complete record, root mismatch, invalid signature or rollback yields exit 2, even if a partial tail also exists.

## v0.2 proof and witness surface

v0.2 keeps the v1 leaf bytes, BLAKE3 domains, Ed25519 C2SP notes and `schema_version` / `hash_alg` / `sig_alg` fields. Existing logs and checkpoints remain verifiable with `wardgate verify`.

RFC 6962 inclusion and consistency proofs are generated from a replay of the WAL (`wardgate proof`) and checked independently (`wardgate verify-proof`). Verification rejects truncated paths, flipped sibling hashes and size rollback.

An optional `--witness` URL receives a JSON receipt containing the signed checkpoint note, origin, size and root. `wardgate verify-witness` checks the receipt against a pinned public key. Delivery uses an explicit timeout and fails closed. A witness is an external anchor, not a consensus protocol. v0.3 adds `wardgate witness-server` and `--min-witnesses`; see ADR 004.

## Ciphra / ML-DSA-65 boundary

[Ciphra](https://github.com/monxley/Ciphra) is a separate workspace. It is not published on crates.io, its default branch is a design branch, and its audited ML-DSA backend is documented as unbound. Linking that tree would pull an encrypted-database stack into this gateway.

v0.2 therefore ships:

- a `CheckpointSigner` trait with the existing Ed25519 implementation;
- `wardgate ciphra-bridge`, which binds a verified v1 origin, size, root and checkpoint digest into a `schema_version: 2` transition record whose `next_sig_alg` is `ml-dsa-65` and whose status is `pending-crate-integration`;
- an optional `pq-preview` feature with a deterministic test adapter named `ml-dsa-65-preview`.

The preview adapter is **not** ML-DSA and provides no post-quantum security. Production `ml-dsa-65` verification is rejected until a reviewed crate or a published Ciphra signing crate can be integrated without changing default-build cost. Unknown algorithms are rejected. A future suite still requires a signed transition from the last verified v1 checkpoint.

