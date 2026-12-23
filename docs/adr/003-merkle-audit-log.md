# ADR 003 — Merkle audit log

Accepted for wardgate v0.1.0.

Each newline commits one RFC 8785 canonical JSON entry. Sequence numbers start at one. The timestamp is Unix time in nanoseconds, subject to JCS binary64 rounding. The log stores a keyed BLAKE3 digest of canonical arguments. Provide a persistent deployment key for comparisons across restarts. Without one the process generates a temporary key.

The tree follows RFC 6962 §2.1. It keeps one complete subtree per set bit of the size and folds smaller right subtrees into larger left subtrees. Separate BLAKE3 derivation contexts cover the empty tree, leaves and internal nodes. Entries contain no previous root. A repeated last entry changes the commitment.

Strict mode syncs denials and approval requests. Batched mode syncs dirty data every second. Both modes sync the WAL before publishing a checkpoint, currently on every append when configured. The checkpoint file is atomically replaced. Recovery validates the existing signed prefix before removing an unterminated tail. A malformed complete record stops recovery. A write or publication failure disables further authorizations until restart.

The checkpoint uses the C2SP origin, decimal size and base64 root lines followed by signed schema, algorithm and timestamp extension lines. The note uses the origin as signer name. Its signature block includes the four-byte note key ID. Keep the public key and previous checkpoint independently. Verification without a public key cannot authenticate signatures. Without an independently trusted root or checkpoint, structural validation alone cannot detect a rewritten log. A previous checkpoint also binds the corresponding prefix of the new tree.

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

## Ciphra interoperability target

The proposed wardgate v0.2 integration targets [Ciphra](https://github.com/monxley/Ciphra)'s tamper-evident audit chain, Merkle inclusion proofs and ML-DSA-65 signed roots. Bind the verified v1 origin, size and root to a transition record before accepting a new suite. Validate byte encodings and proof semantics with shared test vectors first. This is a migration design only. v0.1 provides local Ed25519 signing and full-log replay, with no PQC, KMS/HSM or partial-proof CLI.
