use super::{checkpoint, proof::parse_hash};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

/// Forward-compatible transition record from a verified v1 checkpoint
/// toward a future Ciphra / ML-DSA-65 suite. This build does not sign
/// with ML-DSA-65.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transition {
    pub schema_version: u8,
    pub kind: String,
    pub v1_origin: String,
    pub v1_size: u64,
    pub v1_root: String,
    pub v1_hash_alg: String,
    pub v1_sig_alg: String,
    pub v1_checkpoint_sha256: String,
    pub next_hash_alg: String,
    pub next_sig_alg: String,
    pub status: String,
}

pub fn bridge(checkpoint_path: &Path, pubkey: Option<&Path>) -> Result<Transition> {
    let key = pubkey
        .map(|p| -> Result<_> {
            let bytes: [u8; 32] = fs::read(p)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
            Ok(ed25519_dalek::VerifyingKey::from_bytes(&bytes)?)
        })
        .transpose()?;
    let note = fs::read(checkpoint_path)?;
    let cp = checkpoint::read(checkpoint_path, key.as_ref())?;
    Ok(Transition {
        schema_version: 2,
        kind: "ciphra-transition".into(),
        v1_origin: cp.origin,
        v1_size: cp.size,
        v1_root: hex::encode(cp.root),
        v1_hash_alg: "blake3".into(),
        v1_sig_alg: "ed25519".into(),
        v1_checkpoint_sha256: hex::encode(Sha256::digest(&note)),
        next_hash_alg: "blake3".into(),
        next_sig_alg: "ml-dsa-65".into(),
        status: "pending-crate-integration".into(),
    })
}

pub fn verify_transition(transition: &Transition, checkpoint_path: &Path) -> Result<()> {
    ensure!(
        transition.schema_version == 2 && transition.kind == "ciphra-transition",
        "unknown transition schema"
    );
    ensure!(
        transition.next_sig_alg == "ml-dsa-65" && transition.status == "pending-crate-integration",
        "unexpected transition status"
    );
    let expected = bridge(checkpoint_path, None)?;
    ensure!(
        transition.v1_root == expected.v1_root
            && transition.v1_size == expected.v1_size
            && transition.v1_origin == expected.v1_origin
            && transition.v1_checkpoint_sha256 == expected.v1_checkpoint_sha256,
        "transition does not bind the supplied checkpoint"
    );
    parse_hash(&transition.v1_root)?;
    Ok(())
}
