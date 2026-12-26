use super::{
    jcs::canonicalize,
    merkle::Hash,
    proof,
    sign::{self, SignatureAlg},
};
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

fn json_str(value: &str) -> Value {
    json!(value)
}
use std::{fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyBoundReceipt {
    pub schema_version: u8,
    pub hash_alg: String,
    pub sig_alg: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub leaf_hash: String,
    pub root: String,
    pub inclusion_proof: Vec<String>,
    pub policy_hash: String,
    pub decision: String,
    pub timestamp_ns: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tools_merkle_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

impl PolicyBoundReceipt {
    fn unsigned_value(&self) -> Value {
        let mut value = serde_json::json!({
            "schema_version": self.schema_version,
            "hash_alg": self.hash_alg,
            "sig_alg": self.sig_alg,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash,
            "root": self.root,
            "inclusion_proof": self.inclusion_proof,
            "policy_hash": self.policy_hash,
            "decision": self.decision,
            "timestamp_ns": self.timestamp_ns,
        });
        if !self.tools_merkle_root.is_empty() {
            value["tools_merkle_root"] = json_str(&self.tools_merkle_root);
        }
        if !self.approval_hash.is_empty() {
            value["approval_hash"] = json_str(&self.approval_hash);
        }
        value
    }
}

pub fn issue(
    leaves: &[Hash],
    leaf_index: u64,
    policy_hash: &str,
    decision: &str,
    timestamp_ns: u64,
    key: &SigningKey,
) -> Result<PolicyBoundReceipt> {
    ensure!(!leaves.is_empty(), "empty tree");
    ensure!(
        (leaf_index as usize) < leaves.len(),
        "leaf index out of range"
    );
    ensure!(
        policy_hash.len() == 64 && hex::decode(policy_hash).is_ok(),
        "invalid policy_hash"
    );
    let path = proof::inclusion_path(leaves, leaf_index as usize)?;
    let root = proof::root_of(leaves);
    let mut receipt = PolicyBoundReceipt {
        schema_version: 1,
        hash_alg: "blake3".into(),
        sig_alg: SignatureAlg::Ed25519.as_str().into(),
        leaf_index,
        tree_size: leaves.len() as u64,
        leaf_hash: hex::encode(leaves[leaf_index as usize]),
        root: hex::encode(root),
        inclusion_proof: proof::encode_path(&path),
        policy_hash: policy_hash.into(),
        decision: decision.into(),
        timestamp_ns,
        tools_merkle_root: String::new(),
        approval_hash: String::new(),
        signature: String::new(),
    };
    let body = canonicalize(&receipt.unsigned_value());
    receipt.signature = hex::encode(key.sign(&body).to_bytes());
    Ok(receipt)
}

pub fn verify(
    receipt: &PolicyBoundReceipt,
    pubkey: Option<&VerifyingKey>,
    expected_policy_hash: Option<&str>,
    expected_root: Option<&str>,
) -> Result<()> {
    ensure!(
        receipt.schema_version == 1 && receipt.hash_alg == "blake3",
        "unsupported receipt"
    );
    sign::reject_unknown_alg(&receipt.sig_alg)?;
    ensure!(
        receipt.sig_alg == SignatureAlg::Ed25519.as_str(),
        "receipt signatures are Ed25519 in this build"
    );
    ensure!(
        receipt.policy_hash.len() == 64 && hex::decode(&receipt.policy_hash).is_ok(),
        "invalid policy_hash"
    );
    if let Some(expected) = expected_policy_hash {
        ensure!(
            expected == receipt.policy_hash,
            "policy hash mismatch: receipt is not bound to the supplied policy"
        );
    }
    let root_hex = expected_root.unwrap_or(&receipt.root);
    proof::verify_inclusion(
        proof::parse_hash(&receipt.leaf_hash)?,
        receipt.leaf_index,
        receipt.tree_size,
        &proof::decode_path(&receipt.inclusion_proof)?,
        proof::parse_hash(root_hex)?,
    )?;
    if let Some(key) = pubkey {
        ensure!(!receipt.signature.is_empty(), "receipt is unsigned");
        let raw = hex::decode(&receipt.signature)?;
        let sig = Signature::from_slice(&raw)?;
        let body = canonicalize(&receipt.unsigned_value());
        key.verify_strict(&body, &sig)
            .context("receipt signature invalid")?;
    }
    Ok(())
}

pub fn load(path: &Path) -> Result<PolicyBoundReceipt> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn policy_hash_from_yaml(yaml: &str) -> Result<String> {
    let policy: crate::policy::Policy = serde_yaml::from_str(yaml)?;
    policy.validate()?;
    Ok(hash_policy(&policy))
}

pub fn hash_policy(policy: &crate::policy::Policy) -> String {
    let value = serde_json::to_value(policy).expect("policy serializes");
    hex::encode(blake3::derive_key(
        "wardgate v1 policy",
        &canonicalize(&value),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::merkle::{leaf, Tree};

    fn sample_leaves(n: usize) -> (Tree, Vec<Hash>) {
        let mut tree = Tree::default();
        let mut leaves = Vec::new();
        for i in 0..n {
            let bytes = [i as u8];
            leaves.push(leaf(&bytes));
            tree.push(&bytes);
        }
        (tree, leaves)
    }

    #[test]
    fn receipt_verifies_and_rejects_tampering() {
        let (tree, leaves) = sample_leaves(5);
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let policy = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let receipt = issue(&leaves, 2, policy, "deny", 42, &key).unwrap();
        verify(
            &receipt,
            Some(&key.verifying_key()),
            Some(policy),
            Some(&hex::encode(tree.root())),
        )
        .unwrap();
        let mut bad_proof = receipt.clone();
        if let Some(first) = bad_proof.inclusion_proof.first_mut() {
            first.replace_range(0..2, "00");
        } else {
            bad_proof.leaf_hash.replace_range(0..2, "00");
        }
        assert!(verify(&bad_proof, Some(&key.verifying_key()), Some(policy), None).is_err());
        let mut bad_policy = receipt.clone();
        bad_policy.policy_hash.replace_range(0..2, "ff");
        assert!(verify(&bad_policy, Some(&key.verifying_key()), Some(policy), None).is_err());
        let mut bad_sig = receipt.clone();
        bad_sig.signature.replace_range(0..2, "00");
        assert!(verify(&bad_sig, Some(&key.verifying_key()), Some(policy), None).is_err());
        assert!(verify(
            &receipt,
            Some(&key.verifying_key()),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            None
        )
        .is_err());
    }

    #[test]
    fn policy_hash_is_stable_across_yaml_whitespace() {
        let a =
            policy_hash_from_yaml("version: 1\ntools: [{name: echo, action: allow}]\n").unwrap();
        let b = policy_hash_from_yaml("version: 1\n\ntools:\n  - name: echo\n    action: allow\n")
            .unwrap();
        assert_eq!(a, b);
        let c = policy_hash_from_yaml("version: 1\ntools: [{name: echo, action: deny}]\n").unwrap();
        assert_ne!(a, c);
    }
}
