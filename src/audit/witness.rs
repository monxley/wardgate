use super::checkpoint::{self, Checkpoint};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessReceipt {
    pub schema_version: u8,
    pub kind: String,
    pub origin: String,
    pub tree_size: u64,
    pub root: String,
    pub hash_alg: String,
    pub sig_alg: String,
    pub checkpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnessed_at_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_note: Option<String>,
}

impl WitnessReceipt {
    pub fn from_checkpoint_note(note: &str, parsed: &Checkpoint) -> Self {
        Self {
            schema_version: 1,
            kind: "wardgate-witness".into(),
            origin: parsed.origin.clone(),
            tree_size: parsed.size,
            root: hex::encode(parsed.root),
            hash_alg: "blake3".into(),
            sig_alg: "ed25519".into(),
            checkpoint: note.to_owned(),
            witness_id: None,
            witnessed_at_ns: None,
            witness_note: None,
        }
    }
}

pub fn load_receipt(path: &Path) -> Result<WitnessReceipt> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub fn verify_receipt(receipt: &WitnessReceipt, pubkey: Option<&Path>) -> Result<Checkpoint> {
    ensure!(
        receipt.schema_version == 1
            && receipt.kind == "wardgate-witness"
            && receipt.hash_alg == "blake3"
            && receipt.sig_alg == "ed25519",
        "unsupported witness receipt"
    );
    let tmp = tempfile::NamedTempFile::new()?;
    fs::write(tmp.path(), receipt.checkpoint.as_bytes())?;
    let key = pubkey
        .map(|p| -> Result<_> {
            let bytes: [u8; 32] = fs::read(p)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
            Ok(ed25519_dalek::VerifyingKey::from_bytes(&bytes)?)
        })
        .transpose()?;
    let parsed = checkpoint::read(tmp.path(), key.as_ref())?;
    ensure!(
        parsed.origin == receipt.origin
            && parsed.size == receipt.tree_size
            && hex::encode(parsed.root) == receipt.root,
        "witness receipt does not match checkpoint"
    );
    Ok(parsed)
}

pub fn verify_receipts(
    receipts: &[WitnessReceipt],
    pubkey: Option<&Path>,
    min_witnesses: usize,
) -> Result<()> {
    anyhow::ensure!(
        min_witnesses > 0 && receipts.len() >= min_witnesses,
        "need at least {min_witnesses} witness receipts"
    );
    let mut origin = None;
    let mut size = None;
    let mut root = None;
    let mut ids = std::collections::BTreeSet::new();
    for receipt in receipts {
        let parsed = verify_receipt(receipt, pubkey)?;
        if let Some(expected) = &origin {
            anyhow::ensure!(
                expected == &parsed.origin
                    && size == Some(parsed.size)
                    && root == Some(parsed.root),
                "witness receipts disagree"
            );
        } else {
            origin = Some(parsed.origin);
            size = Some(parsed.size);
            root = Some(parsed.root);
        }
        let id = receipt
            .witness_id
            .clone()
            .unwrap_or_else(|| receipt.origin.clone());
        anyhow::ensure!(ids.insert(id), "duplicate witness identity");
    }
    Ok(())
}

pub fn submit(url: &str, receipt: &WitnessReceipt, timeout: Duration) -> Result<()> {
    ensure!(
        url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")),
        "invalid witness URL"
    );
    let body = serde_json::to_vec(receipt)?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<()> {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        let response = reqwest::Client::builder()
                            .redirect(reqwest::redirect::Policy::none())
                            .timeout(timeout)
                            .build()?
                            .post(url)
                            .header("content-type", "application/json")
                            .body(body)
                            .send()
                            .await
                            .context("witness submission failed")?;
                        ensure!(
                            response.status().is_success(),
                            "witness rejected checkpoint"
                        );
                        Ok(())
                    })
            })
            .join()
            .map_err(|_| anyhow::anyhow!("witness worker failed"))
    })??;
    Ok(())
}
