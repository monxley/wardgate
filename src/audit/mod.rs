pub mod checkpoint;
pub mod ciphra;
pub mod jcs;
pub mod log;
pub mod merkle;
pub mod proof;
pub mod receipt;
pub mod report;
pub mod sign;
pub mod witness;
pub mod witness_server;

use anyhow::{ensure, Result};
pub use log::AuditLog;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub schema_version: u8,
    pub hash_alg: String,
    pub sig_alg: String,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub session_id: String,
    pub direction: String,
    pub tool_name: String,
    pub args_hash: String,
    pub decision: String,
    pub rule_id: String,
    pub redacted_count: usize,
    pub latency_us: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    /// BLAKE3 of the canonical compiled policy that authorized this leaf.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
}
pub struct Event<'a> {
    pub session: &'a str,
    pub direction: &'a str,
    pub tool: &'a str,
    pub args: &'a serde_json::Value,
    pub decision: &'a str,
    pub rule: &'a str,
    pub redacted: usize,
    pub latency_us: u64,
    pub client_id: &'a str,
}
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}
fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut file = fs::File::open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o7777 == 0o600,
            "{} must have mode 0600",
            path.display()
        );
    }
    ensure!(
        meta.is_file() && meta.len() == 32,
        "expected raw 32-byte key"
    );
    let mut key = Zeroizing::new([0; 32]);
    file.read_exact(&mut *key)?;
    Ok(key)
}
pub fn verify(
    path: &Path,
    current: Option<&Path>,
    previous: Option<&Path>,
    pubkey: Option<&Path>,
    root: Option<&str>,
    allow_unanchored: bool,
) -> Result<bool> {
    let key = pubkey
        .map(|p| -> Result<_> {
            let bytes: [u8; 32] = fs::read(p)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
            Ok(ed25519_dalek::VerifyingKey::from_bytes(&bytes)?)
        })
        .transpose()?;
    ensure!(
        current.is_some() || root.is_some() || allow_unanchored,
        "unanchored audit logs cannot detect entry tampering; pass --checkpoint (and --pubkey) or --root. Use --allow-unanchored only for structural validation of an unsigned log"
    );
    ensure!(
        key.is_none() || current.is_some() || previous.is_some(),
        "pubkey requires a checkpoint"
    );
    if key.is_none() && (current.is_some() || previous.is_some()) {
        eprintln!("warning: checkpoint signatures are unchecked without --pubkey");
    }
    let read = |p: &Path| checkpoint::read(p, key.as_ref());
    let cp = current.map(read).transpose()?;
    let prev = previous.map(read).transpose()?;
    if let (Some(a), Some(b)) = (&prev, &cp) {
        ensure!(
            a.origin == b.origin && a.size <= b.size,
            "checkpoint rollback or origin mismatch"
        );
    }
    let (tree, _, tail) = log::replay(&fs::File::open(path)?, prev.as_ref())?;
    if let Some(c) = cp {
        ensure!(
            c.size == tree.size && c.root == tree.root(),
            "checkpoint mismatch"
        );
    }
    if let Some(r) = root {
        ensure!(hex::decode(r)? == tree.root(), "root mismatch");
    }
    println!("tree_size={} root={}", tree.size, hex::encode(tree.root()));
    if tail {
        eprintln!("truncated trailing line; reported valid prefix");
    }
    Ok(tail)
}
