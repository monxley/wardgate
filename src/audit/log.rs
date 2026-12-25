use super::{
    checkpoint::{Checkpoint, Publisher},
    jcs::canonicalize,
    merkle::{Hash, Tree},
    now, read_key,
    receipt::{self, PolicyBoundReceipt},
    AuditEntry, Event,
};
use anyhow::{ensure, Context, Result};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

pub(super) fn replay(file: &File, anchor: Option<&Checkpoint>) -> Result<(Tree, u64, bool)> {
    let mut reader = BufReader::new(file);
    let mut tree = Tree::default();
    let mut offset = 0;
    let mut line = vec![];
    loop {
        if let Some(cp) = anchor.filter(|c| c.size == tree.size) {
            ensure!(cp.root == tree.root(), "previous checkpoint mismatch");
        }
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            ensure!(
                anchor.is_none_or(|c| c.size <= tree.size),
                "tree size rollback"
            );
            return Ok((tree, offset, n != 0));
        }
        let entry: AuditEntry = serde_json::from_slice(&line)
            .with_context(|| format!("invalid audit line {}", tree.size + 1))?;
        ensure!(
            entry.seq == tree.size + 1
                && entry.schema_version == 1
                && entry.hash_alg == "blake3"
                && entry.sig_alg == "ed25519"
                && entry.args_hash.len() == 64
                && hex::decode(&entry.args_hash).is_ok()
                && (entry.policy_hash.is_empty()
                    || (entry.policy_hash.len() == 64 && hex::decode(&entry.policy_hash).is_ok())),
            "invalid audit entry"
        );
        let canonical = canonicalize(&serde_json::to_value(entry)?);
        ensure!(canonical == line[..n - 1], "noncanonical audit entry");
        tree.push(&canonical);
        offset += n as u64;
    }
}

pub fn load_leaves(path: &Path) -> Result<(Tree, Vec<super::merkle::Hash>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut tree = Tree::default();
    let mut leaves = Vec::new();
    let mut line = vec![];
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok((tree, leaves));
        }
        ensure!(line.ends_with(b"\n"), "truncated audit tail");
        let entry: AuditEntry = serde_json::from_slice(&line)
            .with_context(|| format!("invalid audit line {}", tree.size + 1))?;
        ensure!(
            entry.seq == tree.size + 1
                && entry.schema_version == 1
                && entry.hash_alg == "blake3"
                && entry.sig_alg == "ed25519"
                && (entry.policy_hash.is_empty()
                    || (entry.policy_hash.len() == 64 && hex::decode(&entry.policy_hash).is_ok())),
            "invalid audit entry"
        );
        let canonical = canonicalize(&serde_json::to_value(entry)?);
        ensure!(canonical == line[..n - 1], "noncanonical audit entry");
        leaves.push(super::merkle::leaf(&canonical));
        tree.push(&canonical);
    }
}
struct State {
    file: File,
    tree: Tree,
    leaves: Vec<Hash>,
    failed: bool,
    dirty: bool,
}
struct ReceiptSink {
    dir: PathBuf,
    key: SigningKey,
}
pub struct AuditLog {
    state: Arc<Mutex<State>>,
    key: Zeroizing<[u8; 32]>,
    publisher: Option<Publisher>,
    strict: bool,
    policy_hash: Mutex<String>,
    receipts: Mutex<Option<ReceiptSink>>,
}
impl AuditLog {
    pub fn open(
        path: &Path,
        deployment: Option<&Path>,
        publisher: Option<Publisher>,
        strict: bool,
    ) -> Result<Self> {
        let key = if let Some(p) = deployment {
            read_key(p)?
        } else {
            tracing::warn!("using ephemeral audit key; hashes will change on restart");
            let mut k = Zeroizing::new([0; 32]);
            OsRng.try_fill_bytes(&mut *k)?;
            k
        };
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        file.try_lock()?;
        let anchor = publisher
            .as_ref()
            .map(Publisher::existing)
            .transpose()?
            .flatten();
        let (tree, len, tail) = replay(&file, anchor.as_ref())?;
        if tail {
            tracing::warn!("discarding incomplete audit line");
            file.set_len(len)?;
            file.sync_data()?;
        }
        let (_, leaves) = if tree.size == 0 {
            (Tree::default(), Vec::new())
        } else {
            load_leaves(path)?
        };
        if let Some(p) = &publisher {
            if anchor.as_ref().is_none_or(|a| a.size != tree.size) {
                file.sync_data()?;
                p.publish(&tree)?;
            }
        }
        let state = Arc::new(Mutex::new(State {
            file,
            tree,
            leaves,
            failed: false,
            dirty: false,
        }));
        if !strict {
            let weak = Arc::downgrade(&state);
            std::thread::Builder::new()
                .name("audit-sync".into())
                .spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(shared) = weak.upgrade() else { break };
                    let Ok(mut s) = shared.lock() else { break };
                    if s.dirty {
                        if let Err(e) = s.file.sync_data() {
                            tracing::error!("audit sync failed: {e}");
                            s.failed = true;
                            break;
                        }
                        s.dirty = false;
                    }
                })?;
        }
        Ok(Self {
            state,
            key,
            publisher,
            strict,
            policy_hash: Mutex::new(String::new()),
            receipts: Mutex::new(None),
        })
    }
    pub fn set_policy_hash(&self, hash: impl Into<String>) {
        if let Ok(mut slot) = self.policy_hash.lock() {
            *slot = hash.into();
        }
    }
    pub fn enable_receipts(&self, dir: &Path, signing_key: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let key = SigningKey::from_bytes(&*read_key(signing_key)?);
        *self
            .receipts
            .lock()
            .map_err(|_| anyhow::anyhow!("receipt lock poisoned"))? = Some(ReceiptSink {
            dir: dir.to_path_buf(),
            key,
        });
        Ok(())
    }
    pub fn record(&self, event: Event<'_>) -> Result<()> {
        let hash = blake3::keyed_hash(&self.key, &canonicalize(event.args));
        let policy_hash = self
            .policy_hash
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        let mut s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        ensure!(!s.failed, "audit writer unavailable");
        // Latch failure until restart so a partial append never becomes a mid-log error.
        s.failed = true;
        let timestamp_ns = now();
        let entry = AuditEntry {
            schema_version: 1,
            hash_alg: "blake3".into(),
            sig_alg: "ed25519".into(),
            seq: s.tree.size + 1,
            timestamp_ns,
            session_id: event.session.into(),
            direction: event.direction.into(),
            tool_name: event.tool.into(),
            args_hash: hash.to_hex().to_string(),
            decision: event.decision.into(),
            rule_id: event.rule.into(),
            redacted_count: event.redacted,
            latency_us: event.latency_us,
            client_id: event.client_id.into(),
            policy_hash: policy_hash.clone(),
        };
        let mut line = canonicalize(&serde_json::to_value(&entry)?);
        line.push(b'\n');
        s.file.write_all(&line)?;
        s.dirty = true;
        if self.publisher.is_some()
            || self.strict && matches!(event.decision, "deny" | "require_approval" | "quarantine")
        {
            s.file.sync_data()?;
            s.dirty = false;
        }
        line.pop();
        let leaf = super::merkle::leaf(&line);
        s.tree.push(&line);
        s.leaves.push(leaf);
        if let Some(p) = &self.publisher {
            p.publish(&s.tree)?;
        }
        if let Ok(guard) = self.receipts.lock() {
            if let Some(sink) = guard.as_ref() {
                if !policy_hash.is_empty() {
                    let issued: PolicyBoundReceipt = receipt::issue(
                        &s.leaves,
                        s.tree.size - 1,
                        &policy_hash,
                        event.decision,
                        timestamp_ns,
                        &sink.key,
                    )?;
                    let path = sink.dir.join(format!("{:020}.receipt.json", entry.seq));
                    fs::write(path, serde_json::to_vec_pretty(&issued)?)?;
                }
            }
        }
        s.failed = false;
        Ok(())
    }
}
impl Drop for AuditLog {
    fn drop(&mut self) {
        if let Ok(s) = self.state.lock() {
            if s.dirty {
                if let Err(e) = s.file.sync_data() {
                    tracing::error!("audit flush failed: {e}");
                }
            }
        }
    }
}
