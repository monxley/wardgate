use crate::audit::jcs::canonicalize;
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkillLock {
    pub schema_version: u8,
    pub hash_alg: String,
    pub skill: String,
    pub capabilities: Vec<String>,
    pub canonical_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl SkillLock {
    pub fn body_value(&self) -> Value {
        let mut value = json!({
            "schema_version": self.schema_version,
            "hash_alg": self.hash_alg,
            "skill": self.skill,
            "capabilities": self.capabilities,
        });
        if let Some(files) = &self.files {
            value["files"] = json!(files);
        }
        value
    }

    pub fn compute_hash(&self) -> String {
        let canonical = canonicalize(&self.body_value());
        if self.schema_version >= 2 {
            hex::encode(blake3::derive_key("wardgate v1 skill-lock", &canonical))
        } else {
            blake3::hash(&canonical).to_hex().to_string()
        }
    }

    pub fn allows(&self, tool: &str) -> bool {
        self.capabilities
            .iter()
            .any(|cap| cap == tool || cap == "*")
    }
}

pub fn load(path: &Path) -> Result<SkillLock> {
    reject_symlink_escape(path, path.parent().unwrap_or(Path::new(".")))?;
    let bytes = fs::read(path).with_context(|| format!("read skill lock {}", path.display()))?;
    let lock: SkillLock = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse skill lock {}", path.display()))?;
    verify(&lock, path.parent().unwrap_or(Path::new(".")))?;
    Ok(lock)
}

fn reject_symlink_escape(path: &Path, base: &Path) -> Result<()> {
    let base_canon = base
        .canonicalize()
        .with_context(|| format!("canonicalize skill lock base {}", base.display()))?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat skill lock {}", path.display()))?;
    if meta.file_type().is_symlink() {
        let target = path
            .canonicalize()
            .with_context(|| format!("resolve skill lock symlink {}", path.display()))?;
        ensure!(
            target.starts_with(&base_canon),
            "skill lock symlink escapes {}",
            base.display()
        );
    }
    let canon = path
        .canonicalize()
        .with_context(|| format!("canonicalize skill lock {}", path.display()))?;
    ensure!(
        canon.starts_with(&base_canon) || path.is_absolute(),
        "skill lock path escapes {}",
        base.display()
    );
    Ok(())
}

fn confined_file(base: &Path, rel: &str) -> Result<PathBuf> {
    let base_canon = base
        .canonicalize()
        .with_context(|| format!("canonicalize skill lock base {}", base.display()))?;
    let joined = base.join(rel);
    let meta = fs::symlink_metadata(&joined)
        .with_context(|| format!("stat locked skill file {}", joined.display()))?;
    if meta.file_type().is_symlink() {
        let target = joined
            .canonicalize()
            .with_context(|| format!("resolve skill file symlink {}", joined.display()))?;
        ensure!(
            target.starts_with(&base_canon),
            "skill lock file symlink escapes for {rel}"
        );
    }
    let canon = joined
        .canonicalize()
        .with_context(|| format!("canonicalize locked skill file {}", joined.display()))?;
    ensure!(
        canon.starts_with(&base_canon),
        "skill lock file escapes base for {rel}"
    );
    Ok(canon)
}

pub fn verify(lock: &SkillLock, base: &Path) -> Result<()> {
    ensure!(
        lock.schema_version == 1 || lock.schema_version == 2,
        "unsupported skill lock schema"
    );
    ensure!(lock.hash_alg == "blake3", "unsupported skill lock hash");
    ensure!(!lock.skill.trim().is_empty(), "empty skill name");
    ensure!(
        !lock.capabilities.is_empty(),
        "skill lock requires capabilities"
    );
    ensure!(
        lock.canonical_hash.len() == 64 && hex::decode(&lock.canonical_hash).is_ok(),
        "invalid canonical_hash"
    );
    let expected = lock.compute_hash();
    ensure!(
        expected == lock.canonical_hash,
        "skill lock canonical hash mismatch"
    );
    if let (Some(alg), Some(pubkey), Some(signature)) =
        (&lock.sig_alg, &lock.public_key, &lock.signature)
    {
        ensure!(alg == "ed25519", "skill lock signatures are Ed25519");
        let key_bytes: [u8; 32] = hex::decode(pubkey)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid skill lock public key"))?;
        let key = VerifyingKey::from_bytes(&key_bytes)?;
        let sig = Signature::from_slice(&hex::decode(signature)?)?;
        key.verify_strict(&canonicalize(&lock.body_value()), &sig)
            .context("skill lock signature invalid")?;
    } else {
        ensure!(
            lock.sig_alg.is_none() && lock.public_key.is_none() && lock.signature.is_none(),
            "skill lock signature fields must be provided together"
        );
    }
    if let Some(files) = &lock.files {
        for (rel, digest) in files {
            ensure!(
                !rel.is_empty()
                    && !rel.contains('\0')
                    && !Path::new(rel).is_absolute()
                    && !rel.split(['/', '\\']).any(|p| p == ".."),
                "invalid skill lock file path"
            );
            ensure!(
                digest.len() == 64 && hex::decode(digest).is_ok(),
                "invalid file digest"
            );
            let path = confined_file(base, rel)?;
            let bytes = fs::read(&path)
                .with_context(|| format!("read locked skill file {}", path.display()))?;
            let got = if lock.schema_version >= 2 {
                hex::encode(blake3::derive_key("wardgate v1 skill-file", &bytes))
            } else {
                blake3::hash(&bytes).to_hex().to_string()
            };
            ensure!(got == *digest, "skill file hash mismatch for {rel}");
        }
    }
    Ok(())
}

pub fn resolve(policy_path: Option<&Path>, configured: &str) -> PathBuf {
    let path = PathBuf::from(configured);
    if path.is_absolute() {
        return path;
    }
    if let Some(parent) = policy_path.and_then(Path::parent) {
        if !parent.as_os_str().is_empty() {
            return parent.join(path);
        }
    }
    path
}

pub fn write_lock(path: &Path, skill: &str, capabilities: Vec<String>) -> Result<SkillLock> {
    write_lock_signed(path, skill, capabilities, None)
}

pub fn write_lock_signed(
    path: &Path,
    skill: &str,
    capabilities: Vec<String>,
    key: Option<&SigningKey>,
) -> Result<SkillLock> {
    let mut lock = SkillLock {
        schema_version: if key.is_some() { 2 } else { 1 },
        hash_alg: "blake3".into(),
        skill: skill.into(),
        capabilities,
        canonical_hash: String::new(),
        files: None,
        sig_alg: None,
        public_key: None,
        signature: None,
    };
    lock.canonical_hash = lock.compute_hash();
    if let Some(key) = key {
        lock.sig_alg = Some("ed25519".into());
        lock.public_key = Some(hex::encode(key.verifying_key().as_bytes()));
        lock.signature = Some(hex::encode(
            key.sign(&canonicalize(&lock.body_value())).to_bytes(),
        ));
    }
    fs::write(path, serde_json::to_vec_pretty(&lock)?)?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_round_trip_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("skill.lock.json");
        let lock = write_lock(&path, "echo", vec!["echo".into()]).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.canonical_hash, lock.canonical_hash);
        assert!(loaded.allows("echo"));
        assert!(!loaded.allows("shell_exec"));
        let mut bad = loaded.clone();
        bad.canonical_hash.replace_range(0..2, "00");
        assert!(verify(&bad, dir.path()).is_err());
        let mut tampered: SkillLock = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        tampered.capabilities.push("shell_exec".into());
        fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(load(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.lock.json");
        write_lock(&secret, "echo", vec!["echo".into()]).unwrap();
        let link = dir.path().join("skill.lock.json");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(load(&link).is_err());
    }

    #[test]
    fn signed_lock_verifies_and_rejects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("skill.lock.json");
        let key = SigningKey::from_bytes(&[3u8; 32]);
        write_lock_signed(&path, "echo", vec!["echo".into()], Some(&key)).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.schema_version, 2);
        assert!(loaded.signature.is_some());
        let mut tampered = loaded.clone();
        tampered.capabilities.push("shell_exec".into());
        tampered.canonical_hash = tampered.compute_hash();
        assert!(verify(&tampered, dir.path()).is_err());
    }
}
