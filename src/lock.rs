use crate::audit::jcs::canonicalize;
use anyhow::{ensure, Context, Result};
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
        blake3::hash(&canonicalize(&self.body_value()))
            .to_hex()
            .to_string()
    }

    pub fn allows(&self, tool: &str) -> bool {
        self.capabilities
            .iter()
            .any(|cap| cap == tool || cap == "*")
    }
}

pub fn load(path: &Path) -> Result<SkillLock> {
    let bytes = fs::read(path).with_context(|| format!("read skill lock {}", path.display()))?;
    let lock: SkillLock = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse skill lock {}", path.display()))?;
    verify(&lock, path.parent().unwrap_or(Path::new(".")))?;
    Ok(lock)
}

pub fn verify(lock: &SkillLock, base: &Path) -> Result<()> {
    ensure!(lock.schema_version == 1, "unsupported skill lock schema");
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
            let path = base.join(rel);
            let bytes = fs::read(&path)
                .with_context(|| format!("read locked skill file {}", path.display()))?;
            let got = blake3::hash(&bytes).to_hex().to_string();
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
    let mut lock = SkillLock {
        schema_version: 1,
        hash_alg: "blake3".into(),
        skill: skill.into(),
        capabilities,
        canonical_hash: String::new(),
        files: None,
    };
    lock.canonical_hash = lock.compute_hash();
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
}
