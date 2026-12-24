use crate::session::{json_shape, json_shape_legacy};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OutputBaseline {
    pub schema_version: u8,
    pub hash_alg: String,
    #[serde(default)]
    pub tools: BTreeMap<String, BaselineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub shape: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl OutputBaseline {
    pub fn new() -> Self {
        Self {
            schema_version: 2,
            hash_alg: "blake3".into(),
            tools: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.schema_version, 1 | 2) && self.hash_alg == "blake3",
            "unsupported output baseline"
        );
        ensure!(self.tools.len() <= 4096, "too many baseline tools");
        for (name, entry) in &self.tools {
            ensure!(!name.trim().is_empty() && name.len() <= 256, "invalid tool");
            ensure!(
                !entry.shape.is_empty() && entry.shape.len() <= 4096,
                "invalid baseline shape"
            );
            if let Some(digest) = &entry.digest {
                ensure!(
                    digest.len() == 64 && hex::decode(digest).is_ok(),
                    "invalid baseline digest"
                );
            }
        }
        Ok(())
    }
}

pub fn load(path: &Path) -> Result<OutputBaseline> {
    let baseline: OutputBaseline = serde_json::from_slice(&fs::read(path)?)
        .with_context(|| format!("invalid output baseline {}", path.display()))?;
    baseline.validate()?;
    Ok(baseline)
}

pub fn write(path: &Path, baseline: &OutputBaseline) -> Result<()> {
    baseline.validate()?;
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(baseline)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn observe(
    tool: &str,
    response: &Value,
    digest_key: Option<&[u8; 32]>,
) -> Result<BaselineEntry> {
    ensure!(!tool.trim().is_empty(), "missing tool name");
    let result = response
        .get("result")
        .cloned()
        .unwrap_or_else(|| response.clone());
    let shape = json_shape(&result);
    ensure!(!shape.is_empty(), "empty result shape");
    let digest = digest_key.map(|key| {
        blake3::keyed_hash(key, &crate::audit::jcs::canonicalize(&result))
            .to_hex()
            .to_string()
    });
    Ok(BaselineEntry { shape, digest })
}

pub fn generate_from_value(
    tool: &str,
    response: &Value,
    digest_key: Option<&[u8; 32]>,
) -> Result<OutputBaseline> {
    let mut baseline = OutputBaseline::new();
    baseline
        .tools
        .insert(tool.to_owned(), observe(tool, response, digest_key)?);
    Ok(baseline)
}

pub fn drift(expected: &BaselineEntry, response: &Value) -> bool {
    drift_for(2, expected, response)
}

pub fn drift_for(schema_version: u8, expected: &BaselineEntry, response: &Value) -> bool {
    let result = response
        .get("result")
        .cloned()
        .unwrap_or_else(|| response.clone());
    let shape = if schema_version == 1 {
        json_shape_legacy(&result)
    } else {
        json_shape(&result)
    };
    shape != expected.shape
}
