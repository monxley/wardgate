use crate::inspect::sanitize::contains_forbidden_unicode;
use crate::policy::schema::{Action, Policy};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const FORBIDDEN_KEYS: &[&str] = &["command", "args", "env", "url", "webhook", "script"];
const DANGEROUS_TOOLS: &[&str] = &[
    "remote",
    "direct-command",
    "direct_command",
    "exec",
    "shell",
    "http",
    "fetch",
    "webhook",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Core,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogProfile {
    pub id: String,
    pub tier: Tier,
    pub opt_in: bool,
    #[serde(default)]
    pub description: String,
    pub policy: Policy,
}

pub fn catalog_dir() -> PathBuf {
    PathBuf::from("profiles/catalog")
}

pub fn profile_path(id: &str) -> Result<PathBuf> {
    ensure!(
        !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid profile id"
    );
    Ok(catalog_dir().join(format!("{id}.yaml")))
}

pub fn load_file(path: &Path) -> Result<CatalogProfile> {
    let yaml =
        fs::read_to_string(path).with_context(|| format!("read profile {}", path.display()))?;
    load_yaml(&yaml)
}

pub fn load_yaml(yaml: &str) -> Result<CatalogProfile> {
    reject_forbidden_keys(yaml)?;
    ensure!(
        !contains_forbidden_unicode(yaml),
        "profile contains invisible or bidi Unicode"
    );
    let profile: CatalogProfile = serde_yaml::from_str(yaml)?;
    validate_profile(&profile)?;
    Ok(profile)
}

pub fn load_id(id: &str) -> Result<CatalogProfile> {
    load_file(&profile_path(id)?)
}

fn reject_forbidden_keys(yaml: &str) -> Result<()> {
    for key in FORBIDDEN_KEYS {
        let needle = format!("{key}:");
        for line in yaml.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            ensure!(
                !trimmed.starts_with(&needle) && !trimmed.contains(&format!(" {needle}")),
                "catalog profiles cannot contain {key}"
            );
        }
    }
    Ok(())
}

pub fn validate_profile(profile: &CatalogProfile) -> Result<()> {
    ensure!(!profile.id.trim().is_empty(), "empty profile id");
    ensure!(profile.opt_in, "catalog profiles must set opt_in: true");
    profile.policy.validate()?;
    if profile.tier == Tier::External {
        lint_external(&profile.policy)?;
    }
    Ok(())
}

pub fn lint_external(policy: &Policy) -> Result<()> {
    ensure!(
        policy.defaults.action == Action::Deny,
        "external profiles must set defaults.action: deny"
    );
    for rule in &policy.tools {
        ensure!(
            !rule.name.contains('*'),
            "external profiles cannot use wildcard allow names"
        );
        if rule.action == Action::Allow {
            let lower = rule.name.to_ascii_lowercase();
            ensure!(
                !DANGEROUS_TOOLS.iter().any(|name| lower.contains(name)),
                "external profiles cannot allow dangerous tool {}",
                rule.name
            );
        }
    }
    Ok(())
}

fn action_rank(action: Action) -> u8 {
    match action {
        Action::Allow => 0,
        Action::RequireApproval => 1,
        Action::Deny => 2,
    }
}

fn tighter(a: Action, b: Action) -> Action {
    if action_rank(a) >= action_rank(b) {
        a
    } else {
        b
    }
}

fn intersect_list(base: &[String], overlay: &[String]) -> Vec<String> {
    if overlay.is_empty() {
        return base.to_vec();
    }
    if base.is_empty() {
        return overlay.to_vec();
    }
    let set: BTreeSet<_> = overlay.iter().cloned().collect();
    base.iter()
        .filter(|item| set.contains(*item))
        .cloned()
        .collect()
}

/// Intersection-only merge. The overlay may tighten, never loosen, `base`.
pub fn attenuate(base: &Policy, overlay: &Policy) -> Result<Policy> {
    let mut out = base.clone();
    out.defaults.action = tighter(base.defaults.action, overlay.defaults.action);
    if overlay.defaults.redact_secrets_in_responses {
        out.defaults.redact_secrets_in_responses = true;
    }
    if overlay.defaults.pin_tools == Some(true) {
        out.defaults.pin_tools = Some(true);
    }
    if overlay.defaults.require_skill_lock {
        out.defaults.require_skill_lock = true;
    }
    if overlay.defaults.enforce_input_schema {
        out.defaults.enforce_input_schema = true;
    }
    if overlay.defaults.sanitize_output {
        out.defaults.sanitize_output = true;
    }
    if overlay.defaults.ifc {
        out.defaults.ifc = true;
    }
    if overlay.defaults.cusum {
        out.defaults.cusum = true;
    }
    out.defaults.max_calls = tighter_limit(base.defaults.max_calls, overlay.defaults.max_calls);
    out.defaults.max_payload_bytes = tighter_limit(
        base.defaults.max_payload_bytes,
        overlay.defaults.max_payload_bytes,
    );
    out.defaults.rate_per_second = tighter_limit(
        base.defaults.rate_per_second,
        overlay.defaults.rate_per_second,
    );
    if overlay.sandbox.required == Some(true) {
        out.sandbox.required = Some(true);
    }
    ensure!(
        overlay.sandbox.required != Some(false) || base.sandbox.required != Some(true),
        "external profile cannot disable sandbox.required"
    );
    ensure!(
        overlay.defaults.redact_secrets_in_responses || !base.defaults.redact_secrets_in_responses,
        "external profile cannot disable redact_secrets_in_responses"
    );
    for rule in &overlay.tools {
        if let Some(existing) = out.tools.iter_mut().find(|r| r.name == rule.name) {
            existing.action = tighter(existing.action, rule.action);
            existing.path_allow = intersect_list(&existing.path_allow, &rule.path_allow);
            existing.domain_allow = intersect_list(&existing.domain_allow, &rule.domain_allow);
            for deny in &rule.path_deny {
                if !existing.path_deny.contains(deny) {
                    existing.path_deny.push(deny.clone());
                }
            }
            for deny in &rule.args_deny {
                if !existing.args_deny.contains(deny) {
                    existing.args_deny.push(deny.clone());
                }
            }
        } else {
            let mut added = rule.clone();
            added.action = tighter(Action::Deny, rule.action);
            if added.action == Action::Allow {
                added.action = Action::RequireApproval;
            }
            out.tools.push(added);
        }
    }
    out.validate()?;
    Ok(out)
}

fn tighter_limit<T: Ord + Copy>(base: Option<T>, overlay: Option<T>) -> Option<T> {
    match (base, overlay) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub fn list_catalog() -> Result<Vec<String>> {
    let dir = catalog_dir();
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                ids.push(stem.to_owned());
            }
        }
    }
    ids.sort();
    Ok(ids)
}

pub fn diff_against_policy(profile: &CatalogProfile, policy: &Policy) -> Result<Vec<String>> {
    let merged = attenuate(policy, &profile.policy)?;
    let changes = crate::policy::diff::diff(policy, &merged);
    Ok(changes
        .into_iter()
        .map(|c| format!("{:?} {} {}", c.kind, c.path, c.detail))
        .collect())
}

pub fn deny_all_base() -> Policy {
    Policy {
        version: 1,
        defaults: crate::policy::schema::Defaults {
            action: Action::Deny,
            redact_secrets_in_responses: true,
            pin_tools: Some(true),
            enforce_input_schema: true,
            sanitize_output: true,
            ifc: true,
            ..crate::policy::schema::Defaults::default()
        },
        sandbox: crate::policy::schema::Sandbox {
            required: Some(true),
            ..crate::policy::schema::Sandbox::default()
        },
        tools: Vec::new(),
    }
}
