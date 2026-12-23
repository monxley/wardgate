use anyhow::{ensure, Result};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

const MAX_SECRET_PATTERNS: usize = 32;
const MAX_SECRET_ALLOWLIST: usize = 64;
const MAX_PATTERN_LEN: usize = 256;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    #[default]
    Deny,
    RequireApproval,
}

#[derive(Debug, Default, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ToolsListMode {
    Off,
    #[default]
    Warn,
    Block,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub sandbox: Sandbox,
    pub tools: Vec<Rule>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Defaults {
    pub redact_secrets_in_responses: bool,
    pub action: Action,
    pub max_calls: Option<u64>,
    pub max_payload_bytes: Option<usize>,
    pub rate_per_second: Option<u32>,
    pub burst: Option<u32>,
    /// Evaluate and log would-be denials without blocking the call.
    pub observe: bool,
    pub tools_list: ToolsListMode,
    pub tools_list_max_description: Option<usize>,
    /// Optional JSON pin of previously observed tool names and descriptions.
    pub tools_list_pin: Option<String>,
    /// Extra secret regexes compiled with size limits.
    pub secret_patterns: Vec<SecretPattern>,
    /// Suppress scanner hits that match these regexes, optionally scoped to tools.
    pub secret_allowlist: Vec<SecretAllow>,
}
impl Default for Defaults {
    fn default() -> Self {
        Self {
            redact_secrets_in_responses: false,
            action: Action::Deny,
            max_calls: None,
            max_payload_bytes: None,
            rate_per_second: None,
            burst: None,
            observe: false,
            tools_list: ToolsListMode::Warn,
            tools_list_max_description: None,
            tools_list_pin: None,
            secret_patterns: Vec::new(),
            secret_allowlist: Vec::new(),
        }
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretPattern {
    pub name: String,
    pub pattern: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretAllow {
    pub pattern: String,
    #[serde(default)]
    pub tools: Vec<String>,
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    #[serde(alias = "read_only_paths")]
    pub read_only: Vec<String>,
    #[serde(alias = "read_write_paths")]
    pub read_write: Vec<String>,
    #[serde(alias = "allowed_tcp_ports")]
    pub tcp_ports: Vec<u16>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    #[serde(default)]
    pub path_allow: Vec<String>,
    #[serde(default)]
    pub path_deny: Vec<String>,
    #[serde(default)]
    pub domain_allow: Vec<String>,
    #[serde(default)]
    pub args_deny: Vec<String>,
}

pub fn compile_secret_regex(pattern: &str) -> Result<regex::Regex> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= MAX_PATTERN_LEN,
        "secret regex must be 1..={MAX_PATTERN_LEN} bytes"
    );
    Ok(RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()?)
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported policy version");
        let d = &self.defaults;
        ensure!(
            d.max_calls != Some(0)
                && d.max_payload_bytes != Some(0)
                && d.rate_per_second != Some(0)
                && d.burst != Some(0)
                && d.tools_list_max_description != Some(0),
            "limits must be positive"
        );
        ensure!(
            d.burst.is_none() || d.rate_per_second.is_some(),
            "burst requires rate_per_second"
        );
        if let Some(pin) = &d.tools_list_pin {
            ensure!(!pin.trim().is_empty(), "empty tools_list_pin");
        }
        ensure!(
            d.secret_patterns.len() <= MAX_SECRET_PATTERNS,
            "too many secret_patterns"
        );
        ensure!(
            d.secret_allowlist.len() <= MAX_SECRET_ALLOWLIST,
            "too many secret_allowlist entries"
        );
        let mut names = std::collections::HashSet::new();
        for p in &d.secret_patterns {
            ensure!(
                !p.name.trim().is_empty()
                    && p.name.len() <= 64
                    && p.name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
                "invalid secret pattern name"
            );
            ensure!(
                names.insert(p.name.as_str()),
                "duplicate secret pattern name"
            );
            compile_secret_regex(&p.pattern)?;
        }
        for a in &d.secret_allowlist {
            compile_secret_regex(&a.pattern)?;
            for tool in &a.tools {
                ensure!(!tool.trim().is_empty(), "empty secret allowlist tool");
            }
        }
        ensure!(!self.sandbox.tcp_ports.contains(&0), "invalid TCP port");
        for path in self
            .sandbox
            .read_only
            .iter()
            .chain(&self.sandbox.read_write)
        {
            ensure!(
                path.starts_with('/')
                    && !path.contains('\0')
                    && !path.split('/').any(|p| p == ".."),
                "invalid sandbox path"
            );
        }
        let mut names = std::collections::HashSet::new();
        for r in &self.tools {
            ensure!(
                !r.name.trim().is_empty() && names.insert(&r.name),
                "empty or duplicate tool name"
            );
            for p in r
                .path_allow
                .iter()
                .chain(&r.path_deny)
                .chain(&r.domain_allow)
                .chain(&r.args_deny)
            {
                ensure!(!p.trim().is_empty(), "empty matcher");
            }
        }
        Ok(())
    }
}
