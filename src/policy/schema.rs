use anyhow::{ensure, Result};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

/// Recommended Shannon entropy ceiling for high-entropy blobs (base64, keys,
/// compressed dumps). Ordinary prose typically sits near 4.0–4.7 bits/byte.
pub const DEFAULT_MAX_ENTROPY_BITS: f64 = 5.5;
pub const DEFAULT_ENTROPY_MIN_BYTES: usize = 32;

const MAX_SECRET_PATTERNS: usize = 32;
const MAX_SECRET_ALLOWLIST: usize = 64;
const MAX_SESSION_RULES: usize = 32;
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

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ToolsListMode {
    Off,
    #[default]
    Warn,
    Block,
}

/// Per-tool network grant used with process network-namespace isolation.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    Inherit,
    Allow,
    Deny,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    #[default]
    Off,
    Warn,
    Block,
}

/// Per-tool or default Unicode inspection mode.
/// `inherit` keeps the parent `tools_list` / `tools_call` mode.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum UnicodeCheckMode {
    #[default]
    Inherit,
    Off,
    Warn,
    Block,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum UnicodeExemption {
    Zwj,
    Zwnj,
    SoftHyphen,
    Lrm,
    Rlm,
    Isolate,
    Bom,
    Zwsp,
}

impl UnicodeExemption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zwj => "zwj",
            Self::Zwnj => "zwnj",
            Self::SoftHyphen => "soft_hyphen",
            Self::Lrm => "lrm",
            Self::Rlm => "rlm",
            Self::Isolate => "isolate",
            Self::Bom => "bom",
            Self::Zwsp => "zwsp",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub sandbox: Sandbox,
    pub tools: Vec<Rule>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    /// Inspect `tools/call` results for smuggling and override phrases.
    pub tools_call: ResponseMode,
    /// Detect `tools/call` result shape drift against a baseline or first observation.
    pub output_drift: ResponseMode,
    /// Optional JSON baseline of previously observed tool result shapes.
    pub output_baseline: Option<String>,
    /// Scan secrets split across consecutive calls in the same session.
    pub cross_call_scan: bool,
    /// Declarative session taint / sequence rules.
    pub session_rules: Vec<SessionRule>,
    /// Unicode inspection override. Omit or `inherit` to follow `tools_list` / `tools_call`.
    pub unicode_check: UnicodeCheckMode,
    /// Skip named Unicode classes globally. Prefer contextual defaults unless a tool needs this.
    pub unicode_exemptions: Vec<UnicodeExemption>,
    /// Enable the egress entropy meter. When true and `max_entropy_bits` is omitted,
    /// the recommended ceiling [`DEFAULT_MAX_ENTROPY_BITS`] is used.
    pub egress_meter: bool,
    /// Shannon entropy ceiling in bits per byte. Omit to disable unless `egress_meter` is true.
    pub max_entropy_bits: Option<f64>,
    /// Ignore entropy checks for concatenated arguments shorter than this.
    pub entropy_min_bytes: usize,
    /// Cumulative argument-byte budget per session per rolling minute.
    pub max_egress_bytes_per_min: Option<u64>,
    /// Require a verified `skill.lock.json` before launching a wrapped server.
    pub require_skill_lock: bool,
    /// Path to the skill lock manifest. Defaults to `skill.lock.json` when required.
    pub skill_lock: Option<String>,
    /// Fail closed when a configured `tools_list_pin` drifts. Default true when a pin is set.
    pub pin_tools: Option<bool>,
    /// Validate `tools/call` arguments against the pinned `inputSchema`.
    pub enforce_input_schema: bool,
    /// Hard cap on inspected response bytes.
    pub max_response_bytes: Option<usize>,
    /// Strip invisible/bidi characters and neutralize external Markdown pixels.
    pub sanitize_output: bool,
    /// Hosts allowed to remain as Markdown image/link targets after sanitizing.
    pub markdown_allow: Vec<String>,
    /// Enable the 2D IFC lattice (`Confidentiality × Integrity`).
    pub ifc: bool,
    /// Sliding-window entropy ceiling. Omit to disable unless `egress_meter` is true.
    pub sliding_entropy_bits: Option<f64>,
    /// Information budget in bits per rolling minute (`sum L_k * H(X_k)`).
    pub max_egress_bits_per_min: Option<u64>,
    /// Enable the O(1) CUSUM anomaly detector.
    pub cusum: bool,
    /// Extra JSON-RPC methods forwarded without a tool rule. Lifecycle methods
    /// are always allowed. Unknown methods are denied unless listed here.
    pub methods_allow: Vec<String>,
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
            tools_call: ResponseMode::Off,
            output_drift: ResponseMode::Off,
            output_baseline: None,
            cross_call_scan: true,
            session_rules: Vec::new(),
            unicode_check: UnicodeCheckMode::Inherit,
            unicode_exemptions: Vec::new(),
            egress_meter: false,
            max_entropy_bits: None,
            entropy_min_bytes: DEFAULT_ENTROPY_MIN_BYTES,
            max_egress_bytes_per_min: None,
            require_skill_lock: false,
            skill_lock: None,
            pin_tools: None,
            enforce_input_schema: false,
            max_response_bytes: None,
            sanitize_output: false,
            markdown_allow: Vec::new(),
            ifc: false,
            sliding_entropy_bits: None,
            max_egress_bits_per_min: None,
            cusum: false,
            methods_allow: Vec::new(),
        }
    }
}
impl Defaults {
    /// Effective entropy ceiling. `None` means the meter is off.
    pub fn entropy_limit(&self) -> Option<f64> {
        if let Some(bits) = self.max_entropy_bits {
            Some(bits)
        } else if self.egress_meter {
            Some(DEFAULT_MAX_ENTROPY_BITS)
        } else {
            None
        }
    }
    pub fn skill_lock_path(&self) -> Option<&str> {
        if let Some(path) = self.skill_lock.as_deref() {
            Some(path)
        } else if self.require_skill_lock {
            Some("skill.lock.json")
        } else {
            None
        }
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRule {
    pub name: String,
    #[serde(default)]
    pub after_tools: Vec<String>,
    #[serde(default)]
    pub after_paths: Vec<String>,
    #[serde(default)]
    pub after_secret: bool,
    pub then_tools: Vec<String>,
    pub action: Action,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretPattern {
    pub name: String,
    pub pattern: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretAllow {
    pub pattern: String,
    #[serde(default)]
    pub tools: Vec<String>,
}
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    #[serde(alias = "read_only_paths")]
    pub read_only: Vec<String>,
    #[serde(alias = "read_write_paths")]
    pub read_write: Vec<String>,
    #[serde(alias = "allowed_tcp_ports")]
    pub tcp_ports: Vec<u16>,
    /// Isolate the wrapped child in a new network namespace. Omit to isolate
    /// unless the policy grants network access.
    pub isolate_network: Option<bool>,
    /// Explicit network allowlist. A non-empty list grants child network access.
    pub network_allow: Vec<String>,
    /// Fail closed when Landlock, seccomp or netns cannot be applied.
    /// Omit to require the sandbox in enforce mode.
    pub required: Option<bool>,
    /// Extra environment variables forwarded to the child after the allowlist.
    pub env_passthrough: Vec<String>,
    /// Optional SHA-256 of the wrapped executable.
    pub binary_sha256: Option<String>,
}
impl Sandbox {
    pub fn wants_isolation(&self) -> bool {
        self.isolate_network.unwrap_or(true)
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    /// Override Unicode inspection for this tool glob. Omit to inherit.
    #[serde(default)]
    pub unicode_check: Option<UnicodeCheckMode>,
    /// Skip named Unicode classes for this tool. Empty means inherit defaults.
    #[serde(default)]
    pub unicode_exemptions: Vec<UnicodeExemption>,
    /// Per-tool network grant. `allow` keeps host networking for the wrapped server.
    #[serde(default)]
    pub network: NetworkMode,
    /// IFC confidentiality label for this tool.
    #[serde(default)]
    pub confidentiality: Option<String>,
    /// IFC integrity label for this tool.
    #[serde(default)]
    pub integrity: Option<String>,
    /// Mark this tool as an external sink for IFC escalation.
    #[serde(default)]
    pub external_sink: bool,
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
        if let Some(bits) = d.max_entropy_bits {
            ensure!(
                bits.is_finite() && bits > 0.0 && bits <= 8.0,
                "max_entropy_bits must be in (0, 8]"
            );
        }
        ensure!(
            d.entropy_min_bytes > 0,
            "entropy_min_bytes must be positive"
        );
        ensure!(
            d.max_egress_bytes_per_min != Some(0),
            "max_egress_bytes_per_min must be positive"
        );
        ensure!(
            d.max_response_bytes != Some(0),
            "max_response_bytes must be positive"
        );
        ensure!(
            d.max_egress_bits_per_min != Some(0),
            "max_egress_bits_per_min must be positive"
        );
        if let Some(bits) = d.sliding_entropy_bits {
            ensure!(
                bits.is_finite() && bits > 0.0 && bits <= 8.0,
                "sliding_entropy_bits must be in (0, 8]"
            );
        }
        if let Some(hash) = &self.sandbox.binary_sha256 {
            ensure!(
                hash.len() == 64 && hex::decode(hash).is_ok(),
                "binary_sha256 must be 64 hex characters"
            );
        }
        for name in &self.sandbox.env_passthrough {
            ensure!(
                !name.trim().is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "invalid env_passthrough name"
            );
            ensure!(
                !crate::sandbox::blocked_env_name(name),
                "env_passthrough cannot include runtime injection variable {name}"
            );
        }
        if let Some(path) = &d.skill_lock {
            ensure!(!path.trim().is_empty(), "empty skill_lock");
        }
        for host in &self.sandbox.network_allow {
            ensure!(!host.trim().is_empty(), "empty network_allow entry");
        }
        if let Some(pin) = &d.tools_list_pin {
            ensure!(!pin.trim().is_empty(), "empty tools_list_pin");
        }
        if let Some(baseline) = &d.output_baseline {
            ensure!(!baseline.trim().is_empty(), "empty output_baseline");
        }
        ensure!(
            d.session_rules.len() <= MAX_SESSION_RULES,
            "too many session_rules"
        );
        let mut rule_names = std::collections::HashSet::new();
        for rule in &d.session_rules {
            ensure!(
                !rule.name.trim().is_empty()
                    && rule.name.len() <= 64
                    && rule_names.insert(rule.name.as_str()),
                "empty or duplicate session rule name"
            );
            ensure!(
                !rule.then_tools.is_empty(),
                "session rule requires then_tools"
            );
            ensure!(
                rule.after_secret || !rule.after_tools.is_empty() || !rule.after_paths.is_empty(),
                "session rule requires a source"
            );
            ensure!(
                rule.action != Action::Allow,
                "session rule action must deny or require_approval"
            );
            for pattern in rule
                .after_tools
                .iter()
                .chain(&rule.after_paths)
                .chain(&rule.then_tools)
            {
                ensure!(!pattern.trim().is_empty(), "empty session rule matcher");
            }
        }
        ensure!(
            d.unicode_exemptions.len() <= 16,
            "too many unicode_exemptions"
        );
        ensure!(
            d.secret_patterns.len() <= MAX_SECRET_PATTERNS,
            "too many secret_patterns"
        );
        ensure!(
            d.secret_allowlist.len() <= MAX_SECRET_ALLOWLIST,
            "too many secret_allowlist entries"
        );
        ensure!(
            d.methods_allow.len() <= 32,
            "too many methods_allow entries"
        );
        for method in &d.methods_allow {
            ensure!(
                !method.trim().is_empty() && method.len() <= 128,
                "invalid methods_allow entry"
            );
        }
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
                "invalid sandbox path {path:?}: must be an absolute path without '..' (relative paths are rejected because the gateway working directory may differ from the child)"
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
            ensure!(
                r.unicode_exemptions.len() <= 16,
                "too many unicode_exemptions"
            );
            for p in r.path_allow.iter().chain(&r.path_deny) {
                ensure!(
                    p.starts_with('/') || p.starts_with('*'),
                    "path matcher {p:?} must be an absolute path or a glob starting with '*'; relative paths are rejected because the gateway working directory may differ from the child"
                );
                ensure!(
                    !p.split('/').any(|part| part == ".."),
                    "path matcher {p:?} must not contain '..'"
                );
            }
            if let Some(label) = &r.confidentiality {
                ensure!(
                    matches!(
                        label.to_ascii_lowercase().as_str(),
                        "public" | "internal" | "secret"
                    ),
                    "unknown confidentiality label {label:?}; use public, internal or secret"
                );
            }
            if let Some(label) = &r.integrity {
                ensure!(
                    matches!(label.to_ascii_lowercase().as_str(), "trusted" | "untrusted"),
                    "unknown integrity label {label:?}; use trusted or untrusted"
                );
            }
        }
        Ok(())
    }
}
