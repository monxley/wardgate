use super::{
    path::{collect_paths, confine_path},
    quota::{BucketSnap, LoadedQuota, Quota, QuotaStore},
    schema::SessionRule,
    Action, Policy,
};
use crate::{baseline::OutputBaseline, scanner::SecretConfig};
use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::RegexSet;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex, RwLock},
};
use url::Url;

struct Compiled {
    names: GlobSet,
    rules: Vec<CompiledRule>,
    policy: Policy,
    secrets: SecretConfig,
    session_rules: Vec<CompiledSessionRule>,
    baseline: Option<OutputBaseline>,
    policy_hash: String,
    skill_lock: Option<crate::lock::SkillLock>,
    network_granted: bool,
}
struct CompiledSessionRule {
    name: String,
    after_tools: GlobSet,
    after_paths: GlobSet,
    after_secret: bool,
    then_tools: GlobSet,
    action: Action,
    has_after_tools: bool,
    has_after_paths: bool,
}
struct CompiledRule {
    allow: GlobSet,
    deny: GlobSet,
    domains: GlobSet,
    blocked: RegexSet,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Explanation {
    pub action: Action,
    pub rule_id: String,
    pub reason: String,
    pub constraint: Option<String>,
}

pub struct PolicyEngine {
    inner: RwLock<Arc<Compiled>>,
    quota: Mutex<Quota>,
    sessions: Mutex<HashMap<String, Quota>>,
    clients: Mutex<HashMap<String, Quota>>,
    store: Mutex<Option<QuotaStore>>,
    egress: Mutex<crate::scanner::egress::EgressMeter>,
}

fn globs(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        builder.add(Glob::new(p)?);
    }
    Ok(builder.build()?)
}

fn compile(policy: Policy) -> Result<Compiled> {
    policy.validate()?;
    let mut names = GlobSetBuilder::new();
    let mut rules = Vec::new();
    for r in &policy.tools {
        names.add(Glob::new(&r.name)?);
        rules.push(CompiledRule {
            allow: globs(&r.path_allow)?,
            deny: globs(&r.path_deny)?,
            domains: globs(
                &r.domain_allow
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect::<Vec<_>>(),
            )?,
            blocked: RegexSet::new(&r.args_deny)?,
        });
    }
    let secrets = SecretConfig::from_defaults(&policy.defaults)?;
    let mut session_rules = Vec::new();
    for rule in &policy.defaults.session_rules {
        session_rules.push(compile_session_rule(rule)?);
    }
    let baseline = policy
        .defaults
        .output_baseline
        .as_deref()
        .map(|path| crate::baseline::load(Path::new(path)))
        .transpose()?;
    let policy_hash = crate::audit::receipt::hash_policy(&policy);
    let skill_lock = match policy.defaults.skill_lock_path() {
        Some(path) => Some(
            crate::lock::load(std::path::Path::new(path))
                .with_context(|| format!("skill lock {path} failed verification"))?,
        ),
        None => None,
    };
    if policy.defaults.require_skill_lock {
        anyhow::ensure!(
            skill_lock.is_some(),
            "require_skill_lock is set but no skill lock was loaded"
        );
    }
    let network_granted = network_granted(&policy);
    Ok(Compiled {
        names: names.build()?,
        rules,
        policy,
        secrets,
        session_rules,
        baseline,
        policy_hash,
        skill_lock,
        network_granted,
    })
}

fn network_granted(policy: &Policy) -> bool {
    if !policy.sandbox.wants_isolation() {
        return true;
    }
    if !policy.sandbox.tcp_ports.is_empty() || !policy.sandbox.network_allow.is_empty() {
        return true;
    }
    policy.tools.iter().any(|rule| {
        rule.action != Action::Deny
            && (rule.network == super::schema::NetworkMode::Allow || !rule.domain_allow.is_empty())
    })
}

fn compile_session_rule(rule: &SessionRule) -> Result<CompiledSessionRule> {
    Ok(CompiledSessionRule {
        name: rule.name.clone(),
        after_tools: globs(&rule.after_tools)?,
        after_paths: globs(&rule.after_paths)?,
        after_secret: rule.after_secret,
        then_tools: globs(&rule.then_tools)?,
        action: rule.action,
        has_after_tools: !rule.after_tools.is_empty(),
        has_after_paths: !rule.after_paths.is_empty(),
    })
}

impl PolicyEngine {
    fn compiled(&self) -> Arc<Compiled> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn with_defaults<R>(&self, f: impl FnOnce(&super::schema::Defaults) -> R) -> R {
        f(&self.compiled().policy.defaults)
    }
    pub fn with_secrets<R>(&self, f: impl FnOnce(&SecretConfig) -> R) -> R {
        f(&self.compiled().secrets)
    }
    pub fn defaults(&self) -> super::schema::Defaults {
        self.compiled().policy.defaults.clone()
    }
    pub fn sandbox(&self) -> super::schema::Sandbox {
        self.compiled().policy.sandbox.clone()
    }
    pub fn secrets(&self) -> SecretConfig {
        self.compiled().secrets.clone()
    }
    pub fn snapshot(&self) -> Policy {
        self.compiled().policy.clone()
    }
    pub fn policy_hash(&self) -> String {
        self.compiled().policy_hash.clone()
    }
    pub fn network_granted(&self) -> bool {
        self.compiled().network_granted
    }
    pub fn skill_lock(&self) -> Option<crate::lock::SkillLock> {
        self.compiled().skill_lock.clone()
    }
    pub fn allows_capability(&self, tool: &str) -> bool {
        self.compiled()
            .skill_lock
            .as_ref()
            .is_none_or(|lock| lock.allows(tool))
    }
    pub fn check_egress(
        &self,
        session: Option<&str>,
        args: &Value,
    ) -> Option<crate::scanner::egress::EgressTrip> {
        let defaults = self.defaults();
        let payload = crate::scanner::egress::concat_arguments(args);
        let sliding = defaults.sliding_entropy_bits.or_else(|| {
            defaults
                .egress_meter
                .then_some(crate::policy::schema::DEFAULT_MAX_ENTROPY_BITS)
        });
        let Ok(mut meter) = self.egress.lock() else {
            return Some(crate::scanner::egress::EgressTrip {
                rule: "egress_lock",
                entropy_bits: 0.0,
                payload_bytes: payload.len(),
                window_bytes: 0,
                max_entropy_bits: defaults.entropy_limit(),
                max_egress_bytes_per_min: defaults.max_egress_bytes_per_min,
            });
        };
        meter.observe_ex(
            session.unwrap_or("default"),
            &payload,
            crate::scanner::egress::EgressLimits {
                max_entropy_bits: defaults.entropy_limit(),
                entropy_min_bytes: defaults.entropy_min_bytes,
                max_egress_bytes_per_min: defaults.max_egress_bytes_per_min,
                sliding_entropy_bits: sliding,
                max_egress_bits_per_min: defaults.max_egress_bits_per_min,
            },
        )
    }
    pub fn check_cusum(&self, session: Option<&str>, weight: f64) -> bool {
        if !self.defaults().cusum {
            return false;
        }
        if let Some(id) = session {
            match self.sessions.lock() {
                Ok(mut sessions) => {
                    if let Some(quota) = sessions.get_mut(id) {
                        return quota.observe_cusum(weight);
                    }
                }
                Err(_) => return true,
            }
        }
        match self.quota.lock() {
            Ok(mut q) => q.observe_cusum(weight),
            Err(_) => true,
        }
    }
    pub fn pin_tools_enabled(&self) -> bool {
        let d = self.defaults();
        d.pin_tools.unwrap_or(d.tools_list_pin.is_some())
    }
    pub fn tool_rule(&self, name: &str) -> Option<crate::policy::schema::Rule> {
        let c = self.compiled();
        c.names
            .matches(name)
            .first()
            .map(|&i| c.policy.tools[i].clone())
    }
    pub fn baseline(&self) -> Option<OutputBaseline> {
        self.compiled().baseline.clone()
    }
    pub fn session_sink(
        &self,
        session_tainted: impl Fn(&str) -> bool,
        tool: &str,
    ) -> Option<(Action, String)> {
        let compiled = self.compiled();
        for rule in &compiled.session_rules {
            if rule.then_tools.is_match(tool) && session_tainted(&rule.name) {
                return Some((rule.action, rule.name.clone()));
            }
        }
        None
    }
    pub fn source_rules(&self, tool: &str, args: &Value) -> Vec<(String, bool)> {
        let compiled = self.compiled();
        let paths = collect_paths(args, args["path"].as_str().map(str::to_owned));
        compiled
            .session_rules
            .iter()
            .filter_map(|rule| {
                let tool_ok = !rule.has_after_tools || rule.after_tools.is_match(tool);
                let path_ok = !rule.has_after_paths
                    || paths.iter().any(|p| {
                        normalize_path(p).as_deref().is_some_and(|n| {
                            rule.after_paths.is_match(n) || rule.after_paths.is_match(p)
                        })
                    });
                if tool_ok && path_ok && (rule.has_after_tools || rule.has_after_paths) {
                    Some((rule.name.clone(), rule.after_secret))
                } else {
                    None
                }
            })
            .collect()
    }
    pub fn secret_source_rules(&self) -> Vec<String> {
        self.compiled()
            .session_rules
            .iter()
            .filter(|r| r.after_secret)
            .map(|r| r.name.clone())
            .collect()
    }
    pub fn rule_id(&self, name: &str) -> String {
        let c = self.compiled();
        c.names
            .matches(name)
            .first()
            .map_or("default".into(), |&i| c.policy.tools[i].name.clone())
    }
    pub fn unicode_for_tool(
        &self,
        name: &str,
    ) -> (
        super::schema::UnicodeCheckMode,
        Vec<super::schema::UnicodeExemption>,
    ) {
        let c = self.compiled();
        let defaults = &c.policy.defaults;
        if let Some(&i) = c.names.matches(name).first() {
            let rule = &c.policy.tools[i];
            let mode = rule.unicode_check.unwrap_or(defaults.unicode_check);
            let exemptions = if rule.unicode_exemptions.is_empty() {
                defaults.unicode_exemptions.clone()
            } else {
                rule.unicode_exemptions.clone()
            };
            (mode, exemptions)
        } else {
            (defaults.unicode_check, defaults.unicode_exemptions.clone())
        }
    }
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        Self::new(serde_yaml::from_str(yaml)?)
    }
    pub fn new(policy: Policy) -> Result<Self> {
        let compiled = compile(policy)?;
        let d = &compiled.policy.defaults;
        let quota = Mutex::new(Quota::new(d.max_calls, d.rate_per_second, d.burst));
        Ok(Self {
            inner: RwLock::new(Arc::new(compiled)),
            quota,
            sessions: Mutex::default(),
            clients: Mutex::default(),
            store: Mutex::new(None),
            egress: Mutex::new(crate::scanner::egress::EgressMeter::default()),
        })
    }
    /// Parse and compile `yaml` fully before swapping. On error the active policy stays.
    pub fn reload_yaml(&self, yaml: &str) -> Result<()> {
        let compiled = compile(serde_yaml::from_str(yaml)?)?;
        let d = compiled.policy.defaults.clone();
        {
            let mut inner = self
                .inner
                .write()
                .map_err(|_| anyhow::anyhow!("policy lock poisoned"))?;
            *inner = Arc::new(compiled);
        }
        if let Ok(mut quota) = self.quota.lock() {
            let remaining = quota.remaining();
            let bucket = quota.bucket_snap();
            *quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
            quota.restore_remaining(remaining, d.max_calls);
            quota.restore_bucket(bucket.as_ref());
        }
        self.reseed_maps(&d);
        self.flush_quotas();
        Ok(())
    }
    fn reseed_maps(&self, d: &super::schema::Defaults) {
        if let Ok(mut sessions) = self.sessions.lock() {
            for quota in sessions.values_mut() {
                let remaining = quota.remaining();
                let bucket = quota.bucket_snap();
                *quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
                quota.restore_remaining(remaining, d.max_calls);
                quota.restore_bucket(bucket.as_ref());
            }
        }
        if let Ok(mut clients) = self.clients.lock() {
            for quota in clients.values_mut() {
                let remaining = quota.remaining();
                let bucket = quota.bucket_snap();
                *quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
                quota.restore_remaining(remaining, d.max_calls);
                quota.restore_bucket(bucket.as_ref());
            }
        }
    }
    pub fn persist_quotas(&self, path: &Path) -> Result<()> {
        let store = QuotaStore::open(path)?;
        let loaded = store.load()?;
        let d = self.defaults();
        if let Ok(mut quota) = self.quota.lock() {
            quota.restore_remaining(loaded.default_remaining, d.max_calls);
            quota.restore_bucket(loaded.default_bucket.as_ref());
        }
        restore_map(
            &self.sessions,
            &loaded.sessions,
            &loaded.session_buckets,
            &d,
        );
        restore_map(&self.clients, &loaded.clients, &loaded.client_buckets, &d);
        *self
            .store
            .lock()
            .map_err(|_| anyhow::anyhow!("quota store lock poisoned"))? = Some(store);
        self.flush_quotas();
        Ok(())
    }
    fn flush_quotas(&self) {
        let Ok(store) = self.store.lock() else {
            return;
        };
        let Some(store) = store.as_ref() else {
            return;
        };
        let default_remaining = self.quota.lock().ok().and_then(|q| q.remaining());
        let default_bucket = self.quota.lock().ok().and_then(|q| q.bucket_snap());
        let (sessions, session_buckets) = dump_map(&self.sessions);
        let (clients, client_buckets) = dump_map(&self.clients);
        if let Err(e) = store.save(&LoadedQuota {
            default_remaining,
            sessions,
            default_bucket,
            session_buckets,
            clients,
            client_buckets,
        }) {
            tracing::error!("quota persist failed: {e:#}");
        }
    }
    /// Only upstream-issued IDs get independent budgets. Unknown IDs share
    /// the default budget so clients cannot mint quota by changing headers.
    pub fn open_session(&self, id: &str) {
        self.open_session_for(None, id);
    }
    pub fn open_session_for(&self, client: Option<&str>, id: &str) {
        let key = session_key(client, id);
        if let Ok(mut sessions) = self.sessions.lock() {
            if sessions.len() < 4096 && !id.is_empty() && id.len() <= 256 {
                let d = self.defaults();
                sessions
                    .entry(key)
                    .or_insert_with(|| Quota::new(d.max_calls, d.rate_per_second, d.burst));
            }
        }
        self.flush_quotas();
    }
    pub fn close_session(&self, id: &str) {
        self.close_session_for(None, id);
    }
    pub fn close_session_for(&self, client: Option<&str>, id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(&session_key(client, id));
        }
        self.flush_quotas();
    }
    pub fn ensure_client(&self, client: &str, max_calls: Option<u64>) {
        if client.is_empty() || client.len() > 128 {
            return;
        }
        if let Ok(mut clients) = self.clients.lock() {
            if clients.len() < 4096 {
                let d = self.defaults();
                clients.entry(client.to_owned()).or_insert_with(|| {
                    Quota::new(max_calls.or(d.max_calls), d.rate_per_second, d.burst)
                });
            }
        }
    }
    fn reserve(&self, session: Option<&str>, client: Option<&str>) -> bool {
        if let Some(client) = client.filter(|c| !c.is_empty()) {
            let Ok(mut clients) = self.clients.lock() else {
                return false;
            };
            if let Some(quota) = clients.get_mut(client) {
                let taken = quota.take();
                drop(clients);
                if taken {
                    self.flush_quotas();
                }
                return taken;
            }
        }
        let taken = if let Some(id) = session {
            let Ok(mut sessions) = self.sessions.lock() else {
                return false;
            };
            let key = session_key(client, id);
            if let Some(quota) = sessions.get_mut(&key) {
                quota.take()
            } else {
                drop(sessions);
                self.quota.lock().is_ok_and(|mut q| q.take())
            }
        } else {
            self.quota.lock().is_ok_and(|mut q| q.take())
        };
        if taken {
            self.flush_quotas();
        }
        taken
    }
    /// Reserves quota before approval so pending requests cannot exceed the cap.
    pub fn evaluate(&self, name: &str, args: &Value) -> Action {
        self.evaluate_in(None, name, args)
    }
    pub fn evaluate_in(&self, session: Option<&str>, name: &str, args: &Value) -> Action {
        self.explain_in(session, None, name, args, true).action
    }
    pub fn evaluate_as(
        &self,
        session: Option<&str>,
        client: Option<&str>,
        name: &str,
        args: &Value,
    ) -> Action {
        self.explain_in(session, client, name, args, true).action
    }
    pub fn decide_as(
        &self,
        session: Option<&str>,
        client: Option<&str>,
        name: &str,
        args: &Value,
    ) -> (Action, String) {
        let explained = self.explain_in(session, client, name, args, true);
        (explained.action, explained.rule_id)
    }
    pub fn explain(&self, name: &str, args: &Value) -> Explanation {
        self.explain_in(None, None, name, args, false)
    }
    pub fn explain_in(
        &self,
        session: Option<&str>,
        client: Option<&str>,
        name: &str,
        args: &Value,
        consume: bool,
    ) -> Explanation {
        let compiled = self.compiled();
        let defaults = &compiled.policy.defaults;
        let deny = |rule: &str, reason: &str, constraint: Option<&str>| Explanation {
            action: Action::Deny,
            rule_id: rule.into(),
            reason: reason.into(),
            constraint: constraint.map(str::to_owned),
        };
        if !args.is_object() || name.trim().is_empty() {
            return deny("default", "invalid tool name or arguments", None);
        }
        let payload = args.to_string();
        if defaults
            .max_payload_bytes
            .is_some_and(|n| payload.len() > n)
        {
            return deny("default", "payload exceeds max_payload_bytes", None);
        }
        let matches = compiled.names.matches(name);
        let rule = matches.first().map(|&i| &compiled.rules[i]);
        let rule_id = matches
            .first()
            .map_or("default", |&i| compiled.policy.tools[i].name.as_str());
        let action = matches
            .first()
            .map_or(defaults.action, |&i| compiled.policy.tools[i].action);
        if action == Action::Deny {
            return deny(rule_id, "tool rule action is deny", Some("action"));
        }
        if rule.is_some_and(|r| r.blocked.is_match(&payload)) {
            return deny(rule_id, "arguments matched args_deny", Some("args_deny"));
        }
        let resource = (name == "resources/read")
            .then(|| args["uri"].as_str())
            .flatten();
        if name == "resources/read"
            && !resource.is_some_and(|uri| uri.trim() == uri && Url::parse(uri).is_ok())
        {
            return deny(rule_id, "resources/read uri is invalid", Some("uri"));
        }
        let file = resource.filter(|uri| {
            uri.get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case("file:"))
        });
        if file.is_some()
            || name.starts_with("fs_read")
            || rule.is_some_and(|r| !r.allow.is_empty() || !r.deny.is_empty())
        {
            if resource.is_some() && file.is_none() {
                return deny(rule_id, "path constraint requires a file URI", Some("path"));
            }
            let file_path = file.and_then(|uri| {
                Url::parse(uri)
                    .ok()
                    .and_then(|u| u.to_file_path().ok())
                    .and_then(|p| p.into_os_string().into_string().ok())
            });
            if file.is_some() && file_path.is_none() {
                return deny(
                    rule_id,
                    "file URI could not be converted to a path",
                    Some("path"),
                );
            }
            let mut paths = collect_paths(args, file_path);
            if paths.is_empty() {
                if let Some(path) = args["path"].as_str() {
                    paths.push(path.to_owned());
                }
            }
            if paths.is_empty() {
                return deny(
                    rule_id,
                    "path constraint requires a path argument",
                    Some("path"),
                );
            }
            for raw in paths {
                let Some(lexical) = normalize_path(&raw) else {
                    return deny(
                        rule_id,
                        "path failed lexical confinement: '..', '%', '\\\\' and NUL are rejected",
                        Some("path"),
                    );
                };
                if !lexical.starts_with('/') {
                    let reason = format!(
                        "path must be an absolute path (got {raw:?}); relative paths are rejected because the gateway working directory may differ from the child"
                    );
                    return Explanation {
                        action: Action::Deny,
                        rule_id: rule_id.into(),
                        reason,
                        constraint: Some("path".into()),
                    };
                }
                if rule.is_some_and(|r| {
                    r.deny.is_match(&lexical)
                        || (!r.allow.is_empty() && !r.allow.is_match(&lexical))
                }) {
                    return deny(
                        rule_id,
                        "path is outside path_allow/path_deny",
                        Some("path"),
                    );
                }
                let Some(path) = confine_path(&raw) else {
                    return deny(
                        rule_id,
                        "path failed canonical confinement: the resolved path escaped after symlink or prefix checks",
                        Some("path"),
                    );
                };
                if path != lexical
                    && rule.is_some_and(|r| {
                        r.deny.is_match(&path) || (!r.allow.is_empty() && !r.allow.is_match(&path))
                    })
                {
                    return deny(
                        rule_id,
                        "canonical path is outside path_allow/path_deny",
                        Some("path"),
                    );
                }
            }
        }
        let web = resource.filter(|s| {
            s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("http:"))
                || s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("https:"))
        });
        if web.is_some()
            || name == "http_fetch"
            || args.get("url").is_some()
            || rule.is_some_and(|r| !r.domains.is_empty())
        {
            if resource.is_some() && web.is_none() {
                return deny(
                    rule_id,
                    "domain constraint requires an HTTP URI",
                    Some("domain"),
                );
            }
            let Some(host) = web.or_else(|| args["url"].as_str()).and_then(public_host) else {
                return deny(rule_id, "URL host is missing or not public", Some("domain"));
            };
            if rule.is_some_and(|r| !r.domains.is_empty() && !r.domains.is_match(host)) {
                return deny(rule_id, "host is outside domain_allow", Some("domain"));
            }
        }
        if consume {
            if self.reserve(session, client) {
                Explanation {
                    action,
                    rule_id: rule_id.into(),
                    reason: match action {
                        Action::Allow => "allowed by matching rule".into(),
                        Action::RequireApproval => "matching rule requires approval".into(),
                        Action::Deny => "denied".into(),
                    },
                    constraint: None,
                }
            } else {
                deny(rule_id, "quota or rate limit exhausted", Some("quota"))
            }
        } else {
            Explanation {
                action,
                rule_id: rule_id.into(),
                reason: match action {
                    Action::Allow => "allowed by matching rule".into(),
                    Action::RequireApproval => "matching rule requires approval".into(),
                    Action::Deny => "denied".into(),
                },
                constraint: None,
            }
        }
    }
}

fn session_key(client: Option<&str>, id: &str) -> String {
    match client.filter(|c| !c.is_empty()) {
        Some(client) => format!("{client}/{id}"),
        None => id.to_owned(),
    }
}

fn restore_map(
    map: &Mutex<HashMap<String, Quota>>,
    remaining: &HashMap<String, u64>,
    buckets: &HashMap<String, BucketSnap>,
    d: &super::schema::Defaults,
) {
    if let Ok(mut guard) = map.lock() {
        for (id, left) in remaining {
            if guard.len() >= 4096 {
                break;
            }
            let mut quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
            quota.restore_remaining(Some(*left), d.max_calls);
            quota.restore_bucket(buckets.get(id));
            guard.insert(id.clone(), quota);
        }
        for (id, snap) in buckets {
            if guard.contains_key(id) || guard.len() >= 4096 {
                continue;
            }
            let mut quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
            quota.restore_bucket(Some(snap));
            guard.insert(id.clone(), quota);
        }
    }
}

fn dump_map(
    map: &Mutex<HashMap<String, Quota>>,
) -> (HashMap<String, u64>, HashMap<String, BucketSnap>) {
    map.lock()
        .ok()
        .map(|s| {
            let remaining = s
                .iter()
                .filter_map(|(id, q)| q.remaining().map(|n| (id.clone(), n)))
                .collect();
            let buckets = s
                .iter()
                .filter_map(|(id, q)| q.bucket_snap().map(|b| (id.clone(), b)))
                .collect();
            (remaining, buckets)
        })
        .unwrap_or_default()
}

/// Lexical only. The filesystem owner must also enforce symlink confinement.
pub fn normalize_path(path: &str) -> Option<String> {
    if path.is_empty() || path.contains(['\0', '\\']) || path.contains('%') {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            _ => parts.push(part),
        }
    }
    let prefix = if path.starts_with('/') { "/" } else { "" };
    Some(format!("{prefix}{}", parts.join("/")))
}
pub fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.octets()[0] == 0
                || matches!(v.octets(), [100, 64..=127, _, _] | [198, 18..=19, _, _])
        }
        IpAddr::V6(v) => v.to_ipv4().map_or_else(
            || {
                v.is_multicast()
                    || v.segments()[0] & 0xfe00 == 0xfc00
                    || v.segments()[0] & 0xffc0 == 0xfe80
            },
            |ip| blocked_ip(ip.into()),
        ),
    }
}
fn public_host(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url
        .host_str()?
        .trim_end_matches('.')
        .trim_matches(&['[', ']'][..]);
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host == "metadata.google.internal"
        || host.parse().is_ok_and(blocked_ip)
    {
        return None;
    }
    Some(host.to_owned())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn example() -> PolicyEngine {
        PolicyEngine::from_yaml(include_str!("../../examples/policy.yaml")).unwrap()
    }
    #[test]
    fn strict() {
        for yaml in [
            "version: 2\ntools: []",
            "version: 1\ntools: []\nextra: true",
            "version: 1\ndefaults: {burst: 1}\ntools: []",
            "version: 1\ntools: [{name: x, action: permit}]",
            "version: 1\ntools: [{name: x, action: allow, typo: true}]",
            "version: 1\ntools: [{name: x, action: allow, args_deny: ['(']}]",
            "version: 1\ntools: [{name: '[', action: allow}]",
            "version: 1\ndefaults: {secret_patterns: [{name: x, pattern: '('}]}\ntools: []",
        ] {
            assert!(PolicyEngine::from_yaml(yaml).is_err(), "{yaml}")
        }
    }
    #[test]
    fn paths() {
        let p = example();
        assert_eq!(
            p.evaluate("fs_read_file", &json!({"path":"/srv//data/./ok"})),
            Action::Allow
        );
        for path in [
            "/srv/data/private/key",
            "/srv/data/.env",
            "/srv/data/../etc",
            "/srv/data/%2e%2e/key",
            "/srv/data/a\0",
            "/srv/data/..\\key",
            "/srv/database/key",
        ] {
            assert_eq!(
                p.evaluate("fs_read", &json!({"path":path})),
                Action::Deny,
                "{path}"
            );
        }
        assert_eq!(p.evaluate("fs_read", &json!({})), Action::Deny);
    }
    #[test]
    fn domains() {
        let p = example();
        assert_eq!(
            p.evaluate("http_fetch", &json!({"url":"https://API.example.org./x"})),
            Action::Allow
        );
        for url in [
            "https://example.org.evil",
            "file:///etc/passwd",
            "https://evil@example.org",
            "http://localhost",
        ] {
            assert_eq!(p.evaluate("http_fetch", &json!({"url":url})), Action::Deny);
        }
    }
    #[test]
    fn ssrf() {
        for h in [
            "127.1",
            "2130706433",
            "0.0.0.0",
            "10.1.1.1",
            "172.31.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[fc00::1]",
            "[fe80::a]",
            "localhost.",
        ] {
            assert!(public_host(&format!("http://{h}")).is_none(), "{h}");
        }
        assert!(public_host("https://8.8.8.8").is_some());
    }
    #[test]
    fn actions() {
        let p = example();
        for name in ["shell_exec", "unknown"] {
            assert_eq!(p.evaluate(name, &json!({})), Action::Deny)
        }
        assert_eq!(
            p.evaluate("sql_query", &json!({"query":"select 1"})),
            Action::RequireApproval
        );
        assert_eq!(
            p.evaluate("sql_query", &json!({"query":"DROP table t"})),
            Action::Deny
        );
    }
    #[test]
    fn session_caps() {
        let p = PolicyEngine::from_yaml(
            "version: 1\ndefaults: {max_calls: 1}\ntools: [{name: x, action: allow}]",
        )
        .unwrap();
        p.open_session("a");
        for (id, expected) in [
            ("a", Action::Allow),
            ("a", Action::Deny),
            ("unknown", Action::Allow),
            ("another", Action::Deny),
        ] {
            assert_eq!(p.evaluate_in(Some(id), "x", &json!({})), expected);
        }
    }
    #[test]
    fn limits_and_precedence() {
        let p=PolicyEngine::from_yaml("version: 1\ndefaults: {max_calls: 1, max_payload_bytes: 2}\ntools: [{name: x, action: allow}, {name: '*', action: deny}]").unwrap();
        assert_eq!(p.evaluate("x", &json!({"a":1})), Action::Deny);
        assert_eq!(p.evaluate("x", &json!({})), Action::Allow);
        assert_eq!(p.evaluate("x", &json!({})), Action::Deny);
    }
    #[test]
    fn invalid_reload_keeps_active_policy() {
        let p =
            PolicyEngine::from_yaml("version: 1\ntools: [{name: echo, action: allow}]").unwrap();
        assert!(p.reload_yaml("version: 2\ntools: []").is_err());
        assert_eq!(p.evaluate("echo", &json!({})), Action::Allow);
        p.reload_yaml("version: 1\ntools: [{name: echo, action: deny}]")
            .unwrap();
        assert_eq!(p.evaluate("echo", &json!({})), Action::Deny);
    }
    #[test]
    fn explain_reports_rule() {
        let p = example();
        let denied = p.explain("shell_exec", &json!({}));
        assert_eq!(denied.action, Action::Deny);
        assert_eq!(denied.rule_id, "shell_exec");
    }
}
