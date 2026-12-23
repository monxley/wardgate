use super::{
    path::{collect_paths, confine_path},
    quota::{Quota, QuotaStore},
    Action, Policy,
};
use anyhow::Result;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::RegexSet;
use serde_json::Value;
use std::{collections::HashMap, net::IpAddr, path::Path, sync::Mutex};
use url::Url;

pub struct PolicyEngine {
    names: GlobSet,
    rules: Vec<Compiled>,
    policy: Policy,
    quota: Mutex<Quota>,
    sessions: Mutex<HashMap<String, Quota>>,
    store: Mutex<Option<QuotaStore>>,
}
struct Compiled {
    allow: GlobSet,
    deny: GlobSet,
    domains: GlobSet,
    blocked: RegexSet,
}
fn globs(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        builder.add(Glob::new(p)?);
    }
    Ok(builder.build()?)
}
impl PolicyEngine {
    pub fn config(&self) -> &Policy {
        &self.policy
    }
    pub fn rule_id(&self, name: &str) -> &str {
        self.names
            .matches(name)
            .first()
            .map_or("default", |&i| self.policy.tools[i].name.as_str())
    }
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        Self::new(serde_yaml::from_str(yaml)?)
    }
    pub fn new(policy: Policy) -> Result<Self> {
        policy.validate()?;
        let mut names = GlobSetBuilder::new();
        let mut rules = Vec::new();
        for r in &policy.tools {
            names.add(Glob::new(&r.name)?);
            rules.push(Compiled {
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
        let d = &policy.defaults;
        let quota = Mutex::new(Quota::new(d.max_calls, d.rate_per_second, d.burst));
        Ok(Self {
            names: names.build()?,
            rules,
            policy,
            quota,
            sessions: Mutex::default(),
            store: Mutex::new(None),
        })
    }
    pub fn persist_quotas(&self, path: &Path) -> Result<()> {
        let store = QuotaStore::open(path)?;
        let (remaining, saved) = store.load()?;
        let d = &self.policy.defaults;
        if let Ok(mut quota) = self.quota.lock() {
            quota.restore_remaining(remaining, d.max_calls);
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            for (id, left) in saved {
                if sessions.len() >= 4096 {
                    break;
                }
                let mut quota = Quota::new(d.max_calls, d.rate_per_second, d.burst);
                quota.restore_remaining(Some(left), d.max_calls);
                sessions.insert(id, quota);
            }
        }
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
        let sessions = self
            .sessions
            .lock()
            .ok()
            .map(|s| {
                s.iter()
                    .filter_map(|(id, q)| q.remaining().map(|n| (id.clone(), n)))
                    .collect()
            })
            .unwrap_or_default();
        if let Err(e) = store.save(default_remaining, &sessions) {
            tracing::error!("quota persist failed: {e:#}");
        }
    }
    /// Only upstream-issued IDs get independent budgets. Unknown IDs share
    /// the default budget so clients cannot mint quota by changing headers.
    pub fn open_session(&self, id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            if sessions.len() < 4096 && !id.is_empty() && id.len() <= 256 {
                let d = &self.policy.defaults;
                sessions
                    .entry(id.to_owned())
                    .or_insert_with(|| Quota::new(d.max_calls, d.rate_per_second, d.burst));
            }
        }
        self.flush_quotas();
    }
    pub fn close_session(&self, id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(id);
        }
        self.flush_quotas();
    }
    fn reserve(&self, session: Option<&str>) -> bool {
        let taken = if let Some(id) = session {
            let Ok(mut sessions) = self.sessions.lock() else {
                return false;
            };
            if let Some(quota) = sessions.get_mut(id) {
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
        let defaults = &self.policy.defaults;
        if !args.is_object() || name.trim().is_empty() {
            return Action::Deny;
        }
        let payload = args.to_string();
        if defaults
            .max_payload_bytes
            .is_some_and(|n| payload.len() > n)
        {
            return Action::Deny;
        }
        let matches = self.names.matches(name);
        let rule = matches.first().map(|&i| &self.rules[i]);
        let action = matches
            .first()
            .map_or(defaults.action, |&i| self.policy.tools[i].action);
        if action == Action::Deny || rule.is_some_and(|r| r.blocked.is_match(&payload)) {
            return Action::Deny;
        }
        let resource = (name == "resources/read")
            .then(|| args["uri"].as_str())
            .flatten();
        if name == "resources/read"
            && !resource.is_some_and(|uri| uri.trim() == uri && Url::parse(uri).is_ok())
        {
            return Action::Deny;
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
                return Action::Deny;
            }
            let file_path = file.and_then(|uri| {
                Url::parse(uri)
                    .ok()
                    .and_then(|u| u.to_file_path().ok())
                    .and_then(|p| p.into_os_string().into_string().ok())
            });
            if file.is_some() && file_path.is_none() {
                return Action::Deny;
            }
            let mut paths = collect_paths(args, file_path);
            if paths.is_empty() {
                if let Some(path) = args["path"].as_str() {
                    paths.push(path.to_owned());
                }
            }
            if paths.is_empty() {
                return Action::Deny;
            }
            for raw in paths {
                let Some(lexical) = normalize_path(&raw) else {
                    return Action::Deny;
                };
                if rule.is_some_and(|r| {
                    r.deny.is_match(&lexical)
                        || (!r.allow.is_empty() && !r.allow.is_match(&lexical))
                }) {
                    return Action::Deny;
                }
                let Some(path) = confine_path(&raw) else {
                    return Action::Deny;
                };
                if path != lexical
                    && rule.is_some_and(|r| {
                        r.deny.is_match(&path) || (!r.allow.is_empty() && !r.allow.is_match(&path))
                    })
                {
                    return Action::Deny;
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
                return Action::Deny;
            }
            let Some(host) = web.or_else(|| args["url"].as_str()).and_then(public_host) else {
                return Action::Deny;
            };
            if rule.is_some_and(|r| !r.domains.is_empty() && !r.domains.is_match(host)) {
                return Action::Deny;
            }
        }
        if self.reserve(session) {
            action
        } else {
            Action::Deny
        }
    }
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
}
