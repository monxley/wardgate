pub mod http;
pub mod jsonrpc;
pub mod stdio;
use crate::{
    approval::ApprovalGate,
    audit::{AuditLog, Event},
    baseline,
    identity::AuthMatch,
    inspect,
    metrics::Metrics,
    otel::Exporter,
    policy::{
        schema::{ResponseMode, ToolsListMode},
        Action, PolicyEngine,
    },
    sandbox, scanner,
    session::{self, Sessions},
};
use async_trait::async_trait;
use serde_json::Value;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[async_trait]
pub trait GatewayPipeline: Send + Sync {
    fn inspect_responses(&self) -> bool {
        true
    }
    async fn authorize(&self, call: &jsonrpc::Call) -> bool;
    fn session_opened(&self, _id: &str) {}
    fn session_closed(&self, _id: &str) {}
    fn session_opened_for(&self, _client: Option<&str>, id: &str) {
        self.session_opened(id);
    }
    fn session_closed_for(&self, _client: Option<&str>, id: &str) {
        self.session_closed(id);
    }
    fn session_is_live(&self, _client: Option<&str>, _id: &str) -> bool {
        true
    }
    fn session_known(&self, _client: Option<&str>, _id: &str) -> bool {
        true
    }
    fn can_open_session(&self, _client: Option<&str>) -> bool {
        true
    }
    fn bind_client(&self, _auth: &AuthMatch) {}
    fn remember_request(
        &self,
        _session: Option<&str>,
        _client_id: Option<&str>,
        _id: &Value,
        _tool: &str,
    ) {
    }
    fn tools_changed(&self, _session: Option<&str>, _client_id: Option<&str>) {}
    fn method_allowed(&self, method: &str, _client_id: Option<&str>) -> bool {
        jsonrpc::lifecycle_method(method)
    }
    fn deny_method(
        &self,
        _session: Option<&str>,
        _client_id: Option<&str>,
        method: &str,
        id: Option<&Value>,
    ) -> Disposition {
        Disposition::Reply(jsonrpc::method_denied(
            id.cloned().unwrap_or(Value::Null),
            method,
        ))
    }
    fn configure_child(&self, _command: &mut tokio::process::Command) -> anyhow::Result<()> {
        Ok(())
    }
    fn verify_child_binary(&self, _program: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn response_in(
        &self,
        bytes: Vec<u8>,
        _session: Option<&str>,
        _client_id: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        self.response(bytes)
    }
    fn response_overlap(
        &self,
        bytes: Vec<u8>,
        session: Option<&str>,
        client_id: Option<&str>,
        overlap: &str,
    ) -> anyhow::Result<(Vec<u8>, String)> {
        let out = self.response_in(bytes, session, client_id)?;
        let tail = scanner::tail_overlap(&out);
        let _ = overlap;
        Ok((out, tail))
    }
    fn response(&self, bytes: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        Ok(bytes)
    }
    fn ready(&self) -> bool {
        true
    }
}
pub struct Gateway {
    pub policy: PolicyEngine,
    pub require_sandbox: bool,
    pub audit: Option<AuditLog>,
    pub approval: Box<dyn ApprovalGate>,
    pub observe: bool,
    pub metrics: Arc<Metrics>,
    pub policy_path: Option<PathBuf>,
    pub client_policies: Mutex<HashMap<String, PolicyEngine>>,
    pub failed_clients: Mutex<std::collections::HashSet<String>>,
    pub sessions: Sessions,
    pub otel: Option<Exporter>,
}
impl Gateway {
    pub fn new(
        policy: PolicyEngine,
        approval: Box<dyn ApprovalGate>,
        audit: Option<AuditLog>,
        observe: bool,
    ) -> Self {
        let gateway = Self {
            policy,
            require_sandbox: false,
            audit,
            approval,
            observe,
            metrics: Arc::new(Metrics::default()),
            policy_path: None,
            client_policies: Mutex::default(),
            failed_clients: Mutex::default(),
            sessions: Sessions::default(),
            otel: None,
        };
        gateway.bind_audit_policy();
        gateway.sessions.open_session(Some("default"), None);
        gateway
    }
    fn bind_audit_policy(&self) {
        if let Some(log) = &self.audit {
            log.set_policy_hash(self.policy.policy_hash());
        }
    }
    fn observe_enabled(&self) -> bool {
        self.observe || self.policy.with_defaults(|d| d.observe)
    }
    fn engine_for(&self, client: Option<&str>) -> PolicyEngineRef<'_> {
        if let Some(id) = client.filter(|c| !c.is_empty()) {
            match self.client_policies.lock() {
                Ok(map) if map.contains_key(id) => return PolicyEngineRef::Client,
                Ok(_) => {}
                // A poisoned map must not fall back to the wider default policy.
                Err(_) => return PolicyEngineRef::Client,
            }
        }
        PolicyEngineRef::Default
    }
    fn deny_all_client_policy() -> PolicyEngine {
        PolicyEngine::from_yaml("version: 1\ndefaults: {action: deny}\ntools: []")
            .expect("deny-all client policy compiles")
    }
    fn client_engine<'a>(
        map: &'a std::collections::HashMap<String, PolicyEngine>,
        client: &str,
    ) -> Option<&'a PolicyEngine> {
        map.get(client)
    }
    fn deny_client_policy(&self, call: &jsonrpc::Call, start: std::time::Instant) -> bool {
        let _ = self.record(Event {
            session: call.session.as_deref().unwrap_or("default"),
            direction: "request",
            tool: &call.request.tool,
            args: &call.request.arguments,
            decision: "deny",
            rule: "client_policy_unavailable",
            redacted: 0,
            latency_us: start.elapsed().as_micros() as u64,
            client_id: call.client_id.as_deref().unwrap_or(""),
        });
        false
    }
    fn record(&self, event: Event<'_>) -> bool {
        self.bind_audit_policy();
        self.metrics.inc_decision(event.decision);
        if let Some(otel) = &self.otel {
            otel.emit(Event {
                session: event.session,
                direction: event.direction,
                tool: event.tool,
                args: &Value::Null,
                decision: event.decision,
                rule: event.rule,
                redacted: event.redacted,
                latency_us: event.latency_us,
                client_id: event.client_id,
            });
        }
        if let Some(log) = &self.audit {
            if let Err(e) = log.record(event) {
                tracing::error!("audit failure: {e:#}");
                return false;
            }
        }
        true
    }
    pub fn reload_from_disk(&self) -> anyhow::Result<()> {
        let Some(path) = &self.policy_path else {
            anyhow::bail!("no policy path configured for reload");
        };
        match self.policy.reload_yaml(&std::fs::read_to_string(path)?) {
            Ok(()) => {
                self.metrics
                    .reload_ok
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::info!(path = %path.display(), "policy reloaded");
                Ok(())
            }
            Err(e) => {
                self.metrics
                    .reload_fail
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::error!("policy reload failed; keeping active policy: {e:#}");
                let _ = self.record(Event {
                    session: "reload",
                    direction: "control",
                    tool: "",
                    args: &Value::Null,
                    decision: "reload_failed",
                    rule: "policy",
                    redacted: 0,
                    latency_us: 0,
                    client_id: "",
                });
                Err(e)
            }
        }
    }
    pub fn attach_client_policy(&self, client_id: &str, path: &Path) -> anyhow::Result<()> {
        let engine = PolicyEngine::from_yaml(&std::fs::read_to_string(path)?)?;
        self.client_policies
            .lock()
            .map_err(|_| anyhow::anyhow!("client policy lock poisoned"))?
            .insert(client_id.to_owned(), engine);
        Ok(())
    }
}

enum PolicyEngineRef<'a> {
    Default,
    Client,
    _Marker(std::marker::PhantomData<&'a ()>),
}

#[async_trait]
impl GatewayPipeline for Gateway {
    fn inspect_responses(&self) -> bool {
        self.policy.with_defaults(|d| {
            d.redact_secrets_in_responses
                || d.tools_list != ToolsListMode::Off
                || d.tools_call != ResponseMode::Off
                || d.output_drift != ResponseMode::Off
                || d.cross_call_scan
                || !d.session_rules.is_empty()
                || self.observe_enabled()
        })
    }
    fn session_opened(&self, id: &str) {
        self.policy.open_session(id)
    }
    fn session_closed(&self, id: &str) {
        self.policy.close_session(id);
        self.sessions.close(Some(id), None);
    }
    fn session_opened_for(&self, client: Option<&str>, id: &str) {
        if self.sessions.open_session(Some(id), client) {
            self.policy.open_session_for(client, id);
        }
    }
    fn session_closed_for(&self, client: Option<&str>, id: &str) {
        if self.sessions.close(Some(id), client) {
            self.policy.close_session_for(client, id);
        } else {
            let _ = self.record(Event {
                session: id,
                direction: "request",
                tool: "session/delete",
                args: &Value::Null,
                decision: "deny",
                rule: "session_delete_unknown",
                redacted: 0,
                latency_us: 0,
                client_id: client.unwrap_or(""),
            });
        }
    }
    fn session_is_live(&self, client: Option<&str>, id: &str) -> bool {
        self.sessions.allow_session(Some(id), client)
    }
    fn session_known(&self, client: Option<&str>, id: &str) -> bool {
        self.sessions.knows_session(Some(id), client)
    }
    fn can_open_session(&self, client: Option<&str>) -> bool {
        self.sessions.can_open(client)
    }
    fn remember_request(
        &self,
        session: Option<&str>,
        client_id: Option<&str>,
        id: &Value,
        tool: &str,
    ) {
        self.sessions.remember(session, client_id, id, tool);
    }
    fn tools_changed(&self, session: Option<&str>, client_id: Option<&str>) {
        self.sessions.clear_pin(session, client_id);
    }
    fn method_allowed(&self, method: &str, client_id: Option<&str>) -> bool {
        if jsonrpc::lifecycle_method(method) {
            return true;
        }
        let client = client_id.unwrap_or("");
        if !client.is_empty()
            && self
                .failed_clients
                .lock()
                .map(|failed| failed.contains(client))
                .unwrap_or(true)
        {
            return false;
        }
        match self.engine_for(client_id) {
            PolicyEngineRef::Client => {
                let Ok(map) = self.client_policies.lock() else {
                    return false;
                };
                let Some(engine) = Self::client_engine(&map, client) else {
                    return false;
                };
                engine.with_defaults(|d| d.methods_allow.iter().any(|allowed| allowed == method))
            }
            PolicyEngineRef::Default => self
                .policy
                .with_defaults(|d| d.methods_allow.iter().any(|allowed| allowed == method)),
            PolicyEngineRef::_Marker(_) => false,
        }
    }
    fn deny_method(
        &self,
        session: Option<&str>,
        client_id: Option<&str>,
        method: &str,
        id: Option<&Value>,
    ) -> Disposition {
        let _ = self.record(Event {
            session: session.unwrap_or("default"),
            direction: "request",
            tool: method,
            args: &Value::Null,
            decision: "deny",
            rule: "unknown_method",
            redacted: 0,
            latency_us: 0,
            client_id: client_id.unwrap_or(""),
        });
        Disposition::Reply(jsonrpc::method_denied(
            id.cloned().unwrap_or(Value::Null),
            method,
        ))
    }
    fn bind_client(&self, auth: &AuthMatch) {
        if !auth.client_id.is_empty() {
            self.policy.ensure_client(&auth.client_id, auth.max_calls);
            if let Some(path) = &auth.policy {
                if let Err(e) = self.attach_client_policy(&auth.client_id, path) {
                    tracing::error!(
                        "client policy load failed for {}; denying this client: {e:#}",
                        auth.client_id
                    );
                    if let Ok(mut failed) = self.failed_clients.lock() {
                        failed.insert(auth.client_id.clone());
                    }
                    if let Ok(mut map) = self.client_policies.lock() {
                        map.insert(auth.client_id.clone(), Self::deny_all_client_policy());
                    }
                } else if let Ok(mut failed) = self.failed_clients.lock() {
                    failed.remove(&auth.client_id);
                }
            }
        }
    }
    async fn authorize(&self, call: &jsonrpc::Call) -> bool {
        let start = std::time::Instant::now();
        let request = &call.request;
        let session = call.session.as_deref().unwrap_or("default");
        let client = call.client_id.as_deref().unwrap_or("");
        if !client.is_empty()
            && self
                .failed_clients
                .lock()
                .map(|failed| failed.contains(client))
                .unwrap_or(true)
        {
            return self.deny_client_policy(call, start);
        }
        if !self
            .sessions
            .allow_session(call.session.as_deref(), call.client_id.as_deref())
        {
            let _ = self.record(Event {
                session,
                direction: "request",
                tool: &request.tool,
                args: &request.arguments,
                decision: "deny",
                rule: "session_unknown",
                redacted: 0,
                latency_us: start.elapsed().as_micros() as u64,
                client_id: client,
            });
            return false;
        }
        let scan = |engine: &PolicyEngine| {
            engine.with_secrets(|secrets| {
                let hits = scanner::pre_call_with(&request.arguments, &request.tool, secrets);
                let tool_hits = scanner::scan_with(&request.tool, secrets);
                (hits, tool_hits)
            })
        };
        let (hits, tool_hits) = match self.engine_for(call.client_id.as_deref()) {
            PolicyEngineRef::Client => {
                let Ok(map) = self.client_policies.lock() else {
                    return self.deny_client_policy(call, start);
                };
                let Some(engine) = Self::client_engine(&map, client) else {
                    return self.deny_client_policy(call, start);
                };
                scan(engine)
            }
            _ => scan(&self.policy),
        };
        let cross_call_scan = self.policy.with_defaults(|d| d.cross_call_scan);
        let joined = if cross_call_scan {
            session::joined_strings(&request.arguments)
        } else {
            String::new()
        };
        let cross_call = hits.is_empty()
            && tool_hits.is_empty()
            && cross_call_scan
            && self.policy.with_secrets(|secrets| {
                session::split_secret(
                    &self
                        .sessions
                        .request_window(call.session.as_deref(), call.client_id.as_deref()),
                    &joined,
                    secrets,
                )
            });
        if cross_call_scan {
            self.sessions
                .push_request(call.session.as_deref(), call.client_id.as_deref(), &joined);
        }
        let sink = crate::ifc::sink_tool(&request.tool);
        if !sink {
            for hit in hits.iter().filter(|hit| hit.kind == "SSRF") {
                tracing::warn!(rule = "ssrf_would_deny", kind = %hit.kind, "non-sink loopback finding");
                let _ = self.record(Event {
                    session,
                    direction: "request",
                    tool: &request.tool,
                    args: &request.arguments,
                    decision: "would_deny",
                    rule: "ssrf_would_deny",
                    redacted: 0,
                    latency_us: start.elapsed().as_micros() as u64,
                    client_id: client,
                });
            }
        }
        let hits: Vec<_> = if sink {
            hits
        } else {
            hits.into_iter().filter(|hit| hit.kind != "SSRF").collect()
        };
        let hit = tool_hits.first().or(hits.first());
        let (mut action, mut rule) = if cross_call {
            (Action::Deny, "cross_call_secret".into())
        } else if let Some(h) = hit {
            (Action::Deny, h.kind.to_string())
        } else {
            match self.engine_for(call.client_id.as_deref()) {
                PolicyEngineRef::Client => {
                    let Ok(map) = self.client_policies.lock() else {
                        return self.deny_client_policy(call, start);
                    };
                    let Some(engine) = Self::client_engine(&map, client) else {
                        return self.deny_client_policy(call, start);
                    };
                    engine.decide_as(
                        call.session.as_deref(),
                        call.client_id.as_deref(),
                        &request.tool,
                        &request.arguments,
                    )
                }
                _ => self.policy.decide_as(
                    call.session.as_deref(),
                    call.client_id.as_deref(),
                    &request.tool,
                    &request.arguments,
                ),
            }
        };
        if action != Action::Deny && !self.policy.allows_capability(&request.tool) {
            action = Action::Deny;
            rule = "skill_lock".into();
        }
        if action != Action::Deny && self.policy.pin_tools_enabled() {
            match self
                .sessions
                .pin(call.session.as_deref(), call.client_id.as_deref())
            {
                None => {
                    action = Action::Deny;
                    rule = "tools_pin_missing".into();
                }
                Some(pin) => {
                    if self.policy.defaults().enforce_input_schema {
                        if let Some(schema) = pin.schemas.get(&request.tool) {
                            if crate::policy::arg_schema::validate(schema, &request.arguments)
                                .is_err()
                            {
                                action = Action::Deny;
                                rule = "input_schema".into();
                            }
                        } else {
                            action = Action::Deny;
                            rule = "input_schema".into();
                        }
                    }
                }
            }
        } else if action != Action::Deny && self.policy.defaults().enforce_input_schema {
            if let Some(pin) = self
                .sessions
                .pin(call.session.as_deref(), call.client_id.as_deref())
            {
                if let Some(schema) = pin.schemas.get(&request.tool) {
                    if crate::policy::arg_schema::validate(schema, &request.arguments).is_err() {
                        action = Action::Deny;
                        rule = "input_schema".into();
                    }
                }
            }
        }
        if action != Action::Deny && self.policy.defaults().ifc {
            let (inferred, inferred_sink) = crate::ifc::infer_from_tool(&request.tool);
            let rule_cfg = self.policy.tool_rule(&request.tool);
            let sink = rule_cfg.as_ref().is_some_and(|r| r.external_sink) || inferred_sink;
            let mut label = inferred;
            if let Some(cfg) = &rule_cfg {
                label.confidentiality =
                    crate::ifc::parse_confidentiality(cfg.confidentiality.as_deref());
                label.integrity = crate::ifc::parse_integrity(cfg.integrity.as_deref());
            }
            self.sessions
                .join_label(call.session.as_deref(), call.client_id.as_deref(), label);
            let joined = self
                .sessions
                .label(call.session.as_deref(), call.client_id.as_deref());
            let leaked = session::joined_strings(&request.arguments);
            if sink
                && (joined.secret_untrusted()
                    || self.sessions.sees_tainted_value(
                        call.session.as_deref(),
                        call.client_id.as_deref(),
                        &leaked,
                    ))
            {
                action = Action::RequireApproval;
                rule = "ifc_secret_untrusted_sink".into();
            }
        }
        if action != Action::Deny
            && self.policy.check_cusum(
                call.session.as_deref(),
                request.arguments.to_string().len() as f64,
            )
        {
            action = Action::RequireApproval;
            rule = "cusum".into();
        }
        if action != Action::Deny {
            if let Some(trip) = self
                .policy
                .check_egress(call.session.as_deref(), &request.arguments)
            {
                tracing::warn!("{}", trip.audit_detail());
                action = Action::Deny;
                rule = trip.rule.into();
            }
        }
        if action != Action::Deny && self.policy.with_defaults(|d| !d.session_rules.is_empty()) {
            if let Some((sink_action, sink_rule)) = self.policy.session_sink(
                |name| {
                    self.sessions
                        .tainted(call.session.as_deref(), call.client_id.as_deref(), name)
                },
                &request.tool,
            ) {
                action = sink_action;
                rule = sink_rule;
            }
        }
        if (action == Action::Allow || action == Action::RequireApproval)
            && self.policy.with_defaults(|d| !d.session_rules.is_empty())
        {
            for (name, _) in self.policy.source_rules(&request.tool, &request.arguments) {
                self.sessions
                    .mark_taint(call.session.as_deref(), call.client_id.as_deref(), &name);
            }
        }
        let observe = self.observe_enabled();
        let record = |decision| {
            self.record(Event {
                session,
                direction: "request",
                tool: if tool_hits.is_empty() {
                    &request.tool
                } else {
                    "[REDACTED]"
                },
                args: &request.arguments,
                decision,
                rule: &rule,
                redacted: 0,
                latency_us: start.elapsed().as_micros() as u64,
                client_id: client,
            })
        };
        if observe {
            let decision = match action {
                Action::Allow => "allow",
                Action::Deny => "observe_deny",
                Action::RequireApproval => "observe_require_approval",
            };
            return record(decision);
        }
        let allowed = match action {
            Action::Allow => true,
            Action::Deny => false,
            Action::RequireApproval => {
                let schema_hash = self
                    .sessions
                    .pin(call.session.as_deref(), call.client_id.as_deref())
                    .and_then(|pin| pin.hashes.get(&request.tool).cloned())
                    .unwrap_or_default();
                let bound = crate::approval::bind_challenge(
                    request.clone(),
                    &self.policy.policy_hash(),
                    "wardgate",
                    &schema_hash,
                    std::time::Duration::from_secs(30),
                );
                record("require_approval") && self.approval.approve(&bound).await
            }
        };
        let decision = if allowed {
            "allow"
        } else if matches!(rule.as_str(), "egress_entropy" | "egress_budget") {
            "quarantine"
        } else {
            "deny"
        };
        record(decision) && allowed
    }
    fn configure_child(&self, cmd: &mut tokio::process::Command) -> anyhow::Result<()> {
        if self.policy.defaults().require_skill_lock {
            anyhow::ensure!(
                self.policy.skill_lock().is_some(),
                "require_skill_lock is set but skill.lock.json was not verified"
            );
        }
        sandbox::configure_with_network(
            cmd,
            &self.policy.sandbox(),
            self.require_sandbox,
            self.policy.network_granted(),
        )
    }
    fn verify_child_binary(&self, program: &Path) -> anyhow::Result<()> {
        if let Some(expected) = self.policy.sandbox().binary_sha256.as_deref() {
            sandbox::verify_binary_sha256(program, expected)?;
        }
        Ok(())
    }
    fn response(&self, bytes: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        self.response_in(bytes, None, None)
    }
    fn response_in(
        &self,
        bytes: Vec<u8>,
        session: Option<&str>,
        client_id: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        self.response_overlap(bytes, session, client_id, "")
            .map(|(out, _)| out)
    }
    fn response_overlap(
        &self,
        bytes: Vec<u8>,
        session: Option<&str>,
        client_id: Option<&str>,
        overlap: &str,
    ) -> anyhow::Result<(Vec<u8>, String)> {
        let start = std::time::Instant::now();
        let correlated = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| value.get("id").cloned())
            .and_then(|id| self.sessions.take(session, client_id, &id))
            .unwrap_or_default();
        let tool_name = if correlated.tool.is_empty() {
            ""
        } else {
            correlated.tool.as_str()
        };
        let audit_client = if correlated.client_id.is_empty() {
            client_id.unwrap_or("")
        } else {
            correlated.client_id.as_str()
        };
        let (redact, tools_list, max_description, pin, tools_call, output_drift, cross_call) =
            self.policy.with_defaults(|d| {
                (
                    d.redact_secrets_in_responses,
                    d.tools_list,
                    d.tools_list_max_description,
                    d.tools_list_pin.as_deref().map(str::to_owned),
                    d.tools_call,
                    d.output_drift,
                    d.cross_call_scan,
                )
            });
        let unicode_defaults = self.policy.with_defaults(|d| inspect::UnicodeInspect {
            mode: d.unicode_check,
            exemptions: d.unicode_exemptions.clone(),
        });
        let observe = self.observe_enabled();
        let mut data = bytes;
        let mut redacted = 0;
        let complete_json = data.first() == Some(&b'{') || data.first() == Some(&b'[');
        let session_overlap = if cross_call && overlap.is_empty() && !complete_json {
            self.sessions.response_window(session, client_id)
        } else {
            String::new()
        };
        let overlap = if overlap.is_empty() {
            session_overlap.as_str()
        } else {
            overlap
        };
        if self
            .policy
            .with_defaults(|d| d.sanitize_output || d.max_response_bytes.is_some())
        {
            let (max_bytes, allow) = self
                .policy
                .with_defaults(|d| (d.max_response_bytes, d.markdown_allow.clone()));
            match inspect::sanitize::sanitize_bytes(&data, max_bytes, &allow) {
                Ok(cleaned) => data = cleaned,
                Err(_) => {
                    return Err(anyhow::anyhow!("response sanitizer rejected payload"));
                }
            }
        }
        if let Ok(value) = serde_json::from_slice::<Value>(&data) {
            if let Ok(tools) = inspect::tools_from_list(&value) {
                let pin = crate::scaffold::pin_from_tools(&tools);
                let mut schemas = std::collections::HashMap::new();
                let mut hashes = std::collections::HashMap::new();
                for tool in &tools {
                    if let Some(name) = tool.get("name").and_then(Value::as_str) {
                        hashes.insert(name.to_owned(), crate::scaffold::schema_hash(tool));
                        if let Some(schema) =
                            tool.get("inputSchema").or_else(|| tool.get("input_schema"))
                        {
                            schemas.insert(name.to_owned(), schema.clone());
                        }
                    }
                }
                if let Some(path) = pin_path_from_policy(&self.policy) {
                    if inspect::verify_pin_file(Path::new(&path), &value).is_err()
                        && self.policy.pin_tools_enabled()
                        && !observe
                    {
                        data = serde_json::to_vec(&jsonrpc::error(
                            value.get("id").cloned().unwrap_or(Value::Null),
                            -32001,
                            "Denied by wardgate",
                        ))?;
                    }
                } else if let Some(previous) = self.sessions.pin(session, client_id) {
                    if self.policy.pin_tools_enabled()
                        && previous.merkle_root != pin.tools_merkle_root
                        && !observe
                    {
                        data = serde_json::to_vec(&jsonrpc::error(
                            value.get("id").cloned().unwrap_or(Value::Null),
                            -32001,
                            "Denied by wardgate",
                        ))?;
                    }
                }
                self.sessions.store_pin(
                    session,
                    client_id,
                    session::PinnedTools {
                        merkle_root: pin.tools_merkle_root,
                        schemas,
                        hashes,
                    },
                );
            }
            if self.policy.defaults().ifc {
                let text = String::from_utf8_lossy(&data);
                if scanner::response_with_overlap_cfg(data.clone(), overlap, &self.policy.secrets())
                    .map(|(_, n)| n > 0)
                    .unwrap_or(false)
                {
                    self.sessions.join_label(
                        session,
                        client_id,
                        crate::ifc::Label {
                            confidentiality: crate::ifc::Confidentiality::Secret,
                            integrity: crate::ifc::Integrity::Trusted,
                        },
                    );
                    self.sessions.remember_value(session, client_id, &text);
                }
            }
        }
        if redact || observe || cross_call {
            let (filtered, count) = self.policy.with_secrets(|secrets| {
                scanner::response_with_overlap_cfg(data.clone(), overlap, secrets)
            })?;
            redacted = count;
            if count > 0 {
                if redact || observe {
                    let decision = if observe { "observe_redact" } else { "redact" };
                    anyhow::ensure!(
                        self.record(Event {
                            session: session.unwrap_or("default"),
                            direction: "response",
                            tool: tool_name,
                            args: &Value::Null,
                            decision,
                            rule: "redact_secrets_in_responses",
                            redacted: count,
                            latency_us: start.elapsed().as_micros() as u64,
                            client_id: audit_client,
                        }),
                        "audit failure"
                    );
                    if !observe && redact {
                        data = filtered;
                    }
                }
                for name in self.policy.secret_source_rules() {
                    self.sessions.mark_taint(session, client_id, &name);
                }
            }
        }
        let (inspected, findings) = inspect::inspect_response_with(
            &data,
            tools_list,
            max_description,
            pin.as_deref(),
            &unicode_defaults,
            &|name| {
                let (mode, exemptions) = self.policy.unicode_for_tool(name);
                inspect::UnicodeInspect { mode, exemptions }
            },
        )?;
        if !findings.is_empty() {
            let rule = findings[0].rule;
            let block = inspect::findings_block(&findings);
            let decision = if block && !observe {
                "deny"
            } else if observe {
                "observe_deny"
            } else {
                "warn"
            };
            tracing::warn!(
                rule,
                count = findings.len(),
                "tools/list inspection finding"
            );
            self.record(Event {
                session: session.unwrap_or("default"),
                direction: "response",
                tool: "tools/list",
                args: &Value::Null,
                decision,
                rule,
                redacted,
                latency_us: start.elapsed().as_micros() as u64,
                client_id: audit_client,
            });
            if block && !observe {
                data = inspected;
            }
        }
        if tools_call != ResponseMode::Off {
            let unicode = if tool_name.is_empty() {
                unicode_defaults.clone()
            } else {
                let (mode, exemptions) = self.policy.unicode_for_tool(tool_name);
                inspect::UnicodeInspect { mode, exemptions }
            };
            let (inspected, findings) =
                inspect::inspect_tool_result_with(&data, tools_call, &unicode)?;
            if !findings.is_empty() {
                let rule = findings[0].rule;
                let sink = tool_name.is_empty() || crate::ifc::sink_tool(tool_name);
                let override_only = findings
                    .iter()
                    .all(|finding| finding.rule == "tools_call_override");
                let block = inspect::findings_block(&findings) && (sink || !override_only);
                let decision = if block && !observe {
                    "deny"
                } else if observe {
                    "observe_deny"
                } else if !sink && override_only {
                    "would_deny"
                } else {
                    "warn"
                };
                tracing::warn!(
                    rule,
                    count = findings.len(),
                    "tools/call inspection finding"
                );
                self.record(Event {
                    session: session.unwrap_or("default"),
                    direction: "response",
                    tool: if tool_name.is_empty() {
                        "tools/call"
                    } else {
                        tool_name
                    },
                    args: &Value::Null,
                    decision,
                    rule,
                    redacted,
                    latency_us: start.elapsed().as_micros() as u64,
                    client_id: audit_client,
                });
                if block && !observe {
                    data = inspected;
                }
            }
        }
        if output_drift != ResponseMode::Off {
            if let Ok(value) = serde_json::from_slice::<Value>(&data) {
                if value.get("result").is_some() && value.pointer("/result/tools").is_none() {
                    let shape = session::json_shape(value.get("result").unwrap_or(&Value::Null));
                    let drifted = if let Some(baseline) = self.policy.baseline() {
                        baseline.tools.get(tool_name).is_some_and(|entry| {
                            baseline::drift_for(baseline.schema_version, entry, &value)
                        })
                    } else if !tool_name.is_empty() {
                        self.sessions.observe_shape(tool_name, &shape).is_some()
                    } else {
                        false
                    };
                    if drifted {
                        let decision = match output_drift {
                            ResponseMode::Block if !observe => "deny",
                            _ if observe => "observe_deny",
                            _ => "warn",
                        };
                        self.record(Event {
                            session: session.unwrap_or("default"),
                            direction: "response",
                            tool: tool_name,
                            args: &Value::Null,
                            decision,
                            rule: "output_drift",
                            redacted,
                            latency_us: start.elapsed().as_micros() as u64,
                            client_id: audit_client,
                        });
                        if output_drift == ResponseMode::Block && !observe {
                            let id = value.get("id").cloned().unwrap_or(Value::Null);
                            data = serde_json::to_vec(&jsonrpc::error(
                                id,
                                -32001,
                                "Denied by wardgate",
                            ))?;
                        }
                    }
                }
            }
        }
        if cross_call {
            self.sessions
                .push_response(session, client_id, &String::from_utf8_lossy(&data));
        }
        let tail = scanner::tail_overlap(&data);
        Ok((data, tail))
    }
}
pub enum Disposition {
    Forward(Vec<u8>),
    Reply(Value),
    Drop,
}
pub async fn process(pipeline: &dyn GatewayPipeline, input: &[u8]) -> Disposition {
    process_in(pipeline, input, None).await
}
pub async fn process_in(
    pipeline: &dyn GatewayPipeline,
    input: &[u8],
    session: Option<&str>,
) -> Disposition {
    process_as(pipeline, input, session, None).await
}
pub async fn process_as(
    pipeline: &dyn GatewayPipeline,
    input: &[u8],
    session: Option<&str>,
    client_id: Option<&str>,
) -> Disposition {
    let Ok(message) = serde_json::from_slice::<Value>(input) else {
        return Disposition::Reply(jsonrpc::error(Value::Null, -32700, "Parse error"));
    };
    match jsonrpc::inspect(&message) {
        Err(e) => Disposition::Reply(e),
        Ok(jsonrpc::Frame::Response | jsonrpc::Frame::Lifecycle) => {
            if message.get("method").and_then(Value::as_str)
                == Some("notifications/tools/list_changed")
            {
                pipeline.tools_changed(session, client_id);
            }
            remember_passthrough(pipeline, &message, session, client_id);
            Disposition::Forward(message.to_string().into_bytes())
        }
        Ok(jsonrpc::Frame::Unknown { method, id }) => {
            if pipeline.method_allowed(&method, client_id) {
                remember_passthrough(pipeline, &message, session, client_id);
                Disposition::Forward(message.to_string().into_bytes())
            } else {
                pipeline.deny_method(session, client_id, &method, id.as_ref())
            }
        }
        Ok(jsonrpc::Frame::Call(call)) => {
            let mut call = *call;
            call.session = session.map(str::to_owned);
            call.client_id = client_id.filter(|c| !c.is_empty()).map(str::to_owned);
            if pipeline.authorize(&call).await {
                if let Some(id) = &call.id {
                    pipeline.remember_request(session, client_id, id, &call.request.tool);
                }
                Disposition::Forward(message.to_string().into_bytes())
            } else if let Some(id) = call.id {
                Disposition::Reply(jsonrpc::error(id, -32001, "Denied by wardgate"))
            } else {
                Disposition::Reply(jsonrpc::error(Value::Null, -32001, "Denied by wardgate"))
            }
        }
    }
}
fn pin_path_from_policy(policy: &PolicyEngine) -> Option<String> {
    policy.with_defaults(|d| d.tools_list_pin.clone())
}

fn remember_passthrough(
    pipeline: &dyn GatewayPipeline,
    message: &Value,
    session: Option<&str>,
    client_id: Option<&str>,
) {
    let Some(id) = message.get("id") else {
        return;
    };
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return;
    };
    let tool = if method == "tools/call" {
        message
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or(method)
    } else {
        method
    };
    pipeline.remember_request(session, client_id, id, tool);
}
