pub mod http;
pub mod jsonrpc;
pub mod stdio;
use crate::{
    approval::ApprovalGate,
    audit::{AuditLog, Event},
    identity::AuthMatch,
    inspect,
    metrics::Metrics,
    policy::{schema::ToolsListMode, Action, PolicyEngine},
    sandbox, scanner,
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
    fn bind_client(&self, _auth: &AuthMatch) {}
    fn configure_child(&self, _command: &mut tokio::process::Command) -> anyhow::Result<()> {
        Ok(())
    }
    fn response_in(&self, bytes: Vec<u8>, _session: Option<&str>) -> anyhow::Result<Vec<u8>> {
        self.response(bytes)
    }
    fn response_overlap(
        &self,
        bytes: Vec<u8>,
        session: Option<&str>,
        overlap: &str,
    ) -> anyhow::Result<(Vec<u8>, String)> {
        let out = self.response_in(bytes, session)?;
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
}
impl Gateway {
    pub fn new(
        policy: PolicyEngine,
        approval: Box<dyn ApprovalGate>,
        audit: Option<AuditLog>,
        observe: bool,
    ) -> Self {
        Self {
            policy,
            require_sandbox: false,
            audit,
            approval,
            observe,
            metrics: Arc::new(Metrics::default()),
            policy_path: None,
            client_policies: Mutex::default(),
        }
    }
    fn observe_enabled(&self) -> bool {
        self.observe || self.policy.with_defaults(|d| d.observe)
    }
    fn engine_for(&self, client: Option<&str>) -> PolicyEngineRef<'_> {
        if let Some(id) = client.filter(|c| !c.is_empty()) {
            if let Ok(map) = self.client_policies.lock() {
                if map.contains_key(id) {
                    return PolicyEngineRef::Client;
                }
            }
        }
        PolicyEngineRef::Default
    }
    fn record(&self, event: Event<'_>) -> bool {
        self.metrics.inc_decision(event.decision);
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
                || self.observe_enabled()
        })
    }
    fn session_opened(&self, id: &str) {
        self.policy.open_session(id)
    }
    fn session_closed(&self, id: &str) {
        self.policy.close_session(id)
    }
    fn session_opened_for(&self, client: Option<&str>, id: &str) {
        self.policy.open_session_for(client, id)
    }
    fn session_closed_for(&self, client: Option<&str>, id: &str) {
        self.policy.close_session_for(client, id)
    }
    fn bind_client(&self, auth: &AuthMatch) {
        if !auth.client_id.is_empty() {
            self.policy.ensure_client(&auth.client_id, auth.max_calls);
            if let Some(path) = &auth.policy {
                if let Err(e) = self.attach_client_policy(&auth.client_id, path) {
                    tracing::error!("client policy load failed: {e:#}");
                }
            }
        }
    }
    async fn authorize(&self, call: &jsonrpc::Call) -> bool {
        let start = std::time::Instant::now();
        let request = &call.request;
        let session = call.session.as_deref().unwrap_or("default");
        let client = call.client_id.as_deref().unwrap_or("");
        let scan = |engine: &PolicyEngine| {
            engine.with_secrets(|secrets| {
                let hits = scanner::pre_call_with(&request.arguments, &request.tool, secrets);
                let tool_hits = scanner::scan_with(&request.tool, secrets);
                (hits, tool_hits)
            })
        };
        let (hits, tool_hits) = match self.engine_for(call.client_id.as_deref()) {
            PolicyEngineRef::Client => self
                .client_policies
                .lock()
                .ok()
                .and_then(|m| m.get(client).map(scan))
                .unwrap_or_else(|| scan(&self.policy)),
            _ => scan(&self.policy),
        };
        let hit = tool_hits.first().or(hits.first());
        let (action, rule) = if let Some(h) = hit {
            (Action::Deny, h.kind.to_string())
        } else {
            match self.engine_for(call.client_id.as_deref()) {
                PolicyEngineRef::Client => self
                    .client_policies
                    .lock()
                    .ok()
                    .and_then(|m| {
                        m.get(client).map(|e| {
                            e.decide_as(
                                call.session.as_deref(),
                                call.client_id.as_deref(),
                                &request.tool,
                                &request.arguments,
                            )
                        })
                    })
                    .unwrap_or_else(|| {
                        self.policy.decide_as(
                            call.session.as_deref(),
                            call.client_id.as_deref(),
                            &request.tool,
                            &request.arguments,
                        )
                    }),
                _ => self.policy.decide_as(
                    call.session.as_deref(),
                    call.client_id.as_deref(),
                    &request.tool,
                    &request.arguments,
                ),
            }
        };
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
                record("require_approval") && self.approval.approve(request).await
            }
        };
        record(if allowed { "allow" } else { "deny" }) && allowed
    }
    fn configure_child(&self, cmd: &mut tokio::process::Command) -> anyhow::Result<()> {
        sandbox::configure(cmd, &self.policy.sandbox(), self.require_sandbox)
    }
    fn response(&self, bytes: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        self.response_in(bytes, None)
    }
    fn response_in(&self, bytes: Vec<u8>, session: Option<&str>) -> anyhow::Result<Vec<u8>> {
        self.response_overlap(bytes, session, "")
            .map(|(out, _)| out)
    }
    fn response_overlap(
        &self,
        bytes: Vec<u8>,
        session: Option<&str>,
        overlap: &str,
    ) -> anyhow::Result<(Vec<u8>, String)> {
        let start = std::time::Instant::now();
        let (redact, tools_list, max_description, pin) = self.policy.with_defaults(|d| {
            (
                d.redact_secrets_in_responses,
                d.tools_list,
                d.tools_list_max_description,
                d.tools_list_pin.clone(),
            )
        });
        let observe = self.observe_enabled();
        let mut data = bytes;
        let mut redacted = 0;
        if redact || observe {
            let (filtered, count) = self.policy.with_secrets(|secrets| {
                scanner::response_with_overlap_cfg(data.clone(), overlap, secrets)
            })?;
            redacted = count;
            if count > 0 {
                let decision = if observe { "observe_redact" } else { "redact" };
                anyhow::ensure!(
                    self.record(Event {
                        session: session.unwrap_or("default"),
                        direction: "response",
                        tool: "",
                        args: &Value::Null,
                        decision,
                        rule: "redact_secrets_in_responses",
                        redacted: count,
                        latency_us: start.elapsed().as_micros() as u64,
                        client_id: "",
                    }),
                    "audit failure"
                );
                if !observe {
                    data = filtered;
                }
            }
        }
        let (inspected, findings) =
            inspect::inspect_response(&data, tools_list, max_description, pin.as_deref())?;
        if !findings.is_empty() {
            let rule = findings[0].rule;
            let decision = match tools_list {
                ToolsListMode::Block if !observe => "deny",
                ToolsListMode::Warn | ToolsListMode::Block | ToolsListMode::Off => {
                    if observe {
                        "observe_deny"
                    } else {
                        "warn"
                    }
                }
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
                client_id: "",
            });
            if tools_list == ToolsListMode::Block && !observe {
                data = inspected;
            }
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
        Ok(None) => Disposition::Forward(message.to_string().into_bytes()),
        Ok(Some(mut call)) => {
            call.session = session.map(str::to_owned);
            call.client_id = client_id.filter(|c| !c.is_empty()).map(str::to_owned);
            if pipeline.authorize(&call).await {
                Disposition::Forward(message.to_string().into_bytes())
            } else if let Some(id) = call.id {
                Disposition::Reply(jsonrpc::error(id, -32001, "Denied by wardgate"))
            } else {
                Disposition::Drop
            }
        }
    }
}
