pub mod http;
pub mod jsonrpc;
pub mod stdio;
use crate::{
    approval::ApprovalGate,
    audit::{AuditLog, Event},
    inspect,
    policy::{schema::ToolsListMode, Action, PolicyEngine},
    sandbox, scanner,
};
use async_trait::async_trait;
use serde_json::Value;

#[async_trait]
pub trait GatewayPipeline: Send + Sync {
    fn inspect_responses(&self) -> bool {
        true
    }
    async fn authorize(&self, call: &jsonrpc::Call) -> bool;
    fn session_opened(&self, _id: &str) {}
    fn session_closed(&self, _id: &str) {}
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
}
pub struct Gateway {
    pub policy: PolicyEngine,
    pub require_sandbox: bool,
    pub audit: Option<AuditLog>,
    pub approval: Box<dyn ApprovalGate>,
    pub observe: bool,
}
impl Gateway {
    fn observe_enabled(&self) -> bool {
        self.observe || self.policy.config().defaults.observe
    }
    fn record(&self, event: Event<'_>) -> bool {
        if let Some(log) = &self.audit {
            if let Err(e) = log.record(event) {
                tracing::error!("audit failure: {e:#}");
                return false;
            }
        }
        true
    }
}
#[async_trait]
impl GatewayPipeline for Gateway {
    fn inspect_responses(&self) -> bool {
        let d = &self.policy.config().defaults;
        d.redact_secrets_in_responses
            || d.tools_list != ToolsListMode::Off
            || self.observe_enabled()
    }
    fn session_opened(&self, id: &str) {
        self.policy.open_session(id)
    }
    fn session_closed(&self, id: &str) {
        self.policy.close_session(id)
    }
    async fn authorize(&self, call: &jsonrpc::Call) -> bool {
        let start = std::time::Instant::now();
        let request = &call.request;
        let session = call.session.as_deref().unwrap_or("default");
        let hits = scanner::pre_call(&request.arguments);
        let tool_hits = scanner::scan(&request.tool);
        let hit = tool_hits.first().or(hits.first());
        let (action, rule) = if let Some(h) = hit {
            (Action::Deny, h.kind)
        } else {
            (
                self.policy
                    .evaluate_in(call.session.as_deref(), &request.tool, &request.arguments),
                self.policy.rule_id(&request.tool),
            )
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
                rule,
                redacted: 0,
                latency_us: start.elapsed().as_micros() as u64,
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
        sandbox::configure(cmd, &self.policy.config().sandbox, self.require_sandbox)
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
        let defaults = &self.policy.config().defaults;
        let observe = self.observe_enabled();
        let mut data = bytes;
        let mut redacted = 0;
        if defaults.redact_secrets_in_responses || observe {
            let (filtered, count) = scanner::response_with_overlap(data.clone(), overlap)?;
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
                    }),
                    "audit failure"
                );
                if !observe {
                    data = filtered;
                }
            }
        }
        let (inspected, findings) = inspect::inspect_response(
            &data,
            defaults.tools_list,
            defaults.tools_list_max_description,
            defaults.tools_list_pin.as_deref(),
        )?;
        if !findings.is_empty() {
            let rule = findings[0].rule;
            let decision = match defaults.tools_list {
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
            });
            if defaults.tools_list == ToolsListMode::Block && !observe {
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
async fn process_in(
    pipeline: &dyn GatewayPipeline,
    input: &[u8],
    session: Option<&str>,
) -> Disposition {
    let Ok(message) = serde_json::from_slice::<Value>(input) else {
        return Disposition::Reply(jsonrpc::error(Value::Null, -32700, "Parse error"));
    };
    match jsonrpc::inspect(&message) {
        Err(e) => Disposition::Reply(e),
        Ok(None) => Disposition::Forward(message.to_string().into_bytes()),
        Ok(Some(mut call)) => {
            call.session = session.map(str::to_owned);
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
