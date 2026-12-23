pub mod http;
pub mod jsonrpc;
pub mod stdio;
use crate::{
    approval::ApprovalGate,
    audit::{AuditLog, Event},
    policy::{Action, PolicyEngine},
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
    fn response(&self, bytes: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        Ok(bytes)
    }
}
pub struct Gateway {
    pub policy: PolicyEngine,
    pub require_sandbox: bool,
    pub audit: Option<AuditLog>,
    pub approval: Box<dyn ApprovalGate>,
}
#[async_trait]
impl GatewayPipeline for Gateway {
    fn inspect_responses(&self) -> bool {
        self.policy.config().defaults.redact_secrets_in_responses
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
        let record = |decision| {
            if let Some(log) = &self.audit {
                if let Err(e) = log.record(Event {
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
                }) {
                    tracing::error!("audit failure: {e:#}");
                    return false;
                }
            }
            true
        };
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
        if !self.policy.config().defaults.redact_secrets_in_responses {
            return Ok(bytes);
        }
        let start = std::time::Instant::now();
        let (data, count) = scanner::response(bytes)?;
        if count > 0 {
            if let Some(log) = &self.audit {
                log.record(Event {
                    session: session.unwrap_or("default"),
                    direction: "response",
                    tool: "",
                    args: &Value::Null,
                    decision: "redact",
                    rule: "redact_secrets_in_responses",
                    redacted: count,
                    latency_us: start.elapsed().as_micros() as u64,
                })?;
            }
        }
        Ok(data)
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
                // Forward the same parsed representation that was checked, including for duplicate keys.
                Disposition::Forward(message.to_string().into_bytes())
            } else if let Some(id) = call.id {
                Disposition::Reply(jsonrpc::error(id, -32001, "Denied by wardgate"))
            } else {
                Disposition::Drop
            }
        }
    }
}
