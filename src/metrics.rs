use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub allow: AtomicU64,
    pub deny: AtomicU64,
    pub approval: AtomicU64,
    pub redact: AtomicU64,
    pub observe: AtomicU64,
    pub reload_ok: AtomicU64,
    pub reload_fail: AtomicU64,
    pub degraded_sandbox: AtomicU64,
}

impl Metrics {
    pub fn inc_decision(&self, decision: &str) {
        let counter = match decision {
            "allow" => &self.allow,
            "deny" | "quarantine" => &self.deny,
            "require_approval" => &self.approval,
            "redact" | "observe_redact" => &self.redact,
            "observe_deny" | "observe_require_approval" => &self.observe,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    pub fn render(&self) -> String {
        format!(
            "# TYPE wardgate_decisions_total counter\n\
             wardgate_decisions_total{{decision=\"allow\"}} {}\n\
             wardgate_decisions_total{{decision=\"deny\"}} {}\n\
             wardgate_decisions_total{{decision=\"require_approval\"}} {}\n\
             wardgate_decisions_total{{decision=\"redact\"}} {}\n\
             wardgate_decisions_total{{decision=\"observe\"}} {}\n\
             # TYPE wardgate_policy_reload_total counter\n\
             wardgate_policy_reload_total{{result=\"ok\"}} {}\n\
             wardgate_policy_reload_total{{result=\"fail\"}} {}\n\
             # TYPE wardgate_degraded_sandbox_total counter\n\
             wardgate_degraded_sandbox_total {}\n",
            self.allow.load(Ordering::Relaxed),
            self.deny.load(Ordering::Relaxed),
            self.approval.load(Ordering::Relaxed),
            self.redact.load(Ordering::Relaxed),
            self.observe.load(Ordering::Relaxed),
            self.reload_ok.load(Ordering::Relaxed),
            self.reload_fail.load(Ordering::Relaxed),
            self.degraded_sandbox.load(Ordering::Relaxed),
        )
    }
}
