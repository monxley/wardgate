use super::{Action, PolicyEngine};
use crate::scanner;
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct Case {
    pub name: Option<String>,
    #[serde(default = "default_method")]
    pub method: String,
    pub tool: Option<String>,
    #[serde(default)]
    pub arguments: Value,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub expect: Expect,
}

fn default_method() -> String {
    "tools/call".into()
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    Allow,
    Deny,
    Approval,
    RequireApproval,
    Redact,
}

#[derive(Debug)]
pub struct CaseResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

pub fn run_cases(engine: &PolicyEngine, cases: &[Case]) -> Vec<CaseResult> {
    cases
        .iter()
        .enumerate()
        .map(|(i, case)| run_one(engine, i, case))
        .collect()
}

fn run_one(engine: &PolicyEngine, index: usize, case: &Case) -> CaseResult {
    let name = case.name.clone().unwrap_or_else(|| format!("case-{index}"));
    match evaluate_case(engine, case) {
        Ok(detail) => CaseResult {
            name,
            ok: true,
            detail,
        },
        Err(e) => CaseResult {
            name,
            ok: false,
            detail: e.to_string(),
        },
    }
}

fn evaluate_case(engine: &PolicyEngine, case: &Case) -> Result<String> {
    if matches!(case.expect, Expect::Redact) {
        let response = case
            .response
            .clone()
            .ok_or_else(|| anyhow::anyhow!("redact cases require response"))?;
        let bytes = serde_json::to_vec(&response)?;
        let extra = engine.secrets();
        let (_, count) = scanner::response_with_overlap_cfg(bytes, "", &extra)?;
        ensure!(count > 0, "expected redaction, scanner found none");
        return Ok(format!("redacted {count}"));
    }
    let (tool, args) = if let Some(request) = &case.request {
        let method = request["method"].as_str().unwrap_or(&case.method);
        match method {
            "tools/call" => (
                request["params"]["name"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing tool name"))?
                    .to_owned(),
                request["params"]
                    .get("arguments")
                    .cloned()
                    .unwrap_or(Value::Object(Default::default())),
            ),
            "resources/read" => ("resources/read".into(), request["params"].clone()),
            other => anyhow::bail!("unsupported method {other}"),
        }
    } else {
        (
            case.tool
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing tool"))?,
            if case.arguments.is_null() {
                Value::Object(Default::default())
            } else {
                case.arguments.clone()
            },
        )
    };
    let extra = engine.secrets();
    if !scanner::pre_call_with(&args, &tool, &extra).is_empty()
        || !scanner::scan_with(&tool, &extra).is_empty()
    {
        ensure!(
            matches!(case.expect, Expect::Deny),
            "scanner denied the call"
        );
        return Ok("deny (scanner)".into());
    }
    let explained = engine.explain(&tool, &args);
    let expected = match case.expect {
        Expect::Allow => Action::Allow,
        Expect::Deny => Action::Deny,
        Expect::Approval | Expect::RequireApproval => Action::RequireApproval,
        Expect::Redact => unreachable!(),
    };
    ensure!(
        explained.action == expected,
        "expected {expected:?}, got {:?} ({})",
        explained.action,
        explained.reason
    );
    Ok(format!("{:?} via {}", explained.action, explained.rule_id))
}

pub fn load_cases(bytes: &[u8]) -> Result<Vec<Case>> {
    if let Ok(cases) = serde_json::from_slice::<Vec<Case>>(bytes) {
        return Ok(cases);
    }
    #[derive(Deserialize)]
    struct Wrapper {
        cases: Vec<Case>,
    }
    Ok(serde_json::from_slice::<Wrapper>(bytes)?.cases)
}
