use super::AuditEntry;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub entries: u64,
    pub decisions: BTreeMap<String, u64>,
    pub tools: BTreeMap<String, u64>,
    pub clients: BTreeMap<String, u64>,
    pub rules: BTreeMap<String, u64>,
    pub redactions: u64,
    pub observe_deny: u64,
}

pub fn load_entries(path: &Path) -> Result<Vec<AuditEntry>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut out = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        anyhow::ensure!(line.ends_with(b"\n"), "truncated audit tail");
        let entry: AuditEntry = serde_json::from_slice(&line[..line.len() - 1])
            .with_context(|| format!("invalid audit line {}", out.len() + 1))?;
        out.push(entry);
    }
    Ok(out)
}

pub fn summary(path: &Path) -> Result<Summary> {
    let mut summary = Summary::default();
    for entry in load_entries(path)? {
        summary.entries += 1;
        *summary.decisions.entry(entry.decision.clone()).or_default() += 1;
        if !entry.tool_name.is_empty() {
            *summary.tools.entry(entry.tool_name.clone()).or_default() += 1;
        }
        let client = if entry.client_id.is_empty() {
            entry.session_id.clone()
        } else {
            entry.client_id.clone()
        };
        *summary.clients.entry(client).or_default() += 1;
        *summary.rules.entry(entry.rule_id.clone()).or_default() += 1;
        summary.redactions += entry.redacted_count as u64;
        if entry.decision == "observe_deny" {
            summary.observe_deny += 1;
        }
    }
    Ok(summary)
}

pub fn export_jsonl(path: &Path) -> Result<String> {
    let mut out = String::new();
    for entry in load_entries(path)? {
        out.push_str(&serde_json::to_string(&entry)?);
        out.push('\n');
    }
    Ok(out)
}

pub fn export_sarif(path: &Path) -> Result<Value> {
    let entries = load_entries(path)?;
    let results: Vec<Value> = entries
        .iter()
        .filter(|e| {
            matches!(
                e.decision.as_str(),
                "deny" | "observe_deny" | "redact" | "observe_redact" | "require_approval" | "warn"
            )
        })
        .map(|e| {
            json!({
                "ruleId": e.rule_id,
                "level": match e.decision.as_str() {
                    "deny" => "error",
                    "observe_deny" | "require_approval" => "warning",
                    _ => "note",
                },
                "message": {"text": format!("{} {} {}", e.decision, e.tool_name, e.rule_id)},
                "properties": {
                    "seq": e.seq,
                    "session_id": e.session_id,
                    "client_id": e.client_id,
                    "decision": e.decision,
                    "tool_name": e.tool_name,
                }
            })
        })
        .collect();
    Ok(json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "wardgate", "informationUri": "https://github.com/monxley/wardgate"}},
            "results": results
        }]
    }))
}
