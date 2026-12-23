use super::schema::{Action, Policy, Rule};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Widened,
    Narrowed,
    Changed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyChange {
    pub kind: ChangeKind,
    pub path: String,
    pub detail: String,
}

pub fn diff_yaml(old: &str, new: &str) -> Result<Vec<PolicyChange>> {
    let old: Policy = serde_yaml::from_str(old)?;
    let new: Policy = serde_yaml::from_str(new)?;
    old.validate()?;
    new.validate()?;
    Ok(diff(&old, &new))
}

pub fn diff(old: &Policy, new: &Policy) -> Vec<PolicyChange> {
    let mut out = Vec::new();
    action_change(
        &mut out,
        "defaults.action",
        old.defaults.action,
        new.defaults.action,
    );
    limit_change(
        &mut out,
        "defaults.max_calls",
        old.defaults.max_calls,
        new.defaults.max_calls,
        true,
    );
    limit_change(
        &mut out,
        "defaults.max_payload_bytes",
        old.defaults.max_payload_bytes.map(|n| n as u64),
        new.defaults.max_payload_bytes.map(|n| n as u64),
        true,
    );
    limit_change(
        &mut out,
        "defaults.rate_per_second",
        old.defaults.rate_per_second.map(|n| n as u64),
        new.defaults.rate_per_second.map(|n| n as u64),
        true,
    );
    if old.defaults.redact_secrets_in_responses && !new.defaults.redact_secrets_in_responses {
        out.push(PolicyChange {
            kind: ChangeKind::Widened,
            path: "defaults.redact_secrets_in_responses".into(),
            detail: "response redaction disabled".into(),
        });
    } else if !old.defaults.redact_secrets_in_responses && new.defaults.redact_secrets_in_responses
    {
        out.push(PolicyChange {
            kind: ChangeKind::Narrowed,
            path: "defaults.redact_secrets_in_responses".into(),
            detail: "response redaction enabled".into(),
        });
    }
    let old_tools: BTreeMap<_, _> = old.tools.iter().map(|r| (r.name.as_str(), r)).collect();
    let new_tools: BTreeMap<_, _> = new.tools.iter().map(|r| (r.name.as_str(), r)).collect();
    for name in old_tools
        .keys()
        .chain(new_tools.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        match (old_tools.get(name), new_tools.get(name)) {
            (None, Some(rule)) => out.push(PolicyChange {
                kind: if rule.action == Action::Deny {
                    ChangeKind::Narrowed
                } else {
                    ChangeKind::Widened
                },
                path: format!("tools.{name}"),
                detail: format!("added rule with action {:?}", rule.action),
            }),
            (Some(_), None) => out.push(PolicyChange {
                kind: ChangeKind::Changed,
                path: format!("tools.{name}"),
                detail: "removed rule; later rules or defaults now apply".into(),
            }),
            (Some(a), Some(b)) => rule_diff(&mut out, name, a, b),
            (None, None) => {}
        }
    }
    out
}

fn rule_diff(out: &mut Vec<PolicyChange>, name: &str, old: &Rule, new: &Rule) {
    action_change(out, &format!("tools.{name}.action"), old.action, new.action);
    set_change(
        out,
        &format!("tools.{name}.path_allow"),
        &old.path_allow,
        &new.path_allow,
        true,
    );
    set_change(
        out,
        &format!("tools.{name}.path_deny"),
        &old.path_deny,
        &new.path_deny,
        false,
    );
    set_change(
        out,
        &format!("tools.{name}.domain_allow"),
        &old.domain_allow,
        &new.domain_allow,
        true,
    );
    set_change(
        out,
        &format!("tools.{name}.args_deny"),
        &old.args_deny,
        &new.args_deny,
        false,
    );
}

fn action_change(out: &mut Vec<PolicyChange>, path: &str, old: Action, new: Action) {
    if old == new {
        return;
    }
    let kind = match (old, new) {
        (Action::Deny, Action::Allow | Action::RequireApproval)
        | (Action::RequireApproval, Action::Allow) => ChangeKind::Widened,
        (Action::Allow, Action::Deny | Action::RequireApproval)
        | (Action::RequireApproval, Action::Deny) => ChangeKind::Narrowed,
        _ => ChangeKind::Changed,
    };
    out.push(PolicyChange {
        kind,
        path: path.into(),
        detail: format!("{old:?} -> {new:?}"),
    });
}

fn limit_change(
    out: &mut Vec<PolicyChange>,
    path: &str,
    old: Option<u64>,
    new: Option<u64>,
    higher_is_wider: bool,
) {
    if old == new {
        return;
    }
    let kind = match (old, new) {
        (Some(_), None) if higher_is_wider => ChangeKind::Widened,
        (None, Some(_)) if higher_is_wider => ChangeKind::Narrowed,
        (Some(a), Some(b)) if higher_is_wider && b > a => ChangeKind::Widened,
        (Some(a), Some(b)) if higher_is_wider && b < a => ChangeKind::Narrowed,
        _ => ChangeKind::Changed,
    };
    out.push(PolicyChange {
        kind,
        path: path.into(),
        detail: format!("{old:?} -> {new:?}"),
    });
}

fn set_change(
    out: &mut Vec<PolicyChange>,
    path: &str,
    old: &[String],
    new: &[String],
    added_is_wider: bool,
) {
    let old: BTreeSet<_> = old.iter().cloned().collect();
    let new: BTreeSet<_> = new.iter().cloned().collect();
    for item in new.difference(&old) {
        out.push(PolicyChange {
            kind: if added_is_wider {
                ChangeKind::Widened
            } else {
                ChangeKind::Narrowed
            },
            path: path.into(),
            detail: format!("added {item}"),
        });
    }
    for item in old.difference(&new) {
        out.push(PolicyChange {
            kind: if added_is_wider {
                ChangeKind::Narrowed
            } else {
                ChangeKind::Widened
            },
            path: path.into(),
            detail: format!("removed {item}"),
        });
    }
}
