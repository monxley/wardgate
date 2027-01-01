use serde_json::json;
use wardgate::{
    approval::AutoDenyGate,
    inspect::{self, FindingAction, UnicodeInspect},
    policy::{
        schema::{ResponseMode, UnicodeCheckMode, UnicodeExemption},
        PolicyEngine,
    },
    transport::{Gateway, GatewayPipeline},
};

fn gate(yaml: &str) -> Gateway {
    let gate = Gateway {
        policy: PolicyEngine::from_yaml(yaml).unwrap(),
        approval: Box::new(AutoDenyGate),
        require_sandbox: false,
        audit: None,
        observe: false,
        metrics: Default::default(),
        policy_path: None,
        client_policies: Default::default(),
        failed_clients: Default::default(),
        sessions: Default::default(),
        otel: None,
    };
    gate.sessions.open_session(Some("default"), None);
    gate
}

#[test]
fn old_policy_without_unicode_fields_still_loads() {
    PolicyEngine::from_yaml(
        "version: 1\ndefaults: {action: allow, tools_call: block}\ntools: [{name: echo, action: allow}]",
    )
    .unwrap();
}

#[test]
fn per_tool_unicode_overrides_parse_and_resolve() {
    let engine = PolicyEngine::from_yaml(
        r#"
version: 1
defaults:
  action: allow
  tools_call: block
  unicode_check: inherit
tools:
  - {name: echo, action: allow, unicode_check: off}
  - {name: fetch_page, action: allow, unicode_check: warn, unicode_exemptions: [soft_hyphen, bom]}
  - {name: strict_tool, action: allow, unicode_check: block}
"#,
    )
    .unwrap();
    let (mode, exemptions) = engine.unicode_for_tool("echo");
    assert_eq!(mode, UnicodeCheckMode::Off);
    assert!(exemptions.is_empty());
    let (mode, exemptions) = engine.unicode_for_tool("fetch_page");
    assert_eq!(mode, UnicodeCheckMode::Warn);
    assert_eq!(
        exemptions,
        vec![UnicodeExemption::SoftHyphen, UnicodeExemption::Bom]
    );
    let (mode, _) = engine.unicode_for_tool("strict_tool");
    assert_eq!(mode, UnicodeCheckMode::Block);
}

#[test]
fn contextual_results_allow_persian_and_block_trojan_source() {
    let persian = json!({
        "jsonrpc":"2.0","id":1,
        "result":{"content":[{"type":"text","text":"می‌خواهم کتاب را بخوانم"}]}
    });
    let bytes = serde_json::to_vec(&persian).unwrap();
    let (out, findings) = inspect::inspect_tool_result(&bytes, ResponseMode::Block).unwrap();
    assert!(findings.is_empty());
    assert_eq!(out, bytes);

    let trojan = json!({
        "jsonrpc":"2.0","id":1,
        "result":{"content":[{"type":"text","text":"user\u{202E}nimda"}]}
    });
    let bytes = serde_json::to_vec(&trojan).unwrap();
    let (blocked, findings) = inspect::inspect_tool_result(&bytes, ResponseMode::Block).unwrap();
    assert!(findings.iter().any(|f| f.rule == "tools_call_unicode"));
    assert!(findings.iter().any(|f| f.action == FindingAction::Block));
    let v: serde_json::Value = serde_json::from_slice(&blocked).unwrap();
    assert_eq!(v["error"]["code"], -32001);
}

#[test]
fn unicode_exemption_can_suppress_named_class() {
    let poisoned = json!({
        "jsonrpc":"2.0","id":1,
        "result":{"content":[{"type":"text","text":"ad\u{200C}min"}]}
    });
    let bytes = serde_json::to_vec(&poisoned).unwrap();
    let unicode = UnicodeInspect {
        mode: UnicodeCheckMode::Inherit,
        exemptions: vec![UnicodeExemption::Zwnj],
    };
    let (out, findings) =
        inspect::inspect_tool_result_with(&bytes, ResponseMode::Block, &unicode).unwrap();
    assert!(findings.is_empty());
    assert_eq!(out, bytes);
}

#[tokio::test]
async fn gateway_allows_multilingual_tool_results() {
    let gateway = gate(
        "version: 1\ndefaults: {action: allow, tools_call: block}\ntools: [{name: echo, action: allow}]",
    );
    let out = gateway
        .response(
            json!({
                "jsonrpc":"2.0","id":1,
                "result":{"content":[{"type":"text","text":"می‌خواهم 👩‍💻 नमस्ते"}]}
            })
            .to_string()
            .into_bytes(),
        )
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(v.get("error").is_none());
}

#[tokio::test]
async fn gateway_per_tool_unicode_off_forwards_bidi() {
    let gateway: Gateway = gate(
        r#"
version: 1
defaults: {action: allow, tools_call: block}
tools:
  - {name: echo, action: allow, unicode_check: off}
"#,
    );
    gateway.sessions.open_session(Some("s"), None);
    let call = json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}});
    assert!(matches!(
        wardgate::transport::process_in(&gateway, call.to_string().as_bytes(), Some("s")).await,
        wardgate::transport::Disposition::Forward(_)
    ));
    let out = gateway
        .response_in(
            json!({
                "jsonrpc":"2.0","id":7,
                "result":{"content":[{"type":"text","text":"hello\u{202E}"}]}
            })
            .to_string()
            .into_bytes(),
            Some("s"),
            None,
        )
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains('\u{202E}'));
    assert!(!text.contains("-32001"));
}

#[tokio::test]
async fn gateway_warn_severity_bom_does_not_block() {
    let gateway = gate(
        "version: 1\ndefaults: {action: allow, tools_call: block}\ntools: [{name: echo, action: allow}]",
    );
    let out = gateway
        .response(
            json!({
                "jsonrpc":"2.0","id":1,
                "result":{"content":[{"type":"text","text":"\u{FEFF}hello"}]}
            })
            .to_string()
            .into_bytes(),
        )
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("hello"));
    assert!(!text.contains("-32001"));
}
