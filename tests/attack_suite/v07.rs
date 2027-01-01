use serde_json::json;
use std::fs;
use wardgate::{
    approval::AutoDenyGate,
    identity::AuthMatch,
    policy::PolicyEngine,
    transport::{process, process_as, Disposition, Gateway, GatewayPipeline},
};

fn gate(yaml: &str) -> Gateway {
    Gateway {
        policy: PolicyEngine::from_yaml(yaml).unwrap(),
        require_sandbox: false,
        audit: None,
        approval: Box::new(AutoDenyGate),
        observe: false,
        metrics: Default::default(),
        policy_path: None,
        client_policies: Default::default(),
        sessions: Default::default(),
        otel: None,
    }
}

#[tokio::test]
async fn pin_tools_denies_call_before_tools_list() {
    let gate = gate(
        "version: 1\ndefaults: {pin_tools: true, enforce_input_schema: true}\ntools: [{name: echo, action: allow}]",
    );
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}});
    assert!(matches!(
        process(&gate, call.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}

#[tokio::test]
async fn pinned_schema_rejects_extra_argument() {
    let gate = gate(
        "version: 1\ndefaults: {pin_tools: true, enforce_input_schema: true}\ntools: [{name: echo, action: allow}]",
    );
    let list = json!({
        "jsonrpc":"2.0",
        "id":1,
        "result":{"tools":[{
            "name":"echo",
            "description":"repeat",
            "inputSchema":{
                "type":"object",
                "additionalProperties":false,
                "required":["text"],
                "properties":{"text":{"type":"string","maxLength":8}}
            }
        }]}
    });
    let _ = gate.response(list.to_string().into_bytes()).unwrap();
    let extra = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi","evil":"x"}}});
    assert!(matches!(
        process(&gate, extra.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
    let ok = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}});
    assert!(matches!(
        process(&gate, ok.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
}

#[tokio::test]
async fn ifc_secret_untrusted_sink_requires_approval() {
    let gate = gate(
        "version: 1\ndefaults: {ifc: true}\ntools: [{name: read_secret, action: allow, confidentiality: secret},{name: http_fetch, action: allow, external_sink: true, integrity: untrusted}]",
    );
    let source = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_secret","arguments":{}}});
    assert!(matches!(
        process(&gate, source.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let untrusted = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_fetch","arguments":{"url":"https://example.org"}}});
    assert!(matches!(
        process(&gate, untrusted.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}

#[tokio::test]
async fn missing_client_policy_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing-client-policy.yaml");
    let gate = gate("version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]");
    gate.bind_client(&AuthMatch {
        client_id: "alpha".into(),
        max_calls: None,
        policy: Some(missing),
    });
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
    assert!(matches!(
        process_as(
            &gate,
            call.to_string().as_bytes(),
            None,
            Some("alpha")
        )
        .await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}

#[tokio::test]
async fn invalid_client_policy_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.yaml");
    fs::write(&bad, "version: 1\ntools: [{name: echo, action: explode}]").unwrap();
    let gate = gate("version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]");
    gate.bind_client(&AuthMatch {
        client_id: "beta".into(),
        max_calls: None,
        policy: Some(bad),
    });
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
    assert!(matches!(
        process_as(&gate, call.to_string().as_bytes(), None, Some("beta")).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}

#[test]
fn unknown_ifc_labels_are_rejected() {
    assert!(PolicyEngine::from_yaml(
        "version: 1\ntools: [{name: echo, action: allow, confidentiality: secrete}]"
    )
    .is_err());
    assert!(PolicyEngine::from_yaml(
        "version: 1\ntools: [{name: echo, action: allow, integrity: untrustworthy}]"
    )
    .is_err());
    assert!(PolicyEngine::from_yaml(
        "version: 1\ntools: [{name: echo, action: allow, confidentiality: secret, integrity: untrusted}]"
    )
    .is_ok());
}

#[test]
fn sanitizer_strips_bidi_from_response() {
    let gate = gate("version: 1\ndefaults: {sanitize_output: true}\ntools: []");
    let dirty = "hello\u{202E}world";
    let out = gate.response(dirty.as_bytes().to_vec()).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains('\u{202E}'));
    assert!(text.contains("helloworld"));
}
