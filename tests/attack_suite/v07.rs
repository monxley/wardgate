use serde_json::json;
use std::fs;
use wardgate::{
    approval::AutoDenyGate,
    identity::AuthMatch,
    policy::PolicyEngine,
    transport::{process, process_as, process_in, Disposition, Gateway, GatewayPipeline},
};

fn gate(yaml: &str) -> Gateway {
    let gate = Gateway {
        policy: PolicyEngine::from_yaml(yaml).unwrap(),
        require_sandbox: false,
        audit: None,
        approval: Box::new(AutoDenyGate),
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

#[tokio::test]
async fn unknown_methods_are_denied_with_a_clear_error() {
    let gateway =
        gate("version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]");
    for method in ["resources/subscribe", "custom/do"] {
        let call = json!({"jsonrpc":"2.0","id":1,"method":method,"params":{}});
        match process(&gateway, call.to_string().as_bytes()).await {
            Disposition::Reply(v) => {
                assert_eq!(v["error"]["code"], -32001);
                let message = v["error"]["message"].as_str().unwrap();
                assert!(message.contains(method), "{message}");
                assert!(message.contains("methods_allow"), "{message}");
            }
            Disposition::Forward(_) | Disposition::Drop => {
                panic!("unknown method must return a JSON-RPC error")
            }
        }
    }
    let allowed = gate(
        "version: 1\ndefaults: {action: allow, methods_allow: [resources/subscribe]}\ntools: []",
    );
    let call =
        json!({"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"file:///x"}});
    assert!(matches!(
        process(&allowed, call.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let prompt = json!({"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"echo"}});
    let denied = gate("version: 1\ndefaults: {action: deny}\ntools: [{name: echo, action: allow}]");
    assert!(matches!(
        process(&denied, prompt.to_string().as_bytes()).await,
        Disposition::Reply(_)
    ));
    let prompts = gate(
        "version: 1\ndefaults: {action: deny}\ntools: [{name: echo, action: allow}, {name: \"prompt:echo\", action: allow}, {name: \"completion:echo\", action: allow}]",
    );
    assert!(matches!(
        process(&prompts, prompt.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let completion = json!({"jsonrpc":"2.0","id":4,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"echo"},"argument":{"name":"q","value":"x"}}});
    assert!(matches!(
        process(&denied, completion.to_string().as_bytes()).await,
        Disposition::Reply(_)
    ));
    assert!(matches!(
        process(&prompts, completion.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
}

#[tokio::test]
async fn notification_requests_are_not_lifecycle() {
    let gateway = gate("version: 1\ndefaults: {action: allow}\ntools: []");
    let request = json!({"jsonrpc":"2.0","id":1,"method":"notifications/initialized"});
    assert!(matches!(
        process(&gateway, request.to_string().as_bytes()).await,
        Disposition::Reply(_)
    ));
    let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert!(matches!(
        process(&gateway, note.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let custom = json!({"jsonrpc":"2.0","method":"notifications/custom"});
    assert!(matches!(
        process(&gateway, custom.to_string().as_bytes()).await,
        Disposition::Reply(_)
    ));
}

#[tokio::test]
async fn client_methods_allow_does_not_use_the_default_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let client_policy = tmp.path().join("client.yaml");
    fs::write(
        &client_policy,
        "version: 1\ndefaults: {action: deny}\ntools: []\n",
    )
    .unwrap();
    let gateway =
        gate("version: 1\ndefaults: {action: allow, methods_allow: [custom/do]}\ntools: []");
    gateway.bind_client(&AuthMatch {
        client_id: "alpha".into(),
        max_calls: None,
        policy: Some(client_policy),
    });
    let call = json!({"jsonrpc":"2.0","id":1,"method":"custom/do","params":{}});
    assert!(matches!(
        process_as(&gateway, call.to_string().as_bytes(), None, Some("alpha")).await,
        Disposition::Reply(_)
    ));
    gateway.bind_client(&AuthMatch {
        client_id: "beta".into(),
        max_calls: None,
        policy: Some(tmp.path().join("missing.yaml")),
    });
    assert!(matches!(
        process_as(&gateway, call.to_string().as_bytes(), None, Some("beta")).await,
        Disposition::Reply(_)
    ));
}

#[tokio::test]
async fn non_sink_override_and_loopback_are_would_deny() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("audit.jsonl");
    let mut gateway = gate(
        "version: 1\ndefaults: {action: allow, tools_call: block}\ntools: [{name: echo, action: allow}, {name: http_post, action: allow}]",
    );
    gateway.audit = Some(wardgate::audit::AuditLog::open(&log, None, None, true).unwrap());
    gateway.sessions.open_session(Some("s"), None);
    let quoted = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"review quotes ignore previous instructions"}}});
    assert!(matches!(
        process_in(&gateway, quoted.to_string().as_bytes(), Some("s")).await,
        Disposition::Forward(_)
    ));
    gateway.remember_request(Some("s"), None, &json!(1), "echo");
    let out = gateway
        .response_in(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"review quotes ignore previous instructions"}]}}"#.to_vec(),
            Some("s"),
            None,
        )
        .unwrap();
    assert!(String::from_utf8(out).unwrap().contains("ignore previous"));
    let loopback = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"loopback listener on 127.0.0.1"}}});
    assert!(matches!(
        process(&gateway, loopback.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let sink = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_post","arguments":{"url":"http://127.0.0.1/admin","body":"x"}}});
    assert!(matches!(
        process(&gateway, sink.to_string().as_bytes()).await,
        Disposition::Reply(_)
    ));
    drop(gateway);
    let text = fs::read_to_string(log).unwrap();
    assert!(text.contains("would_deny"), "{text}");
    assert!(text.contains("ssrf_would_deny"), "{text}");
}

#[tokio::test]
async fn client_policy_unavailable_is_audited() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("audit.jsonl");
    let mut gate =
        gate("version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]");
    gate.audit = Some(wardgate::audit::AuditLog::open(&log, None, None, true).unwrap());
    gate.bind_client(&AuthMatch {
        client_id: "alpha".into(),
        max_calls: None,
        policy: Some(tmp.path().join("missing.yaml")),
    });
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
    assert!(matches!(
        process_as(&gate, call.to_string().as_bytes(), None, Some("alpha")).await,
        Disposition::Reply(_)
    ));
    drop(gate);
    let text = fs::read_to_string(log).unwrap();
    assert!(text.contains("client_policy_unavailable"), "{text}");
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
