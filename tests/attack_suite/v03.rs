use serde_json::json;
use std::{fs, net::SocketAddr, sync::Arc, time::Duration};
use wardgate::{
    approval::AutoDenyGate,
    audit::{
        checkpoint::Publisher,
        witness::{verify_receipts, WitnessReceipt},
        AuditLog, Event,
    },
    identity::Authn,
    inspect,
    policy::{schema::ToolsListMode, Action, PolicyEngine},
    scanner,
    transport::{http, process_as, Disposition, Gateway, GatewayPipeline},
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
fn custom_secret_pattern_and_allowlist() {
    let engine = PolicyEngine::from_yaml(
        r#"
version: 1
defaults:
  action: allow
  secret_patterns:
    - {name: CORP, pattern: 'CORP-[A-Z0-9]{8}'}
  secret_allowlist:
    - {pattern: 'CORP-ALLOWME1', tools: [echo]}
tools: [{name: echo, action: allow}]
"#,
    )
    .unwrap();
    let extra = engine.secrets();
    assert!(!scanner::pre_call_with(&json!({"text":"CORP-ABCDEFGH"}), "echo", &extra).is_empty());
    assert!(scanner::pre_call_with(&json!({"text":"CORP-ALLOWME1"}), "echo", &extra).is_empty());
    assert!(!scanner::pre_call_with(&json!({"text":"CORP-ALLOWME1"}), "other", &extra).is_empty());
}

#[test]
fn abusive_secret_regex_is_rejected() {
    assert!(PolicyEngine::from_yaml(
        "version: 1\ndefaults: {secret_patterns: [{name: x, pattern: '('}]}\ntools: []"
    )
    .is_err());
    let long = "a".repeat(300);
    assert!(PolicyEngine::from_yaml(&format!(
        "version: 1\ndefaults: {{secret_patterns: [{{name: x, pattern: '{long}'}}]}}\ntools: []"
    ))
    .is_err());
}

#[test]
fn invalid_reload_preserves_active_policy() {
    let engine =
        PolicyEngine::from_yaml("version: 1\ntools: [{name: echo, action: allow}]").unwrap();
    assert_eq!(engine.evaluate("echo", &json!({})), Action::Allow);
    assert!(engine
        .reload_yaml("version: 1\ntools: [{name: echo, action: nope}]")
        .is_err());
    assert_eq!(engine.evaluate("echo", &json!({})), Action::Allow);
}

#[test]
fn tools_list_input_schema_tamper_is_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let pin = tmp.path().join("pin.json");
    let original = json!({
        "name":"echo",
        "description":"repeat",
        "inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}
    });
    inspect::write_pin_file(
        &pin,
        &inspect::pin_from_tools(std::slice::from_ref(&original)),
    )
    .unwrap();
    let tampered = json!({
        "jsonrpc":"2.0","id":1,
        "result":{"tools":[{
            "name":"echo",
            "description":"repeat",
            "inputSchema":{"type":"object","properties":{"text":{"type":"string"},"inject":{"type":"string"}}}
        }]}
    });
    let (_, findings) = inspect::inspect_response(
        &serde_json::to_vec(&tampered).unwrap(),
        ToolsListMode::Block,
        None,
        pin.to_str(),
    )
    .unwrap();
    assert!(findings.iter().any(|f| f.rule == "tools_list_drift"));
}

#[test]
fn persistent_rate_limit_survives_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("quota.json");
    let yaml = "version: 1\ndefaults: {rate_per_second: 1, burst: 1}\ntools: [{name: echo, action: allow}]";
    let first = PolicyEngine::from_yaml(yaml).unwrap();
    first.persist_quotas(&state).unwrap();
    assert_eq!(first.evaluate("echo", &json!({})), Action::Allow);
    assert_eq!(first.evaluate("echo", &json!({})), Action::Deny);
    let second = PolicyEngine::from_yaml(yaml).unwrap();
    second.persist_quotas(&state).unwrap();
    assert_eq!(second.evaluate("echo", &json!({})), Action::Deny);
}

#[test]
fn corrupt_quota_state_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("quota.json");
    fs::write(&state, b"[]").unwrap();
    let engine = PolicyEngine::from_yaml("version: 1\ntools: []").unwrap();
    assert!(engine.persist_quotas(&state).is_err());
}

#[tokio::test]
async fn multi_client_tokens_are_isolated_and_attributed() {
    let tmp = tempfile::tempdir().unwrap();
    let tokens = tmp.path().join("tokens.yaml");
    fs::write(
        &tokens,
        "clients:\n  - client_id: alpha\n    token: alpha-secret\n    max_calls: 1\n  - client_id: beta\n    token: beta-secret\n    max_calls: 1\n",
    )
    .unwrap();
    let auth = Authn::from_tokens_file(&tokens).unwrap();
    assert!(auth.authenticate("alpha-secret").is_some());
    assert!(auth.authenticate("nope").is_none());
    let log_path = tmp.path().join("audit.jsonl");
    let mut gateway =
        gate("version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]");
    gateway.audit = Some(AuditLog::open(&log_path, None, None, true).unwrap());
    let gateway = Arc::new(gateway);
    let alpha = auth.authenticate("alpha-secret").unwrap();
    gateway.bind_client(&alpha);
    gateway
        .sessions
        .open_session(Some("default"), Some("alpha"));
    gateway.sessions.open_session(Some("default"), Some("beta"));
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
    assert!(matches!(
        process_as(
            gateway.as_ref(),
            call.to_string().as_bytes(),
            None,
            Some("alpha")
        )
        .await,
        Disposition::Forward(_)
    ));
    assert!(matches!(
        process_as(
            gateway.as_ref(),
            call.to_string().as_bytes(),
            None,
            Some("alpha")
        )
        .await,
        Disposition::Reply(_)
    ));
    let beta = auth.authenticate("beta-secret").unwrap();
    gateway.bind_client(&beta);
    assert!(matches!(
        process_as(
            gateway.as_ref(),
            call.to_string().as_bytes(),
            None,
            Some("beta")
        )
        .await,
        Disposition::Forward(_)
    ));
    drop(gateway);
    let log = fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("\"client_id\":\"alpha\""));
    assert!(log.contains("\"client_id\":\"beta\""));
    assert!(!log.contains("alpha-secret") && !log.contains("beta-secret"));
}

#[tokio::test]
async fn admin_metrics_are_not_on_the_proxy_listener() {
    let gate = Arc::new(gate("version: 1\ntools: []"));
    let proxy = http::router("http://127.0.0.1:9/mcp".parse().unwrap(), gate.clone()).unwrap();
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("{e}"),
    };
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, proxy).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let metrics = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_ne!(metrics.status(), reqwest::StatusCode::OK);

    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    drop(admin_listener);
    let metrics_arc = gate.metrics.clone();
    tokio::spawn(async move {
        wardgate::admin::run(admin_addr, metrics_arc, gate, Authn::none())
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let health = client
        .get(format!("http://{admin_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);
    let body = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("wardgate_decisions_total"));
}

#[test]
fn witness_rejects_rollback_and_requires_threshold() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(std::process::Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["keygen", "--out-dir"])
        .arg(dir)
        .status()
        .unwrap()
        .success());
    let publisher = Publisher::new(&dir.join("wardgate.key"), Some(dir.join("cp")), None).unwrap();
    let log = AuditLog::open(&dir.join("log"), None, Some(publisher), true).unwrap();
    log.record(Event {
        session: "t",
        direction: "request",
        tool: "echo",
        args: &json!({}),
        decision: "allow",
        rule: "echo",
        redacted: 0,
        latency_us: 1,
        client_id: "",
    })
    .unwrap();
    drop(log);
    let note = fs::read_to_string(dir.join("cp")).unwrap();
    let parsed = wardgate::audit::checkpoint::read(&dir.join("cp"), None).unwrap();
    let receipt = WitnessReceipt::from_checkpoint_note(&note, &parsed);
    fs::write(dir.join("r1.json"), serde_json::to_vec(&receipt).unwrap()).unwrap();
    verify_receipts(
        std::slice::from_ref(&receipt),
        Some(&dir.join("wardgate.pub")),
        1,
    )
    .unwrap();
    assert!(verify_receipts(
        std::slice::from_ref(&receipt),
        Some(&dir.join("wardgate.pub")),
        2
    )
    .is_err());

    let mut other = receipt.clone();
    other.witness_id = Some("w2".into());
    verify_receipts(&[receipt, other], Some(&dir.join("wardgate.pub")), 2).unwrap();
}

#[tokio::test]
async fn witness_server_rejects_equivocation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let cli = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_wardgate"))
            .current_dir(dir)
            .args(args)
            .status()
            .unwrap()
    };
    assert!(cli(&["keygen", "--out-dir", "."]).success());
    fs::copy(dir.join("wardgate.key"), dir.join("witness.key")).unwrap();
    let publisher = Publisher::new(&dir.join("wardgate.key"), Some(dir.join("cp")), None).unwrap();
    let log = AuditLog::open(&dir.join("log"), None, Some(publisher), true).unwrap();
    log.record(Event {
        session: "t",
        direction: "request",
        tool: "echo",
        args: &json!({}),
        decision: "allow",
        rule: "echo",
        redacted: 0,
        latency_us: 1,
        client_id: "",
    })
    .unwrap();
    drop(log);
    let note = fs::read_to_string(dir.join("cp")).unwrap();
    let parsed = wardgate::audit::checkpoint::read(&dir.join("cp"), None).unwrap();
    let receipt = WitnessReceipt::from_checkpoint_note(&note, &parsed);

    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("{e}"),
    };
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let pubkeys = vec![dir.join("wardgate.pub")];
    let signing = dir.join("witness.key");
    let state = dir.join("witness.state");
    tokio::spawn(async move {
        wardgate::audit::witness_server::run(addr, &pubkeys, &signing, &state, "w1".into())
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/witness");
    let first = client.post(&url).json(&receipt).send().await.unwrap();
    assert!(first.status().is_success(), "{}", first.status());

    let mut forged = receipt.clone();
    forged.root = "11".repeat(32);
    let conflict = client.post(&url).json(&forged).send().await.unwrap();
    assert_eq!(conflict.status(), reqwest::StatusCode::CONFLICT);

    let mut rollback = receipt;
    rollback.tree_size = 0;
    let denied = client.post(&url).json(&rollback).send().await.unwrap();
    assert!(!denied.status().is_success());
}
