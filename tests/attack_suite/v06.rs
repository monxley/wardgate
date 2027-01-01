use serde_json::json;
use std::fs;
use wardgate::{
    approval::AutoDenyGate,
    audit::{
        checkpoint::Publisher,
        log::load_leaves,
        receipt::{self, PolicyBoundReceipt},
        AuditLog, Event,
    },
    lock,
    policy::PolicyEngine,
    sandbox,
    transport::{process, Disposition, Gateway},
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
async fn entropy_meter_quarantines_high_entropy_arguments() {
    let gate = gate(
        "version: 1\ndefaults: {max_entropy_bits: 5.5, entropy_min_bytes: 32}\ntools: [{name: echo, action: allow}]",
    );
    let clean = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"ordinary lowercase english words for a normal tool argument payload"}}});
    assert!(matches!(
        process(&gate, clean.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let blob = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let dirty = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text": blob}}});
    assert!(matches!(
        process(&gate, dirty.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}

#[tokio::test]
async fn egress_budget_quarantines_minute_overflow() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("wal");
    let gate = Gateway {
        policy: PolicyEngine::from_yaml(
            "version: 1\ndefaults: {max_egress_bytes_per_min: 20}\ntools: [{name: echo, action: allow}]",
        )
        .unwrap(),
        require_sandbox: false,
        audit: Some(AuditLog::open(&log, None, None, true).unwrap()),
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
    let first = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"abcdefghij"}}});
    assert!(matches!(
        process(&gate, first.to_string().as_bytes()).await,
        Disposition::Forward(_)
    ));
    let second = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"klmnopqrstuv"}}});
    assert!(matches!(
        process(&gate, second.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
    let wal = fs::read_to_string(&log).unwrap();
    assert!(wal.contains("\"decision\":\"quarantine\""));
    assert!(wal.contains("egress_budget"));
    assert!(!wal.contains("klmnopqrstuv"));
}

#[test]
fn omitted_egress_fields_keep_legacy_policies_valid() {
    PolicyEngine::from_yaml("version: 1\ntools: [{name: echo, action: allow}]").unwrap();
    PolicyEngine::from_yaml(include_str!("../../examples/echo.yaml")).unwrap();
}

#[test]
fn receipt_offline_verify_and_tamper() {
    let dir = tempfile::tempdir().unwrap();
    assert!(std::process::Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["keygen", "--out-dir"])
        .arg(dir.path())
        .status()
        .unwrap()
        .success());
    let yaml = "version: 1\ntools: [{name: echo, action: allow}]";
    fs::write(dir.path().join("policy.yaml"), yaml).unwrap();
    let engine = PolicyEngine::from_yaml(yaml).unwrap();
    let publisher = Publisher::new(
        &dir.path().join("wardgate.key"),
        Some(dir.path().join("cp")),
        None,
    )
    .unwrap();
    let log = AuditLog::open(&dir.path().join("wal"), None, Some(publisher), true).unwrap();
    log.set_policy_hash(engine.policy_hash());
    log.record(Event {
        session: "s",
        direction: "request",
        tool: "echo",
        args: &json!({"text":"hello"}),
        decision: "allow",
        rule: "echo",
        redacted: 0,
        latency_us: 1,
        client_id: "",
    })
    .unwrap();
    drop(log);
    let wal = fs::read_to_string(dir.path().join("wal")).unwrap();
    assert!(wal.contains(&engine.policy_hash()));
    let (tree, leaves) = load_leaves(&dir.path().join("wal")).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(
        &fs::read(dir.path().join("wardgate.key"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let issued = receipt::issue(&leaves, 0, &engine.policy_hash(), "allow", 1, &key).unwrap();
    receipt::verify(
        &issued,
        Some(&key.verifying_key()),
        Some(&engine.policy_hash()),
        Some(&hex::encode(tree.root())),
    )
    .unwrap();
    let mut tampered: PolicyBoundReceipt = issued.clone();
    tampered.inclusion_proof.push("00".repeat(32));
    assert!(receipt::verify(
        &tampered,
        Some(&key.verifying_key()),
        Some(&engine.policy_hash()),
        None
    )
    .is_err());
}

#[test]
fn netns_policy_defaults_to_isolation_without_grants() {
    let isolated =
        PolicyEngine::from_yaml("version: 1\ntools: [{name: echo, action: allow}]").unwrap();
    assert!(!isolated.network_granted());
    assert!(sandbox::isolate_network(
        &isolated.sandbox(),
        isolated.network_granted()
    ));
    let granted = PolicyEngine::from_yaml(
        "version: 1\nsandbox: {tcp_ports: [443]}\ntools: [{name: echo, action: allow}]",
    )
    .unwrap();
    assert!(granted.network_granted());
    let opted_out = PolicyEngine::from_yaml(
        "version: 1\nsandbox: {isolate_network: false}\ntools: [{name: echo, action: allow}]",
    )
    .unwrap();
    assert!(opted_out.network_granted());
}

#[test]
fn skill_lock_required_and_capability_bound() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("skill.lock.json");
    lock::write_lock(&lock_path, "echo", vec!["echo".into()]).unwrap();
    let yaml = format!(
        "version: 1\ndefaults: {{require_skill_lock: true, skill_lock: '{}'}}\ntools: [{{name: echo, action: allow}}, {{name: other, action: allow}}]",
        lock_path.display()
    );
    let engine = PolicyEngine::from_yaml(&yaml).unwrap();
    assert!(engine.allows_capability("echo"));
    assert!(!engine.allows_capability("other"));
    let missing = PolicyEngine::from_yaml(
        "version: 1\ndefaults: {require_skill_lock: true, skill_lock: '/no/such/skill.lock.json'}\ntools: []",
    );
    assert!(missing.is_err());
}

#[tokio::test]
async fn skill_lock_denies_undeclared_tool() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("skill.lock.json");
    lock::write_lock(&lock_path, "echo", vec!["echo".into()]).unwrap();
    let yaml = format!(
        "version: 1\ndefaults: {{require_skill_lock: true, skill_lock: '{}'}}\ntools: [{{name: echo, action: allow}}, {{name: other, action: allow}}]",
        lock_path.display()
    );
    let gate = gate(&yaml);
    let denied = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other","arguments":{}}});
    assert!(matches!(
        process(&gate, denied.to_string().as_bytes()).await,
        Disposition::Reply(v) if v["error"]["code"] == -32001
    ));
}
