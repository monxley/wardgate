use criterion::{criterion_group, criterion_main, Criterion};
use serde_json::json;
use std::{hint::black_box, time::Instant};
use wardgate::{
    approval::AutoDenyGate,
    audit::{AuditLog, Event},
    policy::PolicyEngine,
    scanner,
    transport::{process, Disposition, Gateway, GatewayPipeline},
};

const CALL: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/srv/data/report.txt"}}}"#;
const RESPONSE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"AKIAABCDEFGHIJKLMNOP"}]}}"#;

fn benchmarks(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let policy = r#"
version: 1
defaults: {redact_secrets_in_responses: true}
tools:
  - name: fs_read
    action: allow
    path_allow: ['/srv/data/**']
    path_deny: ['**/.env']
"#;
    let gate = Gateway {
        policy: PolicyEngine::from_yaml(policy).unwrap(),
        require_sandbox: false,
        approval: Box::new(AutoDenyGate),
        audit: Some(AuditLog::open(&dir.path().join("wal"), None, None, false).unwrap()),
        observe: false,
        metrics: Default::default(),
        policy_path: None,
        client_policies: Default::default(),
        failed_clients: Default::default(),
        sessions: Default::default(),
        otel: None,
    };
    let args = json!({"path":"/srv/data/report.txt"});
    let denied = json!({"path":"/srv/data/.env"});
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let pipeline = || {
        assert!(matches!(
            rt.block_on(process(&gate, black_box(CALL))),
            Disposition::Forward(_)
        ));
        black_box(gate.response(RESPONSE.to_vec()).unwrap());
    };
    if std::env::var_os("WARDGATE_PERCENTILES").is_some() {
        for _ in 0..100 {
            pipeline();
        }
        let mut samples = Vec::with_capacity(10000);
        for _ in 0..10000 {
            let start = Instant::now();
            pipeline();
            samples.push(start.elapsed());
        }
        samples.sort_unstable();
        println!(
            "full_pipeline_tools_call n=10000 p50={:?} p99={:?}",
            samples[4999], samples[9899]
        );
        return;
    }
    for (name, input) in [("policy_eval_allow", &args), ("policy_eval_deny", &denied)] {
        c.bench_function(name, |b| {
            b.iter(|| gate.policy.evaluate("fs_read", black_box(input)))
        });
    }
    c.bench_function("scanner_pre_call_clean", |b| {
        b.iter(|| scanner::pre_call(black_box(&args)))
    });
    c.bench_function("scanner_post_response_redact", |b| {
        b.iter(|| scanner::response(black_box(RESPONSE).to_vec()).unwrap())
    });
    c.bench_function("audit_append_batched", |b| {
        b.iter(|| {
            gate.audit
                .as_ref()
                .unwrap()
                .record(Event {
                    session: "default",
                    direction: "request",
                    tool: "fs_read",
                    args: &args,
                    decision: "allow",
                    rule: "fs_read",
                    redacted: 0,
                    latency_us: 1,
                    client_id: "",
                })
                .unwrap()
        })
    });
    c.bench_function("full_pipeline_tools_call", |b| b.iter(pipeline));
}
criterion_group!(benches, benchmarks);
criterion_main!(benches);
