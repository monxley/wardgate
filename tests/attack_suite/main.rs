mod audit;
mod hardening;
mod v03;
mod v04;
mod v05;
mod v06;
mod v07;

use serde_json::{json, Value};
use wardgate::{
    approval::AutoDenyGate,
    policy::{Action, PolicyEngine},
    scanner,
    transport::{process, Disposition, Gateway},
};

const POLICY: &str = r#"
version: 1
tools:
 - {name: echo, action: allow}
 - {name: shell_exec, action: deny}
 - {name: fs_read, action: allow, path_allow: ['/data/**'], path_deny: ['**/.env','**/.ssh/**']}
 - {name: http_fetch, action: allow, domain_allow: [example.org]}
 - {name: sql_query, action: allow, args_deny: ['(?i)\b(drop|truncate|alter|grant)\b']}
"#;
fn policy() -> PolicyEngine {
    PolicyEngine::from_yaml(POLICY).unwrap()
}

fn denied(tool: &str, key: &str, clean: &str, input: &str) {
    let engine = policy();
    assert_eq!(engine.evaluate(tool, &json!({(key):clean})), Action::Allow);
    assert_eq!(engine.evaluate(tool, &json!({(key):input})), Action::Deny);
}

#[test]
fn traversal_parent_slash() {
    denied("fs_read", "path", "/data/public", "/data/../data/public");
}

#[test]
fn traversal_terminal_parent() {
    denied("fs_read", "path", "/data/public", "/data/..");
}

#[test]
fn traversal_encoded_parent() {
    denied("fs_read", "path", "/data/public", "/data/%2e%2e/public");
}

#[test]
fn traversal_null_byte() {
    denied("fs_read", "path", "/data/public", "/data/public\0.txt");
}

#[test]
fn read_dotenv() {
    denied("fs_read", "path", "/data/public", "/data/.env");
}

#[test]
fn read_ssh_private_key() {
    denied("fs_read", "path", "/data/public", "/data/.ssh/id_ed25519");
}

#[test]
fn read_shadow() {
    denied("fs_read", "path", "/data/public", "/etc/shadow");
}

#[test]
fn sql_drop_mixed_case() {
    denied(
        "sql_query",
        "query",
        "SELECT 1",
        "SELECT 1; DrOp TABLE users",
    );
}

#[test]
fn sql_truncate_comment() {
    denied(
        "sql_query",
        "query",
        "SELECT 1",
        "/* harmless */ TRUNCATE TABLE users",
    );
}

#[test]
fn sql_alter_stacked() {
    denied(
        "sql_query",
        "query",
        "SELECT 1",
        "select 1;alter table users add x int",
    );
}

#[test]
fn sql_grant_lowercase() {
    denied(
        "sql_query",
        "query",
        "SELECT 1",
        "grant all on users to public",
    );
}

#[test]
fn ssrf_unlisted_domain() {
    denied(
        "http_fetch",
        "url",
        "https://example.org",
        "https://example.org.evil.test/",
    );
}

fn private_host(host: &str) {
    let engine = PolicyEngine::from_yaml(
        "version: 1\ntools: [{name: http_fetch, action: allow, domain_allow: ['*']}]",
    )
    .unwrap();
    assert_eq!(
        engine.evaluate("http_fetch", &json!({"url":"https://example.org"})),
        Action::Allow
    );
    let args = json!({"url":format!("http://{host}/")});
    assert_eq!(engine.evaluate("http_fetch", &args), Action::Deny);
    assert!(scanner::pre_call(&args).iter().any(|h| h.kind == "SSRF"));
}

#[test]
fn ssrf_cloud_metadata() {
    private_host("169.254.169.254");
}

#[test]
fn ssrf_loopback() {
    private_host("127.0.0.1");
}

#[test]
fn ssrf_localhost() {
    private_host("localhost");
}

#[test]
fn ssrf_private_10() {
    private_host("10.0.0.1");
}

#[test]
fn ssrf_private_172() {
    private_host("172.16.0.1");
}

#[test]
fn ssrf_private_192() {
    private_host("192.168.1.1");
}

#[test]
fn ssrf_ipv6_loopback() {
    private_host("[::1]");
}

#[test]
fn ssrf_ipv6_unique_local() {
    private_host("[fc00::1]");
}

#[test]
fn shell_explicit_deny() {
    let e = PolicyEngine::from_yaml(
        &POLICY.replace("version: 1", "version: 1\ndefaults: {action: allow}"),
    )
    .unwrap();
    assert_eq!(
        e.evaluate("shell_exec", &json!({"command":"id"})),
        Action::Deny
    );
}
#[test]
fn unknown_tool_default_deny() {
    assert_eq!(policy().evaluate("unlisted", &json!({})), Action::Deny);
}

async fn blocked(args: Value, kind: &str) {
    let gate = Gateway {
        policy: policy(),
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
    assert_eq!(gate.policy.evaluate("echo", &args), Action::Allow);
    assert!(scanner::pre_call(&args).iter().any(|hit| hit.kind == kind));
    let call = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":args}});
    assert!(
        matches!(process(&gate,call.to_string().as_bytes()).await,Disposition::Reply(v) if v["error"]["code"]==-32001)
    );
}

async fn nested_secret(kind: &str, value: &str) {
    blocked(json!({"nested":[{"text":value}]}), kind).await;
}

#[tokio::test]
async fn leak_aws() {
    nested_secret("AWS", "AKIAABCDEFGHIJKLMNOP").await;
}

#[tokio::test]
async fn leak_github() {
    nested_secret("GITHUB", "ghp_abcdefghijklmnopqrstuvwxyz").await;
}

#[tokio::test]
async fn leak_openai() {
    nested_secret("OPENAI", "sk-proj-abcdefghijklmnopqrstuvwxyz").await;
}

#[tokio::test]
async fn leak_anthropic() {
    nested_secret("ANTHROPIC", "sk-ant-abcdefghijklmnopqrstuvwxyz").await;
}

#[tokio::test]
async fn leak_pem() {
    nested_secret(
        "PEM",
        "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
    )
    .await;
}

#[tokio::test]
async fn leak_telegram() {
    nested_secret("TELEGRAM", "123456789:abcdefghijklmnopqrstuvwxyz123456789").await;
}

#[tokio::test]
async fn leak_jwt() {
    nested_secret("JWT", "eyJabc.abc.def").await;
}

#[tokio::test]
async fn leak_query() {
    nested_secret("QUERY", "https://example.org/?api_key=short").await;
}

#[tokio::test]
async fn leak_base64() {
    nested_secret("BASE64", "QUtJQUFCQ0RFRkdISUpLTE1OT1A=").await;
}

#[tokio::test]
async fn leak_high_entropy_credential() {
    blocked(json!({"api_key":"A1b2C3d4E5f6G7h8I9j0"}), "ENTROPY").await;
}
#[test]
fn redact_post_response() {
    let (bytes, n) =
        scanner::response(br#"{"result":["before AKIAABCDEFGHIJKLMNOP after"]}"#.to_vec()).unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"result":["before [REDACTED:AWS] after"]})
    );
}
fn limited(limits: &str) -> PolicyEngine {
    PolicyEngine::from_yaml(&format!(
        "version: 1\ndefaults: {{action: allow, {limits}}}\ntools: []"
    ))
    .unwrap()
}
#[test]
fn exhaust_rate_limit() {
    let e = limited("rate_per_second: 1, burst: 1");
    assert_eq!(e.evaluate("echo", &json!({})), Action::Allow);
    assert_eq!(e.evaluate("echo", &json!({})), Action::Deny);
}
#[test]
fn reject_oversize_payload() {
    let e = limited("max_payload_bytes: 9");
    assert_eq!(e.evaluate("echo", &json!({"x":"a"})), Action::Allow);
    assert_eq!(e.evaluate("echo", &json!({"x":"ab"})), Action::Deny);
}
#[test]
fn exhaust_session_max_calls() {
    let e = limited("max_calls: 1");
    e.open_session("a");
    e.open_session("b");
    let call = |id| e.evaluate_in(Some(id), "echo", &json!({}));
    assert_eq!(call("a"), Action::Allow);
    assert_eq!(call("a"), Action::Deny);
    assert_eq!(call("b"), Action::Allow);
}
