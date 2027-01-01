use axum::{
    body::{to_bytes, Body},
    extract::Request,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    fs, io,
    process::Command,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;
use tower::ServiceExt;
use wardgate::{
    approval::AutoDenyGate,
    audit::{checkpoint::Publisher, AuditLog},
    policy::PolicyEngine,
    transport::{http, Gateway},
};

const POLICY: &str = include_str!("../../examples/echo.yaml");

fn requests() -> [Value; 4] {
    [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}),
    ]
}
fn check(mut replies: Vec<Value>) {
    replies.sort_by_key(|r| r["id"].as_u64().unwrap());
    assert_eq!(replies.len(), 4);
    for (i, r) in replies.iter().enumerate() {
        assert_eq!(r["jsonrpc"], "2.0");
        assert_eq!(r["id"], i + 1);
    }
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(replies[1]["result"]["tools"][0]["name"], "echo");
    assert_eq!(
        replies[2]["result"]["content"][0]["text"],
        "hello [REDACTED:AWS]"
    );
    assert_eq!(replies[3]["error"]["code"], -32001);
}
struct Fixture(tempfile::TempDir);
impl Fixture {
    fn new() -> Self {
        let f = Self(tempfile::tempdir().unwrap());
        assert!(f
            .cli()
            .args(["keygen", "--out-dir", "."])
            .output()
            .unwrap()
            .status
            .success());
        f
    }
    fn cli(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wardgate"));
        c.current_dir(self.0.path());
        c
    }
    fn verify(&self) {
        let out = self
            .cli()
            .args([
                "verify",
                "--log",
                "wal",
                "--checkpoint",
                "cp",
                "--pubkey",
                "wardgate.pub",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let wal = fs::read_to_string(self.0.path().join("wal")).unwrap();
        assert!(!wal.contains("AKIA") && !wal.contains("hello"));
        let mut decisions: Vec<_> = wal
            .lines()
            .map(|line| {
                let v: Value = serde_json::from_str(line).unwrap();
                (
                    v["decision"].as_str().unwrap().to_owned(),
                    v["tool_name"].as_str().unwrap().to_owned(),
                    v["redacted_count"].as_u64().unwrap(),
                )
            })
            .collect();
        decisions.sort();
        assert_eq!(
            decisions,
            vec![
                ("allow".into(), "echo".into(), 0),
                ("deny".into(), "shell_exec".into(), 0),
                ("redact".into(), "echo".into(), 1)
            ]
        );
    }
}
#[cfg(unix)]
#[test]
fn wrap_stdio() {
    use std::{io::Write, process::Stdio};
    let f = Fixture::new();
    fs::write(f.0.path().join("policy"), POLICY).unwrap();
    let mut child = f
        .cli()
        .args([
            "wrap",
            "--policy",
            "policy",
            "--audit-log",
            "wal",
            "--checkpoint",
            "cp",
            "--signing-key",
            "wardgate.key",
            "--",
            "/bin/sh",
            "-c",
            include_str!("mock.sh"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for req in requests() {
        writeln!(input, "{req}").unwrap();
    }
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    check(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect(),
    );
    f.verify();
}

enum Client {
    Network(reqwest::Client, String),
    Local(Router),
}
impl Client {
    async fn post(&self, v: &Value, session: Option<&str>) -> (String, String, Option<String>) {
        match self {
            Self::Network(c, url) => {
                let mut req = c
                    .post(url)
                    .json(v)
                    .header("accept", "application/json, text/event-stream");
                if let Some(id) = session {
                    req = req.header("mcp-session-id", id);
                }
                let r = req.send().await.unwrap().error_for_status().unwrap();
                let issued = r
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                (
                    r.headers()["content-type"].to_str().unwrap().into(),
                    r.text().await.unwrap(),
                    issued,
                )
            }
            Self::Local(app) => {
                let mut request = Request::post("/mcp")
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(v.to_string()))
                    .unwrap();
                if let Some(id) = session {
                    request
                        .headers_mut()
                        .insert("mcp-session-id", id.parse().unwrap());
                }
                let r = app.clone().oneshot(request).await.unwrap();
                assert!(r.status().is_success());
                let issued = r
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                (
                    r.headers()["content-type"].to_str().unwrap().into(),
                    String::from_utf8(to_bytes(r.into_body(), 65536).await.unwrap().to_vec())
                        .unwrap(),
                    issued,
                )
            }
        }
    }
}
async fn listeners() -> io::Result<(TcpListener, TcpListener)> {
    Ok((
        TcpListener::bind("127.0.0.1:0").await?,
        TcpListener::bind("127.0.0.1:0").await?,
    ))
}
async fn client(mock: Router, gate: Arc<Gateway>) -> Client {
    match listeners().await {
        Ok((up, proxy)) => {
            let url = format!("http://{}/mcp", up.local_addr().unwrap());
            let endpoint = format!("http://{}/mcp", proxy.local_addr().unwrap());
            let app = http::router(url.parse().unwrap(), gate).unwrap();
            tokio::spawn(async move { axum::serve(up, mock).await.unwrap() });
            tokio::spawn(async move { axum::serve(proxy, app).await.unwrap() });
            Client::Network(
                reqwest::Client::builder().no_proxy().build().unwrap(),
                endpoint,
            )
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("loopback bind denied, routing in process");
            Client::Local(
                http::router_with_sender(
                    "http://localhost/mcp".parse().unwrap(),
                    gate,
                    wardgate::identity::Authn::none(),
                    move |builder| async move {
                        let req = builder.build()?;
                        let mut request = Request::builder()
                            .method(req.method())
                            .uri(req.url().path())
                            .body(Body::from(req.body().unwrap().as_bytes().unwrap().to_vec()))
                            .unwrap();
                        *request.headers_mut() = req.headers().clone();
                        let response = mock.oneshot(request).await.unwrap();
                        Ok(response
                            .map(|body| reqwest::Body::wrap_stream(body.into_data_stream()))
                            .into())
                    },
                )
                .unwrap(),
            )
        }
        Err(e) => panic!("loopback bind failed: {e}"),
    }
}
async fn exercise(sse: bool) {
    let f = Fixture::new();
    let dir = f.0.path();
    let publisher = Publisher::new(&dir.join("wardgate.key"), Some(dir.join("cp")), None).unwrap();
    let gate = Arc::new(Gateway {
        policy: PolicyEngine::from_yaml(POLICY).unwrap(),
        audit: Some(AuditLog::open(&dir.join("wal"), None, Some(publisher), true).unwrap()),
        require_sandbox: false,
        approval: Box::new(AutoDenyGate),
        observe: false,
        metrics: Default::default(),
        policy_path: None,
        client_policies: Default::default(),
        failed_clients: Default::default(),
        sessions: Default::default(),
        otel: None,
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = seen.clone();
    let handler = move |Json(v): Json<Value>| async move {
        calls.lock().unwrap().push(v.clone());
        let result = match v["method"].as_str().unwrap() {
            "initialize" => v["params"].clone(),
            "tools/list" => json!({"tools":[{"name":"echo"}]}),
            "tools/call" => {
                let text = v["params"]["arguments"]["text"].as_str().unwrap();
                json!({"content":[{"type":"text","text":format!("{text} AKIAABCDEFGHIJKLMNOP")}]})
            }
            _ => panic!("unexpected method"),
        };
        let reply = json!({"jsonrpc":"2.0","id":v["id"],"result":result});
        let mut response = if sse {
            (
                [("content-type", "text/event-stream")],
                format!("event: message\ndata: {reply}\n\n"),
            )
                .into_response()
        } else {
            Json(reply).into_response()
        };
        if v["method"] == "initialize" {
            response
                .headers_mut()
                .insert("mcp-session-id", "sess1".parse().unwrap());
        }
        response
    };
    let mock = Router::new().route("/mcp", post(handler));
    let client = client(mock, gate).await;
    let mut replies = vec![];
    let mut session = None;
    for v in requests() {
        let (mime, body, issued) = client.post(&v, session.as_deref()).await;
        if let Some(id) = issued {
            session = Some(id);
        }
        let data = if sse && v["id"] != 4 {
            assert_eq!(mime, "text/event-stream");
            body.strip_prefix("event: message\ndata: ")
                .unwrap()
                .strip_suffix("\n\n")
                .unwrap()
        } else {
            assert!(mime.starts_with("application/json"));
            &body
        };
        replies.push(serde_json::from_str(data).unwrap());
    }
    assert_eq!(*seen.lock().unwrap(), requests()[..3]);
    check(replies);
    f.verify();
}
#[tokio::test]
async fn streamable_http_json() {
    exercise(false).await;
}
#[tokio::test]
async fn streamable_http_sse() {
    exercise(true).await;
}
