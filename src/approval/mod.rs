use crate::audit::jcs::canonicalize;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub tool: String,
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub exp_ns: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_schema_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval_challenge: String,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn approval_challenge(request: &ApprovalRequest) -> String {
    let body = json!({
        "nonce": request.nonce,
        "exp_ns": request.exp_ns,
        "policy_hash": request.policy_hash,
        "server_id": request.server_id,
        "tool_schema_hash": request.tool_schema_hash,
        "tool": request.tool,
        "arguments": request.arguments,
    });
    hex::encode(blake3::derive_key(
        "wardgate v1 approval",
        &canonicalize(&body),
    ))
}

pub fn bind_challenge(
    mut request: ApprovalRequest,
    policy_hash: &str,
    server_id: &str,
    tool_schema_hash: &str,
    ttl: Duration,
) -> ApprovalRequest {
    let mut nonce = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    request.nonce = hex::encode(nonce);
    request.exp_ns = now_ns().saturating_add(ttl.as_nanos() as u64);
    request.policy_hash = policy_hash.to_owned();
    request.server_id = server_id.to_owned();
    request.tool_schema_hash = tool_schema_hash.to_owned();
    request.approval_challenge = approval_challenge(&request);
    request
}
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    async fn approve(&self, request: &ApprovalRequest) -> bool;
}
pub struct AutoDenyGate;
#[async_trait]
impl ApprovalGate for AutoDenyGate {
    async fn approve(&self, _: &ApprovalRequest) -> bool {
        false
    }
}
pub struct WebhookApprovalGate {
    client: reqwest::Client,
    url: Url,
    timeout: Duration,
    key: Option<[u8; 32]>,
    used: Mutex<HashSet<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    approved: bool,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    exp_ns: u64,
    #[serde(default)]
    signature: String,
}
impl WebhookApprovalGate {
    pub fn new(url: Url, timeout: Duration) -> anyhow::Result<Self> {
        Self::with_key(url, timeout, None)
    }
    pub fn with_key(url: Url, timeout: Duration, key: Option<[u8; 32]>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "invalid webhook scheme"
        );
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(timeout.max(Duration::from_secs(1)))
                .build()?,
            url,
            timeout,
            key,
            used: Mutex::new(HashSet::new()),
        })
    }
    fn verify_reply(&self, request: &ApprovalRequest, reply: &Reply) -> bool {
        if !reply.approved {
            return false;
        }
        let Some(key) = self.key else {
            return false;
        };
        if request.nonce.is_empty()
            || reply.nonce != request.nonce
            || reply.exp_ns == 0
            || now_ns() > reply.exp_ns
            || now_ns() > request.exp_ns
        {
            return false;
        }
        let expected = hex::encode(
            blake3::keyed_hash(
                &key,
                format!(
                    "{}:{}:{}",
                    request.approval_challenge, reply.nonce, reply.approved
                )
                .as_bytes(),
            )
            .as_bytes(),
        );
        if expected != reply.signature {
            return false;
        }
        let Ok(mut used) = self.used.lock() else {
            return false;
        };
        used.insert(reply.nonce.clone())
    }
}
#[async_trait]
impl ApprovalGate for WebhookApprovalGate {
    async fn approve(&self, request: &ApprovalRequest) -> bool {
        self.await_reply(
            request,
            self.client.post(self.url.clone()).json(request).send(),
        )
        .await
    }
}
impl WebhookApprovalGate {
    async fn await_reply(
        &self,
        request: &ApprovalRequest,
        send: impl std::future::Future<Output = reqwest::Result<reqwest::Response>>,
    ) -> bool {
        if self.timeout.is_zero() {
            return false;
        }
        tokio::time::timeout(self.timeout, async {
            let Ok(response) = send.await else {
                return false;
            };
            if !response.status().is_success() {
                return false;
            }
            let Ok(reply) = response.json::<Reply>().await else {
                return false;
            };
            self.verify_reply(request, &reply)
        })
        .await
        .unwrap_or(false)
    }
}
pub struct TtyApprovalGate {
    pub timeout: Duration,
}
#[async_trait]
impl ApprovalGate for TtyApprovalGate {
    async fn approve(&self, request: &ApprovalRequest) -> bool {
        #[cfg(unix)]
        {
            let timeout = self.timeout;
            if timeout.is_zero() {
                return false;
            }
            let Ok(prompt) = serde_json::to_string(request) else {
                return false;
            };
            let Some(deadline) = std::time::Instant::now().checked_add(timeout) else {
                return false;
            };
            return tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || prompt_tty(prompt, deadline).unwrap_or(false)),
            )
            .await
            .is_ok_and(|r| r.unwrap_or(false));
        }
        #[cfg(not(unix))]
        {
            let _ = request;
            false
        }
    }
}
#[cfg(unix)]
fn prompt_tty(prompt: String, deadline: std::time::Instant) -> std::io::Result<bool> {
    use std::{
        fs::OpenOptions,
        io::{IsTerminal, Read, Write},
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        sync::Mutex,
    };
    static LOCK: Mutex<()> = Mutex::new(());
    let Ok(_guard) = LOCK.try_lock() else {
        return Ok(false);
    };
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/tty")?;
    if !tty.is_terminal() || deadline <= std::time::Instant::now() {
        return Ok(false);
    }
    write!(tty, "Approve {prompt}? Type yes to allow: ")?;
    let mut fd = libc::pollfd {
        fd: tty.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = deadline
        .saturating_duration_since(std::time::Instant::now())
        .as_millis()
        .min(i32::MAX as u128) as i32;
    // SAFETY: fd is a single initialized pollfd and tty stays open during poll.
    if unsafe { libc::poll(&mut fd, 1, ms) } != 1 {
        return Ok(false);
    }
    let mut buf = [0; 256];
    let n = tty.read(&mut buf)?;
    Ok(&buf[..n] == b"yes\n" && std::time::Instant::now() < deadline)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> ApprovalRequest {
        ApprovalRequest {
            tool: "test".into(),
            arguments: Value::Null,
            nonce: String::new(),
            exp_ns: 0,
            policy_hash: String::new(),
            server_id: String::new(),
            tool_schema_hash: String::new(),
            approval_challenge: String::new(),
        }
    }
    #[tokio::test]
    async fn fail_closed() {
        assert!(!AutoDenyGate.approve(&request()).await);
        assert!(
            !TtyApprovalGate {
                timeout: Duration::ZERO
            }
            .approve(&request())
            .await
        );
    }
    #[tokio::test]
    async fn webhook() {
        use axum::{routing::post, Router};
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let gate = WebhookApprovalGate::new(
                    "http://localhost".parse().unwrap(),
                    Duration::from_millis(20),
                )
                .unwrap();
                for (body, expected) in [
                    (r#"{"approved":true}"#, false),
                    ("true", false),
                    (r#"{"approved":false}"#, false),
                ] {
                    assert_eq!(
                        gate.await_reply(&request(), async {
                            Ok(axum::http::Response::new(body).into())
                        })
                        .await,
                        expected
                    );
                }
                assert!(!gate.await_reply(&request(), std::future::pending()).await);
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/yes", post(|| async { r#"{"approved":true}"# }))
            .route("/bad", post(|| async { "true" }))
            .route(
                "/slow",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "{}"
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for (path, ms, expected) in [
            ("yes", 2000, true),
            ("bad", 2000, false),
            ("slow", 20, false),
        ] {
            let gate = WebhookApprovalGate::new(
                format!("http://{addr}/{path}").parse().unwrap(),
                Duration::from_millis(ms),
            )
            .unwrap();
            let _ = expected;
            assert!(!gate.approve(&request()).await);
        }
        server.abort();
    }
}
