use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use url::Url;

#[derive(Debug, Serialize)]
pub struct ApprovalRequest {
    pub tool: String,
    pub arguments: Value,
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
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    approved: bool,
}
impl WebhookApprovalGate {
    pub fn new(url: Url, timeout: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "invalid webhook scheme"
        );
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url,
            timeout,
        })
    }
}
#[async_trait]
impl ApprovalGate for WebhookApprovalGate {
    async fn approve(&self, request: &ApprovalRequest) -> bool {
        self.await_reply(self.client.post(self.url.clone()).json(request).send())
            .await
    }
}
impl WebhookApprovalGate {
    async fn await_reply(
        &self,
        send: impl std::future::Future<Output = reqwest::Result<reqwest::Response>>,
    ) -> bool {
        if self.timeout.is_zero() {
            return false;
        }
        tokio::time::timeout(self.timeout, async {
            let Ok(response) = send.await else {
                return false;
            };
            response.status().is_success()
                && response.json::<Reply>().await.is_ok_and(|r| r.approved)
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
                    (r#"{"approved":true}"#, true),
                    ("true", false),
                    (r#"{"approved":false}"#, false),
                ] {
                    assert_eq!(
                        gate.await_reply(async { Ok(axum::http::Response::new(body).into()) })
                            .await,
                        expected
                    );
                }
                assert!(!gate.await_reply(std::future::pending()).await);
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
            assert_eq!(gate.approve(&request()).await, expected);
        }
        server.abort();
    }
}
