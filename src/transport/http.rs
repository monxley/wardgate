use super::{process_as, Disposition, GatewayPipeline};
use crate::identity::{AuthMatch, Authn};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use futures_util::StreamExt;
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
};
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
struct Proxy {
    upstream: Url,
    client: reqwest::Client,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
}

pub fn token_matches(provided: &str, expected: &str) -> bool {
    let left = blake3::hash(provided.as_bytes());
    let right = blake3::hash(expected.as_bytes());
    left.as_bytes()
        .iter()
        .zip(right.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn pinned_client(upstream: &Url) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(host) = upstream.host_str() {
        if host.parse::<std::net::IpAddr>().is_err() {
            let port = upstream.port_or_known_default().unwrap_or(80);
            let addr = (host, port)
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| anyhow::anyhow!("upstream DNS lookup returned no addresses"))?;
            builder = builder.resolve(host, addr);
        }
    }
    Ok(builder.build()?)
}

fn strip(headers: &mut HeaderMap) {
    let extra: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for name in extra {
        headers.remove(name.as_str());
    }
    for name in [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "accept-encoding",
    ] {
        headers.remove(name);
    }
}
pub fn router(upstream: Url, pipeline: Arc<dyn GatewayPipeline>) -> anyhow::Result<Router> {
    router_with_auth(upstream, pipeline, None)
}
pub fn router_with_auth(
    upstream: Url,
    pipeline: Arc<dyn GatewayPipeline>,
    auth_token: Option<Zeroizing<String>>,
) -> anyhow::Result<Router> {
    let auth = match auth_token {
        Some(token) => Authn::single(token),
        None => Authn::none(),
    };
    router_with_authn(upstream, pipeline, auth)
}
pub fn router_with_authn(
    upstream: Url,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
) -> anyhow::Result<Router> {
    router_with_sender(upstream, pipeline, auth, |builder| builder.send())
}

/// Use a custom upstream transport while retaining the same proxy and SSE handling.
pub fn router_with_sender<F>(
    upstream: Url,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
    send: impl FnOnce(reqwest::RequestBuilder) -> F + Clone + Send + Sync + 'static,
) -> anyhow::Result<Router>
where
    F: std::future::Future<Output = reqwest::Result<reqwest::Response>> + Send + 'static,
{
    anyhow::ensure!(
        matches!(upstream.scheme(), "http" | "https"),
        "expected HTTP upstream"
    );
    let client = pinned_client(&upstream)?;
    let state = Proxy {
        upstream,
        client,
        pipeline,
        auth,
    };
    Ok(Router::new().fallback(move |request: Request| forward(state, request, send)))
}
pub async fn run(
    listen: SocketAddr,
    upstream: Url,
    pipeline: Arc<dyn GatewayPipeline>,
    auth_token: Option<Zeroizing<String>>,
) -> anyhow::Result<()> {
    run_with_authn(
        listen,
        upstream,
        pipeline,
        match auth_token {
            Some(token) => Authn::single(token),
            None => Authn::none(),
        },
    )
    .await
}
pub async fn run_with_authn(
    listen: SocketAddr,
    upstream: Url,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
) -> anyhow::Result<()> {
    let app = router_with_authn(upstream, pipeline, auth)?;
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app).await?;
    Ok(())
}

async fn forward<F>(
    state: Proxy,
    request: Request,
    send: impl FnOnce(reqwest::RequestBuilder) -> F,
) -> Result<Response, StatusCode>
where
    F: std::future::Future<Output = reqwest::Result<reqwest::Response>>,
{
    let (mut parts, body) = request.into_parts();
    let auth = if state.auth.required() {
        let provided = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        match state.auth.authenticate(provided) {
            Some(matched) => matched,
            None => return Err(StatusCode::UNAUTHORIZED),
        }
    } else {
        AuthMatch::default()
    };
    state.pipeline.bind_client(&auth);
    let client_id = (!auth.client_id.is_empty()).then_some(auth.client_id.as_str());
    parts.headers.remove("authorization");
    if !matches!(parts.method, Method::POST | Method::GET | Method::DELETE) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if parts.headers.contains_key("content-encoding") {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut url = state.upstream;
    if let Some(query) = parts.uri.query() {
        let joined = url
            .query()
            .map_or_else(|| query.to_owned(), |q| format!("{q}&{query}"));
        url.set_query(Some(&joined));
    }
    strip(&mut parts.headers);
    let session = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let delete = parts.method == Method::DELETE;
    let post = parts.method == Method::POST;
    let mut outgoing = state
        .client
        .request(parts.method, url)
        .headers(parts.headers);
    if post {
        let bytes = to_bytes(body, 16 * 1024 * 1024)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        match process_as(
            state.pipeline.as_ref(),
            &bytes,
            session.as_deref(),
            client_id,
        )
        .await
        {
            Disposition::Forward(data) => outgoing = outgoing.body(data),
            Disposition::Reply(value) => return Ok(Json(value).into_response()),
            Disposition::Drop => return Ok(StatusCode::ACCEPTED.into_response()),
        }
    }
    let response = send(outgoing).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let status = response.status();
    if status.is_redirection() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let mut headers = response.headers().clone();
    strip(&mut headers);
    if status.is_success() {
        if delete {
            if let Some(id) = &session {
                state.pipeline.session_closed_for(client_id, id)
            }
        } else if post && session.is_none() {
            if let Some(id) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
                state.pipeline.session_opened_for(client_id, id);
            }
        }
    }
    let session = session.or_else(|| {
        headers
            .get("mcp-session-id")
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned)
    });
    let sse = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        });
    let body = if !state.pipeline.inspect_responses() {
        Body::from_stream(response.bytes_stream())
    } else if headers.contains_key("content-encoding") {
        return Err(StatusCode::BAD_GATEWAY);
    } else if sse {
        event_stream(
            Body::from_stream(response.bytes_stream()),
            state.pipeline,
            session,
        )
    } else {
        let bytes = to_bytes(Body::from_stream(response.bytes_stream()), LIMIT)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        Body::from(
            state
                .pipeline
                .response_in(bytes.to_vec(), session.as_deref())
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
        )
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
}

const LIMIT: usize = 16 * 1024 * 1024;
fn event_stream(body: Body, pipeline: Arc<dyn GatewayPipeline>, session: Option<String>) -> Body {
    use std::io::Error;
    use tokio_util::{
        codec::{FramedRead, LinesCodec},
        io::StreamReader,
    };
    let reader = StreamReader::new(body.into_data_stream().map(|r| r.map_err(Error::other)));
    let lines = FramedRead::new(reader, LinesCodec::new_with_max_length(LIMIT));
    Body::from_stream(futures_util::stream::try_unfold(
        (lines, pipeline, session, String::new()),
        |(mut lines, pipeline, session, overlap)| async move {
            let mut event = String::new();
            let mut data = Vec::new();
            let mut size = 0;
            while let Some(line) = lines.next().await {
                let line = line.map_err(Error::other)?;
                size += line.len() + 1;
                if size > LIMIT {
                    return Err(Error::other("oversize SSE event"));
                }
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
                } else {
                    event.push_str(&line);
                    event.push('\n');
                }
            }
            if size == 0 {
                return Ok(None);
            }
            let mut next_overlap = overlap;
            if !data.is_empty() {
                let (filtered, tail) = pipeline
                    .response_overlap(
                        data.join("\n").into_bytes(),
                        session.as_deref(),
                        &next_overlap,
                    )
                    .map_err(Error::other)?;
                next_overlap = tail;
                for line in std::str::from_utf8(&filtered)
                    .map_err(Error::other)?
                    .split('\n')
                {
                    event.push_str("data: ");
                    event.push_str(line);
                    event.push('\n');
                }
            }
            event.push('\n');
            Ok(Some((
                Bytes::from(event),
                (lines, pipeline, session, next_overlap),
            )))
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{approval::AutoDenyGate, policy::PolicyEngine, transport::Gateway};
    use axum::routing::get;
    use serde_json::{json, Value};
    async fn serve(app: Router) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Ok((format!("http://{addr}/mcp"), task))
    }
    #[tokio::test]
    async fn proxy_stream_and_denial() {
        let upstream = Router::new().route(
            "/mcp",
            get(|| async { ([("content-type", "text/event-stream")], "data: hello\n\n") })
                .post(|body: Bytes| async move { body }),
        );

        let gate = Gateway {
            audit: None,
            require_sandbox: false,
            policy: PolicyEngine::from_yaml("version: 1\ntools: []").unwrap(),
            approval: Box::new(AutoDenyGate),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            sessions: Default::default(),
            otel: None,
        };
        let (url, server) = match serve(upstream).await {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return in_process(gate).await
            }
            Err(e) => panic!("{e}"),
        };
        let (url, proxy) = serve(router(url.parse().unwrap(), Arc::new(gate)).unwrap())
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let stream = client.get(&url).send().await.unwrap();
        assert_eq!(stream.headers()["content-type"], "text/event-stream");
        assert_eq!(stream.text().await.unwrap(), "data: hello\n\n");
        let mut call = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}});
        let post = |v: &Value| client.post(&url).json(v).send();
        assert_eq!(post(&call).await.unwrap().status(), StatusCode::ACCEPTED);
        call["id"] = json!("abc");
        let denied = post(&call).await.unwrap().json::<Value>().await.unwrap();
        assert_eq!(denied["id"], "abc");
        assert_eq!(denied["error"]["code"], -32001);
        call["method"] = json!("initialize");
        assert_eq!(
            post(&call).await.unwrap().json::<Value>().await.unwrap(),
            call
        );
        proxy.abort();
        server.abort();
    }

    async fn in_process(gate: Gateway) {
        let state = Proxy {
            client: reqwest::Client::new(),
            upstream: "http://localhost/mcp".parse().unwrap(),
            pipeline: Arc::new(gate),
            auth: Authn::none(),
        };
        let post = |v: &Value| {
            forward(
                state.clone(),
                Request::post("/").body(Body::from(v.to_string())).unwrap(),
                |builder| async move {
                    let request = builder.build()?;
                    assert_eq!(request.method(), Method::POST);
                    let body = request.body().unwrap().as_bytes().unwrap().to_vec();
                    Ok(axum::http::Response::new(body).into())
                },
            )
        };
        let mut call = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}});
        assert_eq!(post(&call).await.unwrap().status(), StatusCode::ACCEPTED);
        call["id"] = json!("abc");
        let body = post(&call).await.unwrap().into_body();
        let reply: Value = serde_json::from_slice(&to_bytes(body, LIMIT).await.unwrap()).unwrap();
        assert_eq!(reply["id"], "abc");
        assert_eq!(reply["error"]["code"], -32001);
        call["method"] = json!("initialize");
        let body = post(&call).await.unwrap().into_body();
        assert_eq!(
            serde_json::from_slice::<Value>(&to_bytes(body, LIMIT).await.unwrap()).unwrap(),
            call
        );
    }
    #[tokio::test]
    async fn split_sse() {
        let gate = Gateway {
            audit: None,
            require_sandbox: false,
            approval: Box::new(AutoDenyGate),
            policy: PolicyEngine::from_yaml(
                "version: 1\ndefaults: {redact_secrets_in_responses: true}\ntools: []",
            )
            .unwrap(),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            sessions: Default::default(),
            otel: None,
        };
        let chunks = [
            "data: hello\n\ndata: {\"x\":\"AKI",
            "AABCDEFGHIJKLMNOP\"}\r\n\r\n",
        ];
        let body = Body::from_stream(futures_util::stream::iter(
            chunks.map(Ok::<_, std::io::Error>),
        ));
        let out = to_bytes(event_stream(body, Arc::new(gate), None), LIMIT)
            .await
            .unwrap();
        assert_eq!(out, "data: hello\n\ndata: {\"x\":\"[REDACTED:AWS]\"}\n\n");
    }

    #[test]
    fn bearer_compare_is_length_safe() {
        assert!(token_matches("secret-token", "secret-token"));
        assert!(!token_matches("secret-token", "other-token"));
        assert!(!token_matches("short", "secret-token"));
    }
}
