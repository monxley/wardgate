use super::{process_as, Disposition, GatewayPipeline};
use crate::identity::{AuthMatch, Authn};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::Request,
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Json, Router,
};
use futures_util::StreamExt;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};
use url::Url;
use zeroize::Zeroizing;

fn session_missing() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32001,
                "message": "unknown mcp-session-id; re-initialize"
            }
        })),
    )
        .into_response()
}

fn session_default_rejected() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32001,
                "message": "upstream returned reserved mcp-session-id default"
            }
        })),
    )
        .into_response()
}

fn session_saturated() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32001,
                "message": "session capacity reached; DELETE an existing session and re-initialize"
            }
        })),
    )
        .into_response()
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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

/// True for addresses that must never be reached through DNS rebinding.
pub fn blocked_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                || v.octets()[0] == 0
                || matches!(v.octets(), [100, 64..=127, _, _] | [198, 18..=19, _, _])
                || v.octets() == [169, 254, 169, 254]
        }
        IpAddr::V6(v) => {
            if let Some(mapped) = v.to_ipv4_mapped().or_else(|| v.to_ipv4()) {
                return blocked_upstream_ip(IpAddr::V4(mapped));
            }
            v.is_loopback()
                || v.is_multicast()
                || v.is_unspecified()
                || v.segments()[0] & 0xfe00 == 0xfc00
                || v.segments()[0] & 0xffc0 == 0xfe80
        }
    }
}

fn loopback_upstream_host(host: &str) -> bool {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || mapped_loopback(ip))
}

fn mapped_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v) => v
            .to_ipv4_mapped()
            .or_else(|| v.to_ipv4())
            .is_some_and(|v4| v4.is_loopback()),
        IpAddr::V4(_) => false,
    }
}

fn metadata_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_link_local() || v.octets() == [169, 254, 169, 254],
        IpAddr::V6(v) => {
            if let Some(mapped) = v.to_ipv4_mapped().or_else(|| v.to_ipv4()) {
                return metadata_or_link_local(IpAddr::V4(mapped));
            }
            v.segments()[0] & 0xffc0 == 0xfe80
        }
    }
}

/// Classify a resolved upstream address.
/// Explicit loopback hosts (`127.0.0.1`, `::1`, `localhost`) stay reachable so a
/// local MCP server can be proxied. DNS names that resolve to private, loopback,
/// link-local or metadata addresses are rejected.
pub fn reject_upstream_addr(host: &str, ip: IpAddr) -> bool {
    if metadata_or_link_local(ip) || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if loopback_upstream_host(host) {
        return !(ip.is_loopback() || mapped_loopback(ip));
    }
    let literal = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok();
    if literal {
        // Operator named a literal address. Still block metadata/link-local above.
        return false;
    }
    blocked_upstream_ip(ip)
}

fn pinned_client(upstream: &Url) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT);
    if let Some(host) = upstream.host_str() {
        let port = upstream.port_or_known_default().unwrap_or(80);
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        anyhow::ensure!(
            !addrs.is_empty(),
            "upstream DNS lookup returned no addresses"
        );
        for addr in &addrs {
            anyhow::ensure!(
                !reject_upstream_addr(host, addr.ip()),
                "upstream address {} is blocked (private, loopback, link-local, metadata or rebinding)",
                addr.ip()
            );
        }
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(host, addrs[0]);
        }
    }
    Ok(builder.build()?)
}

pub(crate) fn ensure_listen_auth(listen: SocketAddr, auth: &Authn) -> anyhow::Result<()> {
    anyhow::ensure!(
        listen.ip().is_loopback() || auth.required(),
        "refusing to expose the HTTP proxy on a non-loopback address without bearer auth"
    );
    Ok(())
}

fn valid_host_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn loopback_host_header(value: &str) -> bool {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return false;
        };
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        };
        (host, port)
    } else if value.bytes().filter(|b| *b == b':').count() > 1 {
        return false;
    } else if let Some((host, port)) = value.rsplit_once(':') {
        (host, Some(port))
    } else {
        (value, None)
    };
    if port.is_some_and(|port| !valid_host_port(port)) {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host == Ipv4Addr::LOCALHOST.to_string()
        || host == Ipv6Addr::LOCALHOST.to_string()
}

fn loopback_origin(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.path().is_empty() || url.path() == "/")
    {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

async fn rebinding_guard(
    axum::extract::State(auth): axum::extract::State<Authn>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if !auth.required() {
        let host = request
            .headers()
            .get(header::HOST)
            .ok_or(StatusCode::BAD_REQUEST)?
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if host.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !loopback_host_header(host) {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(origin) = request.headers().get(header::ORIGIN) {
            let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
            if !loopback_origin(origin) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
    }
    Ok(next.run(request).await)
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
    let guard_auth = auth.clone();
    let state = Proxy {
        upstream,
        client,
        pipeline,
        auth,
    };
    Ok(Router::new()
        .fallback(move |request: Request| forward(state, request, send))
        .layer(middleware::from_fn_with_state(guard_auth, rebinding_guard)))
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
    ensure_listen_auth(listen, &auth)?;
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
    let session = match parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
    {
        Some(id) if crate::session::validate_session_id(id) => Some(id.to_owned()),
        Some(_) => return Err(StatusCode::BAD_REQUEST),
        None => None,
    };
    let delete = parts.method == Method::DELETE;
    let post = parts.method == Method::POST;
    if let Some(id) = session.as_deref() {
        let known = if delete {
            state.pipeline.session_known(client_id, id)
        } else {
            state.pipeline.session_is_live(client_id, id)
        };
        if !known || id == "default" {
            return Ok(session_missing());
        }
    } else if delete {
        return Ok(session_missing());
    }
    let mut outgoing = state
        .client
        .request(parts.method, url)
        .headers(parts.headers);
    if post {
        let bytes = to_bytes(body, 16 * 1024 * 1024)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        if session.is_none() {
            let initialize = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|value| {
                    value
                        .get("method")
                        .and_then(|m| m.as_str())
                        .map(str::to_owned)
                })
                .as_deref()
                == Some("initialize");
            if !initialize {
                return Ok(session_missing());
            }
            if !state.pipeline.can_open_session(client_id) {
                return Ok(session_saturated());
            }
        }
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
                if id == "default" {
                    return Ok(session_default_rejected());
                }
                if crate::session::validate_session_id(id) {
                    state.pipeline.session_opened_for(client_id, id);
                }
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
            client_id.map(str::to_owned),
        )
    } else {
        let bytes = to_bytes(Body::from_stream(response.bytes_stream()), LIMIT)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        Body::from(
            state
                .pipeline
                .response_in(bytes.to_vec(), session.as_deref(), client_id)
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
        )
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
}

const LIMIT: usize = 16 * 1024 * 1024;
fn event_stream(
    body: Body,
    pipeline: Arc<dyn GatewayPipeline>,
    session: Option<String>,
    client_id: Option<String>,
) -> Body {
    use std::io::Error;
    use tokio_util::{
        codec::{FramedRead, LinesCodec},
        io::StreamReader,
    };
    let reader = StreamReader::new(body.into_data_stream().map(|r| r.map_err(Error::other)));
    let lines = FramedRead::new(reader, LinesCodec::new_with_max_length(LIMIT));
    Body::from_stream(futures_util::stream::try_unfold(
        (lines, pipeline, session, client_id, String::new()),
        |(mut lines, pipeline, session, client_id, overlap)| async move {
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
                        client_id.as_deref(),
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
                (lines, pipeline, session, client_id, next_overlap),
            )))
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{approval::AutoDenyGate, policy::PolicyEngine, transport::Gateway};
    use axum::routing::{get, post};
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
            failed_clients: Default::default(),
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
        let missing = post(&call).await.unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        call["method"] = json!("initialize");
        assert_eq!(
            post(&call).await.unwrap().json::<Value>().await.unwrap(),
            call
        );
        let bad = client
            .post(&url)
            .header("mcp-session-id", "bad id")
            .json(&call)
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        proxy.abort();
        server.abort();
    }

    #[tokio::test]
    async fn expired_session_404_keeps_the_tombstone() {
        let upstream = Router::new().route(
            "/mcp",
            post(|body: Bytes| async move {
                let mut response = Response::new(Body::from(body));
                response
                    .headers_mut()
                    .insert("mcp-session-id", "sess1".parse().unwrap());
                response
            }),
        );
        let gate = Gateway {
            audit: None,
            require_sandbox: false,
            policy: PolicyEngine::from_yaml(
                "version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]",
            )
            .unwrap(),
            approval: Box::new(AutoDenyGate),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            failed_clients: Default::default(),
            sessions: crate::session::Sessions::with_limits(
                std::time::Duration::from_secs(1),
                4096,
                256,
                25,
            ),
            otel: None,
        };
        assert!(gate.sessions.open_session(Some("sess1"), None));
        gate.sessions
            .mark_taint(Some("sess1"), None, "no-exfil-after-dotenv");
        let gate = Arc::new(gate);
        let (url, server) = serve(upstream).await.unwrap();
        let (url, proxy) = serve(router(url.parse().unwrap(), gate.clone()).unwrap())
            .await
            .unwrap();
        gate.sessions.advance(std::time::Duration::from_secs(2));
        let client = reqwest::Client::new();
        let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
        let expired = client
            .post(&url)
            .header("mcp-session-id", "sess1")
            .json(&call)
            .send()
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::NOT_FOUND);
        assert!(gate.sessions.knows_session(Some("sess1"), None));
        assert!(gate
            .sessions
            .tainted(Some("sess1"), None, "no-exfil-after-dotenv"));
        let init = json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{}});
        let opened = client.post(&url).json(&init).send().await.unwrap();
        assert!(opened.status().is_success());
        let again = client
            .post(&url)
            .header("mcp-session-id", "sess1")
            .json(&call)
            .send()
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::NOT_FOUND);
        assert!(gate
            .sessions
            .tainted(Some("sess1"), None, "no-exfil-after-dotenv"));
        proxy.abort();
        server.abort();
    }

    #[tokio::test]
    async fn http_initialize_rejects_upstream_default_session() {
        let upstream = Router::new().route(
            "/mcp",
            post(|body: Bytes| async move {
                let mut response = Response::new(Body::from(body));
                response
                    .headers_mut()
                    .insert("mcp-session-id", "default".parse().unwrap());
                response
            }),
        );
        let gate = Gateway {
            audit: None,
            require_sandbox: false,
            policy: PolicyEngine::from_yaml(
                "version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]",
            )
            .unwrap(),
            approval: Box::new(AutoDenyGate),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            failed_clients: Default::default(),
            sessions: Default::default(),
            otel: None,
        };
        let gate = Arc::new(gate);
        let (url, server) = serve(upstream).await.unwrap();
        let (url, proxy) = serve(router(url.parse().unwrap(), gate.clone()).unwrap())
            .await
            .unwrap();
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
        let denied = reqwest::Client::new()
            .post(&url)
            .json(&init)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::BAD_GATEWAY);
        assert!(!gate.sessions.knows_session(Some("default"), None));
        proxy.abort();
        server.abort();
    }

    #[tokio::test]
    async fn http_default_session_is_not_found() {
        let upstream = Router::new().route("/mcp", post(|body: Bytes| async move { body }));
        let gate = Gateway {
            audit: None,
            require_sandbox: false,
            policy: PolicyEngine::from_yaml(
                "version: 1\ndefaults: {action: allow}\ntools: [{name: echo, action: allow}]",
            )
            .unwrap(),
            approval: Box::new(AutoDenyGate),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            failed_clients: Default::default(),
            sessions: Default::default(),
            otel: None,
        };
        let (url, server) = match serve(upstream).await {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("{e}"),
        };
        let (url, proxy) = serve(router(url.parse().unwrap(), Arc::new(gate)).unwrap())
            .await
            .unwrap();
        let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}});
        let denied = reqwest::Client::new()
            .post(&url)
            .header("mcp-session-id", "default")
            .json(&call)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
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
        let missing = post(&call).await.unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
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
            failed_clients: Default::default(),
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
        let out = to_bytes(event_stream(body, Arc::new(gate), None, None), LIMIT)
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

    fn test_gate() -> Gateway {
        Gateway {
            audit: None,
            require_sandbox: false,
            policy: PolicyEngine::from_yaml("version: 1\ntools: []").unwrap(),
            approval: Box::new(AutoDenyGate),
            observe: false,
            metrics: Default::default(),
            policy_path: None,
            client_policies: Default::default(),
            failed_clients: Default::default(),
            sessions: Default::default(),
            otel: None,
        }
    }

    fn stub_router(auth: Authn) -> Router {
        router_with_sender(
            "http://localhost/mcp".parse().unwrap(),
            Arc::new(test_gate()),
            auth,
            |_| async { Ok(axum::http::Response::new("ok").into()) },
        )
        .unwrap()
    }

    async fn oneshot(
        app: Router,
        host: Option<&str>,
        origin: Option<&str>,
        auth: Option<&str>,
    ) -> StatusCode {
        use tower::ServiceExt;
        let mut builder = Request::get("/mcp");
        if let Some(host) = host {
            builder = builder.header("host", host);
        }
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        if let Some(token) = auth {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        app.oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[test]
    fn loopback_host_and_origin_parsing() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:8787",
            "localhost",
            "LocalHost:9",
            "[::1]",
            "[::1]:8787",
        ] {
            assert!(loopback_host_header(host), "{host}");
        }
        for host in [
            "evil.example",
            "evil.example:8787",
            "127.0.0.2",
            "localhost:0",
            "localhost:abc",
            "::1",
            "[::1]evil",
            "localhost:99999",
        ] {
            assert!(!loopback_host_header(host), "{host}");
        }
        assert!(loopback_origin("http://127.0.0.1:8787"));
        assert!(loopback_origin("http://LocalHost"));
        assert!(loopback_origin("https://[::1]"));
        assert!(!loopback_origin("https://evil.example"));
        assert!(!loopback_origin("null"));
    }

    #[tokio::test]
    async fn non_loopback_bind_without_auth_is_rejected() {
        let listen: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = run_with_authn(
            listen,
            "http://127.0.0.1:9/mcp".parse().unwrap(),
            Arc::new(test_gate()),
            Authn::none(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("non-loopback"),
            "unexpected error: {err:#}"
        );
        assert!(ensure_listen_auth(listen, &Authn::none()).is_err());
    }

    #[tokio::test]
    async fn unauthenticated_loopback_host_is_accepted() {
        let app = stub_router(Authn::none());
        assert_eq!(
            oneshot(app.clone(), Some("127.0.0.1:8787"), None, None).await,
            StatusCode::OK
        );
        assert_eq!(
            oneshot(
                app.clone(),
                Some("LocalHost"),
                Some("http://localhost:8787"),
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            oneshot(app, Some("[::1]:8787"), Some("http://[::1]:8787"), None).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn unauthenticated_spoofed_host_is_rejected() {
        let status = oneshot(stub_router(Authn::none()), Some("evil.example"), None, None).await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::FORBIDDEN,
            "{status}"
        );
    }

    #[tokio::test]
    async fn unauthenticated_foreign_origin_is_rejected() {
        assert_eq!(
            oneshot(
                stub_router(Authn::none()),
                Some("127.0.0.1"),
                Some("https://evil.example"),
                None
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn authenticated_non_loopback_config_is_accepted() {
        let listen: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        ensure_listen_auth(listen, &Authn::single(Zeroizing::new("secret".into()))).unwrap();
        ensure_listen_auth("127.0.0.1:8787".parse().unwrap(), &Authn::none()).unwrap();
    }

    #[test]
    fn pinned_client_blocks_rebinding_and_metadata() {
        assert!(blocked_upstream_ip("127.0.0.1".parse().unwrap()));
        assert!(blocked_upstream_ip("10.0.0.1".parse().unwrap()));
        assert!(blocked_upstream_ip("172.16.0.1".parse().unwrap()));
        assert!(blocked_upstream_ip("192.168.1.1".parse().unwrap()));
        assert!(blocked_upstream_ip("169.254.169.254".parse().unwrap()));
        assert!(blocked_upstream_ip("::1".parse().unwrap()));
        assert!(blocked_upstream_ip("fc00::1".parse().unwrap()));
        assert!(blocked_upstream_ip("fe80::1".parse().unwrap()));
        assert!(blocked_upstream_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(reject_upstream_addr(
            "evil.example",
            "127.0.0.1".parse().unwrap()
        ));
        assert!(reject_upstream_addr(
            "evil.example",
            "10.1.2.3".parse().unwrap()
        ));
        assert!(reject_upstream_addr(
            "metadata.google.internal",
            "169.254.169.254".parse().unwrap()
        ));
        assert!(!reject_upstream_addr(
            "127.0.0.1",
            "127.0.0.1".parse().unwrap()
        ));
        assert!(!reject_upstream_addr(
            "localhost",
            "127.0.0.1".parse().unwrap()
        ));
        assert!(pinned_client(&"http://169.254.169.254/mcp".parse().unwrap()).is_err());
        assert!(pinned_client(&"http://127.0.0.1:9/mcp".parse().unwrap()).is_ok());
    }
}
