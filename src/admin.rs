use crate::{identity::Authn, metrics::Metrics, transport::GatewayPipeline};
use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::{net::SocketAddr, sync::Arc};

#[derive(Clone)]
struct Admin {
    metrics: Arc<Metrics>,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
}

pub async fn run(
    listen: SocketAddr,
    metrics: Arc<Metrics>,
    pipeline: Arc<dyn GatewayPipeline>,
    auth: Authn,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        listen.ip().is_loopback() || auth.required(),
        "refusing to expose admin endpoints on a non-loopback address without bearer auth"
    );
    let state = Admin {
        metrics,
        pipeline,
        auth,
    };
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app).await?;
    Ok(())
}

async fn guard(
    axum::extract::State(state): axum::extract::State<Admin>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if state.auth.required() {
        let provided = request
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if state.auth.authenticate(provided).is_none() {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(next.run(request).await)
}

async fn healthz() -> impl IntoResponse {
    "ok"
}

async fn readyz(axum::extract::State(state): axum::extract::State<Admin>) -> impl IntoResponse {
    if state.pipeline.ready() {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

async fn metrics_handler(
    axum::extract::State(state): axum::extract::State<Admin>,
) -> impl IntoResponse {
    (
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}
