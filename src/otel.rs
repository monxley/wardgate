use crate::audit::Event;
use anyhow::{ensure, Result};
use serde_json::json;
use std::{
    sync::mpsc::{self, SyncSender},
    time::Duration,
};

const QUEUE: usize = 256;

#[derive(Clone)]
pub struct Exporter {
    tx: SyncSender<OwnedEvent>,
}

struct OwnedEvent {
    session: String,
    direction: String,
    tool: String,
    decision: String,
    rule: String,
    client_id: String,
    latency_us: u64,
}

impl Exporter {
    pub fn start(endpoint: &str) -> Result<Self> {
        let url = url::Url::parse(endpoint)?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "otel endpoint must be HTTP(S)"
        );
        let endpoint = endpoint.to_owned();
        let (tx, rx) = mpsc::sync_channel::<OwnedEvent>(QUEUE);
        std::thread::Builder::new()
            .name("otel-export".into())
            .spawn(move || {
                while let Ok(event) = rx.recv() {
                    let body = payload(&event);
                    let target = endpoint.clone();
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            let runtime = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build();
                            let Ok(runtime) = runtime else {
                                return;
                            };
                            runtime.block_on(async move {
                                let Ok(client) = reqwest::Client::builder()
                                    .redirect(reqwest::redirect::Policy::none())
                                    .timeout(Duration::from_secs(2))
                                    .build()
                                else {
                                    return;
                                };
                                let _ = client
                                    .post(target)
                                    .header("content-type", "application/json")
                                    .body(body)
                                    .send()
                                    .await;
                            });
                        });
                    });
                }
            })?;
        Ok(Self { tx })
    }

    pub fn emit(&self, event: Event<'_>) {
        let owned = OwnedEvent {
            session: event.session.to_owned(),
            direction: event.direction.to_owned(),
            tool: event.tool.to_owned(),
            decision: event.decision.to_owned(),
            rule: event.rule.to_owned(),
            client_id: event.client_id.to_owned(),
            latency_us: event.latency_us,
        };
        let _ = self.tx.try_send(owned);
    }
}

fn payload(event: &OwnedEvent) -> Vec<u8> {
    let now = crate::audit::now();
    serde_json::to_vec(&json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "wardgate"}}
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "wardgate.gateway"},
                "logRecords": [{
                    "timeUnixNano": now.to_string(),
                    "severityText": "INFO",
                    "body": {"stringValue": event.decision},
                    "attributes": [
                        {"key": "wardgate.session", "value": {"stringValue": event.session}},
                        {"key": "wardgate.direction", "value": {"stringValue": event.direction}},
                        {"key": "wardgate.tool", "value": {"stringValue": event.tool}},
                        {"key": "wardgate.decision", "value": {"stringValue": event.decision}},
                        {"key": "wardgate.rule", "value": {"stringValue": event.rule}},
                        {"key": "wardgate.client_id", "value": {"stringValue": event.client_id}},
                        {"key": "wardgate.latency_us", "value": {"intValue": event.latency_us.to_string()}}
                    ]
                }]
            }]
        }]
    }))
    .unwrap_or_default()
}
