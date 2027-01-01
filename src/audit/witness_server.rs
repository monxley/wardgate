use super::{
    checkpoint::{self, Checkpoint},
    now,
    witness::{verify_receipt, WitnessReceipt},
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct OriginState {
    size: u64,
    root: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    origins: BTreeMap<String, OriginState>,
}

struct WitnessState {
    keys: Vec<VerifyingKey>,
    signer: SigningKey,
    witness_id: String,
    path: PathBuf,
    store: Mutex<Store>,
}

pub async fn run(
    listen: SocketAddr,
    pubkeys: &[PathBuf],
    signing_key: &Path,
    state_path: &Path,
    witness_id: String,
) -> Result<()> {
    ensure!(!pubkeys.is_empty(), "witness-server requires --pubkey");
    ensure!(
        listen.ip().is_loopback(),
        "refusing to expose witness-server on a non-loopback address"
    );
    let mut keys = Vec::new();
    for path in pubkeys {
        keys.push(load_pub(path)?);
    }
    let secret: [u8; 32] = fs::read(signing_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid witness signing key length"))?;
    let store = if state_path.try_exists()? {
        serde_json::from_slice(&fs::read(state_path)?)
            .with_context(|| format!("invalid witness state {}", state_path.display()))?
    } else {
        Store::default()
    };
    let state = Arc::new(WitnessState {
        keys,
        signer: SigningKey::from_bytes(&secret),
        witness_id,
        path: state_path.to_path_buf(),
        store: Mutex::new(store),
    });
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", post(accept))
        .route("/witness", post(accept))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app).await?;
    Ok(())
}

async fn accept(
    State(state): State<Arc<WitnessState>>,
    Json(receipt): Json<WitnessReceipt>,
) -> Result<Json<WitnessReceipt>, StatusCode> {
    match accept_receipt(&state, receipt) {
        Ok(signed) => Ok(Json(signed)),
        Err(e) => {
            tracing::warn!("witness rejected checkpoint: {e:#}");
            Err(StatusCode::CONFLICT)
        }
    }
}

fn accept_receipt(state: &WitnessState, receipt: WitnessReceipt) -> Result<WitnessReceipt> {
    let parsed = verify_against_keys(&receipt, &state.keys)?;
    let mut store = state
        .store
        .lock()
        .map_err(|_| anyhow::anyhow!("witness store lock poisoned"))?;
    if let Some(prev) = store.origins.get(&parsed.origin) {
        ensure!(parsed.size >= prev.size, "checkpoint rollback");
        if parsed.size == prev.size {
            ensure!(
                hex::encode(parsed.root) == prev.root,
                "checkpoint equivocation"
            );
            return sign_receipt(state, receipt, &parsed);
        }
    }
    store.origins.insert(
        parsed.origin.clone(),
        OriginState {
            size: parsed.size,
            root: hex::encode(parsed.root),
        },
    );
    persist(&state.path, &store)?;
    sign_receipt(state, receipt, &parsed)
}

fn verify_against_keys(receipt: &WitnessReceipt, keys: &[VerifyingKey]) -> Result<Checkpoint> {
    let mut last = None;
    for key in keys {
        let tmp = tempfile::NamedTempFile::new()?;
        fs::write(tmp.path(), receipt.checkpoint.as_bytes())?;
        match checkpoint::read(tmp.path(), Some(key)) {
            Ok(parsed) => {
                ensure!(
                    parsed.origin == receipt.origin
                        && parsed.size == receipt.tree_size
                        && hex::encode(parsed.root) == receipt.root,
                    "witness receipt does not match checkpoint"
                );
                return Ok(parsed);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no witness public keys")))
}

fn sign_receipt(
    state: &WitnessState,
    mut receipt: WitnessReceipt,
    parsed: &Checkpoint,
) -> Result<WitnessReceipt> {
    let ts = now();
    let body = format!(
        "{}\n{}\n{}\n{}\n",
        state.witness_id,
        parsed.origin,
        parsed.size,
        hex::encode(parsed.root)
    );
    let sig = state.signer.sign(body.as_bytes());
    receipt.witness_id = Some(state.witness_id.clone());
    receipt.witnessed_at_ns = Some(ts);
    receipt.witness_note = Some(format!(
        "{body}\n— {} {}\n",
        state.witness_id,
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes())
    ));
    Ok(receipt)
}

fn persist(path: &Path, store: &Store) -> Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    tmp.write_all(&serde_json::to_vec_pretty(store)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

fn load_pub(path: &Path) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
    Ok(VerifyingKey::from_bytes(&bytes)?)
}

pub fn verify_signed_note(receipt: &WitnessReceipt, witness_pub: &Path) -> Result<()> {
    verify_receipt(receipt, None)?;
    let note = receipt
        .witness_note
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("receipt is missing witness_note"))?;
    let key = load_pub(witness_pub)?;
    let (body, block) = note
        .split_once("\n\n")
        .context("missing witness signature")?;
    let sig = block
        .rsplit_once(' ')
        .and_then(|(_, s)| s.strip_suffix('\n').or(Some(s)))
        .context("invalid witness signature block")?;
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sig.trim())?;
    key.verify_strict(
        format!("{body}\n").as_bytes(),
        &ed25519_dalek::Signature::from_slice(&raw)?,
    )?;
    Ok(())
}
