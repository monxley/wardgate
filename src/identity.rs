use crate::transport::http::token_matches;
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{fs, path::Path};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct ClientIdentity {
    pub client_id: String,
    token: Zeroizing<String>,
    token_blake3: Option<[u8; 32]>,
    pub max_calls: Option<u64>,
    pub policy: Option<std::path::PathBuf>,
}

#[derive(Clone, Default)]
pub struct Authn {
    single: Option<Zeroizing<String>>,
    clients: Vec<ClientIdentity>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokensFile {
    clients: Vec<ClientEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEntry {
    client_id: String,
    token: Option<String>,
    token_blake3: Option<String>,
    max_calls: Option<u64>,
    policy: Option<std::path::PathBuf>,
}

impl Authn {
    pub fn none() -> Self {
        Self::default()
    }
    pub fn single(token: Zeroizing<String>) -> Self {
        Self {
            single: Some(token),
            clients: Vec::new(),
        }
    }
    pub fn from_tokens_file(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)?;
        let parsed: TokensFile = serde_yaml::from_slice(&bytes)
            .or_else(|_| serde_json::from_slice(&bytes))
            .with_context(|| format!("invalid auth tokens file {}", path.display()))?;
        ensure!(
            !parsed.clients.is_empty(),
            "auth tokens file has no clients"
        );
        let mut clients = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for entry in parsed.clients {
            ensure!(
                !entry.client_id.trim().is_empty() && entry.client_id.len() <= 128,
                "invalid client_id"
            );
            ensure!(ids.insert(entry.client_id.clone()), "duplicate client_id");
            ensure!(
                entry.max_calls != Some(0),
                "client max_calls must be positive"
            );
            let (token, hash) = match (entry.token, entry.token_blake3) {
                (Some(_), Some(_)) => {
                    anyhow::bail!(
                        "use only one of token or token_blake3 for {}",
                        entry.client_id
                    )
                }
                (Some(token), None) => {
                    ensure!(!token.is_empty(), "empty client token");
                    (Zeroizing::new(token), None)
                }
                (None, Some(hex_hash)) => {
                    let bytes = hex::decode(hex_hash.trim())?;
                    let hash: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("token_blake3 must be 32 bytes"))?;
                    (Zeroizing::new(String::new()), Some(hash))
                }
                (None, None) => {
                    anyhow::bail!("client {} needs token or token_blake3", entry.client_id)
                }
            };
            clients.push(ClientIdentity {
                client_id: entry.client_id,
                token,
                token_blake3: hash,
                max_calls: entry.max_calls,
                policy: entry.policy,
            });
        }
        Ok(Self {
            single: None,
            clients,
        })
    }
    pub fn required(&self) -> bool {
        self.single.is_some() || !self.clients.is_empty()
    }
    pub fn authenticate(&self, provided: &str) -> Option<AuthMatch> {
        if let Some(expected) = &self.single {
            return token_matches(provided, expected).then_some(AuthMatch {
                client_id: String::new(),
                max_calls: None,
                policy: None,
            });
        }
        if self.clients.is_empty() {
            return Some(AuthMatch {
                client_id: String::new(),
                max_calls: None,
                policy: None,
            });
        }
        let provided_hash = blake3::hash(provided.as_bytes());
        let mut matched = None;
        for client in &self.clients {
            let ok = if let Some(hash) = client.token_blake3 {
                provided_hash
                    .as_bytes()
                    .iter()
                    .zip(hash.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
            } else {
                token_matches(provided, &client.token)
            };
            if ok {
                matched = Some(AuthMatch {
                    client_id: client.client_id.clone(),
                    max_calls: client.max_calls,
                    policy: client.policy.clone(),
                });
            }
        }
        matched
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuthMatch {
    pub client_id: String,
    pub max_calls: Option<u64>,
    pub policy: Option<std::path::PathBuf>,
}
