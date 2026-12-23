use anyhow::{ensure, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::{rngs::OsRng, RngCore};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use url::Url;
use wardgate::{
    approval::{ApprovalGate, TtyApprovalGate, WebhookApprovalGate},
    audit::{self, checkpoint::Publisher, log::load_leaves, proof, AuditLog},
    init,
    policy::PolicyEngine,
    transport::{self, Gateway},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about = "MCP security gateway")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Proxy a remote Streamable HTTP endpoint.
    Run {
        #[command(flatten)]
        options: Options,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long)]
        upstream: Url,
        #[arg(long)]
        auth_token_env: Option<String>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
    /// Wrap a line-delimited stdio server.
    Wrap {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        require_sandbox: bool,
        #[arg(last=true,required=true,num_args=1..)]
        command: Vec<OsString>,
    },
    /// Verify the audit log and optional signed checkpoints.
    Verify {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        #[arg(long)]
        prev_checkpoint: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        root: Option<String>,
    },
    /// Validate YAML and compile all matchers.
    ValidatePolicy {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Generate raw Ed25519 and deployment keys.
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        origin: Option<String>,
    },
    /// Write a starter policy preset.
    Init {
        #[arg(long, default_value = "cursor")]
        preset: String,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        list: bool,
    },
    /// Write an RFC 6962 inclusion or consistency proof.
    Proof {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        index: Option<u64>,
        #[arg(long)]
        old_size: Option<u64>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify an inclusion or consistency proof.
    VerifyProof {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        root: Option<String>,
        #[arg(long)]
        old_root: Option<String>,
    },
    /// Verify an independently retained witness receipt.
    VerifyWitness {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Emit a Ciphra transition record from a v1 checkpoint.
    CiphraBridge {
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}
#[derive(Clone, Copy, ValueEnum)]
enum SyncMode {
    Strict,
    Batched,
}
#[derive(Args)]
struct Options {
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    audit_log: Option<PathBuf>,
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    #[arg(long)]
    signing_key: Option<PathBuf>,
    #[arg(long)]
    deployment_key: Option<PathBuf>,
    #[arg(long)]
    checkpoint_sink: Option<String>,
    #[arg(long, value_enum, default_value = "strict")]
    sync_mode: SyncMode,
    #[arg(long)]
    approval_webhook: Option<Url>,
    #[arg(long, default_value_t = 30)]
    approval_timeout_secs: u64,
    #[arg(long)]
    observe: bool,
    #[arg(long)]
    quota_state: Option<PathBuf>,
    #[arg(long)]
    witness: Option<String>,
    #[arg(long, default_value_t = 10)]
    witness_timeout_secs: u64,
}
fn load(path: &Path) -> Result<PolicyEngine> {
    PolicyEngine::from_yaml(&fs::read_to_string(path)?)
        .with_context(|| format!("invalid policy {}", path.display()))
}
impl Options {
    fn gateway(self) -> Result<Gateway> {
        let publish = self.checkpoint.is_some() || self.checkpoint_sink.is_some();
        ensure!(
            self.audit_log.is_some()
                || (!publish && self.deployment_key.is_none() && self.signing_key.is_none()),
            "audit options require --audit-log"
        );
        ensure!(
            publish == self.signing_key.is_some(),
            "checkpoint output requires --signing-key and vice versa"
        );
        let policy = load(&self.policy)?;
        if let Some(path) = &self.quota_state {
            policy.persist_quotas(path)?;
        }
        // Recovery may truncate an incomplete WAL. Never use an input file as the WAL.
        if let Some(log) = &self.audit_log {
            if log.try_exists()? {
                let log = log.canonicalize()?;
                for input in [
                    Some(&self.policy),
                    self.signing_key.as_ref(),
                    self.deployment_key.as_ref(),
                    self.checkpoint.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    ensure!(
                        !input.try_exists()? || input.canonicalize()? != log,
                        "audit log must have a separate path"
                    );
                }
            }
        }
        let timeout = Duration::from_secs(self.approval_timeout_secs);
        let approval: Box<dyn ApprovalGate> = match self.approval_webhook {
            Some(url) => Box::new(WebhookApprovalGate::new(url, timeout)?),
            None => Box::new(TtyApprovalGate { timeout }),
        };
        let publisher = self
            .signing_key
            .map(|key| {
                let publisher = Publisher::new(&key, self.checkpoint, self.checkpoint_sink)?;
                if let Some(url) = self.witness {
                    publisher.with_witness(url, Duration::from_secs(self.witness_timeout_secs))
                } else {
                    Ok(publisher)
                }
            })
            .transpose()?;
        let audit = self
            .audit_log
            .map(|path| {
                AuditLog::open(
                    &path,
                    self.deployment_key.as_deref(),
                    publisher,
                    matches!(self.sync_mode, SyncMode::Strict),
                )
            })
            .transpose()?;
        Ok(Gateway {
            policy,
            approval,
            audit,
            require_sandbox: false,
            observe: self.observe,
        })
    }
}

fn load_auth_token(
    env_name: Option<String>,
    file: Option<PathBuf>,
) -> Result<Option<Zeroizing<String>>> {
    match (env_name, file) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            anyhow::bail!("use only one of --auth-token-env or --auth-token-file")
        }
        (Some(name), None) => {
            let value = std::env::var(&name).with_context(|| format!("missing {name}"))?;
            ensure!(!value.is_empty(), "empty auth token");
            Ok(Some(Zeroizing::new(value)))
        }
        (None, Some(path)) => {
            let value = fs::read_to_string(&path)?;
            let value = value.trim().to_owned();
            ensure!(!value.is_empty(), "empty auth token");
            Ok(Some(Zeroizing::new(value)))
        }
    }
}
fn keygen(dir: &Path, origin: Option<String>) -> Result<()> {
    if let Some(name) = &origin {
        audit::checkpoint::validate_origin(name)?;
    }
    fs::create_dir_all(dir)?;
    let write = |name: &str, data: &[u8]| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(dir.join(name))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    };
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(&mut *secret)?;
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    write("wardgate.key", &*secret)?;
    write("wardgate.pub", key.verifying_key().as_bytes())?;
    OsRng.try_fill_bytes(&mut *secret)?;
    write("deployment.key", &*secret)?;
    if let Some(value) = origin {
        write("origin", value.as_bytes())?
    }
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Commands::Run {
            options,
            listen,
            upstream,
            auth_token_env,
            auth_token_file,
        } => {
            let token = load_auth_token(auth_token_env, auth_token_file)?;
            transport::http::run(listen, upstream, Arc::new(options.gateway()?), token).await
        }
        Commands::Wrap {
            options,
            require_sandbox,
            command,
        } => {
            if options.checkpoint_sink.as_deref() == Some("stdout") {
                tracing::warn!("checkpoint notes will share stdout with the MCP stream; use a file or another sink for JSON-RPC clients");
            }
            let mut gateway = options.gateway()?;
            gateway.require_sandbox = require_sandbox;
            transport::stdio::wrap(&command, &gateway).await
        }
        Commands::ValidatePolicy { policy } => {
            load(&policy)?;
            println!("policy valid");
            Ok(())
        }
        Commands::Verify {
            log,
            checkpoint,
            prev_checkpoint,
            pubkey,
            root,
        } => match audit::verify(
            &log,
            checkpoint.as_deref(),
            prev_checkpoint.as_deref(),
            pubkey.as_deref(),
            root.as_deref(),
        ) {
            Ok(false) => Ok(()),
            Ok(true) => std::process::exit(3),
            Err(e) => {
                eprintln!("verification failed: {e:#}");
                std::process::exit(2)
            }
        },
        Commands::Keygen { out_dir, origin } => keygen(&out_dir, origin),
        Commands::Init {
            preset,
            dir,
            force,
            list,
        } => {
            if list {
                println!("presets:\n{}", init::list_presets());
                return Ok(());
            }
            let path = init::write_policy(&dir, &preset, force)?;
            print!("{}", init::next_steps(&preset, &path));
            Ok(())
        }
        Commands::Proof {
            log,
            index,
            old_size,
            out,
        } => {
            let (tree, leaves) = load_leaves(&log)?;
            let json = if let Some(index) = index {
                let path = proof::inclusion_path(&leaves, index as usize)?;
                serde_json::to_vec_pretty(&proof::InclusionProof {
                    schema_version: 1,
                    hash_alg: "blake3".into(),
                    tree_size: tree.size,
                    leaf_index: index,
                    leaf_hash: hex::encode(leaves[index as usize]),
                    root: hex::encode(tree.root()),
                    path: proof::encode_path(&path),
                })?
            } else if let Some(old_size) = old_size {
                let path = proof::consistency_path(&leaves, old_size)?;
                let old_root = proof::root_of(&leaves[..old_size as usize]);
                serde_json::to_vec_pretty(&proof::ConsistencyProof {
                    schema_version: 1,
                    hash_alg: "blake3".into(),
                    old_size,
                    new_size: tree.size,
                    old_root: hex::encode(old_root),
                    new_root: hex::encode(tree.root()),
                    path: proof::encode_path(&path),
                })?
            } else {
                anyhow::bail!("provide --index or --old-size");
            };
            if let Some(path) = out {
                fs::write(path, json)?;
            } else {
                std::io::stdout().write_all(&json)?;
                println!();
            }
            Ok(())
        }
        Commands::VerifyProof {
            proof: proof_path,
            root,
            old_root,
        } => {
            let bytes = fs::read(&proof_path)?;
            if let Ok(inclusion) = serde_json::from_slice::<proof::InclusionProof>(&bytes) {
                ensure!(
                    inclusion.schema_version == 1 && inclusion.hash_alg == "blake3",
                    "unsupported proof"
                );
                let expected = root.unwrap_or(inclusion.root.clone());
                proof::verify_inclusion(
                    proof::parse_hash(&inclusion.leaf_hash)?,
                    inclusion.leaf_index,
                    inclusion.tree_size,
                    &proof::decode_path(&inclusion.path)?,
                    proof::parse_hash(&expected)?,
                )?;
                println!("inclusion proof valid");
                return Ok(());
            }
            let consistency: proof::ConsistencyProof = serde_json::from_slice(&bytes)?;
            ensure!(
                consistency.schema_version == 1 && consistency.hash_alg == "blake3",
                "unsupported proof"
            );
            proof::verify_consistency(
                consistency.old_size,
                consistency.new_size,
                proof::parse_hash(&old_root.unwrap_or(consistency.old_root.clone()))?,
                proof::parse_hash(&root.unwrap_or(consistency.new_root.clone()))?,
                &proof::decode_path(&consistency.path)?,
            )?;
            println!("consistency proof valid");
            Ok(())
        }
        Commands::VerifyWitness { receipt, pubkey } => {
            let receipt = audit::witness::load_receipt(&receipt)?;
            audit::witness::verify_receipt(&receipt, pubkey.as_deref())?;
            println!("witness receipt valid");
            Ok(())
        }
        Commands::CiphraBridge {
            checkpoint,
            pubkey,
            out,
        } => {
            let transition = audit::ciphra::bridge(&checkpoint, pubkey.as_deref())?;
            let json = serde_json::to_vec_pretty(&transition)?;
            if let Some(path) = out {
                fs::write(path, json)?;
            } else {
                std::io::stdout().write_all(&json)?;
                println!();
            }
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cli() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
    #[test]
    fn keys() {
        let tmp = tempfile::tempdir().unwrap();
        keygen(tmp.path(), None).unwrap();
        for name in ["deployment.key", "wardgate.key", "wardgate.pub"] {
            let metadata = fs::metadata(tmp.path().join(name)).unwrap();
            assert_eq!(metadata.len(), 32);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            }
        }
        assert!(keygen(tmp.path(), None).is_err());
    }
}
