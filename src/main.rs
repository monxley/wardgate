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
    audit::{self, checkpoint::Publisher, AuditLog},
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
            .map(|key| Publisher::new(&key, self.checkpoint, self.checkpoint_sink))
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
        })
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
        } => transport::http::run(listen, upstream, Arc::new(options.gateway()?)).await,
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
