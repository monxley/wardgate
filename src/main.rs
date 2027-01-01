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
    audit::{self, checkpoint::Publisher, log::load_leaves, proof, report, AuditLog},
    baseline,
    identity::Authn,
    init, inspect,
    otel::Exporter,
    policy::{diff, testdata, PolicyEngine},
    preflight::{self, FailOn},
    transport::{self, Gateway},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about = "MCP security gateway")]
struct Cli {
    /// Diagnostic log format on stderr.
    #[arg(long, global = true, value_enum, default_value = "text")]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Commands,
}
#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}
#[derive(Subcommand)]
enum Commands {
    /// Proxy a remote Streamable HTTP endpoint.
    Run {
        #[command(flatten)]
        options: Box<Options>,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long)]
        upstream: Url,
        #[arg(long)]
        auth_token_env: Option<String>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        auth_tokens_file: Option<PathBuf>,
        #[arg(long)]
        admin_listen: Option<SocketAddr>,
        #[arg(long)]
        admin_auth_token_env: Option<String>,
    },
    /// Wrap a line-delimited stdio server.
    Wrap {
        #[command(flatten)]
        options: Box<Options>,
        /// Fail closed if Landlock or seccomp cannot be applied. Sandboxing is
        /// still attempted by default on Linux whenever the kernel supports it.
        #[arg(long)]
        require_sandbox: bool,
        /// Permit wrap to continue when Landlock, seccomp or netns cannot be applied.
        #[arg(long)]
        allow_degraded_sandbox: bool,
        #[arg(last=true,required=true,num_args=1..)]
        command: Vec<OsString>,
    },
    /// Verify the audit log against a signed checkpoint or pinned root.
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
        /// Structural WAL checks only. Cannot detect rewritten entries.
        #[arg(long)]
        allow_unanchored: bool,
    },
    /// Validate YAML and compile all matchers.
    ValidatePolicy {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Inspect, test and compare YAML policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Generate or verify tools/list pin files.
    Pin {
        #[command(subcommand)]
        command: PinCmd,
    },
    /// Generate or verify tools/call output-shape baselines.
    Baseline {
        #[command(subcommand)]
        command: BaselineCmd,
    },
    /// Run skill-gate as a static preflight scan.
    Preflight {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        skill_gate_bin: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "block")]
        fail_on: FailOnArg,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
    },
    /// Summarize or export an audit log.
    Audit {
        #[command(subcommand)]
        command: AuditCmd,
    },
    /// Check runtime readiness.
    Doctor {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        key: Vec<PathBuf>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        witness: Option<String>,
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
        /// Load an opt-in catalog profile by id. Profiles are never auto-loaded.
        #[arg(long)]
        profile: Option<String>,
        /// Load an opt-in catalog profile from a YAML file.
        #[arg(long)]
        profile_file: Option<PathBuf>,
    },
    /// Compare a catalog profile against a base policy using intersection-only attenuation.
    Profile {
        #[command(subcommand)]
        command: ProfileCmd,
    },
    /// Discover tools/list and write a fail-closed policy plus tools-pin.json.
    Scaffold {
        #[arg(long)]
        from_tools_json: Option<PathBuf>,
        #[arg(long)]
        upstream: Option<Url>,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(last = true)]
        command: Vec<OsString>,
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
    /// Verify independently retained witness receipts.
    VerifyWitness {
        #[arg(long = "receipt")]
        receipt: Vec<PathBuf>,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_witnesses: usize,
        #[arg(long = "witness-pubkey")]
        witness_pubkey: Vec<PathBuf>,
    },
    /// Run a minimal append-only checkpoint witness.
    WitnessServer {
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: SocketAddr,
        #[arg(long = "pubkey", required = true)]
        pubkey: Vec<PathBuf>,
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value = "witness.local")]
        witness_id: String,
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
    /// Verify a signed policy-bound receipt offline.
    VerifyReceipt {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        #[arg(long)]
        root: Option<String>,
    },
    /// Write a signed policy-bound receipt for one audit leaf.
    Receipt {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        index: u64,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum ProfileCmd {
    /// Show how a catalog profile would tighten a policy.
    Diff {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        profile_file: Option<PathBuf>,
        #[arg(long)]
        policy: PathBuf,
    },
    /// List catalog profile ids.
    List,
}
#[derive(Subcommand)]
enum PolicyCmd {
    /// Run JSON fixture cases against a YAML policy.
    Test {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        cases: PathBuf,
    },
    /// Show which rule decided a call.
    Explain {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        tool: String,
        #[arg(long, default_value = "{}")]
        args: String,
    },
    /// Compare two policy files and highlight widenings.
    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
    },
}
#[derive(Subcommand)]
enum PinCmd {
    Generate {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        pin: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
    Update {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
}
#[derive(Subcommand)]
enum AuditCmd {
    Summary {
        #[arg(long)]
        log: PathBuf,
    },
    Export {
        #[arg(long)]
        log: PathBuf,
        #[arg(long, value_enum, default_value = "jsonl")]
        format: ExportFormat,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}
#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Jsonl,
    Sarif,
}
#[derive(Clone, Copy, ValueEnum)]
enum FailOnArg {
    Warn,
    Block,
}
impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::Warn => FailOn::Warn,
            FailOnArg::Block => FailOn::Block,
        }
    }
}
#[derive(Subcommand)]
enum BaselineCmd {
    Generate {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        deployment_key: Option<PathBuf>,
    },
    Verify {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        tool: String,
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
    /// Raw 32-byte key used to verify signed webhook approval decisions.
    #[arg(long)]
    approval_key: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    approval_timeout_secs: u64,
    #[arg(long)]
    observe: bool,
    /// Idle session lifetime in seconds. Expiry tombstones the session until DELETE.
    #[arg(long, default_value_t = 1800)]
    session_ttl_secs: u64,
    /// Global live-plus-tombstone session cap. HTTP mode requires at least 4.
    #[arg(long, default_value_t = 4096)]
    max_sessions: usize,
    /// Per authenticated client live-plus-tombstone cap.
    #[arg(long, default_value_t = 256)]
    max_sessions_per_client: usize,
    /// Percent of the global session table available to the anonymous client.
    #[arg(long, default_value_t = 25)]
    anonymous_session_share: usize,
    #[arg(long)]
    quota_state: Option<PathBuf>,
    #[arg(long = "witness")]
    witness: Vec<String>,
    #[arg(long, default_value_t = 10)]
    witness_timeout_secs: u64,
    #[arg(long, default_value_t = 1)]
    min_witnesses: usize,
    #[arg(long)]
    otel_endpoint: Option<String>,
    #[arg(long)]
    preflight: Option<PathBuf>,
    #[arg(long)]
    skill_gate_bin: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "block")]
    fail_on: FailOnArg,
    #[arg(long, default_value_t = 30)]
    preflight_timeout_secs: u64,
    /// Directory for signed policy-bound receipts, one file per audit leaf.
    #[arg(long)]
    receipt_dir: Option<PathBuf>,
}
fn load(path: &Path) -> Result<PolicyEngine> {
    PolicyEngine::from_yaml(&fs::read_to_string(path)?)
        .with_context(|| format!("invalid policy {}", path.display()))
}
impl Options {
    fn gateway(self) -> Result<Gateway> {
        if let Some(path) = &self.preflight {
            let bin = preflight::resolve_bin(self.skill_gate_bin.as_deref())?;
            enforce_preflight(
                &bin,
                path,
                self.fail_on.into(),
                Duration::from_secs(self.preflight_timeout_secs),
                false,
            )?;
        }
        let publish = self.checkpoint.is_some() || self.checkpoint_sink.is_some();
        ensure!(
            self.audit_log.is_some()
                || (!publish
                    && self.deployment_key.is_none()
                    && self.signing_key.is_none()
                    && self.receipt_dir.is_none()),
            "audit options require --audit-log"
        );
        ensure!(
            publish == self.signing_key.is_some() || self.receipt_dir.is_some(),
            "checkpoint output requires --signing-key and vice versa"
        );
        ensure!(
            self.receipt_dir.is_none() || self.signing_key.is_some(),
            "--receipt-dir requires --signing-key"
        );
        ensure!(
            self.signing_key.is_none() || publish || self.receipt_dir.is_some(),
            "checkpoint output requires --signing-key and vice versa"
        );
        let policy = load(&self.policy)?;
        if let Some(path) = &self.quota_state {
            policy.persist_quotas(path)?;
        }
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
            Some(url) => {
                let key = self
                    .approval_key
                    .as_deref()
                    .map(|path| -> Result<[u8; 32]> {
                        fs::read(path)?
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("expected raw 32-byte approval key"))
                    })
                    .transpose()?;
                Box::new(WebhookApprovalGate::with_key(url, timeout, key)?)
            }
            None => Box::new(TtyApprovalGate { timeout }),
        };
        let signing_key = self.signing_key.clone();
        let publisher = self
            .signing_key
            .filter(|_| publish)
            .map(|key| {
                let publisher = Publisher::new(&key, self.checkpoint, self.checkpoint_sink)?;
                if !self.witness.is_empty() {
                    publisher.with_witnesses(
                        self.witness,
                        Duration::from_secs(self.witness_timeout_secs),
                        self.min_witnesses,
                    )
                } else {
                    ensure!(
                        self.min_witnesses <= 1,
                        "--min-witnesses requires --witness endpoints"
                    );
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
        if let (Some(log), Some(dir), Some(key)) = (
            audit.as_ref(),
            self.receipt_dir.as_ref(),
            signing_key.as_ref(),
        ) {
            log.enable_receipts(dir, key)?;
        }
        let mut gateway = Gateway::new(policy, approval, audit, self.observe);
        if self.session_ttl_secs == 0
            || self.max_sessions == 0
            || self.max_sessions_per_client == 0
            || self.anonymous_session_share == 0
        {
            tracing::warn!("session limit 0 is coerced to 1");
        }
        gateway.sessions = wardgate::session::Sessions::with_limits(
            Duration::from_secs(self.session_ttl_secs.max(1)),
            self.max_sessions,
            self.max_sessions_per_client,
            self.anonymous_session_share,
        );
        gateway.policy_path = Some(self.policy.clone());
        if gateway.policy.defaults().require_skill_lock {
            anyhow::ensure!(
                gateway.policy.skill_lock().is_some(),
                "require_skill_lock is set but skill.lock.json was not verified"
            );
        }
        if let Some(endpoint) = self.otel_endpoint {
            gateway.otel = Some(Exporter::start(&endpoint)?);
        }
        Ok(gateway)
    }
}

fn load_auth(
    env_name: Option<String>,
    file: Option<PathBuf>,
    tokens_file: Option<PathBuf>,
) -> Result<Authn> {
    let sources = [env_name.is_some(), file.is_some(), tokens_file.is_some()]
        .into_iter()
        .filter(|v| *v)
        .count();
    ensure!(sources <= 1, "use only one auth token source");
    match (env_name, file, tokens_file) {
        (None, None, None) => Ok(Authn::none()),
        (Some(name), None, None) => {
            let value = std::env::var(&name).with_context(|| format!("missing {name}"))?;
            ensure!(!value.is_empty(), "empty auth token");
            Ok(Authn::single(Zeroizing::new(value)))
        }
        (None, Some(path), None) => {
            let value = fs::read_to_string(&path)?;
            let value = value.trim().to_owned();
            ensure!(!value.is_empty(), "empty auth token");
            Ok(Authn::single(Zeroizing::new(value)))
        }
        (None, None, Some(path)) => Authn::from_tokens_file(&path),
        _ => anyhow::bail!("use only one auth token source"),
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

fn init_tracing(format: LogFormat) {
    let builder = tracing_subscriber::fmt().with_writer(std::io::stderr);
    match format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

#[cfg(unix)]
fn spawn_reload(gateway: Arc<Gateway>) {
    tokio::spawn(async move {
        let Ok(mut hangup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while hangup.recv().await.is_some() {
            if let Err(e) = gateway.reload_from_disk() {
                tracing::error!("SIGHUP reload failed: {e:#}");
            }
        }
    });
}

fn write_pin(from: &Path, out: &Path) -> Result<()> {
    let value: serde_json::Value = serde_json::from_slice(&fs::read(from)?)?;
    let tools = inspect::tools_from_list(&value)?;
    inspect::write_pin_file(out, &inspect::pin_from_tools(&tools))?;
    println!("wrote pin {}", out.display());
    Ok(())
}

fn enforce_preflight(
    bin: &Path,
    path: &Path,
    fail_on: FailOn,
    timeout: Duration,
    json_stdout: bool,
) -> Result<()> {
    match preflight::scan(bin, path, fail_on, timeout) {
        Ok(report) => {
            emit_preflight_json(&report.stdout, json_stdout);
            if report.rejected_by(fail_on) {
                eprintln!(
                    "skill-gate preflight {:?} (exit {}); refuse wrap until the skill is reviewed",
                    report.verdict, report.exit_code
                );
                std::process::exit(report.exit_code);
            }
            Ok(())
        }
        Err(error) => {
            if let Some(stdout) = error.stdout.as_deref() {
                emit_preflight_json(stdout, json_stdout);
            }
            eprintln!("{}", error.message);
            std::process::exit(error.exit_code);
        }
    }
}

fn emit_preflight_json(stdout: &str, json_stdout: bool) {
    if stdout.is_empty() {
        return;
    }
    if json_stdout {
        print!("{stdout}");
        if !stdout.ends_with('\n') {
            println!();
        }
    } else {
        eprint!("{stdout}");
        if !stdout.ends_with('\n') {
            eprintln!();
        }
    }
}

fn write_out(path: Option<PathBuf>, bytes: &[u8]) -> Result<()> {
    if let Some(path) = path {
        fs::write(path, bytes)?;
    } else {
        std::io::stdout().write_all(bytes)?;
        println!();
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.log_format);
    match cli.command {
        Commands::Run {
            options,
            listen,
            upstream,
            auth_token_env,
            auth_token_file,
            auth_tokens_file,
            admin_listen,
            admin_auth_token_env,
        } => {
            let auth = load_auth(auth_token_env, auth_token_file, auth_tokens_file)?;
            ensure!(
                options.max_sessions >= 4,
                "--max-sessions must be at least 4 in HTTP mode so an unauthenticated client can open a session"
            );
            let gateway = Arc::new((*options).gateway()?);
            #[cfg(unix)]
            spawn_reload(gateway.clone());
            if let Some(admin) = admin_listen {
                let admin_auth = match admin_auth_token_env {
                    Some(name) => {
                        let value =
                            std::env::var(&name).with_context(|| format!("missing {name}"))?;
                        ensure!(!value.is_empty(), "empty admin auth token");
                        Authn::single(Zeroizing::new(value))
                    }
                    None => Authn::none(),
                };
                let metrics = gateway.metrics.clone();
                let pipeline = gateway.clone();
                tokio::spawn(async move {
                    if let Err(e) = wardgate::admin::run(admin, metrics, pipeline, admin_auth).await
                    {
                        tracing::error!("admin listener failed: {e:#}");
                    }
                });
            }
            ensure!(
                listen.ip().is_loopback() || auth.required(),
                "refusing to expose the HTTP proxy on a non-loopback address without bearer auth"
            );
            transport::http::run_with_authn(listen, upstream, gateway, auth).await
        }
        Commands::Wrap {
            options,
            require_sandbox,
            allow_degraded_sandbox,
            command,
        } => {
            if options.checkpoint_sink.as_deref() == Some("stdout") {
                tracing::warn!("checkpoint notes will share stdout with the MCP stream; use a file or another sink for JSON-RPC clients");
            }
            let observe = options.observe;
            let mut gateway = (*options).gateway()?;
            let policy_required = gateway.policy.sandbox().required.unwrap_or(!observe);
            gateway.require_sandbox =
                require_sandbox || (policy_required && !allow_degraded_sandbox && !observe);
            if allow_degraded_sandbox {
                gateway
                    .metrics
                    .degraded_sandbox
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                wardgate::sandbox::warn_degraded("opted in with --allow-degraded-sandbox");
            } else if observe && !gateway.require_sandbox {
                gateway
                    .metrics
                    .degraded_sandbox
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                wardgate::sandbox::warn_degraded(
                    "observe mode continues without requiring Landlock/seccomp/netns",
                );
            }
            let gateway = Arc::new(gateway);
            #[cfg(unix)]
            spawn_reload(gateway.clone());
            transport::stdio::wrap(&command, gateway.as_ref()).await
        }
        Commands::ValidatePolicy { policy } => {
            load(&policy)?;
            println!("policy valid");
            Ok(())
        }
        Commands::Policy { command } => match command {
            PolicyCmd::Test { policy, cases } => {
                let engine = load(&policy)?;
                let cases = testdata::load_cases(&fs::read(cases)?)?;
                let results = testdata::run_cases(&engine, &cases);
                let mut failed = 0;
                for result in &results {
                    println!(
                        "{} {}: {}",
                        if result.ok { "ok" } else { "FAIL" },
                        result.name,
                        result.detail
                    );
                    if !result.ok {
                        failed += 1;
                    }
                }
                ensure!(failed == 0, "{failed} policy cases failed");
                Ok(())
            }
            PolicyCmd::Explain { policy, tool, args } => {
                let engine = load(&policy)?;
                let args: serde_json::Value = serde_json::from_str(&args)?;
                let explained = engine.explain(&tool, &args);
                println!("{}", serde_json::to_string_pretty(&explained)?);
                Ok(())
            }
            PolicyCmd::Diff { old, new } => {
                let changes =
                    diff::diff_yaml(&fs::read_to_string(old)?, &fs::read_to_string(new)?)?;
                if changes.is_empty() {
                    println!("no permission changes");
                }
                for change in changes {
                    println!("{:?} {} {}", change.kind, change.path, change.detail);
                }
                Ok(())
            }
        },
        Commands::Preflight {
            path,
            skill_gate_bin,
            fail_on,
            timeout_secs,
        } => {
            let bin = preflight::resolve_bin(skill_gate_bin.as_deref())?;
            enforce_preflight(
                &bin,
                &path,
                fail_on.into(),
                Duration::from_secs(timeout_secs),
                true,
            )
        }
        Commands::Baseline { command } => match command {
            BaselineCmd::Generate {
                from,
                tool,
                out,
                deployment_key,
            } => {
                ensure!(!out.try_exists()?, "{} already exists", out.display());
                let value: serde_json::Value = serde_json::from_slice(&fs::read(from)?)?;
                let key = deployment_key
                    .as_deref()
                    .map(|path| -> Result<[u8; 32]> {
                        let bytes = fs::read(path)?;
                        bytes
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("expected raw 32-byte key"))
                    })
                    .transpose()?;
                baseline::write(
                    &out,
                    &baseline::generate_from_value(&tool, &value, key.as_ref())?,
                )?;
                println!("wrote baseline {}", out.display());
                Ok(())
            }
            BaselineCmd::Verify {
                baseline: baseline_path,
                from,
                tool,
            } => {
                let loaded = baseline::load(&baseline_path)?;
                let value: serde_json::Value = serde_json::from_slice(&fs::read(from)?)?;
                let entry = loaded
                    .tools
                    .get(&tool)
                    .ok_or_else(|| anyhow::anyhow!("tool {tool} is not in the baseline"))?;
                ensure!(
                    !baseline::drift_for(loaded.schema_version, entry, &value),
                    "output shape drift for {tool}"
                );
                println!("baseline valid");
                Ok(())
            }
        },
        Commands::Pin { command } => match command {
            PinCmd::Generate { from, out } => {
                ensure!(!out.try_exists()?, "{} already exists", out.display());
                write_pin(&from, &out)
            }
            PinCmd::Update { from, out, force } => {
                ensure!(
                    force || !out.try_exists()?,
                    "{} already exists; re-run with --force to overwrite",
                    out.display()
                );
                write_pin(&from, &out)
            }
            PinCmd::Verify { pin, from } => {
                let value: serde_json::Value = serde_json::from_slice(&fs::read(from)?)?;
                inspect::verify_pin_file(&pin, &value)?;
                println!("pin valid");
                Ok(())
            }
        },
        Commands::Audit { command } => match command {
            AuditCmd::Summary { log } => {
                println!("{}", serde_json::to_string_pretty(&report::summary(&log)?)?);
                Ok(())
            }
            AuditCmd::Export { log, format, out } => {
                let bytes = match format {
                    ExportFormat::Jsonl => report::export_jsonl(&log)?.into_bytes(),
                    ExportFormat::Sarif => serde_json::to_vec_pretty(&report::export_sarif(&log)?)?,
                };
                write_out(out, &bytes)
            }
        },
        Commands::Doctor {
            policy,
            key,
            upstream,
            witness,
        } => {
            let checks = wardgate::doctor::run(
                policy.as_deref(),
                &key,
                upstream.as_deref(),
                witness.as_deref(),
            )?;
            let mut failed = false;
            for check in checks {
                println!("{:?} {}: {}", check.level, check.name, check.detail);
                if check.level == wardgate::doctor::Level::Fail {
                    failed = true;
                }
            }
            ensure!(!failed, "doctor found failing checks");
            Ok(())
        }
        Commands::Verify {
            log,
            checkpoint,
            prev_checkpoint,
            pubkey,
            root,
            allow_unanchored,
        } => match audit::verify(
            &log,
            checkpoint.as_deref(),
            prev_checkpoint.as_deref(),
            pubkey.as_deref(),
            root.as_deref(),
            allow_unanchored,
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
            profile,
            profile_file,
        } => {
            if list {
                println!("presets:\n{}", init::list_presets());
                println!("profiles:");
                for id in wardgate::profiles::list_catalog()? {
                    println!("  {id}");
                }
                return Ok(());
            }
            if let Some(path) = profile_file {
                let loaded = wardgate::profiles::load_file(&path)?;
                let merged = wardgate::profiles::attenuate(
                    &wardgate::profiles::deny_all_base(),
                    &loaded.policy,
                )?;
                let out = init::write_yaml(&dir, &serde_yaml::to_string(&merged)?, force)?;
                print!("{}", init::next_steps(&loaded.id, &out));
                return Ok(());
            }
            if let Some(id) = profile {
                let loaded = wardgate::profiles::load_id(&id)?;
                let merged = wardgate::profiles::attenuate(
                    &wardgate::profiles::deny_all_base(),
                    &loaded.policy,
                )?;
                let out = init::write_yaml(&dir, &serde_yaml::to_string(&merged)?, force)?;
                print!("{}", init::next_steps(&loaded.id, &out));
                return Ok(());
            }
            let path = init::write_policy(&dir, &preset, force)?;
            print!("{}", init::next_steps(&preset, &path));
            Ok(())
        }
        Commands::Profile { command } => match command {
            ProfileCmd::List => {
                for id in wardgate::profiles::list_catalog()? {
                    println!("{id}");
                }
                Ok(())
            }
            ProfileCmd::Diff {
                profile,
                profile_file,
                policy,
            } => {
                let loaded = if let Some(path) = profile_file {
                    wardgate::profiles::load_file(&path)?
                } else if let Some(id) = profile {
                    wardgate::profiles::load_id(&id)?
                } else {
                    anyhow::bail!("provide --profile or --profile-file");
                };
                let base = load(&policy)?.snapshot();
                for line in wardgate::profiles::diff_against_policy(&loaded, &base)? {
                    println!("{line}");
                }
                Ok(())
            }
        },
        Commands::Scaffold {
            from_tools_json,
            upstream,
            dir,
            command,
        } => {
            let tools = if let Some(path) = from_tools_json {
                wardgate::scaffold::load_tools_json(&path)?
            } else if let Some(url) = upstream {
                wardgate::scaffold::tools_from_http(&url).await?
            } else {
                wardgate::scaffold::tools_from_stdio(&command).await?
            };
            let (pin, policy) = wardgate::scaffold::write_outputs(&dir, &tools)?;
            println!("wrote {}", pin.display());
            println!("wrote {}", policy.display());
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
            write_out(out, &json)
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
        Commands::VerifyWitness {
            receipt,
            pubkey,
            min_witnesses,
            witness_pubkey,
        } => {
            ensure!(!receipt.is_empty(), "provide --receipt");
            let loaded: Result<Vec<_>> = receipt
                .iter()
                .map(|path| audit::witness::load_receipt(path))
                .collect();
            let loaded = loaded?;
            if witness_pubkey.is_empty() {
                audit::witness::verify_receipts(&loaded, pubkey.as_deref(), min_witnesses)?;
            } else {
                audit::witness::verify_receipts_with_keys(
                    &loaded,
                    pubkey.as_deref(),
                    min_witnesses,
                    &witness_pubkey,
                )?;
            }
            println!("witness receipt valid");
            Ok(())
        }
        Commands::WitnessServer {
            listen,
            pubkey,
            signing_key,
            state,
            witness_id,
        } => audit::witness_server::run(listen, &pubkey, &signing_key, &state, witness_id).await,
        Commands::CiphraBridge {
            checkpoint,
            pubkey,
            out,
        } => {
            let transition = audit::ciphra::bridge(&checkpoint, pubkey.as_deref())?;
            let json = serde_json::to_vec_pretty(&transition)?;
            write_out(out, &json)
        }
        Commands::VerifyReceipt {
            receipt,
            policy,
            pubkey,
            checkpoint,
            root,
        } => {
            let loaded = audit::receipt::load(&receipt)?;
            let expected = audit::receipt::policy_hash_from_yaml(&fs::read_to_string(&policy)?)?;
            let key = pubkey
                .as_deref()
                .map(|p| -> Result<_> {
                    let bytes: [u8; 32] = fs::read(p)?
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
                    Ok(ed25519_dalek::VerifyingKey::from_bytes(&bytes)?)
                })
                .transpose()?;
            let checkpoint_root = if let Some(path) = checkpoint.as_deref() {
                let cp = audit::checkpoint::read(path, key.as_ref())?;
                Some(hex::encode(cp.root))
            } else {
                root
            };
            match audit::receipt::verify(
                &loaded,
                key.as_ref(),
                Some(&expected),
                checkpoint_root.as_deref(),
            ) {
                Ok(()) => {
                    println!(
                        "receipt valid leaf_index={} tree_size={} policy_hash={}",
                        loaded.leaf_index, loaded.tree_size, loaded.policy_hash
                    );
                    Ok(())
                }
                Err(e) => {
                    eprintln!("receipt verification failed: {e:#}");
                    std::process::exit(2)
                }
            }
        }
        Commands::Receipt {
            log,
            index,
            policy,
            signing_key,
            out,
        } => {
            let (tree, leaves) = audit::log::load_leaves(&log)?;
            ensure!(index < tree.size, "leaf index out of range");
            let bytes = fs::read(&log)?;
            let line = bytes
                .split(|b| *b == b'\n')
                .nth(index as usize)
                .context("missing audit leaf")?;
            let entry: audit::AuditEntry = serde_json::from_slice(line)?;
            let policy_hash = if entry.policy_hash.is_empty() {
                audit::receipt::policy_hash_from_yaml(&fs::read_to_string(&policy)?)?
            } else {
                let expected =
                    audit::receipt::policy_hash_from_yaml(&fs::read_to_string(&policy)?)?;
                ensure!(
                    entry.policy_hash == expected,
                    "audit leaf policy_hash does not match the supplied policy"
                );
                entry.policy_hash
            };
            let key = ed25519_dalek::SigningKey::from_bytes(&{
                let raw = fs::read(&signing_key)?;
                raw.try_into()
                    .map_err(|_| anyhow::anyhow!("expected raw 32-byte key"))?
            });
            let receipt = audit::receipt::issue(
                &leaves,
                index,
                &policy_hash,
                &entry.decision,
                entry.timestamp_ns,
                &key,
            )?;
            write_out(out, &serde_json::to_vec_pretty(&receipt)?)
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
