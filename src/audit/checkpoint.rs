use super::{merkle::Tree, now, read_key};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub struct Publisher {
    key: SigningKey,
    origin: String,
    pub path: Option<PathBuf>,
    sink: Option<String>,
    witnesses: Vec<String>,
    witness_timeout: std::time::Duration,
    min_witnesses: usize,
}
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
}
fn key_id(origin: &str, key: &VerifyingKey) -> [u8; 4] {
    let digest = Sha256::new()
        .chain_update(origin)
        .chain_update(b"\n\x01")
        .chain_update(key.as_bytes())
        .finalize();
    digest[..4].try_into().unwrap()
}
pub fn validate_origin(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty() && !s.contains(|c: char| c.is_whitespace() || c.is_control() || c == '+'),
        "invalid note origin"
    );
    Ok(())
}
impl Publisher {
    pub fn new(key: &Path, path: Option<PathBuf>, sink: Option<String>) -> Result<Self> {
        let origin = match fs::read_to_string(key.with_file_name("origin")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "wardgate".into(),
            Err(e) => return Err(e.into()),
        };
        validate_origin(&origin)?;
        if let Some(s) = &sink {
            ensure!(
                matches!(s.as_str(), "stdout" | "syslog")
                    || url::Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "http" | "https")),
                "invalid checkpoint sink"
            );
        }
        Ok(Self {
            key: SigningKey::from_bytes(&*read_key(key)?),
            origin,
            path,
            sink,
            witnesses: Vec::new(),
            witness_timeout: std::time::Duration::from_secs(10),
            min_witnesses: 1,
        })
    }
    pub fn with_witness(self, url: String, timeout: std::time::Duration) -> Result<Self> {
        self.with_witnesses(vec![url], timeout, 1)
    }
    pub fn with_witnesses(
        mut self,
        urls: Vec<String>,
        timeout: std::time::Duration,
        min_witnesses: usize,
    ) -> Result<Self> {
        ensure!(!urls.is_empty(), "witness list is empty");
        ensure!(min_witnesses > 0, "min_witnesses must be positive");
        ensure!(
            min_witnesses <= urls.len(),
            "min_witnesses cannot exceed configured witness endpoints"
        );
        let mut seen = std::collections::BTreeSet::new();
        for url in &urls {
            ensure!(
                url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")),
                "invalid witness URL"
            );
            ensure!(seen.insert(url.clone()), "duplicate witness URL");
        }
        self.witnesses = urls;
        self.witness_timeout = timeout;
        self.min_witnesses = min_witnesses;
        Ok(self)
    }
    pub fn existing(&self) -> Result<Option<Checkpoint>> {
        if let Some(path) = &self.path {
            if path.try_exists()? {
                let cp = read(path, Some(&self.key.verifying_key()))?;
                ensure!(cp.origin == self.origin, "checkpoint origin changed");
                return Ok(Some(cp));
            }
        }
        Ok(None)
    }
    fn note(&self, t: &Tree) -> String {
        let name = &self.origin;
        let body=format!("{name}\n{}\n{}\nschema_version: 1\nhash_alg: blake3\nsig_alg: ed25519\ntimestamp_ns: {}\n",t.size,STANDARD.encode(t.root()),now());
        let mut sig = key_id(name, &self.key.verifying_key()).to_vec();
        sig.extend(self.key.sign(body.as_bytes()).to_bytes());
        format!("{body}\n— {name} {}\n", STANDARD.encode(sig))
    }
    pub fn publish(&self, t: &Tree) -> Result<()> {
        let note = self.note(t);
        if let Some(path) = &self.path {
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(note.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(path)?;
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
        }
        match self.sink.as_deref() {
            None => (),
            Some("stdout") => std::io::stdout().lock().write_all(note.as_bytes())?,
            Some("syslog") => {
                #[cfg(unix)]
                {
                    let sock = std::os::unix::net::UnixDatagram::unbound()?;
                    sock.send_to(
                        format!("<14>1 - - wardgate - checkpoint - {note}").as_bytes(),
                        "/dev/log",
                    )?;
                }
                #[cfg(not(unix))]
                anyhow::bail!("syslog unavailable");
            }
            Some(url) => {
                // Keep delivery ordered and wait for acknowledgement even on CLI shutdown.
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| -> Result<()> {
                            tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()?
                                .block_on(async {
                                    let response = reqwest::Client::builder()
                                        .redirect(reqwest::redirect::Policy::none())
                                        .timeout(std::time::Duration::from_secs(10))
                                        .build()?
                                        .post(url)
                                        .header("content-type", "text/plain; charset=utf-8")
                                        .body(note.clone())
                                        .send()
                                        .await?;
                                    ensure!(
                                        response.status().is_success(),
                                        "checkpoint webhook failed"
                                    );
                                    Ok(())
                                })
                        })
                        .join()
                        .map_err(|_| anyhow::anyhow!("checkpoint worker failed"))
                })??;
            }
        }
        if !self.witnesses.is_empty() {
            let parsed = Checkpoint {
                origin: self.origin.clone(),
                size: t.size,
                root: t.root(),
            };
            let receipt = super::witness::WitnessReceipt::from_checkpoint_note(&note, &parsed);
            let mut accepted = 0usize;
            let mut last_err = None;
            for url in &self.witnesses {
                match super::witness::submit(url, &receipt, self.witness_timeout) {
                    Ok(()) => accepted += 1,
                    Err(e) => last_err = Some(e),
                }
            }
            if accepted < self.min_witnesses {
                if let Some(e) = last_err {
                    anyhow::bail!(
                        "witness quorum failed: {accepted}/{} accepted ({e:#})",
                        self.min_witnesses
                    );
                }
                anyhow::bail!(
                    "witness quorum failed: {accepted}/{} accepted",
                    self.min_witnesses
                );
            }
        }
        Ok(())
    }
}
pub fn read(path: &Path, key: Option<&VerifyingKey>) -> Result<Checkpoint> {
    let note = fs::read_to_string(path)?;
    let (body, block) = note.split_once("\n\n").context("missing signature")?;
    let lines: Vec<_> = body.split('\n').collect();
    ensure!(
        lines.len() == 7
            && lines[3..6] == ["schema_version: 1", "hash_alg: blake3", "sig_alg: ed25519"],
        "invalid checkpoint schema"
    );
    lines[6]
        .strip_prefix("timestamp_ns: ")
        .context("missing timestamp")?
        .parse::<u64>()?;
    let origin = lines[0];
    validate_origin(origin)?;
    let size = lines[1].parse::<u64>()?;
    ensure!(size.to_string() == lines[1], "invalid tree size");
    let root = STANDARD
        .decode(lines[2])?
        .try_into()
        .ok()
        .context("invalid root")?;
    let raw = STANDARD.decode(
        block
            .strip_prefix(&format!("— {origin} "))
            .and_then(|s| s.strip_suffix('\n'))
            .context("invalid signature block")?,
    )?;
    ensure!(raw.len() == 68, "invalid signature length");
    if let Some(key) = key {
        ensure!(raw[..4] == key_id(origin, key), "wrong note key");
        key.verify_strict(
            format!("{body}\n").as_bytes(),
            &Signature::from_slice(&raw[4..])?,
        )?;
    }
    Ok(Checkpoint {
        origin: origin.into(),
        size,
        root,
    })
}
