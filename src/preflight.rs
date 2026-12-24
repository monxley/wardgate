use anyhow::{ensure, Result};
use serde::Deserialize;
use std::{
    fmt,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const MAX_JSON: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Warn,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Warn,
    Block,
    Error,
}

#[derive(Debug, Deserialize)]
struct Report {
    schema: String,
    verdict: String,
    #[serde(default)]
    bundle_sha256: String,
}

#[derive(Debug)]
pub struct Preflight {
    pub verdict: Verdict,
    pub exit_code: i32,
    pub bundle_sha256: String,
    pub stdout: String,
}

impl Preflight {
    pub fn rejected_by(&self, fail_on: FailOn) -> bool {
        match fail_on {
            FailOn::Warn => !matches!(self.verdict, Verdict::Pass),
            FailOn::Block => matches!(self.verdict, Verdict::Block),
        }
    }
}

#[derive(Debug)]
pub struct ScanError {
    pub exit_code: i32,
    pub message: String,
    pub stdout: Option<String>,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ScanError {}

impl ScanError {
    fn new(exit_code: i32, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
            stdout: None,
        }
    }

    fn with_stdout(mut self, stdout: String) -> Self {
        if !stdout.is_empty() {
            self.stdout = Some(stdout);
        }
        self
    }
}

pub fn resolve_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        ensure!(
            path.is_file(),
            "skill-gate binary {} was not found. Install skill-gate 0.2.0 from https://github.com/monxley/skill-gate or pass --skill-gate-bin. Wardgate does not bundle Python.",
            path.display()
        );
        return Ok(path.to_path_buf());
    }
    if let Some(path) = find_on_path("skill-gate") {
        return Ok(path);
    }
    anyhow::bail!(
        "skill-gate was not found on PATH. Install skill-gate 0.2.0 from https://github.com/monxley/skill-gate or pass --skill-gate-bin. Wardgate does not bundle Python."
    )
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn scan(
    bin: &Path,
    target: &Path,
    fail_on: FailOn,
    timeout: Duration,
) -> std::result::Result<Preflight, ScanError> {
    let _ = fail_on;
    if !target.exists() {
        return Err(ScanError::new(
            2,
            format!("preflight path {} does not exist", target.display()),
        ));
    }
    if timeout == Duration::ZERO {
        return Err(ScanError::new(2, "preflight timeout must be positive"));
    }
    let mut child = Command::new(bin)
        .args(["scan", &target.to_string_lossy(), "--json"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ScanError::new(2, format!("failed to execute {}: {e}", bin.display())))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_end(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_end(&mut stderr);
                }
                if stdout.len() > MAX_JSON {
                    return Err(ScanError::new(2, "skill-gate JSON exceeded size limit"));
                }
                let code = status.code().unwrap_or(2);
                return interpret(code, &stdout, &stderr);
            }
            Ok(None) => {}
            Err(e) => {
                return Err(ScanError::new(2, format!("skill-gate wait failed: {e}")));
            }
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ScanError::new(
                2,
                format!("skill-gate scan timed out after {}s", timeout.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn interpret(code: i32, stdout: &[u8], stderr: &[u8]) -> std::result::Result<Preflight, ScanError> {
    let stdout_text = String::from_utf8_lossy(stdout).into_owned();
    if code == 2 {
        return Err(ScanError::new(
            2,
            format!(
                "skill-gate scan error: {}",
                String::from_utf8_lossy(stderr).trim()
            ),
        )
        .with_stdout(stdout_text));
    }
    if !matches!(code, 0 | 10 | 20) {
        return Err(ScanError::new(
            2,
            format!("skill-gate returned unexpected exit code {code}"),
        )
        .with_stdout(stdout_text));
    }
    let report: Report = serde_json::from_slice(stdout).map_err(|e| {
        ScanError::new(2, format!("skill-gate JSON was invalid: {e}"))
            .with_stdout(stdout_text.clone())
    })?;
    if report.schema != "skill-gate/v1" {
        return Err(ScanError::new(
            2,
            format!("unsupported skill-gate schema {}", report.schema),
        )
        .with_stdout(stdout_text));
    }
    let verdict = match (code, report.verdict.as_str()) {
        (0, "PASS") => Verdict::Pass,
        (10, "WARN") => Verdict::Warn,
        (20, "BLOCK") => Verdict::Block,
        _ => {
            return Err(ScanError::new(
                2,
                format!(
                    "skill-gate exit code {code} does not match verdict {}",
                    report.verdict
                ),
            )
            .with_stdout(stdout_text));
        }
    };
    Ok(Preflight {
        verdict,
        exit_code: code,
        bundle_sha256: report.bundle_sha256,
        stdout: stdout_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn mock(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("skill-gate");
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn missing_binary_is_actionable() {
        let err = resolve_bin(Some(Path::new("/no/such/skill-gate"))).unwrap_err();
        assert!(err.to_string().contains("does not bundle Python"));
    }

    #[test]
    fn mock_exit_codes_and_fail_on() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("skill");
        fs::create_dir(&target).unwrap();
        let pass = mock(
            tmp.path(),
            "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"PASS\",\"bundle_sha256\":\"abc\"}'\nexit 0\n",
        );
        let report = scan(&pass, &target, FailOn::Block, Duration::from_secs(2)).unwrap();
        assert_eq!(report.verdict, Verdict::Pass);
        assert!(!report.rejected_by(FailOn::Block));

        let warn_dir = tmp.path().join("warn");
        fs::create_dir(&warn_dir).unwrap();
        let warn = mock(
            &warn_dir,
            "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"WARN\",\"bundle_sha256\":\"abc\",\"findings\":[{\"rule\":\"warn-rule\"}]}'\nexit 10\n",
        );
        let warned = scan(&warn, &target, FailOn::Warn, Duration::from_secs(2)).unwrap();
        assert_eq!(warned.verdict, Verdict::Warn);
        assert!(warned.rejected_by(FailOn::Warn));
        assert!(warned.stdout.contains("findings"));
        let allowed = scan(&warn, &target, FailOn::Block, Duration::from_secs(2)).unwrap();
        assert_eq!(allowed.verdict, Verdict::Warn);
        assert!(!allowed.rejected_by(FailOn::Block));

        let block_dir = tmp.path().join("block");
        fs::create_dir(&block_dir).unwrap();
        let block = mock(
            &block_dir,
            "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"BLOCK\",\"bundle_sha256\":\"abc\",\"findings\":[{\"rule\":\"block-rule\"}]}'\nexit 20\n",
        );
        let blocked = scan(&block, &target, FailOn::Block, Duration::from_secs(2)).unwrap();
        assert_eq!(blocked.verdict, Verdict::Block);
        assert_eq!(blocked.exit_code, 20);
        assert!(blocked.rejected_by(FailOn::Block));
        assert!(blocked.stdout.contains("findings"));
    }

    #[test]
    fn timeout_and_scan_error_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("skill");
        fs::create_dir(&target).unwrap();
        let slow = mock(tmp.path(), "#!/bin/sh\nsleep 2\nexit 0\n");
        let timeout = scan(&slow, &target, FailOn::Block, Duration::from_millis(50)).unwrap_err();
        assert_eq!(timeout.exit_code, 2);
        let err_dir = tmp.path().join("err");
        fs::create_dir(&err_dir).unwrap();
        let err = mock(&err_dir, "#!/bin/sh\necho boom >&2\nexit 2\n");
        let scan_err = scan(&err, &target, FailOn::Block, Duration::from_secs(2)).unwrap_err();
        assert_eq!(scan_err.exit_code, 2);
        assert!(scan_err.message.contains("boom"));
    }
}
