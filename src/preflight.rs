use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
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

pub fn scan(bin: &Path, target: &Path, fail_on: FailOn, timeout: Duration) -> Result<Preflight> {
    ensure!(
        target.exists(),
        "preflight path {} does not exist",
        target.display()
    );
    ensure!(
        timeout > Duration::ZERO,
        "preflight timeout must be positive"
    );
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
        .with_context(|| format!("failed to execute {}", bin.display()))?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                out.read_to_end(&mut stdout)?;
            }
            if let Some(mut err) = child.stderr.take() {
                err.read_to_end(&mut stderr)?;
            }
            ensure!(
                stdout.len() <= MAX_JSON,
                "skill-gate JSON exceeded size limit"
            );
            let code = status.code().unwrap_or(2);
            return interpret(code, &stdout, &stderr, fail_on);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("skill-gate scan timed out after {}s", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn interpret(code: i32, stdout: &[u8], stderr: &[u8], fail_on: FailOn) -> Result<Preflight> {
    let stdout_text = String::from_utf8_lossy(stdout).into_owned();
    if code == 2 {
        anyhow::bail!(
            "skill-gate scan error: {}",
            String::from_utf8_lossy(stderr).trim()
        );
    }
    ensure!(
        matches!(code, 0 | 10 | 20),
        "skill-gate returned unexpected exit code {code}"
    );
    let report: Report = serde_json::from_slice(stdout).context("skill-gate JSON was invalid")?;
    ensure!(
        report.schema == "skill-gate/v1",
        "unsupported skill-gate schema {}",
        report.schema
    );
    let verdict = match (code, report.verdict.as_str()) {
        (0, "PASS") => Verdict::Pass,
        (10, "WARN") => Verdict::Warn,
        (20, "BLOCK") => Verdict::Block,
        _ => anyhow::bail!(
            "skill-gate exit code {code} does not match verdict {}",
            report.verdict
        ),
    };
    let failed = match fail_on {
        FailOn::Warn => !matches!(verdict, Verdict::Pass),
        FailOn::Block => matches!(verdict, Verdict::Block),
    };
    if failed {
        anyhow::bail!(
            "skill-gate preflight {:?} (exit {code}); refuse wrap until the skill is reviewed",
            verdict
        );
    }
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

        let warn_dir = tmp.path().join("warn");
        fs::create_dir(&warn_dir).unwrap();
        let warn = mock(
            &warn_dir,
            "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"WARN\",\"bundle_sha256\":\"abc\"}'\nexit 10\n",
        );
        assert!(scan(&warn, &target, FailOn::Warn, Duration::from_secs(2)).is_err());
        let allowed = scan(&warn, &target, FailOn::Block, Duration::from_secs(2)).unwrap();
        assert_eq!(allowed.verdict, Verdict::Warn);

        let block_dir = tmp.path().join("block");
        fs::create_dir(&block_dir).unwrap();
        let block = mock(
            &block_dir,
            "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"BLOCK\",\"bundle_sha256\":\"abc\"}'\nexit 20\n",
        );
        assert!(scan(&block, &target, FailOn::Block, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn timeout_and_scan_error_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("skill");
        fs::create_dir(&target).unwrap();
        let slow = mock(tmp.path(), "#!/bin/sh\nsleep 2\nexit 0\n");
        assert!(scan(&slow, &target, FailOn::Block, Duration::from_millis(50)).is_err());
        let err_dir = tmp.path().join("err");
        fs::create_dir(&err_dir).unwrap();
        let err = mock(&err_dir, "#!/bin/sh\necho boom >&2\nexit 2\n");
        assert!(scan(&err, &target, FailOn::Block, Duration::from_secs(2)).is_err());
    }
}
