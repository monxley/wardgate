use crate::policy::schema::Sandbox;
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};
use tokio::process::Command;

#[cfg(target_os = "linux")]
use std::cell::RefCell;

#[cfg(target_os = "linux")]
thread_local! {
    static MAP_HELPER: RefCell<Option<netns::MapHelper>> = const { RefCell::new(None) };
}
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod netns;
#[cfg(target_os = "linux")]
mod seccomp;

pub fn netns_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        netns::available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// True when the wrapped child should enter a fresh network namespace.
pub fn isolate_network(config: &Sandbox, network_granted: bool) -> bool {
    config.wants_isolation() && !network_granted
}

const ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "LANG", "TZ", "TMPDIR"];
const ENV_BLOCKLIST: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "BASH_ENV",
    "ENV",
    "PERL5OPT",
    "RUBYOPT",
];

pub fn blocked_env_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    ENV_BLOCKLIST.iter().any(|blocked| n == *blocked)
}

fn allowed_env_name(name: &str, passthrough: &[String]) -> bool {
    if blocked_env_name(name) {
        return false;
    }
    ENV_ALLOWLIST
        .iter()
        .any(|allowed| name.eq_ignore_ascii_case(allowed))
        || passthrough.iter().any(|allowed| allowed == name)
}

pub fn warn_degraded(reason: &str) {
    eprintln!(
        "WARNING: sandbox degraded: {reason}. Child isolation is incomplete. Do not treat this wrap as enforce-mode Linux isolation."
    );
    tracing::warn!("sandbox degraded: {reason}");
}

pub fn sanitized_child_path() -> Option<std::ffi::OsString> {
    let path = std::env::var_os("PATH")?;
    let kept: Vec<_> = std::env::split_paths(&path)
        .filter(|entry| {
            entry.is_absolute() && !entry.as_os_str().is_empty() && !path_is_world_writable(entry)
        })
        .collect();
    std::env::join_paths(kept).ok()
}

pub fn path_is_world_writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|meta| meta.permissions().mode() & 0o002 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

pub fn reject_world_writable_path_env() -> anyhow::Result<()> {
    let Some(path) = std::env::var_os("PATH") else {
        return Ok(());
    };
    for entry in std::env::split_paths(&path) {
        if entry.as_os_str().is_empty() {
            anyhow::bail!("PATH contains an empty entry");
        }
        if path_is_world_writable(&entry) {
            tracing::warn!(
                path = %entry.display(),
                "stripping world-writable PATH entry from the child environment"
            );
        }
    }
    Ok(())
}

pub fn resolve_program(program: &OsStr) -> anyhow::Result<PathBuf> {
    let raw = PathBuf::from(program);
    if raw.components().count() > 1 || raw.is_absolute() {
        if let Some(parent) = raw.parent() {
            anyhow::ensure!(
                !path_is_world_writable(parent),
                "refusing to spawn from world-writable directory {}",
                parent.display()
            );
        }
        if let Some(found) = resolve_existing_program(&raw) {
            return Ok(found);
        }
        return Ok(raw);
    }
    let Some(path) = std::env::var_os("PATH") else {
        anyhow::bail!("PATH is unset; cannot resolve {}", raw.display());
    };
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() || path_is_world_writable(&dir) {
            continue;
        }
        if let Some(candidate) = resolve_existing_program(&dir.join(&raw)) {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "could not resolve {} on a non-world-writable PATH entry",
        raw.display()
    )
}

fn resolve_existing_program(candidate: &Path) -> Option<PathBuf> {
    if candidate.is_file() {
        return Some(candidate.to_path_buf());
    }
    #[cfg(windows)]
    {
        if candidate.extension().is_none() {
            for ext in ["exe", "cmd", "bat", "com"] {
                let with_ext = candidate.with_extension(ext);
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

pub fn verify_binary_sha256(program: &Path, expected: &str) -> anyhow::Result<()> {
    let bytes = fs::read(program).with_context(|| format!("read {}", program.display()))?;
    let got = hex::encode(Sha256::digest(&bytes));
    anyhow::ensure!(
        got.eq_ignore_ascii_case(expected),
        "binary_sha256 mismatch for {}",
        program.display()
    );
    Ok(())
}
pub fn landlock_abi() -> Option<i64> {
    #[cfg(target_os = "linux")]
    {
        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        (abi >= 0).then_some(abi)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn seccomp_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        seccomp::prepare().is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn configure(cmd: &mut Command, config: &Sandbox, required: bool) -> anyhow::Result<()> {
    configure_with_network(cmd, config, required, false)
}

pub fn configure_with_network(
    cmd: &mut Command,
    config: &Sandbox,
    required: bool,
    network_granted: bool,
) -> anyhow::Result<()> {
    cmd.env_clear().envs(
        std::env::vars_os()
            .filter(|(k, _)| allowed_env_name(&k.to_string_lossy(), &config.env_passthrough)),
    );
    if let Some(path) = sanitized_child_path() {
        cmd.env("PATH", path);
    }
    let isolate = isolate_network(config, network_granted);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        anyhow::ensure!(!required, "sandbox requires Linux");
        warn_degraded("Linux Landlock/seccomp is not supported on this host");
        if isolate {
            anyhow::ensure!(
                !required,
                "network namespace isolation requires Linux unprivileged CLONE_NEWNET"
            );
            warn_degraded(
                "network namespace isolation unavailable on this host; child keeps host networking",
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let optional = |error: anyhow::Error| -> anyhow::Result<()> {
            if required {
                return Err(error);
            }
            warn_degraded(&format!("{error:#}"));
            Ok(())
        };
        let rules = match landlock::prepare(config) {
            Ok(v) => Some(v),
            Err(e) => {
                optional(e)?;
                None
            }
        };
        let filter = match seccomp::prepare() {
            Ok(v) => Some(v),
            Err(e) => {
                optional(e)?;
                None
            }
        };
        let netns_ok = if isolate {
            match netns::available() {
                true => true,
                false => {
                    optional(anyhow::anyhow!(
                        "unprivileged CLONE_NEWNET is unavailable on this kernel or host"
                    ))?;
                    false
                }
            }
        } else {
            false
        };
        let map_fds = if netns_ok {
            let helper = netns::MapHelper::start()?;
            let fds = helper.child_fds();
            MAP_HELPER.with(|slot| *slot.borrow_mut() = Some(helper));
            Some(fds)
        } else {
            None
        };
        match (
            rules.is_some(),
            filter.is_some(),
            landlock_abi(),
            isolate,
            netns_ok,
        ) {
            (true, true, Some(abi), true, true) => {
                tracing::info!("sandbox active (landlock abi={abi}, seccomp=on, netns=isolated)");
            }
            (true, true, Some(abi), _, _) => {
                tracing::info!("sandbox active (landlock abi={abi}, seccomp=on)");
            }
            (landlock, seccomp, abi, isolate, netns) => {
                warn_degraded(&format!(
                    "landlock={}, seccomp={}, abi={}, netns={}",
                    if landlock { "on" } else { "off" },
                    if seccomp { "on" } else { "off" },
                    abi.map(|v| v.to_string())
                        .unwrap_or_else(|| "unavailable".into()),
                    if isolate && netns {
                        "isolated"
                    } else if isolate {
                        "unavailable"
                    } else {
                        "host"
                    }
                ));
            }
        }
        // SAFETY: all compilation and allocation happens before fork. The child
        // only makes syscalls with descriptors and buffers owned by this closure.
        unsafe {
            cmd.pre_exec(move || {
                let check = |failed: bool, step: &[u8]| -> std::io::Result<()> {
                    if failed {
                        if required {
                            let err = std::io::Error::last_os_error();
                            let _ = libc::write(2, step.as_ptr().cast(), step.len());
                            return Err(err);
                        }
                        let msg = b"wardgate: warning: child sandbox degraded\n";
                        libc::write(2, msg.as_ptr().cast(), msg.len());
                    }
                    Ok(())
                };
                if netns_ok {
                    if let Err(err) = netns::isolate_current_with(map_fds) {
                        if required {
                            let msg = b"wardgate: child netns isolation failed\n";
                            let _ = libc::write(2, msg.as_ptr().cast(), msg.len());
                            return Err(err);
                        }
                        let msg = b"wardgate: warning: child netns isolation degraded\n";
                        libc::write(2, msg.as_ptr().cast(), msg.len());
                    }
                }
                check(
                    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0,
                    b"wardgate: PR_SET_NO_NEW_PRIVS failed\n",
                )?;
                if let Some(fd) = &rules {
                    check(
                        libc::syscall(libc::SYS_landlock_restrict_self, fd.as_raw_fd(), 0) < 0,
                        b"wardgate: landlock_restrict_self failed\n",
                    )?;
                    libc::close(fd.as_raw_fd());
                }
                if let Some(code) = &filter {
                    let prog = libc::sock_fprog {
                        len: code.len() as _,
                        filter: code.as_ptr().cast_mut().cast(),
                    };
                    check(
                        libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog) < 0,
                        b"wardgate: seccomp failed\n",
                    )?;
                }
                Ok(())
            });
        }
    }
    harden_child(cmd);
    Ok(())
}

fn harden_child(cmd: &mut Command) {
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
    #[cfg(unix)]
    {
        unsafe {
            cmd.pre_exec(|| {
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let mut fd = 3;
                while fd < 256 {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                    fd += 1;
                }
                Ok(())
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_drops_injection_and_secrets() {
        assert!(allowed_env_name("PATH", &[]));
        assert!(allowed_env_name("HOME", &[]));
        assert!(allowed_env_name("SAFE", &["SAFE".into()]));
        assert!(!allowed_env_name("SAFE", &[]));
        assert!(!allowed_env_name("LD_PRELOAD", &["LD_PRELOAD".into()]));
        assert!(!allowed_env_name("NODE_OPTIONS", &["NODE_OPTIONS".into()]));
        assert!(!allowed_env_name("AWS_SECRET_ACCESS_KEY", &[]));
        assert!(blocked_env_name("PYTHONPATH"));
        assert!(blocked_env_name("BASH_ENV"));
        assert!(blocked_env_name("LD_LIBRARY_PATH"));
    }

    #[test]
    fn sanitized_path_drops_world_writable_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let writable = tmp.path().join("ww");
        fs::create_dir(&writable).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        }
        let original = std::env::var_os("PATH");
        let joined = std::env::join_paths(
            std::iter::once(writable.clone()).chain(std::env::split_paths(
                original
                    .as_deref()
                    .unwrap_or_else(|| std::ffi::OsStr::new("/usr/bin")),
            )),
        )
        .unwrap();
        std::env::set_var("PATH", &joined);
        let cleaned = sanitized_child_path().unwrap();
        if let Some(path) = original {
            std::env::set_var("PATH", path);
        }
        #[cfg(unix)]
        assert!(!std::env::split_paths(&cleaned).any(|entry| entry == writable));
        let _ = cleaned;
    }

    #[test]
    fn sanitized_path_drops_relative_entries() {
        let original = std::env::var_os("PATH");
        let joined = std::env::join_paths([
            std::path::PathBuf::from("."),
            std::path::PathBuf::from("bin"),
            std::path::PathBuf::from("/usr/bin"),
        ])
        .unwrap();
        std::env::set_var("PATH", &joined);
        let cleaned = sanitized_child_path().unwrap();
        if let Some(path) = original {
            std::env::set_var("PATH", path);
        }
        let entries: Vec<_> = std::env::split_paths(&cleaned).collect();
        assert!(!entries
            .iter()
            .any(|entry| entry == std::path::Path::new(".")));
        assert!(!entries
            .iter()
            .any(|entry| entry == std::path::Path::new("bin")));
        assert!(entries
            .iter()
            .any(|entry| entry == std::path::Path::new("/usr/bin")));
    }
}
