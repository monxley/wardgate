use crate::policy::schema::Sandbox;
use tokio::process::Command;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod seccomp;

fn sensitive(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "API_KEY",
    ]
    .iter()
    .any(|s| n == *s || n.ends_with(&format!("_{s}")))
        || [
            "AWS_",
            "OPENAI_",
            "ANTHROPIC_",
            "GITHUB_",
            "GH_",
            "SLACK_",
            "STRIPE_",
        ]
        .iter()
        .any(|s| n.starts_with(s))
        || matches!(
            n.as_str(),
            "DATABASE_URL" | "CONNECTION_STRING" | "PRIVATE_KEY"
        )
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
    cmd.env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| !sensitive(&k.to_string_lossy())));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        anyhow::ensure!(!required, "sandbox requires Linux");
        tracing::warn!("Linux sandbox unavailable");
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let optional = |error: anyhow::Error| -> anyhow::Result<()> {
            if required {
                return Err(error);
            }
            tracing::warn!("sandbox degraded: {error:#}");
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
        // SAFETY: all compilation and allocation happens before fork. The child
        // only makes syscalls with descriptors and buffers owned by this closure.
        unsafe {
            cmd.pre_exec(move || {
                let check = |failed: bool| -> std::io::Result<()> {
                    if failed {
                        if required {
                            return Err(std::io::Error::last_os_error());
                        }
                        let msg = b"wardgate: warning: child sandbox degraded\n";
                        libc::write(2, msg.as_ptr().cast(), msg.len());
                    }
                    Ok(())
                };
                check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)?;
                if let Some(fd) = &rules {
                    check(libc::syscall(libc::SYS_landlock_restrict_self, fd.as_raw_fd(), 0) < 0)?;
                    libc::close(fd.as_raw_fd());
                }
                if let Some(code) = &filter {
                    let prog = libc::sock_fprog {
                        len: code.len() as _,
                        filter: code.as_ptr().cast_mut().cast(),
                    };
                    check(libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog) < 0)?;
                }
                Ok(())
            });
        }
    }
    Ok(())
}
