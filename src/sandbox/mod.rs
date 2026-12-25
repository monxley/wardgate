use crate::policy::schema::Sandbox;
use tokio::process::Command;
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
    cmd.env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| !sensitive(&k.to_string_lossy())));
    let isolate = isolate_network(config, network_granted);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        anyhow::ensure!(!required, "sandbox requires Linux");
        tracing::warn!("sandbox unavailable: Linux Landlock/seccomp is not supported on this host");
        if isolate {
            anyhow::ensure!(
                !required,
                "network namespace isolation requires Linux unprivileged CLONE_NEWNET"
            );
            tracing::warn!(
                "network namespace isolation unavailable on this host; child keeps host networking"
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
                tracing::warn!(
                    "sandbox degraded (landlock={}, seccomp={}, abi={}, netns={})",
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
                );
            }
        }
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
                if netns_ok {
                    if let Err(err) = netns::isolate_current() {
                        if required {
                            return Err(err);
                        }
                        let msg = b"wardgate: warning: child netns isolation degraded\n";
                        libc::write(2, msg.as_ptr().cast(), msg.len());
                    }
                }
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
