use crate::policy::PolicyEngine;
use anyhow::Result;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

pub struct Check {
    pub level: Level,
    pub name: &'static str,
    pub detail: String,
}

pub fn run(
    policy: Option<&Path>,
    files: &[PathBuf],
    upstream: Option<&str>,
    witness: Option<&str>,
) -> Result<Vec<Check>> {
    let mut checks = Vec::new();
    checks.push(landlock_check());
    checks.push(seccomp_check());
    checks.push(netns_check());
    if let Some(path) = policy {
        match fs::read_to_string(path).and_then(|yaml| {
            PolicyEngine::from_yaml(&yaml).map_err(|e| std::io::Error::other(e.to_string()))
        }) {
            Ok(_) => checks.push(Check {
                level: Level::Ok,
                name: "policy",
                detail: format!("{} is valid", path.display()),
            }),
            Err(e) => checks.push(Check {
                level: Level::Fail,
                name: "policy",
                detail: format!("{}: {e}", path.display()),
            }),
        }
    }
    for path in files {
        checks.push(permission_check(path));
    }
    if let Some(url) = upstream {
        checks.push(url_check("upstream", url));
    }
    if let Some(url) = witness {
        checks.push(url_check("witness", url));
    }
    Ok(checks)
}

fn permission_check(path: &Path) -> Check {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o600 {
                    return Check {
                        level: Level::Warn,
                        name: "permissions",
                        detail: format!("{} mode {mode:o} (want 0600)", path.display()),
                    };
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
            }
            Check {
                level: Level::Ok,
                name: "permissions",
                detail: format!("{} mode ok", path.display()),
            }
        }
        Err(e) => Check {
            level: Level::Fail,
            name: "permissions",
            detail: format!("{}: {e}", path.display()),
        },
    }
}

fn url_check(name: &'static str, url: &str) -> Check {
    match url::Url::parse(url) {
        Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => Check {
            level: Level::Ok,
            name,
            detail: format!("{url} looks like an HTTP URL"),
        },
        _ => Check {
            level: Level::Fail,
            name,
            detail: format!("{url} is not an HTTP(S) URL"),
        },
    }
}

fn landlock_check() -> Check {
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
        if abi < 0 {
            return Check {
                level: Level::Warn,
                name: "landlock",
                detail: "Landlock ABI unavailable".into(),
            };
        }
        Check {
            level: if abi >= 4 { Level::Ok } else { Level::Warn },
            name: "landlock",
            detail: format!("Landlock ABI {abi}"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Check {
            level: Level::Warn,
            name: "landlock",
            detail: "Landlock requires Linux".into(),
        }
    }
}

fn netns_check() -> Check {
    if crate::sandbox::netns_available() {
        Check {
            level: Level::Ok,
            name: "netns",
            detail: "unprivileged CLONE_NEWUSER|CLONE_NEWNET is available".into(),
        }
    } else {
        Check {
            level: Level::Warn,
            name: "netns",
            detail: "unprivileged network namespace isolation is unavailable on this host".into(),
        }
    }
}

fn seccomp_check() -> Check {
    #[cfg(target_os = "linux")]
    {
        match crate::sandbox::seccomp_available() {
            true => Check {
                level: Level::Ok,
                name: "seccomp",
                detail: "seccomp filter compiles".into(),
            },
            false => Check {
                level: Level::Warn,
                name: "seccomp",
                detail: "seccomp filter unavailable".into(),
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Check {
            level: Level::Warn,
            name: "seccomp",
            detail: "seccomp requires Linux".into(),
        }
    }
}
