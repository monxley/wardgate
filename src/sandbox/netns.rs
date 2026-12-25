use anyhow::{ensure, Result};

const CLONE_NEWUSER: libc::c_int = 0x1000_0000;
const CLONE_NEWNET: libc::c_int = 0x4000_0000;

/// Probe whether this process can create an unprivileged user+net namespace.
pub fn available() -> bool {
    probe().is_ok()
}

fn probe() -> Result<()> {
    // SAFETY: fork is used only to isolate the unshare probe from the parent.
    unsafe {
        let pid = libc::fork();
        ensure!(pid >= 0, "fork failed during netns probe");
        if pid == 0 {
            let rc = libc::unshare(CLONE_NEWUSER | CLONE_NEWNET);
            libc::_exit(if rc == 0 { 0 } else { 1 });
        }
        let mut status = 0;
        ensure!(
            libc::waitpid(pid, &mut status, 0) == pid,
            "waitpid failed during netns probe"
        );
        ensure!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "unprivileged CLONE_NEWUSER|CLONE_NEWNET is unavailable"
        );
    }
    Ok(())
}

/// Enter a new user and network namespace. Call only in the child after fork.
///
/// The new netns starts with no usable interfaces, which is the zero-network
/// default. Mapping keeps the caller's uid/gid so Landlock path grants still
/// match the host files the child must execute.
pub fn isolate_current() -> std::io::Result<()> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    if unsafe { libc::unshare(CLONE_NEWUSER | CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    write_proc("/proc/self/setgroups", b"deny\n")?;
    write_proc("/proc/self/uid_map", format!("{uid} {uid} 1\n").as_bytes())?;
    write_proc("/proc/self/gid_map", format!("{gid} {gid} 1\n").as_bytes())?;
    Ok(())
}

fn write_proc(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_reports_without_changing_parent_namespace() {
        let before = std::fs::read_link("/proc/self/ns/net").ok();
        let _ = available();
        let after = std::fs::read_link("/proc/self/ns/net").ok();
        assert_eq!(before, after);
    }
}
