use anyhow::{ensure, Result};
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread::{self, JoinHandle},
};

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

/// Parent-side helper that writes uid/gid maps if the child cannot map itself.
pub struct MapHelper {
    ready_w: OwnedFd,
    go_r: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl MapHelper {
    pub fn start() -> std::io::Result<Self> {
        let (ready_r, ready_w) = pipe()?;
        let (go_r, go_w) = pipe()?;
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let thread = thread::spawn(move || {
            let mut ready = std::fs::File::from(ready_r);
            let mut buf = [0u8; 32];
            let Ok(n) = ready.read(&mut buf) else {
                return;
            };
            if n == 0 {
                return;
            }
            let pid = String::from_utf8_lossy(&buf[..n])
                .trim()
                .parse::<u32>()
                .unwrap_or(0);
            if pid == 0 {
                return;
            }
            let _ = write_proc(&format!("/proc/{pid}/setgroups"), b"deny\n");
            let _ = write_proc(
                &format!("/proc/{pid}/uid_map"),
                format!("{uid} {uid} 1\n").as_bytes(),
            );
            let _ = write_proc(
                &format!("/proc/{pid}/gid_map"),
                format!("{gid} {gid} 1\n").as_bytes(),
            );
            let mut go = std::fs::File::from(go_w);
            let _ = go.write_all(b"1");
        });
        Ok(Self {
            ready_w,
            go_r,
            thread: Some(thread),
        })
    }

    pub fn child_fds(&self) -> (i32, i32) {
        (self.ready_w.as_raw_fd(), self.go_r.as_raw_fd())
    }
}

impl Drop for MapHelper {
    fn drop(&mut self) {
        let _ = self.thread.take().map(|t| t.join());
    }
}

fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Enter a new user and network namespace. Call only in the child after fork.
///
/// The new netns starts with no usable interfaces, which is the zero-network
/// default. Mapping keeps the caller's uid/gid so Landlock path grants still
/// match the host files the child must execute.
pub fn isolate_current_with(helper: Option<(i32, i32)>) -> std::io::Result<()> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    if unsafe { libc::unshare(CLONE_NEWUSER | CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mapped = write_maps(uid, gid).is_ok();
    if let Some((ready_w, go_r)) = helper {
        let pid = unsafe { libc::getpid() };
        let msg = format!("{pid}\n");
        write_fd(ready_w, msg.as_bytes())?;
        let mut buf = [0u8; 1];
        read_fd(go_r, &mut buf)?;
        if buf[0] != b'1' {
            return Err(std::io::Error::other("netns map handshake failed"));
        }
    } else if !mapped {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::getuid() } != uid {
        return Err(std::io::Error::other("netns uid map was not applied"));
    }
    Ok(())
}

fn write_maps(uid: u32, gid: u32) -> std::io::Result<()> {
    write_proc("/proc/self/setgroups", b"deny\n")?;
    write_proc("/proc/self/uid_map", format!("{uid} {uid} 1\n").as_bytes())?;
    write_proc("/proc/self/gid_map", format!("{gid} {gid} 1\n").as_bytes())?;
    Ok(())
}

fn write_proc(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

fn write_fd(fd: i32, bytes: &[u8]) -> std::io::Result<()> {
    let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn read_fd(fd: i32, buf: &mut [u8]) -> std::io::Result<()> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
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
