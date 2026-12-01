//! Who is on the other end of a unix socket: sandboxed or not, and which process tree it belongs to.
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[cfg(target_os = "linux")]
fn pid(s: &UnixStream) -> Option<libc::pid_t> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && cred.pid > 0).then_some(cred.pid)
}

/// Whether the peer runs inside an OS sandbox (Claude Code, Codex, bubblewrap, landlock). Agent
/// sandboxes can allow connections to sockets whose paths they cannot read, so file permissions
/// alone don't keep them out. Unknown counts as sandboxed.
#[cfg(target_os = "macos")]
pub fn sandboxed(s: &UnixStream) -> bool {
    unsafe extern "C" {
        fn sandbox_check_by_audit_token(
            token: AuditToken,
            operation: *const libc::c_char,
            filter: libc::c_int,
            ...
        ) -> libc::c_int;
    }
    audit_token(s).is_none_or(|t| unsafe { sandbox_check_by_audit_token(t, std::ptr::null(), 0) } != 0)
}

/// Names the exact process that connected; a pid could be reused meanwhile. `val[5]` is its pid,
/// `val[7]` the pid's version, which changes whenever the pid is given to another process.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct AuditToken {
    val: [u32; 8],
}

#[cfg(target_os = "macos")]
fn audit_token(s: &UnixStream) -> Option<AuditToken> {
    let mut token = AuditToken { val: [0; 8] };
    let mut len = std::mem::size_of::<AuditToken>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            &mut token as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(token)
}

/// The process that connected, held so that a check made by pid (its ancestry) can be confirmed to
/// have been about that process and not another one given the same pid since.
pub struct Peer {
    pub pid: libc::pid_t,
    #[cfg(target_os = "macos")]
    version: u32,
    #[cfg(target_os = "linux")]
    fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "macos")]
pub fn peer(s: &UnixStream) -> Option<Peer> {
    let t = audit_token(s)?;
    Some(Peer {
        pid: t.val[5] as libc::pid_t,
        version: t.val[7],
    })
    .filter(|p| p.pid > 0)
}

#[cfg(target_os = "linux")]
pub fn peer(s: &UnixStream) -> Option<Peer> {
    use std::os::fd::FromRawFd;
    // asm-generic value (x86_64, arm64); Linux 6.5+
    const SO_PEERPIDFD: libc::c_int = 77;
    let pid = pid(s)?;
    let mut fd: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut fd as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    // older kernels: pinned from now, not from the moment it connected
    if rc != 0 {
        fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as libc::c_int;
    }
    (fd >= 0).then(|| Peer {
        pid,
        fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
    })
}

impl Peer {
    /// Whether `pid` still names the process that connected.
    #[cfg(target_os = "macos")]
    pub fn still_running(&self) -> bool {
        unsafe extern "C" {
            fn task_name_for_pid(target: libc::mach_port_t, pid: libc::c_int, name: *mut libc::mach_port_t) -> i32;
            fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> i32;
        }
        const TASK_AUDIT_TOKEN: u32 = 15;
        let mut port: libc::mach_port_t = 0;
        #[allow(deprecated)]
        let me = unsafe { libc::mach_task_self() };
        if unsafe { task_name_for_pid(me, self.pid, &mut port) } != 0 {
            return false;
        }
        let mut now = AuditToken { val: [0; 8] };
        let mut count: u32 = 8;
        let rc = unsafe { libc::task_info(port, TASK_AUDIT_TOKEN, now.val.as_mut_ptr().cast(), &mut count) };
        unsafe { mach_port_deallocate(me, port) };
        rc == 0 && now.val[5] as libc::pid_t == self.pid && now.val[7] == self.version
    }

    #[cfg(target_os = "linux")]
    pub fn still_running(&self) -> bool {
        use std::os::fd::AsRawFd;
        let sig0 = 0;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                sig0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        // a sandbox may keep us from signalling it; only ESRCH says it is gone
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Linux has no direct "is sandboxed" query, so the peer is compared with this process: a peer that
/// gained `no_new_privs` (landlock, seccomp, bubblewrap) or entered other namespaces than ours is in a
/// sandbox we are not. A container that sets `no_new_privs` for everything is not a sandbox to us.
#[cfg(target_os = "linux")]
pub fn sandboxed(s: &UnixStream) -> bool {
    let Some(pid) = pid(s) else { return true };
    let no_new_privs = |p: &str| {
        std::fs::read_to_string(format!("/proc/{p}/status"))
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("NoNewPrivs:"))
            .map(|v| v.trim() == "1")
    };
    let peer = pid.to_string();
    let gained_nnp = match (no_new_privs(&peer), no_new_privs("self")) {
        (Some(p), Some(me)) => p && !me,
        _ => true,
    };
    let ns_differs = ["mnt", "net", "user"].iter().any(|ns| {
        std::fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok()
            != std::fs::read_link(format!("/proc/self/ns/{ns}")).ok()
    });
    gained_nnp || ns_differs
}

#[cfg(target_os = "macos")]
fn parent(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    (n == size).then_some(info.pbi_ppid as libc::pid_t)
}

#[cfg(target_os = "linux")]
fn parent(pid: libc::pid_t) -> Option<libc::pid_t> {
    // the command name may contain spaces and parentheses; the fields after the last ')' don't
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// Whether `pid` is `ancestor` or one of its descendants. Processes that were reparented away
/// (double-forked daemons) don't count.
pub fn descends_from(mut pid: libc::pid_t, ancestor: libc::pid_t) -> bool {
    for _ in 0..256 {
        if pid == ancestor {
            return true;
        }
        if pid <= 1 {
            return false;
        }
        match parent(pid) {
            Some(p) => pid = p,
            None => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_that_has_exited_is_no_longer_its_pid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as _;
        for (d, b) in addr.sun_path.iter_mut().zip(path.as_os_str().as_encoded_bytes()) {
            *d = *b as libc::c_char;
        }
        // the child only connects and waits: nothing that allocates after fork
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
                libc::connect(s, &addr as *const _ as *const libc::sockaddr, len);
                libc::pause();
                libc::_exit(0);
            }
        }
        let (conn, _) = listener.accept().unwrap();
        let p = peer(&conn).unwrap();
        assert_eq!(p.pid, child);
        assert!(p.still_running());
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        assert!(!p.still_running());
    }
}
