//! Who is on the other end of a unix socket: sandboxed or not, and which process tree it belongs to.
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

pub fn pid(s: &UnixStream) -> Option<libc::pid_t> {
    #[cfg(target_os = "macos")]
    {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                &mut pid as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        (rc == 0 && pid > 0).then_some(pid)
    }
    #[cfg(target_os = "linux")]
    {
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
}

/// Whether the peer runs inside an OS sandbox (Claude Code, Codex, bubblewrap, landlock). Agent
/// sandboxes can allow connections to sockets whose paths they cannot read, so file permissions
/// alone don't keep them out. Unknown counts as sandboxed.
#[cfg(target_os = "macos")]
pub fn sandboxed(s: &UnixStream) -> bool {
    // the audit token names the exact process that connected; a pid could be reused meanwhile
    #[repr(C)]
    struct AuditToken {
        val: [u32; 8],
    }
    unsafe extern "C" {
        fn sandbox_check_by_audit_token(
            token: AuditToken,
            operation: *const libc::c_char,
            filter: libc::c_int,
            ...
        ) -> libc::c_int;
    }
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
    rc != 0 || unsafe { sandbox_check_by_audit_token(token, std::ptr::null(), 0) } != 0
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
