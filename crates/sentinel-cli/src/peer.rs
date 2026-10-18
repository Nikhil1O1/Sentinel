//! Which local process is on the other end of a loopback TCP connection.
//! Used to refuse resume/kill requests coming from a watched AI session.

use std::net::SocketAddr;

/// The pid owning the client end of a connection to this server's
/// `server_port` whose remote address (as the server sees it) is `peer`, or
/// `None` if it can't be determined.
pub fn peer_pid(peer: SocketAddr, server_port: u16) -> Option<i32> {
    imp::peer_pid(peer, server_port)
}

/// `pid` and its ancestors, nearest first, stopping before init. A program a
/// watched session starts belongs to it even before its own start is seen.
pub fn lineage(pid: i32) -> Vec<i32> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    let mut out = vec![pid];
    for _ in 0..64 {
        let current = Pid::from_u32(*out.last().unwrap_or(&pid) as u32);
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[current]),
            true,
            ProcessRefreshKind::nothing(),
        );
        match system.process(current).and_then(|p| p.parent()) {
            Some(parent) if parent.as_u32() > 1 && !out.contains(&(parent.as_u32() as i32)) => {
                out.push(parent.as_u32() as i32)
            }
            _ => break,
        }
    }
    out
}

#[cfg(target_os = "macos")]
mod imp {
    use std::net::SocketAddr;
    use std::process::Command;

    pub fn peer_pid(peer: SocketAddr, _server_port: u16) -> Option<i32> {
        // `-i` matches either end of a socket, so this lists the client and
        // this server; the server's own pid is dropped.
        let out = Command::new("/usr/sbin/lsof")
            .args([
                "-nP",
                "-t",
                &format!("-iTCP@{}:{}", host(&peer), peer.port()),
            ])
            .output()
            .ok()?;
        let me = std::process::id() as i32;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<i32>().ok())
            .find(|&pid| pid != me)
    }

    fn host(peer: &SocketAddr) -> String {
        match peer {
            SocketAddr::V4(a) => a.ip().to_string(),
            SocketAddr::V6(a) => format!("[{}]", a.ip()),
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::net::SocketAddr;

    /// Find the socket inode in /proc/net/tcp{,6} whose local address is
    /// `peer` and whose remote port is the server's, then the process
    /// holding an fd to it.
    pub fn peer_pid(peer: SocketAddr, server_port: u16) -> Option<i32> {
        let inode = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|f| std::fs::read_to_string(f).ok())
            .find_map(|table| find_inode(&table, peer, server_port))?;
        let target = format!("socket:[{inode}]");
        let me = std::process::id() as i32;
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            else {
                continue;
            };
            if pid == me {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == target.as_str()) {
                    return Some(pid);
                }
            }
        }
        None
    }

    pub(super) fn find_inode(table: &str, peer: SocketAddr, server_port: u16) -> Option<u64> {
        // IPv4 addresses are the in-memory u32, i.e. little-endian hex.
        let local = match peer {
            SocketAddr::V4(a) => Some(format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(a.ip().octets()),
                a.port()
            )),
            SocketAddr::V6(_) => None,
        };
        let local_port = format!(":{:04X}", peer.port());
        let remote_port = format!(":{server_port:04X}");
        table.lines().skip(1).find_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() <= 9 || !cols[2].ends_with(&remote_port) {
                return None;
            }
            let matches = match &local {
                Some(l) => cols[1] == l,
                None => cols[1].ends_with(&local_port),
            };
            matches.then(|| cols[9].parse().ok())?
        })
    }
}

#[cfg(windows)]
mod imp {
    use std::net::SocketAddr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    /// Look the connection up in the IPv4 TCP table, which carries the
    /// owning pid of each socket.
    pub fn peer_pid(peer: SocketAddr, server_port: u16) -> Option<i32> {
        let mut size = 0u32;
        // SAFETY: the first call only reports the needed size.
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        let mut size = (buf.len() * 8) as u32;
        // SAFETY: buf is at least `size` bytes and 8-byte aligned.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        // SAFETY: on success the buffer holds a MIB_TCPTABLE_OWNER_PID with
        // dwNumEntries rows.
        let rows = unsafe {
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let me = std::process::id();
        // Ports are in network byte order in the low 16 bits.
        let port = |p: u32| u16::from_be(p as u16);
        rows.iter()
            .find(|r| {
                port(r.dwLocalPort) == peer.port()
                    && port(r.dwRemotePort) == server_port
                    && r.dwOwningPid != me
            })
            .map(|r| r.dwOwningPid as i32)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod imp {
    pub fn peer_pid(_peer: std::net::SocketAddr, _server_port: u16) -> Option<i32> {
        None
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    #[test]
    fn matches_address_and_both_ports() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0200007F:D431 0100007F:1EC6 01 00000000:00000000 00:00000000 00000000     0        0 111
   1: 0100007F:D431 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 222
   2: 0100007F:D431 0100007F:1EC6 01 00000000:00000000 00:00000000 00000000     0        0 333";
        let peer = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(super::imp::find_inode(table, peer, 7878), Some(333));
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    #[test]
    fn finds_a_client_in_this_process_or_none() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        // The client is this very process, which peer_pid skips.
        assert_eq!(super::peer_pid(peer, port), None);
    }
}
