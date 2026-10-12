//! Which local process is on the other end of a loopback TCP connection.
//! Used to refuse resume/kill requests coming from a watched AI session.

use std::net::SocketAddr;

/// The pid owning the client end of a connection whose remote address (as
/// the server sees it) is `peer`, or `None` if it can't be determined.
pub fn peer_pid(peer: SocketAddr) -> Option<i32> {
    imp::peer_pid(peer)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::net::SocketAddr;
    use std::process::Command;

    pub fn peer_pid(peer: SocketAddr) -> Option<i32> {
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
    /// `peer`, then the process holding an fd to it.
    pub fn peer_pid(peer: SocketAddr) -> Option<i32> {
        let inode = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|f| std::fs::read_to_string(f).ok())
            .find_map(|table| find_inode(&table, peer.port()))?;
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

    fn find_inode(table: &str, port: u16) -> Option<u64> {
        let want = format!(":{port:04X}");
        table.lines().skip(1).find_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            (cols.len() > 9 && cols[1].ends_with(&want)).then(|| cols[9].parse().ok())?
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    pub fn peer_pid(_peer: std::net::SocketAddr) -> Option<i32> {
        None
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    #[test]
    fn finds_a_client_in_this_process_or_none() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        // The client is this very process, which peer_pid skips.
        assert_eq!(super::peer_pid(peer), None);
    }
}
