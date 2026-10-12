//! Linux event source: `fanotify` on every local filesystem.
//!
//! - Opens of files are reported as reads, opens of directories as listings,
//!   and closes after writing as writes.
//! - Execs are taken as permission events (`FAN_OPEN_EXEC_PERM`), so the new
//!   program waits while its parent pid is read from `/proc`. That keeps
//!   process-tree tracking reliable for short-lived commands.
//! - With a [`Gate`], file opens are permission events too (`FAN_OPEN_PERM`):
//!   the gate can refuse an open before it happens.
//! - Creates, deletes and renames need fanotify's directory-entry events
//!   (`FAN_REPORT_DFID_NAME`, Linux 5.9+) and aren't reported yet.
//!
//! Needs `CAP_SYS_ADMIN` (root).

use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sentinel_model::{now_ms, AccessKind};

use crate::{EventSource, Gate, SensorError, SensorEvent, SourceStats, StopHandle};

/// Filesystems worth watching; pseudo filesystems (proc, sysfs, cgroup…)
/// are skipped.
const FS_TYPES: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "vfat", "exfat", "ntfs3",
    "fuseblk", "tmpfs", "overlay", "nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs",
];

/// Identical events this close together are one access reported twice.
const DUPLICATE_WINDOW_MS: i64 = 5;

/// How often exited processes are looked for.
const SWEEP_EVERY: Duration = Duration::from_secs(2);

pub struct FanotifySource {
    gate: Option<Gate>,
    stopped: Arc<AtomicBool>,
}

impl FanotifySource {
    pub fn new(gate: Option<Gate>) -> Self {
        Self {
            gate,
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct Proc {
    ppid: i32,
    exe: String,
    /// Exec'd since its command line was last read.
    args_stale: bool,
}

impl EventSource for FanotifySource {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(SensorEvent),
        _on_unparsed: &mut dyn FnMut(&str),
    ) -> Result<SourceStats, SensorError> {
        let fd = init()?;
        let perm = perm_events_supported(&fd);
        if !perm {
            eprintln!(
                "sentinel: this kernel has no fanotify permission events \
                 (CONFIG_FANOTIFY_ACCESS_PERMISSIONS); block rules can't refuse \
                 opens and short-lived commands may be missed"
            );
            self.gate = None;
        }
        let mut mask = libc::FAN_CLOSE_WRITE | libc::FAN_ONDIR;
        mask |= match (perm, self.gate.is_some()) {
            (true, true) => libc::FAN_OPEN_EXEC_PERM | libc::FAN_OPEN_PERM,
            (true, false) => libc::FAN_OPEN_EXEC_PERM | libc::FAN_OPEN,
            (false, _) => libc::FAN_OPEN_EXEC | libc::FAN_OPEN,
        };
        let marked = mark_filesystems(&fd, mask)?;
        if marked == 0 {
            return Err(SensorError::Unsupported("fanotify on these filesystems"));
        }

        let me = std::process::id() as i32;
        let mut stats = SourceStats::default();
        let mut procs: HashMap<i32, Proc> = HashMap::new();
        let mut last_sweep = Instant::now();
        let mut buf = vec![0u8; 64 * 1024];
        // Overlay filesystems can report one access twice in a row.
        let mut last: Option<(i32, u64, String, i64)> = None;

        while !self.stopped.load(Ordering::SeqCst) {
            if last_sweep.elapsed() >= SWEEP_EVERY {
                sweep(&mut procs, sink);
                last_sweep = Instant::now();
            }
            let mut pfd = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            let ready = unsafe { libc::poll(&mut pfd, 1, 500) };
            if ready < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            if ready == 0 {
                continue;
            }
            // SAFETY: buf is valid for buf.len() bytes.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(e.into());
            }
            let mut offset = 0usize;
            let n = n as usize;
            let header = std::mem::size_of::<libc::fanotify_event_metadata>();
            while offset + header <= n {
                // SAFETY: the kernel wrote a complete metadata record here;
                // read_unaligned because the buffer has no alignment guarantee.
                let meta: libc::fanotify_event_metadata =
                    unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
                if meta.event_len < header as u32 {
                    break;
                }
                offset += meta.event_len as usize;
                if meta.fd == libc::FAN_NOFD {
                    continue;
                }
                // SAFETY: the kernel handed us this fd; we own it now.
                let event_fd = unsafe { OwnedFd::from_raw_fd(meta.fd) };
                let is_perm = meta.mask & (libc::FAN_OPEN_PERM | libc::FAN_OPEN_EXEC_PERM) != 0;
                let pid = meta.pid;
                if pid == me {
                    if is_perm {
                        respond(&fd, &event_fd, true);
                    }
                    continue;
                }
                stats.lines += 1;
                let path = fd_path(&event_fd);
                let is_dir = is_dir(&event_fd);
                let ts = now_ms();
                let key = (pid, meta.mask, path.clone(), ts);
                let duplicate = last.as_ref().is_some_and(|(p, m, l, t)| {
                    *p == pid && *m == meta.mask && *l == path && ts - t <= DUPLICATE_WINDOW_MS
                });
                if duplicate {
                    if is_perm {
                        // Same answer as the first copy got.
                        let allow = meta.mask & libc::FAN_OPEN_PERM == 0
                            || self.gate.as_ref().is_none_or(|g| {
                                g(&SensorEvent::File {
                                    ts,
                                    pid,
                                    ppid: procs.get(&pid).map_or(0, |p| p.ppid),
                                    executable: String::new(),
                                    kind: AccessKind::Read,
                                    path: path.clone(),
                                    to_path: None,
                                    is_dir,
                                })
                            });
                        respond(&fd, &event_fd, allow);
                    }
                    continue;
                }
                last = Some(key);

                if meta.mask & (libc::FAN_OPEN_EXEC_PERM | libc::FAN_OPEN_EXEC) != 0 {
                    // The exec hasn't completed: /proc still shows the old
                    // image, but the parent is already right.
                    let ppid = read_ppid(pid).unwrap_or(0);
                    if is_perm {
                        respond(&fd, &event_fd, true);
                    }
                    procs.insert(
                        pid,
                        Proc {
                            ppid,
                            exe: path.clone(),
                            args_stale: true,
                        },
                    );
                    stats.events += 1;
                    sink(SensorEvent::Exec {
                        ts,
                        pid,
                        ppid,
                        executable: path,
                        args: Vec::new(),
                        cwd: read_cwd(pid),
                    });
                    continue;
                }

                let proc = procs.entry(pid).or_insert_with(|| Proc {
                    ppid: read_ppid(pid).unwrap_or(0),
                    exe: std::fs::read_link(format!("/proc/{pid}/exe"))
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    args_stale: true,
                });
                let (ppid, executable) = (proc.ppid, proc.exe.clone());
                // First event since the exec finished: report the new
                // command line, which agent detection may need (`node codex`).
                if std::mem::take(&mut proc.args_stale) {
                    let args = read_cmdline(pid);
                    if !args.is_empty() {
                        sink(SensorEvent::Exec {
                            ts,
                            pid,
                            ppid,
                            executable: executable.clone(),
                            args,
                            cwd: read_cwd(pid),
                        });
                    }
                }
                let kind = if meta.mask & libc::FAN_CLOSE_WRITE != 0 {
                    AccessKind::Write
                } else if is_dir {
                    AccessKind::List
                } else {
                    AccessKind::Read
                };
                let event = SensorEvent::File {
                    ts,
                    pid,
                    ppid,
                    executable,
                    kind,
                    path,
                    to_path: None,
                    is_dir,
                };
                if meta.mask & libc::FAN_OPEN_PERM != 0 {
                    let allow = self.gate.as_ref().is_none_or(|g| g(&event));
                    respond(&fd, &event_fd, allow);
                }
                stats.events += 1;
                sink(event);
            }
        }
        Ok(stats)
    }

    fn stop_handle(&self) -> StopHandle {
        let stopped = Arc::clone(&self.stopped);
        StopHandle::new(move || stopped.store(true, Ordering::SeqCst))
    }
}

fn init() -> Result<OwnedFd, SensorError> {
    // SAFETY: plain syscall; the result is checked.
    let raw = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        )
    };
    if raw < 0 {
        return Err(SensorError::Spawn {
            program: "fanotify".into(),
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: fanotify_init returned a fresh fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Whether the kernel was built with permission events: some (e.g. Docker
/// Desktop's) reject them with EINVAL.
fn perm_events_supported(fd: &OwnedFd) -> bool {
    let root = c"/";
    let mark = |action: u32| {
        // SAFETY: valid fd and NUL-terminated path.
        unsafe {
            libc::fanotify_mark(
                fd.as_raw_fd(),
                action,
                libc::FAN_OPEN_EXEC_PERM,
                libc::AT_FDCWD,
                root.as_ptr(),
            )
        }
    };
    if mark(libc::FAN_MARK_ADD) != 0 {
        return false;
    }
    mark(libc::FAN_MARK_REMOVE);
    true
}

/// Mark each local filesystem once (by its first mount point), falling back
/// to a mount mark where filesystem marks aren't allowed (some overlays).
fn mark_filesystems(fd: &OwnedFd, mask: u64) -> Result<usize, SensorError> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    let mut seen = std::collections::HashSet::new();
    let mut marked = 0;
    for (device, mount_point, fs_type) in info.lines().filter_map(parse_mountinfo) {
        if !FS_TYPES.contains(&fs_type.as_str()) || !seen.insert(device) {
            continue;
        }
        let Ok(path) = CString::new(mount_point.clone()) else {
            continue;
        };
        let mark = |flags: u32| {
            // SAFETY: valid fd and NUL-terminated path.
            unsafe {
                libc::fanotify_mark(
                    fd.as_raw_fd(),
                    libc::FAN_MARK_ADD | flags,
                    mask,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                )
            }
        };
        if mark(libc::FAN_MARK_FILESYSTEM) == 0 || mark(libc::FAN_MARK_MOUNT) == 0 {
            marked += 1;
        } else {
            eprintln!(
                "sentinel: not watching {mount_point} ({fs_type}): {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(marked)
}

/// (major:minor, mount point, filesystem type) from one mountinfo line.
fn parse_mountinfo(line: &str) -> Option<(String, String, String)> {
    let (left, right) = line.split_once(" - ")?;
    let fields: Vec<&str> = left.split(' ').collect();
    let device = fields.get(2)?.to_string();
    let mount_point = unescape_octal(fields.get(4)?);
    let fs_type = right.split(' ').next()?.to_string();
    Some((device, mount_point, fs_type))
}

/// mountinfo escapes space, tab, newline and backslash as `\NNN`.
fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn respond(fd: &OwnedFd, event_fd: &OwnedFd, allow: bool) {
    let response = libc::fanotify_response {
        fd: event_fd.as_raw_fd(),
        response: if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        },
    };
    // SAFETY: writes one fanotify_response from a valid struct. A failed
    // write leaves the access waiting, so the error is reported loudly.
    let n = unsafe {
        libc::write(
            fd.as_raw_fd(),
            (&response as *const libc::fanotify_response).cast(),
            std::mem::size_of::<libc::fanotify_response>(),
        )
    };
    if n < 0 {
        eprintln!(
            "sentinel: fanotify response failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

fn fd_path(fd: &OwnedFd) -> String {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn is_dir(fd: &OwnedFd) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat fills `st` on success; it's only read then.
    unsafe {
        libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) == 0
            && st.assume_init().st_mode & libc::S_IFMT == libc::S_IFDIR
    }
}

/// Parent pid from /proc/<pid>/stat. The command name in field 2 can hold
/// spaces and parentheses, so parsing starts after the last `)`.
fn read_ppid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_ppid(&stat)
}

fn parse_ppid(stat: &str) -> Option<i32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn read_cwd(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Empty when unreadable (process gone, or a kernel thread).
fn read_cmdline(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|raw| {
            raw.split(|&b| b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn sweep(procs: &mut HashMap<i32, Proc>, sink: &mut dyn FnMut(SensorEvent)) {
    let gone: Vec<i32> = procs
        .keys()
        .copied()
        .filter(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists())
        .collect();
    let ts = now_ms();
    for pid in gone {
        procs.remove(&pid);
        sink(SensorEvent::Exit { ts, pid });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_lines() {
        let line = r"36 35 98:0 / /mnt/my\040disk rw,noatime master:1 - ext4 /dev/sda1 rw";
        assert_eq!(
            parse_mountinfo(line),
            Some(("98:0".into(), "/mnt/my disk".into(), "ext4".into()))
        );
        assert_eq!(parse_mountinfo("garbage"), None);
    }

    #[test]
    fn ppid_after_tricky_comm() {
        assert_eq!(parse_ppid("42 (a) b (c)) S 7 42 42 0 -1"), Some(7));
        assert_eq!(parse_ppid("nonsense"), None);
    }
}
