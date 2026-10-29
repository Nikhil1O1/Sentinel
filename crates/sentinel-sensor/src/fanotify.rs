//! Linux event source: `fanotify` on every local filesystem.
//!
//! - Opens of files are reported as reads, opens of directories as listings,
//!   and closes after writing as writes.
//! - Execs are taken as permission events (`FAN_OPEN_EXEC_PERM`), so the new
//!   program waits while its parent pid is read from `/proc`. That keeps
//!   process-tree tracking reliable for short-lived commands. The new
//!   command line is read on the program's first file event, once `/proc`
//!   shows it.
//! - `block` rules match the path being opened; a hard link or rename to an
//!   unprotected name isn't seen (see the creates/deletes gap below).
//! - With a [`Gate`], file opens are permission events too (`FAN_OPEN_PERM`):
//!   the gate can refuse an open before it happens.
//! - Linux reports no forks, so the first time a process shows up, the
//!   ancestors not seen yet are reported as forks (subshells never exec or
//!   open a file themselves).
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

use crate::procs::{self, Marked, Stat};
use crate::{EventSource, Gate, SensorError, SensorEvent, SourceStats, StopHandle};

/// Filesystems worth watching; pseudo filesystems (proc, sysfs, cgroup…)
/// are skipped.
const FS_TYPES: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "vfat", "exfat", "ntfs3",
    "fuseblk", "tmpfs", "overlay", "nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "squashfs",
    "erofs", "fuse",
];

fn watched_fs(fs_type: &str) -> bool {
    FS_TYPES.contains(&fs_type) || fs_type.starts_with("fuse.") || fs_type == "ecryptfs"
}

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
    /// Start time from `/proc`; 0 when it couldn't be read.
    start: u64,
    exe: String,
    /// An exec is under way: the image and command line it started from.
    /// Cleared once `/proc` shows the new program, whose command line is then
    /// reported.
    exec_from: Option<(String, Vec<String>)>,
    /// Events seen since the exec, to stop re-reading `/proc` for a program
    /// that exec'd itself with the same arguments.
    exec_checks: u8,
}

impl Proc {
    fn new(pid: i32, stat: Stat) -> Self {
        Self {
            ppid: stat.ppid,
            start: stat.start,
            exe: read_exe(pid),
            exec_from: None,
            exec_checks: 0,
        }
    }

    /// A process that exited before `/proc` could be read.
    fn gone() -> Self {
        Self {
            ppid: 0,
            start: 0,
            exe: String::new(),
            exec_from: None,
            exec_checks: 0,
        }
    }
}

/// The known process for `pid`, made current: a pid that now belongs to a
/// newer process ends the old one, and ancestors not seen yet are reported
/// as forks, oldest first, so the engine can follow the tree.
fn track<'a>(
    procs: &'a mut HashMap<i32, Proc>,
    pid: i32,
    sink: &mut dyn FnMut(SensorEvent),
) -> &'a mut Proc {
    let now = read_stat(pid);
    if let (Some(known), Some(now)) = (procs.get(&pid), now) {
        if known.start != now.start {
            procs.remove(&pid);
            sink(SensorEvent::Exit { ts: now_ms(), pid });
        }
    }
    let ts = now_ms();
    let chain = procs::unseen_ancestry(
        pid,
        |p| procs.contains_key(&p),
        |p| if p == pid { now } else { read_stat(p) },
    );
    for (p, stat) in chain {
        procs.insert(p, Proc::new(p, stat));
        if stat.ppid > 0 {
            sink(SensorEvent::Fork {
                ts,
                parent: stat.ppid,
                child: p,
            });
        }
    }
    let proc = procs.entry(pid).or_insert_with(Proc::gone);
    if let Some(now) = now {
        proc.ppid = now.ppid;
    }
    proc
}

/// The new program's arguments, when `/proc` already shows them. A
/// permission event holds the exec up, so `/proc` shows the old image; a
/// notify event is read after the fact, when it usually shows the new one.
/// Midway through an exec the image can be the new one while the command
/// line is still empty; that isn't ready.
fn exec_args_ready(
    is_perm: bool,
    current_exe: &str,
    path: &str,
    cmdline: Vec<String>,
) -> Option<Vec<String>> {
    (!is_perm && current_exe == path && !cmdline.is_empty()).then_some(cmdline)
}

/// What an event's mask says happened. Queued notify events for the same
/// file and process are merged, so one can report both the open and the
/// close after writing.
fn kinds(mask: u64, is_dir: bool) -> Vec<AccessKind> {
    let opened = if is_dir {
        AccessKind::List
    } else {
        AccessKind::Read
    };
    let mut out = Vec::new();
    if mask & (libc::FAN_OPEN | libc::FAN_OPEN_PERM) != 0 {
        out.push(opened);
    }
    if mask & libc::FAN_CLOSE_WRITE != 0 {
        out.push(AccessKind::Write);
    }
    if out.is_empty() {
        out.push(opened);
    }
    out
}

/// Raise the soft open-file limit as far as allowed. The kernel opens a file
/// for every event it hands over, and fails the read once the limit is hit.
fn raise_nofile_limit() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit fills the struct it is given.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return 1024;
    }
    let wanted = limit.rlim_max.min(1 << 20);
    if limit.rlim_cur < wanted {
        let raised = libc::rlimit {
            rlim_cur: wanted,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: setrlimit reads the struct it is given.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            limit.rlim_cur = wanted;
        }
    }
    limit.rlim_cur
}

/// Size of the read buffer: no more events per read than half the open-file
/// limit, since each needs a descriptor.
fn read_buffer_len(nofile: u64) -> usize {
    let event = std::mem::size_of::<libc::fanotify_event_metadata>();
    ((nofile / 2) as usize)
        .saturating_mul(event)
        .clamp(4096, 64 * 1024)
}

/// Whether a failed `read` means the group itself is unusable. Anything else
/// (no descriptor available, permission denied on one file) cost one event.
fn read_error_is_fatal(errno: Option<i32>) -> bool {
    errno.is_none_or(|e| matches!(e, libc::EBADF | libc::EINVAL | libc::EFAULT))
}

/// Read errors in a row before giving up.
const MAX_READ_ERRORS: u32 = 10_000;

/// Re-reads of `/proc` after an exec before giving up on seeing a change.
const MAX_EXEC_CHECKS: u8 = 32;

impl EventSource for FanotifySource {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(SensorEvent),
        on_unparsed: &mut dyn FnMut(&str),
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
        let mut marked = Marked::default();
        if mark_new_mounts(&fd, mask, &mut marked)? == 0 {
            return Err(SensorError::Unsupported("fanotify on these filesystems"));
        }

        let me = std::process::id() as i32;
        let mut stats = SourceStats::default();
        // Every running process, so ones that exit without touching a file
        // still get an Exit.
        let mut procs: HashMap<i32, Proc> = running_pids()
            .filter_map(|pid| Some((pid, Proc::new(pid, read_stat(pid)?))))
            .collect();
        let mut last_sweep = Instant::now();
        // Polling this file reports a change to the mount table the moment it
        // happens (a USB disk, a bind mount, a container's volume).
        let mounts_file = std::fs::File::open("/proc/self/mountinfo").ok();
        let mut buf = vec![0u8; read_buffer_len(raise_nofile_limit())];
        let mut read_errors = 0u32;
        // Overlay filesystems can report one access twice in a row; the
        // repeat gets the same answer as the first.
        let mut last: Option<(i32, u64, String, i64, bool)> = None;

        while !self.stopped.load(Ordering::SeqCst) {
            if last_sweep.elapsed() >= SWEEP_EVERY {
                sweep(&mut procs, sink);
                // Filesystems mounted since the last look.
                let _ = mark_new_mounts(&fd, mask, &mut marked);
                last_sweep = Instant::now();
            }
            let mut pfds = [
                libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    // A negative fd is ignored by poll.
                    fd: mounts_file.as_ref().map_or(-1, |f| f.as_raw_fd()),
                    events: libc::POLLPRI,
                    revents: 0,
                },
            ];
            // SAFETY: two valid pollfds.
            let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 500) };
            if ready < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            if pfds[1].revents & (libc::POLLPRI | libc::POLLERR) != 0 {
                let _ = mark_new_mounts(&fd, mask, &mut marked);
            }
            if pfds[0].revents == 0 {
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
                read_errors += 1;
                if read_error_is_fatal(e.raw_os_error()) || read_errors > MAX_READ_ERRORS {
                    return Err(e.into());
                }
                // The kernel has already dropped the event it couldn't open
                // a descriptor for (answering a permission event with a
                // denial), so reading on is safe.
                stats.unparsed += 1;
                on_unparsed(&format!(
                    "fanotify read failed ({e}); an access was not seen"
                ));
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            read_errors = 0;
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
                    if meta.mask & libc::FAN_Q_OVERFLOW != 0 {
                        stats.unparsed += 1;
                        on_unparsed("fanotify queue overflowed; some accesses were not seen");
                    }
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
                let (is_dir, size) = stat(&event_fd);
                let ts = now_ms();
                if let Some((p, m, l, t, allow)) = &last {
                    if *p == pid && *m == meta.mask && *l == path && ts - t <= DUPLICATE_WINDOW_MS {
                        if is_perm {
                            respond(&fd, &event_fd, *allow);
                        }
                        continue;
                    }
                }

                if meta.mask & (libc::FAN_OPEN_EXEC_PERM | libc::FAN_OPEN_EXEC) != 0 {
                    // The kernel also reports the ELF interpreter it loads
                    // for the new program; that isn't the program.
                    let loader = is_loader(&path);
                    let proc = track(&mut procs, pid, sink);
                    let mut args = Vec::new();
                    if !loader {
                        let shown = read_exe(pid);
                        let cmdline = read_cmdline(pid);
                        match exec_args_ready(is_perm, &shown, &path, cmdline.clone()) {
                            Some(ready) => {
                                proc.exec_from = None;
                                args = ready;
                            }
                            None => {
                                // /proc still shows the old image or arguments;
                                // the next event of this process will show the new.
                                proc.exec_from = Some((shown, cmdline));
                                proc.exec_checks = 0;
                            }
                        }
                        proc.exe = path.clone();
                    }
                    let ppid = proc.ppid;
                    if is_perm {
                        respond(&fd, &event_fd, true);
                    }
                    last = Some((pid, meta.mask, path.clone(), ts, true));
                    if !loader {
                        stats.events += 1;
                        sink(SensorEvent::Exec {
                            ts,
                            pid,
                            ppid,
                            executable: path,
                            args,
                            cwd: read_cwd(pid),
                        });
                    }
                    continue;
                }

                let proc = track(&mut procs, pid, sink);
                // Once /proc shows the new program, report its command line,
                // which agent detection may need (`node …/codex.js`).
                if let Some((old_exe, old_args)) = &proc.exec_from {
                    let (exe, args) = (read_exe(pid), read_cmdline(pid));
                    proc.exec_checks += 1;
                    if !args.is_empty() && (exe != *old_exe || args != *old_args) {
                        proc.exec_from = None;
                        if !exe.is_empty() {
                            proc.exe = exe;
                        }
                        stats.events += 1;
                        sink(SensorEvent::Exec {
                            ts,
                            pid,
                            ppid: proc.ppid,
                            executable: proc.exe.clone(),
                            args,
                            cwd: read_cwd(pid),
                        });
                    } else if proc.exec_checks >= MAX_EXEC_CHECKS {
                        proc.exec_from = None;
                    }
                }
                let mut events: Vec<SensorEvent> = kinds(meta.mask, is_dir)
                    .into_iter()
                    .map(|kind| SensorEvent::File {
                        ts,
                        pid,
                        ppid: proc.ppid,
                        executable: proc.exe.clone(),
                        kind,
                        path: path.clone(),
                        to_path: None,
                        is_dir,
                        refused: false,
                        // What the file holds now: for an open, what is about
                        // to be read; after a write, what was written.
                        size: if kind == AccessKind::List { None } else { size },
                    })
                    .collect();
                let mut allow = true;
                if meta.mask & libc::FAN_OPEN_PERM != 0 {
                    // Permission events are never merged: one event, one kind.
                    allow = self
                        .gate
                        .as_ref()
                        .is_none_or(|g| events.first().is_none_or(|e| g(e)));
                    for event in &mut events {
                        if let SensorEvent::File { refused, .. } = event {
                            *refused = !allow;
                        }
                    }
                }
                // Answer before handing the event on, so the waiting process
                // doesn't also wait for the engine.
                if is_perm {
                    respond(&fd, &event_fd, allow);
                }
                last = Some((pid, meta.mask, path, ts, allow));
                for event in events {
                    stats.events += 1;
                    sink(event);
                }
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
    let base = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
    let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32;
    let mut failure = None;
    // With the default queue of 16,384 events the kernel drops new ones when
    // it fills, and a dropped permission event counts as allowed.
    for flags in [base | libc::FAN_UNLIMITED_QUEUE, base] {
        // SAFETY: plain syscall; the result is checked.
        let raw = unsafe { libc::fanotify_init(flags, event_flags) };
        if raw >= 0 {
            // SAFETY: fanotify_init returned a fresh fd.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        failure = Some(std::io::Error::last_os_error());
    }
    Err(SensorError::Spawn {
        program: "fanotify".into(),
        source: failure.unwrap_or_else(std::io::Error::last_os_error),
    })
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

/// Mark the watched filesystems that aren't marked yet, each once (by its
/// first mount point), falling back to a mount mark where filesystem marks
/// aren't allowed (some overlays). Returns how many were marked now.
fn mark_new_mounts(fd: &OwnedFd, mask: u64, marked: &mut Marked) -> std::io::Result<usize> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    let mut count = 0;
    for (device, mount_point, fs_type) in procs::unmarked_mounts(&info, marked, watched_fs) {
        // An earlier mount of this device in this pass may have covered it.
        if marked.covers(&device, &mount_point) {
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
        if mark(libc::FAN_MARK_FILESYSTEM) == 0 {
            marked.filesystem(&device);
            count += 1;
        } else if mark(libc::FAN_MARK_MOUNT) == 0 {
            marked.mount(&device, &mount_point);
            count += 1;
        } else {
            eprintln!(
                "sentinel: not watching {mount_point} ({fs_type}): {}",
                std::io::Error::last_os_error()
            );
            // Not worth retrying on every look.
            marked.mount(&device, &mount_point);
        }
    }
    Ok(count)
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

/// Whether the file is a directory, and its size if it is not.
fn stat(fd: &OwnedFd) -> (bool, Option<u64>) {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat fills `st` on success; it's only read then.
    let st = unsafe {
        if libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) != 0 {
            return (false, None);
        }
        st.assume_init()
    };
    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        (true, None)
    } else {
        (false, u64::try_from(st.st_size).ok())
    }
}

/// Parent pid and start time from /proc/<pid>/stat. The command name can
/// hold bytes that aren't UTF-8.
fn read_stat(pid: i32) -> Option<Stat> {
    let raw = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    procs::parse_stat(&String::from_utf8_lossy(&raw))
}

fn read_exe(pid: i32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The dynamic loader (`ld-linux-x86-64.so.2`, `ld-musl-aarch64.so.1`, …).
fn is_loader(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("ld-linux")
        || name.starts_with("ld-musl")
        || name.starts_with("ld.so")
        || name.starts_with("ld64.so")
}

fn running_pids() -> impl Iterator<Item = i32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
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

/// End the processes that are gone, or whose pid now belongs to a newer one.
fn sweep(procs: &mut HashMap<i32, Proc>, sink: &mut dyn FnMut(SensorEvent)) {
    let gone: Vec<i32> = procs
        .iter()
        .filter(|(pid, p)| read_stat(**pid).is_none_or(|now| now.start != p.start))
        .map(|(pid, _)| *pid)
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
    fn loader_paths() {
        assert!(is_loader(
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        ));
        assert!(is_loader("/lib/ld-musl-x86_64.so.1"));
        assert!(!is_loader("/usr/bin/ld"));
        assert!(!is_loader("/usr/bin/node"));
    }

    #[test]
    fn merged_notify_events_report_both_the_read_and_the_write() {
        let both = libc::FAN_OPEN | libc::FAN_CLOSE_WRITE;
        assert_eq!(kinds(both, false), [AccessKind::Read, AccessKind::Write]);
        assert_eq!(kinds(libc::FAN_CLOSE_WRITE, false), [AccessKind::Write]);
        assert_eq!(kinds(libc::FAN_OPEN, false), [AccessKind::Read]);
        assert_eq!(kinds(libc::FAN_OPEN, true), [AccessKind::List]);
        assert_eq!(kinds(libc::FAN_OPEN_PERM, false), [AccessKind::Read]);
    }

    #[test]
    fn notify_execs_have_their_arguments_when_proc_shows_the_new_image() {
        let cat = || vec!["cat".to_string(), "f".to_string()];
        assert_eq!(
            exec_args_ready(false, "/bin/cat", "/bin/cat", cat()),
            Some(cat())
        );
        assert_eq!(exec_args_ready(false, "/bin/bash", "/bin/cat", cat()), None);
        // Midway through the exec: the new image, but no command line yet.
        assert_eq!(exec_args_ready(false, "/bin/cat", "/bin/cat", vec![]), None);
        // A permission event holds the exec up: /proc is still the old image,
        // even when it is the same program.
        assert_eq!(exec_args_ready(true, "/bin/cat", "/bin/cat", cat()), None);
    }

    #[test]
    fn a_read_never_asks_for_more_descriptors_than_are_free() {
        let event = std::mem::size_of::<libc::fanotify_event_metadata>();
        assert!(read_buffer_len(1024) / event <= 512);
        assert_eq!(read_buffer_len(1 << 20), 64 * 1024);
        assert_eq!(read_buffer_len(10), 4096);
    }

    #[test]
    fn only_a_broken_group_stops_the_sensor() {
        for errno in [
            libc::EMFILE,
            libc::ENFILE,
            libc::EACCES,
            libc::EPERM,
            libc::ETXTBSY,
        ] {
            assert!(!read_error_is_fatal(Some(errno)), "errno {errno}");
        }
        for errno in [libc::EBADF, libc::EINVAL, libc::EFAULT] {
            assert!(read_error_is_fatal(Some(errno)), "errno {errno}");
        }
        assert!(read_error_is_fatal(None));
    }

    #[test]
    fn the_open_file_limit_is_raised_as_far_as_allowed() {
        let limit = raise_nofile_limit();
        assert!(limit >= 256);
        assert_eq!(raise_nofile_limit(), limit, "raising twice changes nothing");
    }

    #[test]
    fn a_group_can_be_created_by_root() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        assert!(init().is_ok());
    }

    #[test]
    fn this_process_is_tracked_with_its_parent_and_forks_are_reported() {
        let me = std::process::id() as i32;
        let mut procs = HashMap::new();
        let mut forks = Vec::new();
        let ppid = track(&mut procs, me, &mut |e| forks.push(e)).ppid;
        assert!(ppid > 0);
        assert!(forks.iter().any(
            |e| matches!(e, SensorEvent::Fork { parent, child, .. } if *parent == ppid && *child == me)
        ));
        // Known now: nothing more is reported.
        forks.clear();
        track(&mut procs, me, &mut |e| forks.push(e));
        assert!(forks.is_empty());
        // A pid recorded with another start time is a reused pid.
        procs.get_mut(&me).unwrap().start += 1;
        track(&mut procs, me, &mut |e| forks.push(e));
        assert!(matches!(forks.first(), Some(SensorEvent::Exit { pid, .. }) if *pid == me));
    }
}
