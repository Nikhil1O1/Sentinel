//! Processes already running when Sentinel starts. Live sources only report
//! processes that start afterwards, so agents launched earlier would be
//! invisible without this.

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: i32,
    pub ppid: i32,
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    /// Milliseconds since the Unix epoch.
    pub started_at: i64,
}

pub fn snapshot() -> Vec<RunningProcess> {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        // Linux lists every thread as a process too, unless told not to.
        ProcessRefreshKind::nothing()
            .without_tasks()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always),
    );
    let mut processes: Vec<_> = system
        .processes()
        .iter()
        .map(|(pid, process)| RunningProcess {
            pid: pid.as_u32() as i32,
            ppid: process.parent().map_or(0, |p| p.as_u32() as i32),
            executable: process.exe().map(path_string).unwrap_or_default(),
            args: process
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
            cwd: process.cwd().map(path_string),
            started_at: process.start_time() as i64 * 1000,
        })
        .collect();
    // Parents before children, so a consumer can build the tree in one pass.
    processes.sort_by_key(|p| (p.started_at, p.pid));
    processes
}

/// Windows paths are reported with forward slashes, as the live source does.
fn path_string(path: &std::path::Path) -> String {
    let s = path.to_string_lossy();
    if cfg!(windows) {
        crate::winpath::slashes(&s)
    } else {
        s.into_owned()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_includes_this_process() {
        let me = std::process::id() as i32;
        let found = super::snapshot().into_iter().find(|p| p.pid == me);
        let found = found.expect("this process");
        assert!(!found.executable.is_empty());
        if cfg!(windows) {
            assert!(!found.executable.contains('\\'), "{}", found.executable);
        }
    }

    /// Linux lists threads in /proc too; they aren't processes, and their ids
    /// never get an exit of their own.
    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_leaves_out_threads() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // SAFETY: gettid has no preconditions.
            tx.send(unsafe { libc::gettid() }).unwrap();
            let _ = done_rx.recv();
        });
        let tid = rx.recv().unwrap();
        let listed = super::snapshot().iter().any(|p| p.pid == tid);
        done_tx.send(()).unwrap();
        thread.join().unwrap();
        assert!(!listed, "thread {tid} listed as a process");
    }
}
