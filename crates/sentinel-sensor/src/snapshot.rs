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
        ProcessRefreshKind::nothing()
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
            executable: process
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            args: process
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
            cwd: process.cwd().map(|p| p.to_string_lossy().into_owned()),
            started_at: process.start_time() as i64 * 1000,
        })
        .collect();
    // Parents before children, so a consumer can build the tree in one pass.
    processes.sort_by_key(|p| (p.started_at, p.pid));
    processes
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_includes_this_process() {
        let me = std::process::id() as i32;
        let found = super::snapshot().into_iter().find(|p| p.pid == me);
        assert!(found.is_some_and(|p| !p.executable.is_empty()));
    }
}
