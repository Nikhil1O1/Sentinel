//! Where config and data live. Sentinel usually runs under `sudo`, so `~`
//! means the invoking user's home (`SUDO_USER`), not root's.

use std::path::{Path, PathBuf};

/// Home directory of the user who invoked Sentinel.
pub fn user_home() -> String {
    #[cfg(unix)]
    if let Some(home) = std::env::var("SUDO_USER").ok().and_then(|u| home_of(&u)) {
        return home;
    }
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| "/".to_string())
}

#[cfg(unix)]
fn home_of(user: &str) -> Option<String> {
    use std::ffi::{CStr, CString};
    let name = CString::new(user).ok()?;
    // SAFETY: getpwnam returns null or a pointer to static storage that stays
    // valid until the next getpw* call; the string is copied out immediately.
    unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        if pw.is_null() || (*pw).pw_dir.is_null() {
            return None;
        }
        Some(CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned())
    }
}

pub fn default_config(home: &str) -> PathBuf {
    PathBuf::from(home).join(".config/sentinel/config.toml")
}

/// Where `sudo sentinel watch` keeps its data on this OS, if it has a
/// root-only place.
pub fn system_data_dir() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        return Some(PathBuf::from("/Library/Application Support/Sentinel"));
    }
    if cfg!(target_os = "linux") {
        return Some(PathBuf::from("/var/lib/sentinel"));
    }
    None
}

/// The journal holds paths and commands of every session, so when running as
/// root it goes somewhere only root can read.
pub fn default_data_dir(home: &str) -> PathBuf {
    if is_root() {
        if let Some(dir) = system_data_dir() {
            return dir;
        }
    }
    if cfg!(windows) {
        if let Ok(dir) = std::env::var("ProgramData") {
            return PathBuf::from(dir).join("Sentinel");
        }
    }
    PathBuf::from(home).join(".sentinel")
}

/// The journal `sudo sentinel watch` wrote, when `journal` (where this run
/// looks) doesn't exist but that one does: without root, `serve` looks in the
/// user's own data dir and would show an empty history.
pub fn history_elsewhere(journal: &Path, system_dir: Option<&Path>) -> Option<PathBuf> {
    let other = system_dir?.join("journal.jsonl");
    (!journal.exists() && other != journal && other.exists()).then_some(other)
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    return false;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_to_the_root_journal_when_this_one_is_missing() {
        let mine = tempfile::tempdir().unwrap();
        let system = tempfile::tempdir().unwrap();
        let journal = mine.path().join("journal.jsonl");
        assert_eq!(history_elsewhere(&journal, Some(system.path())), None);
        std::fs::write(system.path().join("journal.jsonl"), "").unwrap();
        assert_eq!(
            history_elsewhere(&journal, Some(system.path())),
            Some(system.path().join("journal.jsonl"))
        );
        // This run's own journal wins once it exists.
        std::fs::write(&journal, "").unwrap();
        assert_eq!(history_elsewhere(&journal, Some(system.path())), None);
        assert_eq!(history_elsewhere(&journal, None), None);
    }
}
