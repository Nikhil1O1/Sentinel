//! Where config and data live. Sentinel usually runs under `sudo`, so `~`
//! means the invoking user's home (`SUDO_USER`), not root's.

use std::path::PathBuf;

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

/// The journal holds paths and commands of every session, so when running as
/// root it goes somewhere only root can read.
pub fn default_data_dir(home: &str) -> PathBuf {
    if is_root() {
        if cfg!(target_os = "macos") {
            return PathBuf::from("/Library/Application Support/Sentinel");
        }
        if cfg!(target_os = "linux") {
            return PathBuf::from("/var/lib/sentinel");
        }
    }
    if cfg!(windows) {
        if let Ok(dir) = std::env::var("ProgramData") {
            return PathBuf::from(dir).join("Sentinel");
        }
    }
    PathBuf::from(home).join(".sentinel")
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    return false;
}
