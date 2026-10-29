//! Where config and data live. Sentinel usually runs under `sudo`, so `~`
//! means the invoking user's home (`SUDO_USER`), not root's.

use std::path::{Path, PathBuf};

/// Home directory of the user who invoked Sentinel.
pub fn user_home() -> String {
    #[cfg(unix)]
    if let Some(home) = std::env::var("SUDO_USER").ok().and_then(|u| home_of(&u)) {
        return home;
    }
    // Windows programs (and the agents' `~`) use USERPROFILE; HOME is often
    // set by Unix-flavoured tools and may point elsewhere.
    let vars = if cfg!(windows) {
        ["USERPROFILE", "HOME"]
    } else {
        ["HOME", "USERPROFILE"]
    };
    vars.iter()
        .find_map(|v| std::env::var(v).ok().filter(|h| !h.is_empty()))
        .unwrap_or_else(|| "/".to_string())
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
        if cfg!(windows) {
            if let Ok(dir) = std::env::var("ProgramData") {
                return PathBuf::from(dir).join("Sentinel");
            }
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

/// Root on Unix; an elevated (Administrator) process on Windows.
pub fn is_root() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    return windows::is_elevated();
    #[cfg(not(any(unix, windows)))]
    return false;
}

/// What [`is_root`] is called on this OS, for messages.
pub const ROOT: &str = if cfg!(windows) {
    "Administrator"
} else {
    "root"
};

/// Create `dir` readable only by root. Unix already gets this from the
/// journal's file mode; on Windows a new folder under ProgramData would
/// inherit read access for every user, so its ACL is replaced with one for
/// Administrators and SYSTEM only.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(windows)]
    if is_root() {
        windows::restrict_to_admins(dir)?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use std::path::Path;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn is_elevated() -> bool {
        // SAFETY: the token handle is closed before returning and the output
        // buffer is a TOKEN_ELEVATION of the size passed.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    /// Replace inherited permissions with full control for SYSTEM and
    /// Administrators (by SID, so it works on localized Windows).
    pub fn restrict_to_admins(dir: &Path) -> std::io::Result<()> {
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let out = std::process::Command::new(Path::new(&system).join(r"System32\icacls.exe"))
            .arg(dir)
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "/T",
                "/Q",
            ])
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "icacls failed: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            )))
        }
    }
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
