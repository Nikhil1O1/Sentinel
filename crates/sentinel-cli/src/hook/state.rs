//! What the hook remembers between the calls of one agent session. Each
//! call is a new process, so without this a secret read in one call and a
//! `curl` in the next are two harmless-looking things. A session that has
//! touched a protected file, or been handed text written to steer it, is
//! "marked": from then on a call that can send data to a host the user
//! hasn't trusted asks first.
//!
//! One small file per session under `~/.sentinel/hook/`. A mark is only
//! ever added: there is nothing here that makes the hook ask less.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// Files of sessions older than this are removed.
const KEEP: Duration = Duration::from_secs(14 * 24 * 60 * 60);

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Marks {
    /// The first protected path a call touched, as a sentence fragment
    /// ("a tool call touched /home/me/.env").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touched: Option<String>,
    /// The first sign of planted instructions in a tool's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steered: Option<String>,
}

impl Marks {
    /// Why the session is marked, if it is.
    pub fn reason(&self) -> Option<&str> {
        self.touched.as_deref().or(self.steered.as_deref())
    }
}

/// Where the hook keeps its per-session files.
pub fn dir(home: &str) -> PathBuf {
    Path::new(home).join(".sentinel").join("hook")
}

/// The file for a session, or none if the agent gave no usable id.
fn file(home: &str, session: &str) -> Option<PathBuf> {
    let name: String = session
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(96)
        .collect();
    (!name.is_empty()).then(|| dir(home).join(format!("{name}.json")))
}

pub fn load(home: &str, session: &str) -> Marks {
    file(home, session)
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Add to a session's marks; the first of each kind is kept. True if that
/// changed anything.
pub fn mark(home: &str, session: &str, touched: Option<String>, steered: Option<String>) -> bool {
    let Some(path) = file(home, session) else {
        return false;
    };
    let mut marks = load(home, session);
    let before = (marks.touched.is_some(), marks.steered.is_some());
    marks.touched = marks.touched.or(touched);
    marks.steered = marks.steered.or(steered);
    if before == (marks.touched.is_some(), marks.steered.is_some()) {
        return false;
    }
    let Some(folder) = path.parent() else {
        return false;
    };
    if std::fs::create_dir_all(folder).is_err() {
        return false;
    }
    sweep(folder);
    // Written whole and renamed, so two hooks at once can't leave half a file.
    let temp = folder.join(format!(".{}.tmp", std::process::id()));
    let written = serde_json::to_vec(&marks)
        .ok()
        .is_some_and(|bytes| std::fs::write(&temp, bytes).is_ok())
        && std::fs::rename(&temp, &path).is_ok();
    if !written {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// Remove the files of sessions long over.
fn sweep(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten().take(4096) {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| now.duration_since(at).ok())
            .is_some_and(|age| age > KEEP);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_is_kept_for_the_session_and_only_the_first() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_str().unwrap();
        assert_eq!(load(home, "s1"), Marks::default());
        assert!(mark(
            home,
            "s1",
            Some("a tool call touched /x/.env".into()),
            None
        ));
        assert!(!mark(
            home,
            "s1",
            Some("a tool call touched /y".into()),
            None
        ));
        assert!(mark(
            home,
            "s1",
            None,
            Some("WebFetch returned hidden text".into())
        ));
        let marks = load(home, "s1");
        assert_eq!(
            marks.touched.as_deref(),
            Some("a tool call touched /x/.env")
        );
        assert_eq!(marks.reason(), Some("a tool call touched /x/.env"));
        assert!(marks.steered.is_some());
        assert_eq!(load(home, "s2"), Marks::default());
    }

    #[test]
    fn a_session_id_cannot_name_a_file_elsewhere() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_str().unwrap();
        assert!(mark(home, "../../etc/x", Some("t".into()), None));
        assert!(dir(home).join("etcx.json").exists());
        assert!(!mark(home, "", Some("t".into()), None));
        assert!(!mark(home, "///", Some("t".into()), None));
    }
}
