//! Types shared between the sensor, the engine, the web API and the UI.

mod redact;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use redact::{
    is_sensitive_name, mask, redact_command, redact_header, redact_target, Command, Headers, Target,
};

pub type SessionId = Uuid;

/// Milliseconds since the Unix epoch; negative if the system clock is set
/// before 1970, so a broken clock shows up instead of collapsing to zero.
pub fn now_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    }
}

/// What a process did to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Listed a directory's entries.
    List,
    /// Opened for reading. The OS reports opens, not individual reads.
    Read,
    /// Opened for writing, modified, or truncated.
    Write,
    Create,
    Delete,
    /// Renamed or moved; the access's `to_path` holds the destination.
    Rename,
    /// Ran it as a program.
    Exec,
    /// Opened a network connection; the access's `path` is `host:port`.
    Connect,
}

impl AccessKind {
    pub const ALL: [AccessKind; 8] = [
        AccessKind::List,
        AccessKind::Read,
        AccessKind::Write,
        AccessKind::Create,
        AccessKind::Delete,
        AccessKind::Rename,
        AccessKind::Exec,
        AccessKind::Connect,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AccessKind::List => "list",
            AccessKind::Read => "read",
            AccessKind::Write => "write",
            AccessKind::Create => "create",
            AccessKind::Delete => "delete",
            AccessKind::Rename => "rename",
            AccessKind::Exec => "exec",
            AccessKind::Connect => "connect",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// True for kinds that change the filesystem.
    pub fn is_mutation(self) -> bool {
        matches!(
            self,
            AccessKind::Write | AccessKind::Create | AccessKind::Delete | AccessKind::Rename
        )
    }
}

/// What to do when a protected path is touched. Only `Alert` is enforced in
/// phase 1; the others are accepted in config so rules don't need rewriting
/// when pausing lands, and are reported as alerts until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Alert,
    Pause,
    Block,
}

/// One AI tool run: the agent's root process and everything it launches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: SessionId,
    /// Display name of the agent rule that matched, e.g. "Claude Code".
    pub agent: String,
    pub root_pid: i32,
    pub executable: String,
    pub command: Command,
    pub cwd: Option<String>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    /// The agent was already running when Sentinel started, so accesses
    /// before that point are missing.
    pub joined_late: bool,
}

/// A process that belongs to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub session_id: SessionId,
    pub pid: i32,
    pub ppid: i32,
    pub executable: String,
    pub command: Command,
    pub started_at: i64,
    pub exited_at: Option<i64>,
}

/// A protected-path rule that an access matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule: String,
    pub action: RuleAction,
}

/// One file-system access by a session's process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub session_id: SessionId,
    pub ts: i64,
    pub pid: i32,
    /// Executable basename of the process, e.g. "rg" or "claude".
    pub process: String,
    pub kind: AccessKind,
    pub path: String,
    pub to_path: Option<String>,
    pub is_dir: bool,
    pub protected: Option<RuleHit>,
    /// The OS refused the access before it happened, so nothing was read
    /// or changed (Linux block rules).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    /// The file's size in bytes when it was opened for reading or run, where
    /// the OS reports it. Absent for writes (the size seen is from before
    /// them), creates, listings, and on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// What the live stream carries, one JSON object per message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    SessionStarted(SessionInfo),
    SessionEnded {
        session_id: SessionId,
        ts: i64,
    },
    ProcessStarted(ProcessInfo),
    ProcessExited {
        session_id: SessionId,
        pid: i32,
        ts: i64,
    },
    Access(Access),
    /// The session's processes were frozen because `access` hit a pause rule.
    SessionPaused {
        session_id: SessionId,
        ts: i64,
        access: Box<Access>,
    },
    SessionResumed {
        session_id: SessionId,
        ts: i64,
        /// "resumed", "killed" or "freeze failed: …".
        how: String,
    },
    /// The sensor stopped or failed; the UI should show it's no longer watching.
    SensorStatus {
        running: bool,
        message: Option<String>,
    },
    /// A message type this build doesn't know, from a newer producer. Readers
    /// should skip it rather than fail the stream.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> SessionInfo {
        SessionInfo {
            id: Uuid::now_v7(),
            agent: "Claude Code".into(),
            root_pid: 100,
            executable: "/Users/me/.local/share/claude/versions/2.1.296".into(),
            command: Command::redacted(&["claude", "--api-key", "sk-ant-api03-abcdefghijklmnop"]),
            cwd: Some("/Users/me/code/app".into()),
            started_at: 1,
            ended_at: None,
            joined_late: false,
        }
    }

    #[test]
    fn live_events_round_trip() {
        let s = session();
        let events = [
            LiveEvent::SessionStarted(s.clone()),
            LiveEvent::SessionEnded {
                session_id: s.id,
                ts: 2,
            },
            LiveEvent::Access(Access {
                session_id: s.id,
                ts: 3,
                pid: 101,
                process: "cat".into(),
                kind: AccessKind::Read,
                path: "/Users/me/code/app/.env".into(),
                to_path: None,
                is_dir: false,
                protected: Some(RuleHit {
                    rule: "Environment files".into(),
                    action: RuleAction::Alert,
                }),
                refused: false,
                size: None,
            }),
            LiveEvent::SensorStatus {
                running: false,
                message: Some("eslogger exited".into()),
            },
        ];
        for event in events {
            let line = serde_json::to_string(&event).unwrap();
            assert!(!line.contains('\n'));
            assert_eq!(serde_json::from_str::<LiveEvent>(&line).unwrap(), event);
        }
    }

    #[test]
    fn session_command_is_redacted() {
        let line = serde_json::to_string(&session()).unwrap();
        assert!(!line.contains("abcdefghijklmnop"), "{line}");
    }

    #[test]
    fn unknown_live_events_are_skippable() {
        let line = r#"{"type":"from_the_future","x":1}"#;
        assert_eq!(
            serde_json::from_str::<LiveEvent>(line).unwrap(),
            LiveEvent::Unknown
        );
    }

    #[test]
    fn access_kind_names_round_trip() {
        for kind in AccessKind::ALL {
            assert_eq!(AccessKind::parse(kind.as_str()), Some(kind));
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                format!("\"{}\"", kind.as_str())
            );
        }
    }

    #[test]
    fn now_ms_is_after_2020() {
        assert!(now_ms() > 1_577_836_800_000);
    }
}
