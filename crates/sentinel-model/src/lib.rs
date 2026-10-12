//! Types shared between the interceptor, the CLI and (later) the daemon and UI.

mod redact;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use redact::{
    is_sensitive_name, mask, redact_command, redact_header, redact_target, Command, Headers, Target,
};

pub type SessionId = Uuid;
pub type RequestId = Uuid;

/// Milliseconds since the Unix epoch; negative if the system clock is set
/// before 1970, so a broken clock shows up instead of collapsing to zero.
pub fn now_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    }
}

/// Everything the interceptor reports, serialized as one JSON object per line
/// on the live event socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    SessionStart(SessionStart),
    SessionEnd(SessionEnd),
    Request(RequestEvent),
    Response(ResponseEvent),
    Tunnel(TunnelEvent),
    ProxyError(ProxyError),
    /// An event type this build doesn't know, from a newer producer. Readers
    /// should skip it rather than fail the stream.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStart {
    pub session_id: SessionId,
    pub ts: i64,
    pub command: Command,
    pub cwd: String,
    pub pid: Option<u32>,
    pub proxy_addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnd {
    pub session_id: SessionId,
    pub ts: i64,
    pub exit_code: Option<i32>,
}

/// A captured message body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    Empty,
    /// Decoded UTF-8 text; `truncated` is set when the capture cap was hit, so
    /// the text is a prefix of the full body.
    Text {
        text: String,
        truncated: bool,
    },
    /// Not valid UTF-8 (images, protobuf, …). The size is on the event.
    Binary,
    /// The body was deliberately not captured.
    NotCaptured,
}

impl Payload {
    /// Capture up to `cap` bytes of an already content-decoded body. A UTF-8
    /// sequence split by the cap is dropped rather than turning the whole
    /// capture into `Binary`.
    pub fn capture(bytes: &[u8], cap: usize) -> Self {
        if bytes.is_empty() {
            return Self::Empty;
        }
        let truncated = bytes.len() > cap;
        let kept = &bytes[..bytes.len().min(cap)];
        match std::str::from_utf8(kept) {
            Ok(text) => Self::Text {
                text: text.to_string(),
                truncated,
            },
            // `error_len() == None` means the bytes ended mid-sequence, which
            // only the cap can cause in otherwise valid text.
            Err(e) if truncated && e.error_len().is_none() && e.valid_up_to() > 0 => Self::Text {
                text: String::from_utf8_lossy(&kept[..e.valid_up_to()]).into_owned(),
                truncated,
            },
            Err(_) => Self::Binary,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text { text, .. } => Some(text),
            _ => None,
        }
    }
}

/// A decrypted outgoing request. Its body only ever goes over the live socket;
/// it is never written to disk by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEvent {
    pub id: RequestId,
    pub session_id: SessionId,
    pub ts: i64,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: Target,
    pub headers: Headers,
    /// Bytes as they went on the wire (before any content-decoding).
    pub bytes_out: u64,
    /// SHA-256 (hex) of the wire bytes, so the record can be checked against
    /// what the upstream received.
    pub body_sha256: String,
    pub content_encoding: Option<String>,
    pub body: Payload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEvent {
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub ts: i64,
    pub status: u16,
    pub headers: Headers,
    pub bytes_in: u64,
    pub duration_ms: u64,
    pub body: Payload,
    /// The client hung up before the body finished.
    pub aborted: bool,
}

/// A connection to a host outside the inspection allowlist. Only metadata is
/// known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelEvent {
    pub session_id: SessionId,
    pub ts: i64,
    pub host: String,
    pub port: u16,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyError {
    pub session_id: SessionId,
    pub ts: i64,
    pub host: Option<String>,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(event: Event, expected_type: &str) {
        let line = serde_json::to_string(&event).unwrap();
        assert!(!line.contains('\n'), "events must fit on one line");
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["type"], expected_type);
        assert_eq!(serde_json::from_str::<Event>(&line).unwrap(), event);
    }

    #[test]
    fn every_event_round_trips() {
        let session_id = Uuid::now_v7();
        let request_id = Uuid::now_v7();
        round_trip(
            Event::SessionStart(SessionStart {
                session_id,
                ts: 1,
                command: Command::redacted(&[
                    "claude",
                    "--api-key",
                    "sk-ant-api03-abcdefghijklmnop",
                ]),
                cwd: "/tmp".into(),
                pid: Some(42),
                proxy_addr: "127.0.0.1:9000".into(),
            }),
            "session_start",
        );
        round_trip(
            Event::SessionEnd(SessionEnd {
                session_id,
                ts: 2,
                exit_code: Some(0),
            }),
            "session_end",
        );
        round_trip(
            Event::Request(RequestEvent {
                id: request_id,
                session_id,
                ts: 3,
                host: "api.anthropic.com".into(),
                port: 443,
                method: "POST".into(),
                path: Target::redacted("/v1/messages?beta=true"),
                headers: Headers::redacted([("x-api-key", "sk-ant-api03-abcdefghijklmnop")]),
                bytes_out: 12,
                body_sha256: "00".repeat(32),
                content_encoding: None,
                body: Payload::capture(br#"{"model":"x"}"#, 1024),
            }),
            "request",
        );
        round_trip(
            Event::Response(ResponseEvent {
                request_id,
                session_id,
                ts: 4,
                status: 200,
                headers: Headers::redacted([("set-cookie", "sid=SECRETVALUEABCDEFGHIJ; Path=/")]),
                bytes_in: 3,
                duration_ms: 5,
                body: Payload::Binary,
                aborted: false,
            }),
            "response",
        );
        round_trip(
            Event::Tunnel(TunnelEvent {
                session_id,
                ts: 6,
                host: "example.com".into(),
                port: 443,
                bytes_out: 1,
                bytes_in: 2,
                duration_ms: 3,
            }),
            "tunnel",
        );
        round_trip(
            Event::ProxyError(ProxyError {
                session_id,
                ts: 7,
                host: None,
                message: "boom".into(),
            }),
            "proxy_error",
        );
    }

    #[test]
    fn redaction_survives_serialization() {
        let line = serde_json::to_string(&Event::SessionStart(SessionStart {
            session_id: Uuid::now_v7(),
            ts: 1,
            command: Command::redacted(&["tool", "--token=ghp_abcdefghijklmnopqrstuvwxyz"]),
            cwd: "/".into(),
            pid: None,
            proxy_addr: String::new(),
        }))
        .unwrap();
        assert!(!line.contains("abcdefghijklmnop"), "{line}");
        assert!(line.contains("--token=ghp_****"), "{line}");
    }

    #[test]
    fn unknown_event_types_are_skippable() {
        let line = r#"{"type":"from_the_future","anything":[1,2,3]}"#;
        assert_eq!(serde_json::from_str::<Event>(line).unwrap(), Event::Unknown);
    }

    #[test]
    fn payload_capture() {
        assert_eq!(Payload::capture(b"", 10), Payload::Empty);
        assert_eq!(
            Payload::capture(b"hello", 10),
            Payload::Text {
                text: "hello".into(),
                truncated: false
            }
        );
        assert_eq!(
            Payload::capture(b"hello world", 5),
            Payload::Text {
                text: "hello".into(),
                truncated: true
            }
        );
        // "é" is two bytes; a cap of 2 splits the second one.
        assert_eq!(
            Payload::capture("aéb".as_bytes(), 2),
            Payload::Text {
                text: "a".into(),
                truncated: true
            }
        );
        assert_eq!(Payload::capture(&[0xff, 0xfe, 0x00], 10), Payload::Binary);
        // An incomplete sequence at the very end, with no cap involved, is not text.
        assert_eq!(Payload::capture(&[b'a', 0xc3], 10), Payload::Binary);
    }

    #[test]
    fn now_ms_is_after_2020() {
        assert!(now_ms() > 1_577_836_800_000);
    }
}
