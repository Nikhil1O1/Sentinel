//! `sentinel demo` end to end: the real binary serving its made-up sessions
//! over HTTP, the way the browser sees them.

mod common;

use common::{sentinel, Server};
use serde_json::Value;

/// A demo on a free port, logged in. `--port 0` exercises the case where
/// the page and the Host check must use the port that was actually bound.
fn demo() -> (Server, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = sentinel(home.path());
    cmd.args(["demo", "--port", "0"]);
    let mut server = Server::start(cmd);
    server.log_in();
    (server, home)
}

fn agent<'a>(sessions: &'a Value, name: &str) -> &'a Value {
    sessions
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["agent"] == name)
        .unwrap_or_else(|| panic!("no {name} session in {sessions}"))
}

#[test]
fn port_zero_serves_on_the_port_it_bound() {
    let (server, _home) = demo();
    assert_ne!(server.port, 0);
    assert_eq!(server.get("/api/status").status, 200);
}

#[test]
fn the_login_link_works_once_and_everything_else_needs_the_cookie() {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = sentinel(home.path());
    cmd.args(["demo", "--port", "0"]);
    let mut server = Server::start(cmd);

    assert_eq!(server.get_raw("/api/sessions", None, None).status, 401);
    assert_eq!(
        server.get_raw("/api/sessions", Some("nope"), None).status,
        401
    );
    server.log_in();
    assert_eq!(server.get("/api/sessions").status, 200);
    let again = server.get_raw(&server.login_path(), None, None);
    assert_eq!(again.status, 401, "a used link is dead");
}

#[test]
fn a_foreign_host_header_is_refused() {
    let (server, _home) = demo();
    let res = server.get_raw("/api/status", server.cookie.as_deref(), Some("evil.test"));
    assert_eq!(res.status, 421);
}

#[test]
fn status_says_demo() {
    let (server, _home) = demo();
    let status = server.json("/api/status");
    assert_eq!(status["mode"], "demo");
    assert_eq!(status["watching"], true);
    assert_eq!(status["freeze_enabled"], false);
    assert_eq!(status["platform"], std::env::consts::OS);
}

#[test]
fn the_three_demo_sessions_are_listed_with_their_state() {
    let (server, _home) = demo();
    let sessions = server.json("/api/sessions");
    assert_eq!(sessions.as_array().unwrap().len(), 3);
    assert!(agent(&sessions, "Antigravity")["paused"].is_object());
    assert!(agent(&sessions, "Claude Code")["paused"].is_null());
    assert!(agent(&sessions, "Codex")["ended_at"].is_number());
    assert!(agent(&sessions, "Claude Code")["ended_at"].is_null());
}

#[test]
fn a_session_has_its_files_processes_and_alerts() {
    let (server, _home) = demo();
    let sessions = server.json("/api/sessions");
    let id = agent(&sessions, "Antigravity")["id"].as_str().unwrap();
    let detail = server.json(&format!("/api/sessions/{id}"));
    assert_eq!(detail["summary"]["id"], id);
    assert!(!detail["processes"].as_array().unwrap().is_empty());
    assert!(detail["paths"].as_array().unwrap().iter().any(|p| p["path"]
        .as_str()
        .unwrap()
        .starts_with("/Users/demo/clients")));
    assert!(!detail["alerts"].as_array().unwrap().is_empty());
}

#[test]
fn unknown_sessions_are_not_found() {
    let (server, _home) = demo();
    let res = server.get("/api/sessions/00000000-0000-7000-8000-000000000000");
    assert_eq!(res.status, 404);
}

#[test]
fn alerts_rules_and_connections() {
    let (server, _home) = demo();
    let alerts = server.json("/api/alerts");
    assert!(!alerts.as_array().unwrap().is_empty());
    let rules = server.json("/api/rules");
    assert_eq!(rules["home"], "/Users/demo");
    assert!(rules["protect"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "Client contracts"));
    assert_eq!(server.json("/api/connections"), Value::Array(vec![]));
}

#[test]
fn resuming_the_paused_session_works_once() {
    let (server, _home) = demo();
    let sessions = server.json("/api/sessions");
    let paused = agent(&sessions, "Antigravity");
    let (id, at) = (
        paused["id"].as_str().unwrap(),
        paused["paused"]["ts"].as_i64().unwrap(),
    );
    assert_eq!(
        server
            .post(&format!("/api/sessions/{id}/resume?paused_at={at}"))
            .status,
        204
    );
    let sessions = server.json("/api/sessions");
    assert!(agent(&sessions, "Antigravity")["paused"].is_null());
    assert_eq!(
        server.post(&format!("/api/sessions/{id}/resume")).status,
        409,
        "nothing left to resume"
    );
}

#[test]
fn the_live_stream_is_an_event_stream() {
    let (server, _home) = demo();
    let res = server.open_stream("/api/live");
    assert_eq!(res.status, 200);
    assert!(res
        .header("content-type")
        .unwrap()
        .starts_with("text/event-stream"));
}

#[test]
fn pages_are_served_with_a_strict_policy_or_a_notice() {
    let (server, _home) = demo();
    let res = server.get("/");
    assert_eq!(res.status, 200);
    // With the UI built in it is the app; without, a pointer to build it.
    assert!(
        res.header("content-security-policy").is_some()
            || res.body.contains("isn't built into this binary"),
        "{}",
        res.body
    );
}

#[cfg(unix)]
#[test]
fn sigterm_stops_it_cleanly() {
    let (server, _home) = demo();
    assert_eq!(server.terminate(), Some(0));
}
