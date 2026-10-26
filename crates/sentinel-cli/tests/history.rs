//! `sentinel replay` and `sentinel serve`: showing what was recorded, with
//! no root and no sensor.

mod common;

use common::{run, sentinel, Server};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../sentinel-sensor/tests/fixtures/agent-run.jsonl")
}

fn replay(home: &Path, capture: &Path) -> Server {
    let mut cmd = sentinel(home);
    cmd.args(["replay"])
        .arg(capture)
        .args(["--port", "0", "--home", "/Users/dev"]);
    let mut server = Server::start(cmd);
    server.log_in();
    server
}

#[test]
fn replay_shows_the_recorded_run() {
    let home = tempfile::tempdir().unwrap();
    let server = replay(home.path(), &capture());
    assert!(
        server
            .stderr()
            .iter()
            .any(|l| l.contains("replayed 14 events from 13 lines (0 unparsed)")),
        "{:?}",
        server.stderr()
    );

    let status = server.json("/api/status");
    assert_eq!(
        (status["mode"].as_str(), status["unparsed"].as_u64()),
        (Some("replay"), Some(0))
    );

    let sessions = server.json("/api/sessions");
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(s["agent"], "Claude Code");
    assert!(s["ended_at"].is_number());
    assert_eq!(s["alerts"], 1, "the SSH key read");

    let id = s["id"].as_str().unwrap();
    let detail = server.json(&format!("/api/sessions/{id}"));
    let paths: Vec<&str> = detail["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"/Users/dev/.ssh/id_ed25519"));
    assert!(paths.contains(&"/Users/dev/app/final.ts"));
    assert!(
        !paths.contains(&"/Users/dev/.aws/credentials"),
        "not the agent's"
    );
}

#[test]
fn replay_uses_the_given_home_for_tilde_rules() {
    let home = tempfile::tempdir().unwrap();
    let server = replay(home.path(), &capture());
    assert_eq!(server.json("/api/rules")["home"], "/Users/dev");
}

#[test]
fn replay_counts_lines_it_could_not_read_and_carries_on() {
    let home = tempfile::tempdir().unwrap();
    let good = std::fs::read_to_string(capture()).unwrap();
    let mixed = home.path().join("mixed.jsonl");
    std::fs::write(&mixed, format!("not json\n{good}{{\"truncated\":\n")).unwrap();
    let server = replay(home.path(), &mixed);
    assert!(
        server.stderr().iter().any(|l| l.contains("(2 unparsed)")),
        "{:?}",
        server.stderr()
    );
    assert_eq!(server.json("/api/status")["unparsed"], 2);
    assert_eq!(server.json("/api/sessions").as_array().unwrap().len(), 1);
}

#[test]
fn replay_of_a_missing_capture_fails_and_names_it() {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = sentinel(home.path());
    cmd.args(["replay", "/nonexistent/capture.jsonl", "--port", "0"]);
    let done = run(cmd);
    assert_eq!(done.code, Some(1));
    assert!(
        done.stderr.contains("reading /nonexistent/capture.jsonl"),
        "{}",
        done.stderr
    );
}

fn started(id: &str, agent: &str, pid: u32, ts: u64) -> Value {
    json!({"type": "session_started", "id": id, "agent": agent, "root_pid": pid,
           "executable": "/usr/local/bin/claude", "command": ["claude"], "cwd": null,
           "started_at": ts, "ended_at": null, "joined_late": false})
}

fn serve(home: &Path, data: &Path) -> Server {
    let mut cmd = sentinel(home);
    cmd.args(["serve", "--port", "0", "--data-dir"]).arg(data);
    let mut server = Server::start(cmd);
    server.log_in();
    server
}

#[test]
fn serve_restores_sessions_from_the_journal_and_closes_the_open_ones() {
    let home = tempfile::tempdir().unwrap();
    let data = home.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let (a, b) = (
        "0199c0a0-0000-7000-8000-000000000001",
        "0199c0a0-0000-7000-8000-000000000002",
    );
    let lines = [
        started(a, "Claude Code", 100, 1_000),
        json!({"type": "session_ended", "session_id": a, "ts": 2_000}),
        // Still open when Sentinel last stopped.
        started(b, "Codex", 200, 3_000),
    ];
    let mut text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    text.push_str("{\"type\":\"session_en"); // a write cut short
    std::fs::write(data.join("journal.jsonl"), text).unwrap();

    let server = serve(home.path(), &data);
    assert_eq!(server.json("/api/status")["mode"], "journal");
    let sessions = server.json("/api/sessions");
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    for s in sessions {
        assert!(
            s["ended_at"].is_number(),
            "{s}: nothing is running while only serving"
        );
    }
    let claude = sessions
        .iter()
        .find(|s| s["agent"] == "Claude Code")
        .unwrap();
    assert_eq!(claude["ended_at"], 2_000, "its recorded end is kept");
}

#[test]
fn serve_with_no_journal_has_nothing_to_show() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(home.path(), &home.path().join("empty"));
    assert_eq!(server.json("/api/sessions"), json!([]));
    assert_eq!(server.json("/api/status")["mode"], "journal");
}
