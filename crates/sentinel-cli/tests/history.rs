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
fn serve_reports_the_first_touch_and_both_processes_for_a_rename_destination() {
    let home = tempfile::tempdir().unwrap();
    let id = "0199c0a0-0000-7000-8000-000000000001";
    let destination = "/project/final.txt";
    let events = [
        started(id, "Codex", 100, 1_000),
        json!({"type":"access", "session_id":id, "ts":3_000, "pid":101, "process":"viewer",
               "kind":"read", "path":destination, "is_dir":false}),
        json!({"type":"access", "session_id":id, "ts":2_000, "pid":102, "process":"editor",
               "kind":"rename", "path":"/project/draft.txt", "to_path":destination, "is_dir":false}),
    ];
    let journal: String = events.iter().map(|e| format!("{e}\n")).collect();
    std::fs::write(home.path().join("journal.jsonl"), journal).unwrap();
    let server = serve(home.path(), home.path());
    let detail = server.json(&format!("/api/sessions/{id}"));
    let entry = detail["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == destination)
        .unwrap();
    assert_eq!(entry["counts"], json!({"create": 1, "read": 1}));
    assert_eq!(
        (&entry["first_ts"], &entry["last_ts"], &entry["processes"]),
        (&json!(2_000), &json!(3_000), &json!(["editor", "viewer"])),
    );
}

#[test]
fn serve_keeps_the_newest_known_file_size_when_events_arrive_late() {
    let home = tempfile::tempdir().unwrap();
    let id = "0199c0a0-0000-7000-8000-000000000001";
    let path = "/project/report.txt";
    let mut journal = format!("{}\n", started(id, "Codex", 100, 0));
    for (ts, size) in [
        (2000, Some(20)),
        (4000, None),
        (3000, Some(30)),
        (1000, Some(10)),
    ] {
        let event = json!({"type":"access","session_id":id,"ts":ts,"pid":100,"process":"reader",
                           "kind":"read","path":path,"is_dir":false,"size":size});
        journal.push_str(&format!("{event}\n"));
    }
    let rename = json!({"type":"access","session_id":id,"ts":1500,"pid":100,"process":"editor",
                        "kind":"rename","path":path,"to_path":"/project/snapshot.txt","is_dir":false,"size":15});
    journal.push_str(&format!("{rename}\n"));
    std::fs::write(home.path().join("journal.jsonl"), journal).unwrap();
    let server = serve(home.path(), home.path());
    let view = server.json("/api/seen?path=/project/report.txt");
    assert_eq!(view["node"]["last_ts"], 4000);
    assert_eq!(view["node"]["file"]["size"], 30);
    assert_eq!(view["node"]["bytes"], 30);
    let destination = server.json("/api/seen?path=/project/snapshot.txt");
    assert_eq!(destination["node"]["file"]["size"], 15);
}

#[test]
fn seen_search_returns_the_same_filtered_totals_as_the_folder_view() {
    let home = tempfile::tempdir().unwrap();
    let first = "0199c0a0-0000-7000-8000-000000000001";
    let second = "0199c0a0-0000-7000-8000-000000000002";
    let mut events = vec![
        started(first, "Codex", 100, 0),
        started(second, "Claude Code", 200, 0),
    ];
    for (id, ts, name, kind, size) in [
        (first, 10, "report.md", "write", Some(20)),
        (second, 20, "report.md", "read", Some(20)),
        (first, 30, "notes.txt", "read", None),
    ] {
        events.push(
            json!({"type":"access","session_id":id,"ts":ts,"pid":100,"process":"editor",
            "kind":kind,"path":format!("/project/reports/{name}"),"is_dir":false,"size":size}),
        );
    }
    let journal: String = events.iter().map(|event| format!("{event}\n")).collect();
    std::fs::write(home.path().join("journal.jsonl"), journal).unwrap();
    let server = serve(home.path(), home.path());
    for (query, path) in [
        ("reports", "/project/reports"),
        ("report.md", "/project/reports/report.md"),
    ] {
        let view = server.json(&format!("/api/seen?agent=Codex&path={path}"));
        let hits = server.json(&format!("/api/seen/search?agent=Codex&q={query}"));
        assert_eq!(hits.as_array().unwrap().len(), 1);
        assert_eq!(&hits[0]["path"], path);
        for key in [
            "files",
            "bytes",
            "changed",
            "unknown_size",
            "first_ts",
            "last_ts",
            "agents",
            "categories",
        ] {
            assert_eq!(hits[0][key], view["node"][key], "{path} {key}");
        }
    }
}

#[test]
fn session_recent_keeps_the_latest_accesses_by_event_time() {
    use std::fmt::Write;
    let home = tempfile::tempdir().unwrap();
    let id = "0199c0a0-0000-7000-8000-000000000001";
    let mut journal = format!("{}\n", started(id, "Codex", 100, 0));
    for ts in [3_000].into_iter().chain(1..=2_000).chain([0]) {
        let event = json!({"type":"access","session_id":id,"ts":ts,"pid":100,
            "process":"editor","kind":"read","path":"/project/report.txt","is_dir":false});
        writeln!(journal, "{event}").unwrap();
    }
    std::fs::write(home.path().join("journal.jsonl"), journal).unwrap();
    let server = serve(home.path(), home.path());
    let detail = server.json(&format!("/api/sessions/{id}"));
    let times: Vec<_> = detail["recent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["ts"].as_i64().unwrap())
        .collect();
    assert_eq!(times.len(), 500);
    assert_eq!(times[0], 3_000);
    assert!(times
        .into_iter()
        .eq([3_000].into_iter().chain((1_502..=2_000).rev())));
}

#[test]
fn serve_keeps_recent_alerts_from_sessions_that_exceed_the_history_cap() {
    let (times, total) = alert_history((1..=5_002).chain([0]));
    assert_eq!(total, 5_003);
    assert_eq!(times.len(), 500);
    assert_eq!(times, (4_503..=5_002).rev().collect::<Vec<_>>());
}

#[test]
fn serve_orders_alerts_by_event_time_before_limiting_the_feed() {
    let (times, total) = alert_history([1_000].into_iter().chain(1..=500));
    assert_eq!(total, 501);
    assert_eq!(
        times,
        [1_000]
            .into_iter()
            .chain((2..=500).rev())
            .collect::<Vec<_>>()
    );
}

fn alert_history(times: impl Iterator<Item = i64>) -> (Vec<i64>, u64) {
    use std::io::Write;
    let home = tempfile::tempdir().unwrap();
    let id = "0199c0a0-0000-7000-8000-000000000001";
    let file = std::fs::File::create(home.path().join("journal.jsonl")).unwrap();
    let mut journal = std::io::BufWriter::new(file);
    writeln!(journal, "{}", started(id, "Codex", 100, 0)).unwrap();
    for ts in times {
        let access = json!({"type":"access","session_id":id,"ts":ts,"pid":100,"process":"viewer",
            "kind":"read","path":"/project/report.txt","is_dir":false,
            "protected":{"rule":"Reports","action":"alert"}});
        writeln!(journal, "{access}").unwrap();
    }
    journal.flush().unwrap();
    let server = serve(home.path(), home.path());
    let feed = server.json("/api/alerts");
    let times = feed
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["ts"].as_i64().unwrap())
        .collect();
    (
        times,
        server.json("/api/sessions")[0]["alerts"].as_u64().unwrap(),
    )
}

#[test]
fn serve_with_no_journal_has_nothing_to_show() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(home.path(), &home.path().join("empty"));
    assert_eq!(server.json("/api/sessions"), json!([]));
    assert_eq!(server.json("/api/status")["mode"], "journal");
}
