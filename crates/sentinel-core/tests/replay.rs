//! A recorded eslogger capture driven through the whole engine: parsing,
//! session tracking, rules, the journal and restoring from it. The capture
//! (see `sentinel-sensor/tests/capture.rs`) is one `claude` run that reads a
//! source file and an SSH key, starts a shell that writes and deletes a
//! file, creates and renames a file, and exits; plus an unrelated `cat`.

use sentinel_core::config::{ConfigFile, ProtectRule};
use sentinel_core::journal::{self, Journal};
use sentinel_core::{Config, Engine, Output};
use sentinel_model::{AccessKind, LiveEvent, RuleAction};
use sentinel_sensor::{replay, SensorEvent};
use std::path::Path;

const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../sentinel-sensor/tests/fixtures/agent-run.jsonl"
);
const HOME: &str = "/Users/dev";

fn capture() -> Vec<SensorEvent> {
    let mut events = vec![];
    replay(Path::new(CAPTURE), |e| events.push(e), |_| {}).unwrap();
    events
}

fn pausing_ssh() -> Config {
    let file = ConfigFile {
        protect: vec![ProtectRule {
            name: "Keys".into(),
            paths: vec!["~/.ssh/**".into()],
            except: vec![],
            kinds: vec![],
            action: RuleAction::Pause,
        }],
        ..Default::default()
    };
    Config::compile(file, HOME).unwrap()
}

/// Everything the engine emits for the capture, in order.
fn run(mut engine: Engine) -> (Engine, Vec<LiveEvent>, Vec<Output>) {
    let mut live = vec![];
    let mut outputs = vec![];
    for event in capture() {
        let mut out = engine.handle(&event);
        live.append(&mut out.events);
        outputs.push(out);
    }
    (engine, live, outputs)
}

#[test]
fn one_session_for_the_agent_and_nothing_for_the_stranger() {
    let (engine, ..) = run(Engine::new(Config::defaults(HOME).unwrap()));
    let sessions: Vec<_> = engine.sessions().collect();
    assert_eq!(sessions.len(), 1);
    let s = sessions[0];
    assert_eq!(s.info.agent, "Claude Code");
    assert_eq!(s.info.root_pid, 500);
    assert_eq!(s.info.cwd.as_deref(), Some("/Users/dev/app"));
    assert!(s.info.ended_at.is_some(), "claude exited");
    assert_eq!(engine.session_of(900), None, "cat is not part of the run");
}

#[test]
fn what_the_agent_and_its_shell_did_is_counted_per_path() {
    let (engine, ..) = run(Engine::new(Config::defaults(HOME).unwrap()));
    let s = engine.sessions().next().unwrap();
    assert_eq!(s.processes.len(), 2, "claude and the shell it started");
    let total = |kind| s.summary().totals.get(&kind).copied().unwrap_or(0);
    assert_eq!(total(AccessKind::Read), 3);
    assert_eq!(total(AccessKind::Write), 1);
    // The rename's destination is a new name too, so it counts as a create.
    assert_eq!(total(AccessKind::Create), 2);
    assert_eq!(total(AccessKind::Rename), 1);
    assert_eq!(total(AccessKind::Exec), 1, "the shell");
    assert_eq!(total(AccessKind::Delete), 1);
    assert_eq!(total(AccessKind::List), 1);
    let out = &s.paths["/Users/dev/app/out.txt"];
    assert_eq!(out.counts[&AccessKind::Write], 1);
    assert_eq!(out.counts[&AccessKind::Delete], 1);
    assert_eq!(
        s.paths["/Users/dev/app/final.ts"].counts[&AccessKind::Create],
        1
    );
    assert!(!s.paths.contains_key("/Users/dev/.aws/credentials"));
}

#[test]
fn the_ssh_key_is_an_alert_with_the_relaxed_preset() {
    let relaxed: ConfigFile = toml::from_str("preset = \"relaxed\"").unwrap();
    let (engine, _, outputs) = run(Engine::new(Config::compile(relaxed, HOME).unwrap()));
    let s = engine.sessions().next().unwrap();
    assert_eq!(s.summary().alerts, 1);
    assert!(s.paused.is_none());
    assert!(outputs.iter().all(|o| o.freeze.is_none()), "alert only");
}

#[test]
fn the_ssh_key_pauses_the_agent_by_default() {
    let (_, _, outputs) = run(Engine::new(Config::defaults(HOME).unwrap()));
    assert_eq!(outputs.iter().filter(|o| o.freeze.is_some()).count(), 1);
}

#[test]
fn a_pause_rule_stops_the_agent_at_the_key_and_the_run_still_ends_cleanly() {
    let mut engine = Engine::new(pausing_ssh());
    let mut freezes = vec![];
    let mut live = vec![];
    for event in capture() {
        let out = engine.handle(&event);
        live.extend(out.events);
        if let Some(request) = out.freeze {
            freezes.push(request.clone());
            // What the hub does once it has stopped the processes.
            live.push(engine.paused(request, Ok(())));
        }
    }
    assert_eq!(freezes.len(), 1, "only the key read hits the rule");
    assert_eq!(freezes[0].access.path, "/Users/dev/.ssh/id_ed25519");
    assert_eq!(freezes[0].pids, [500], "before the shell existed");
    assert!(live
        .iter()
        .any(|e| matches!(e, LiveEvent::SessionPaused { .. })));
    let s = engine.sessions().next().unwrap();
    assert!(s.paused.is_some() && s.info.ended_at.is_some());
}

#[test]
fn the_live_events_are_the_run_in_order() {
    let (_, live, _) = run(Engine::new(Config::defaults(HOME).unwrap()));
    let kinds: Vec<&str> = live
        .iter()
        .map(|e| match e {
            LiveEvent::SessionStarted(_) => "session_started",
            LiveEvent::ProcessStarted(_) => "process_started",
            LiveEvent::Access(_) => "access",
            LiveEvent::ProcessExited { .. } => "process_exited",
            LiveEvent::SessionEnded { .. } => "session_ended",
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(kinds.first(), Some(&"session_started"));
    assert_eq!(kinds.last(), Some(&"session_ended"));
    // The shell is announced when it forks and again when it execs.
    assert_eq!(kinds.iter().filter(|k| **k == "process_started").count(), 3);
    let pids: std::collections::BTreeSet<i32> = live
        .iter()
        .filter_map(|e| match e {
            LiveEvent::ProcessStarted(p) => Some(p.pid),
            _ => None,
        })
        .collect();
    assert_eq!(pids, [500, 501].into());
    assert_eq!(kinds.iter().filter(|k| **k == "session_started").count(), 1);
}

#[test]
fn the_journal_restores_the_same_session() {
    let config = || Config::defaults(HOME).unwrap();
    let (engine, live, _) = run(Engine::new(config()));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.jsonl");
    let mut j = Journal::open(&path).unwrap();
    live.iter().for_each(|e| j.append(e).unwrap());
    j.flush().unwrap();
    drop(j);

    let mut restored = Engine::new(config());
    let skipped = journal::load(&path, |e| restored.apply(&e)).unwrap();
    assert_eq!(skipped, 0);
    let (a, b) = (
        engine.sessions().next().unwrap(),
        restored.sessions().next().unwrap(),
    );
    assert_eq!(a.summary().info, b.summary().info);
    assert_eq!(a.summary().totals, b.summary().totals);
    assert_eq!(a.summary().alerts, b.summary().alerts);
    assert_eq!(a.paths, b.paths);
}
