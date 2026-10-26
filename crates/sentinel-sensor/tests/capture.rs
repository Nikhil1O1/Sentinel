//! A recorded `eslogger --format json` capture, read from disk the way
//! `sentinel replay` does. The capture is one agent run: `claude` reading a
//! source file and an SSH key, starting a shell that writes and deletes a
//! scratch file, creating and renaming a file, then exiting; plus an
//! unrelated `cat` reading AWS credentials.

use sentinel_model::AccessKind;
use sentinel_sensor::{replay, SensorEvent};
use std::path::Path;

const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/agent-run.jsonl"
);

fn events() -> (Vec<SensorEvent>, u64, u64, Vec<String>) {
    let mut events = vec![];
    let mut unparsed = vec![];
    let stats = replay(
        Path::new(CAPTURE),
        |e| events.push(e),
        |m| unparsed.push(m.to_string()),
    )
    .expect("the capture is readable");
    (events, stats.lines, stats.unparsed, unparsed)
}

#[test]
fn every_line_parses_and_none_are_lost() {
    let (events, lines, unparsed, messages) = events();
    assert_eq!((lines, unparsed), (13, 0), "{messages:?}");
    // The read-write open gives two events, so one more than lines.
    assert_eq!(events.len(), 14);
}

#[test]
fn events_come_out_in_order_with_the_right_kinds() {
    let (events, ..) = events();
    let shape: Vec<String> = events
        .iter()
        .map(|e| match e {
            SensorEvent::Exec { pid, .. } => format!("exec {pid}"),
            SensorEvent::Fork { parent, child, .. } => format!("fork {parent}>{child}"),
            SensorEvent::Exit { pid, .. } => format!("exit {pid}"),
            SensorEvent::File {
                pid,
                kind,
                path,
                to_path,
                ..
            } => {
                let to = to_path
                    .as_deref()
                    .map(|t| format!(" -> {t}"))
                    .unwrap_or_default();
                format!("{} {pid} {path}{to}", kind.as_str())
            }
        })
        .collect();
    assert_eq!(
        shape,
        [
            "exec 500",
            "read 500 /Users/dev/app/src/main.ts",
            "read 500 /Users/dev/.ssh/id_ed25519",
            "fork 500>501",
            "exec 501",
            "read 501 /Users/dev/app/out.txt",
            "write 501 /Users/dev/app/out.txt",
            "create 500 /Users/dev/app/new.ts",
            "rename 500 /Users/dev/app/new.ts -> /Users/dev/app/final.ts",
            "delete 501 /Users/dev/app/out.txt",
            "exit 501",
            "read 900 /Users/dev/.aws/credentials",
            "list 500 /Users/dev/app/src",
            "exit 500",
        ]
    );
}

#[test]
fn the_exec_carries_its_arguments_and_folder() {
    let (events, ..) = events();
    let SensorEvent::Exec {
        args,
        cwd,
        executable,
        ppid,
        ..
    } = &events[4]
    else {
        panic!("{:?}", events[4]);
    };
    assert_eq!((executable.as_str(), *ppid), ("/bin/sh", 500));
    assert_eq!(args, &["sh", "-c", "ls src"]);
    assert_eq!(cwd.as_deref(), Some("/Users/dev/app"));
}

#[test]
fn times_are_milliseconds_and_never_go_backwards() {
    let (events, ..) = events();
    let times: Vec<i64> = events.iter().map(SensorEvent::ts).collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]), "{times:?}");
    assert_eq!(times[0], 1_791_799_445_250);
    assert!(events.iter().any(|e| matches!(
        e,
        SensorEvent::File {
            kind: AccessKind::Create,
            ..
        }
    )));
}

#[test]
fn a_missing_capture_is_an_error_not_an_empty_run() {
    let result = replay(Path::new("/nonexistent/capture.jsonl"), |_| {}, |_| {});
    assert!(result.is_err());
}
