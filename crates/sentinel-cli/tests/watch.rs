//! `sentinel watch` without the privileges the OS wants: it must say so and
//! keep the page up rather than exit or pretend.

#![cfg(unix)]

mod common;

use common::{sentinel, Server};

fn is_root() -> bool {
    // SAFETY: plain syscall.
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn without_root_it_reports_the_sensor_failure_but_keeps_serving() {
    if is_root() {
        return; // as root it really would start watching
    }
    let home = tempfile::tempdir().unwrap();
    let data = home.path().join("data");
    let mut cmd = sentinel(home.path());
    cmd.args(["watch", "--no-freeze", "--port", "0", "--data-dir"])
        .arg(&data);
    let mut server = Server::start(cmd);
    server.log_in();

    // The sensor fails a moment after start-up.
    let mut status = server.json("/api/status");
    for _ in 0..100 {
        if status["message"].is_string() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        status = server.json("/api/status");
    }
    assert_eq!(status["mode"], "live");
    assert_eq!(status["watching"], false);
    assert_eq!(status["freeze_enabled"], false);
    assert!(status["message"].is_string(), "{status}");
    // Agents already running on this machine are picked up, so how many
    // sessions there are depends on where the test runs; the list is served.
    assert!(server.json("/api/sessions").is_array());
    assert!(data.join("journal.jsonl").exists(), "the journal is opened");
    assert_eq!(server.terminate(), Some(0));
}
