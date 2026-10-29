//! Parser for `eslogger --format json` output.
//!
//! `eslogger` mirrors Endpoint Security's `es_message_t` and is explicitly not
//! a stable format, so only the fields Sentinel needs are declared and every
//! one of them except the pid is optional. Notably, the exec event's `env`
//! array (which routinely holds API keys) is never declared and so never read.

use sentinel_model::{now_ms, AccessKind};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::Value;

use crate::SensorEvent;

/// `fflag` bits from `<sys/fcntl.h>`; Endpoint Security reports the kernel's
/// file flags, where `O_RDONLY`/`O_WRONLY`/`O_RDWR` become these bits.
const FREAD: i64 = 0x1;
const FWRITE: i64 = 0x2;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("invalid eslogger JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0} event without a usable path")]
    MissingPath(&'static str),
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    time: Option<String>,
    /// Counts every message sent to this eslogger; a gap means dropped ones.
    #[serde(default)]
    global_seq_num: Option<u64>,
    process: Process,
    event: Event,
}

#[derive(Deserialize)]
struct Process {
    audit_token: AuditToken,
    #[serde(default)]
    ppid: i32,
    #[serde(default)]
    executable: Option<File>,
}

#[derive(Deserialize)]
struct AuditToken {
    pid: i32,
}

#[derive(Deserialize)]
struct File {
    path: String,
    #[serde(default)]
    stat: Option<Stat>,
}

impl File {
    fn is_dir(&self) -> bool {
        self.stat.as_ref().is_some_and(|s| is_dir_mode(s.st_mode))
    }

    /// The size from the stat taken when the event happened; none for a
    /// directory, or when eslogger sent no stat.
    fn size(&self) -> Option<u64> {
        self.stat
            .as_ref()
            .filter(|s| !is_dir_mode(s.st_mode))
            .and_then(|s| s.st_size)
    }
}

#[derive(Deserialize)]
struct Stat {
    #[serde(default)]
    st_mode: u32,
    #[serde(default)]
    st_size: Option<u64>,
}

/// Exactly one of these is present per message; unknown event types leave
/// them all empty and the message is ignored.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Event {
    open: Option<Open>,
    exec: Option<Exec>,
    fork: Option<Fork>,
    exit: Option<IgnoredAny>,
    create: Option<Create>,
    rename: Option<Rename>,
    unlink: Option<Target>,
    readdir: Option<Target>,
    truncate: Option<Target>,
    clone: Option<Copy>,
    copyfile: Option<Copy>,
    link: Option<Link>,
    exchangedata: Option<ExchangeData>,
}

#[derive(Deserialize)]
struct Open {
    #[serde(default)]
    fflag: i64,
    file: File,
}

#[derive(Deserialize)]
struct Exec {
    target: Process,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<File>,
}

#[derive(Deserialize)]
struct Fork {
    child: Process,
}

#[derive(Deserialize)]
struct Target {
    target: File,
}

// `destination` is a C union; it is kept as raw JSON and probed for both arms.
#[derive(Deserialize)]
struct Create {
    #[serde(default)]
    destination: Value,
}

#[derive(Deserialize)]
struct Rename {
    source: File,
    #[serde(default)]
    destination: Value,
}

/// `clone` and `copyfile`: the new file arrives as its own create event.
#[derive(Deserialize)]
struct Copy {
    source: File,
}

#[derive(Deserialize)]
struct Link {
    source: File,
    target_dir: File,
    target_filename: String,
}

#[derive(Deserialize)]
struct ExchangeData {
    file1: File,
    file2: File,
}

fn is_dir_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

fn parse_time(time: Option<&str>) -> i64 {
    time.and_then(|t| {
        time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
    })
    .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
    .unwrap_or_else(now_ms)
}

/// Resolve a create/rename `destination` union: either `existing_file`
/// (`{path, stat}`) or `new_path` (`{dir: {path}, filename, mode}`).
fn destination(value: &Value) -> Option<(String, bool)> {
    if let Some(file) = value.get("existing_file") {
        let path = file.get("path")?.as_str()?.to_string();
        let mode = file.pointer("/stat/st_mode").and_then(Value::as_u64);
        return Some((path, mode.is_some_and(|m| is_dir_mode(m as u32))));
    }
    if let Some(new_path) = value.get("new_path") {
        let dir = new_path.pointer("/dir/path")?.as_str()?;
        let filename = new_path.get("filename")?.as_str()?;
        let mode = new_path.get("mode").and_then(Value::as_u64);
        return Some((
            join(dir, filename),
            mode.is_some_and(|m| is_dir_mode(m as u32)),
        ));
    }
    None
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Parse one JSON line. Returns no events for event types Sentinel doesn't
/// use, and two for a read-write open.
pub fn parse_line(line: &str) -> Result<Vec<SensorEvent>, ParseError> {
    parse_message(line).map(|(_, events)| events)
}

/// [`parse_line`], plus the message's `global_seq_num`.
pub(crate) fn parse_message(line: &str) -> Result<(Option<u64>, Vec<SensorEvent>), ParseError> {
    let msg: Message = serde_json::from_str(line)?;
    let seq = msg.global_seq_num;
    let ts = parse_time(msg.time.as_deref());
    let pid = msg.process.audit_token.pid;
    let ppid = msg.process.ppid;
    let executable = msg.process.executable.map(|f| f.path).unwrap_or_default();
    let sized = |kind, path: String, to_path, is_dir, size| SensorEvent::File {
        ts,
        pid,
        ppid,
        executable: executable.clone(),
        kind,
        path,
        to_path,
        is_dir,
        refused: false,
        size,
    };
    let file = |kind, path: String, to_path, is_dir| sized(kind, path, to_path, is_dir, None);
    // A read of a file whose size eslogger reported.
    let read = |path: String, size: Option<u64>| sized(AccessKind::Read, path, None, false, size);

    let event = msg.event;
    let events = if let Some(open) = event.open {
        // Opening a directory is how listing, `chdir` and `stat`-like calls
        // start; actual listings arrive as `readdir`.
        if open.file.is_dir() {
            vec![]
        } else {
            let mut out = Vec::new();
            if open.fflag & FREAD != 0 {
                out.push(read(open.file.path.clone(), open.file.size()));
            }
            if open.fflag & FWRITE != 0 {
                out.push(file(AccessKind::Write, open.file.path, None, false));
            }
            out
        }
    } else if let Some(exec) = event.exec {
        vec![SensorEvent::Exec {
            ts,
            pid: exec.target.audit_token.pid,
            ppid: exec.target.ppid,
            executable: exec.target.executable.map(|f| f.path).unwrap_or_default(),
            args: exec.args.unwrap_or_default(),
            cwd: exec.cwd.map(|f| f.path),
        }]
    } else if let Some(fork) = event.fork {
        vec![SensorEvent::Fork {
            ts,
            parent: pid,
            child: fork.child.audit_token.pid,
        }]
    } else if event.exit.is_some() {
        vec![SensorEvent::Exit { ts, pid }]
    } else if let Some(create) = event.create {
        let (path, is_dir) =
            destination(&create.destination).ok_or(ParseError::MissingPath("create"))?;
        vec![file(AccessKind::Create, path, None, is_dir)]
    } else if let Some(rename) = event.rename {
        let to = destination(&rename.destination).map(|(path, _)| path);
        let is_dir = rename.source.is_dir();
        vec![file(AccessKind::Rename, rename.source.path, to, is_dir)]
    } else if let Some(unlink) = event.unlink {
        let is_dir = unlink.target.is_dir();
        vec![file(AccessKind::Delete, unlink.target.path, None, is_dir)]
    } else if let Some(readdir) = event.readdir {
        vec![file(AccessKind::List, readdir.target.path, None, true)]
    } else if let Some(truncate) = event.truncate {
        vec![file(AccessKind::Write, truncate.target.path, None, false)]
    } else if let Some(copy) = event.clone.or(event.copyfile) {
        // These copy a file without opening it, so count them as reading it.
        let size = copy.source.size();
        vec![read(copy.source.path, size)]
    } else if let Some(link) = event.link {
        // A hard link reaches the same contents under a new name.
        let new = join(&link.target_dir.path, &link.target_filename);
        let size = link.source.size();
        vec![
            read(link.source.path, size),
            file(AccessKind::Create, new, None, false),
        ]
    } else if let Some(exchange) = event.exchangedata {
        vec![
            file(AccessKind::Write, exchange.file1.path, None, false),
            file(AccessKind::Write, exchange.file2.path, None, false),
        ]
    } else {
        vec![]
    };
    Ok((seq, events))
}

#[cfg(target_os = "macos")]
pub(crate) mod live {
    use std::io::{BufReader, Read};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::{EventSource, SensorError, SensorEvent, SourceStats, StopHandle};

    /// Events Sentinel subscribes to. `write` is left out on purpose (one
    /// event per `write()` call); opens for writing and truncates cover it.
    pub const ESLOGGER_EVENTS: &[&str] = &[
        "exec",
        "fork",
        "exit",
        "open",
        "create",
        "rename",
        "unlink",
        "readdir",
        "truncate",
        "clone",
        "copyfile",
        "link",
        "exchangedata",
    ];

    /// Cap on stderr kept for error messages.
    const STDERR_CAP: usize = 8 * 1024;

    pub struct EsloggerSource {
        program: String,
        child: Arc<Mutex<Option<Child>>>,
        stopped: Arc<AtomicBool>,
    }

    impl EsloggerSource {
        pub fn new(program: &str) -> Self {
            Self {
                program: program.to_string(),
                child: Arc::new(Mutex::new(None)),
                stopped: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl EventSource for EsloggerSource {
        fn run(
            &mut self,
            sink: &mut dyn FnMut(SensorEvent),
            on_unparsed: &mut dyn FnMut(&str),
        ) -> Result<SourceStats, SensorError> {
            // eslogger drops events from its whole process group after they
            // are numbered, so sharing Sentinel's group would hide anything
            // started in it and make sequence gaps look like lost events.
            let mut child = Command::new(&self.program)
                .args(ESLOGGER_EVENTS)
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|source| SensorError::Spawn {
                    program: self.program.clone(),
                    source,
                })?;
            let stdout = child.stdout.take().expect("stdout is piped");
            let stderr = child.stderr.take().expect("stderr is piped");
            {
                let mut slot = self.child.lock().unwrap();
                // A stop that came before the child existed had nothing to
                // kill; it is this run's job then.
                if self.stopped.load(Ordering::SeqCst) {
                    let _ = child.kill();
                }
                *slot = Some(child);
            }

            // Keep draining past the cap: closing the pipe would kill
            // eslogger with SIGPIPE on its next warning.
            let stderr_reader = std::thread::spawn(move || {
                let mut stderr = stderr;
                let mut kept = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let room = STDERR_CAP.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
                String::from_utf8_lossy(&kept).trim().to_string()
            });

            let stats =
                crate::read_eslogger_lines(BufReader::new(stdout), &mut *sink, &mut *on_unparsed);

            let status = self
                .child
                .lock()
                .unwrap()
                .take()
                .map(|mut c| c.wait())
                .transpose()?;
            let stderr = stderr_reader.join().unwrap_or_default();
            let stats = stats?;
            match status {
                Some(status) if !status.success() && !self.stopped.load(Ordering::SeqCst) => {
                    Err(SensorError::Exited {
                        program: self.program.clone(),
                        status: status.to_string(),
                        stderr,
                    })
                }
                _ => Ok(stats),
            }
        }

        fn stop_handle(&self) -> StopHandle {
            let child = Arc::clone(&self.child);
            let stopped = Arc::clone(&self.stopped);
            StopHandle::new(move || {
                stopped.store(true, Ordering::SeqCst);
                if let Some(child) = child.lock().unwrap().as_mut() {
                    let _ = child.kill();
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(process_pid: i32, ppid: i32, exe: &str, event: &str) -> String {
        format!(
            r#"{{"schema_version":1,"time":"2026-10-12T10:04:05.123456789Z","event_type":0,"process":{{"audit_token":{{"pid":{process_pid},"pidversion":3}},"ppid":{ppid},"executable":{{"path":"{exe}","path_truncated":false}}}},"event":{event}}}"#
        )
    }

    fn file_json(path: &str, mode: u32) -> String {
        format!(r#"{{"path":"{path}","path_truncated":false,"stat":{{"st_mode":{mode}}}}}"#)
    }

    const REG: u32 = 0o100644;
    const DIR: u32 = 0o040755;

    #[test]
    fn open_read_only() {
        let events = parse_line(&line(
            10,
            1,
            "/bin/cat",
            &format!(
                r#"{{"open":{{"fflag":1,"file":{}}}}}"#,
                file_json("/p/.env", REG)
            ),
        ))
        .unwrap();
        assert_eq!(
            events,
            [SensorEvent::File {
                ts: 1_791_799_445_123,
                pid: 10,
                ppid: 1,
                executable: "/bin/cat".into(),
                kind: AccessKind::Read,
                path: "/p/.env".into(),
                to_path: None,
                is_dir: false,
                refused: false,
                size: None,
            }]
        );
    }

    fn sized_file_json(path: &str, mode: u32, size: u64) -> String {
        format!(
            r#"{{"path":"{path}","path_truncated":false,"stat":{{"st_mode":{mode},"st_size":{size}}}}}"#
        )
    }

    #[test]
    fn a_read_carries_the_size_but_a_write_does_not() {
        let sizes = |fflag: i64, mode: u32| {
            parse_line(&line(
                10,
                1,
                "/bin/cat",
                &format!(
                    r#"{{"open":{{"fflag":{fflag},"file":{}}}}}"#,
                    sized_file_json("/p/photo.jpg", mode, 4_096)
                ),
            ))
            .unwrap()
            .into_iter()
            .map(|e| match e {
                SensorEvent::File { kind, size, .. } => (kind, size),
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
        };
        assert_eq!(sizes(1, REG), [(AccessKind::Read, Some(4_096))]);
        // Read-write: the size is from before the write, so only the read has it.
        assert_eq!(
            sizes(3, REG),
            [(AccessKind::Read, Some(4_096)), (AccessKind::Write, None)]
        );
        // A line from an older eslogger without `st_size` still parses.
        let plain = parse_line(&line(
            10,
            1,
            "/bin/cat",
            &format!(
                r#"{{"open":{{"fflag":1,"file":{}}}}}"#,
                file_json("/p/a", REG)
            ),
        ))
        .unwrap();
        assert!(matches!(plain[..], [SensorEvent::File { size: None, .. }]));
    }

    #[test]
    fn a_copy_source_is_a_read_with_its_size() {
        let events = parse_line(&line(
            10,
            1,
            "/bin/cp",
            &format!(
                r#"{{"clone":{{"source":{}}}}}"#,
                sized_file_json("/p/scan.pdf", REG, 90_000)
            ),
        ))
        .unwrap();
        assert!(matches!(
            events[..],
            [SensorEvent::File {
                kind: AccessKind::Read,
                size: Some(90_000),
                ..
            }]
        ));
    }

    #[test]
    fn open_read_write_yields_both_kinds() {
        let events = parse_line(&line(
            10,
            1,
            "/usr/bin/vim",
            &format!(
                r#"{{"open":{{"fflag":3,"file":{}}}}}"#,
                file_json("/p/a.txt", REG)
            ),
        ))
        .unwrap();
        let kinds: Vec<_> = events
            .iter()
            .map(|e| match e {
                SensorEvent::File { kind, .. } => *kind,
                _ => panic!("expected file event"),
            })
            .collect();
        assert_eq!(kinds, [AccessKind::Read, AccessKind::Write]);
    }

    #[test]
    fn open_of_directory_is_ignored() {
        let events = parse_line(&line(
            10,
            1,
            "/bin/ls",
            &format!(
                r#"{{"open":{{"fflag":1,"file":{}}}}}"#,
                file_json("/p/src", DIR)
            ),
        ))
        .unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn exec_reads_args_and_cwd_but_never_env() {
        let event = format!(
            r#"{{"exec":{{"target":{{"audit_token":{{"pid":20}},"ppid":10,"executable":{{"path":"/opt/homebrew/bin/rg"}}}},"args":["rg","TODO","src"],"env":["ANTHROPIC_API_KEY=sk-ant-secret"],"cwd":{}}}}}"#,
            file_json("/p", DIR)
        );
        let events = parse_line(&line(20, 10, "/bin/zsh", &event)).unwrap();
        assert_eq!(
            events,
            [SensorEvent::Exec {
                ts: 1_791_799_445_123,
                pid: 20,
                ppid: 10,
                executable: "/opt/homebrew/bin/rg".into(),
                args: vec!["rg".into(), "TODO".into(), "src".into()],
                cwd: Some("/p".into()),
            }]
        );
        assert!(!format!("{events:?}").contains("sk-ant-secret"));
    }

    #[test]
    fn fork_and_exit() {
        let fork = parse_line(&line(
            10,
            1,
            "/bin/zsh",
            r#"{"fork":{"child":{"audit_token":{"pid":11},"ppid":10,"executable":{"path":"/bin/zsh"}}}}"#,
        ))
        .unwrap();
        assert_eq!(
            fork,
            [SensorEvent::Fork {
                ts: 1_791_799_445_123,
                parent: 10,
                child: 11
            }]
        );
        let exit = parse_line(&line(11, 10, "/bin/zsh", r#"{"exit":{"stat":0}}"#)).unwrap();
        assert_eq!(
            exit,
            [SensorEvent::Exit {
                ts: 1_791_799_445_123,
                pid: 11
            }]
        );
    }

    #[test]
    fn create_with_new_path_and_existing_file() {
        let new_path = parse_line(&line(
            10,
            1,
            "/bin/zsh",
            &format!(
                r#"{{"create":{{"destination_type":1,"destination":{{"new_path":{{"dir":{},"filename":"b.ts","mode":420}}}}}}}}"#,
                file_json("/p/src", DIR)
            ),
        ))
        .unwrap();
        assert!(matches!(
            &new_path[..],
            [SensorEvent::File { kind: AccessKind::Create, path, is_dir: false, .. }] if path == "/p/src/b.ts"
        ));

        let existing = parse_line(&line(
            10,
            1,
            "/bin/zsh",
            &format!(
                r#"{{"create":{{"destination_type":0,"destination":{{"existing_file":{}}}}}}}"#,
                file_json("/p/src/c.ts", REG)
            ),
        ))
        .unwrap();
        assert!(matches!(
            &existing[..],
            [SensorEvent::File { kind: AccessKind::Create, path, .. }] if path == "/p/src/c.ts"
        ));
    }

    #[test]
    fn rename_records_destination() {
        let events = parse_line(&line(
            10,
            1,
            "/bin/mv",
            &format!(
                r#"{{"rename":{{"source":{},"destination_type":1,"destination":{{"new_path":{{"dir":{},"filename":"new.ts"}}}}}}}}"#,
                file_json("/p/old.ts", REG),
                file_json("/p/", DIR)
            ),
        ))
        .unwrap();
        assert!(matches!(
            &events[..],
            [SensorEvent::File { kind: AccessKind::Rename, path, to_path: Some(to), .. }]
                if path == "/p/old.ts" && to == "/p/new.ts"
        ));
    }

    #[test]
    fn unlink_readdir_truncate() {
        let unlink = parse_line(&line(
            10,
            1,
            "/bin/rm",
            &format!(
                r#"{{"unlink":{{"target":{},"parent_dir":{}}}}}"#,
                file_json("/p/tmp", DIR),
                file_json("/p", DIR)
            ),
        ))
        .unwrap();
        assert!(matches!(
            &unlink[..],
            [SensorEvent::File {
                kind: AccessKind::Delete,
                is_dir: true,
                ..
            }]
        ));
        let readdir = parse_line(&line(
            10,
            1,
            "/bin/ls",
            &format!(r#"{{"readdir":{{"target":{}}}}}"#, file_json("/p/src", DIR)),
        ))
        .unwrap();
        assert!(matches!(
            &readdir[..],
            [SensorEvent::File {
                kind: AccessKind::List,
                is_dir: true,
                ..
            }]
        ));
        let truncate = parse_line(&line(
            10,
            1,
            "/bin/zsh",
            &format!(
                r#"{{"truncate":{{"target":{}}}}}"#,
                file_json("/p/log", REG)
            ),
        ))
        .unwrap();
        assert!(matches!(
            &truncate[..],
            [SensorEvent::File {
                kind: AccessKind::Write,
                ..
            }]
        ));
    }

    fn kinds_and_paths(events: &[SensorEvent]) -> Vec<(AccessKind, &str)> {
        events
            .iter()
            .map(|e| match e {
                SensorEvent::File { kind, path, .. } => (*kind, path.as_str()),
                other => panic!("not a file event: {other:?}"),
            })
            .collect()
    }

    /// Copies that never open the source: `cp -c` (clone), `ln` (link) and
    /// the copyfile syscall. A clone or copyfile reports its new file as a
    /// separate create event; a link doesn't.
    #[test]
    fn copies_without_an_open_read_the_source() {
        let clone = parse_line(&line(
            10,
            1,
            "/bin/cp",
            &format!(
                r#"{{"clone":{{"source":{},"target_dir":{},"target_name":"k"}}}}"#,
                file_json("/home/.ssh/id_rsa", REG),
                file_json("/tmp", DIR)
            ),
        ))
        .unwrap();
        assert_eq!(
            kinds_and_paths(&clone),
            [(AccessKind::Read, "/home/.ssh/id_rsa")]
        );
        let link = parse_line(&line(
            10,
            1,
            "/bin/ln",
            &format!(
                r#"{{"link":{{"source":{},"target_dir":{},"target_filename":"k"}}}}"#,
                file_json("/home/.ssh/id_rsa", REG),
                file_json("/tmp", DIR)
            ),
        ))
        .unwrap();
        assert_eq!(
            kinds_and_paths(&link),
            [
                (AccessKind::Read, "/home/.ssh/id_rsa"),
                (AccessKind::Create, "/tmp/k")
            ]
        );
        let copyfile = parse_line(&line(
            10,
            1,
            "/bin/cp",
            &format!(
                r#"{{"copyfile":{{"source":{},"target_file":null,"target_dir":{},"target_name":"k","mode":420,"flags":0}}}}"#,
                file_json("/home/.ssh/id_rsa", REG),
                file_json("/tmp", DIR)
            ),
        ))
        .unwrap();
        assert_eq!(
            kinds_and_paths(&copyfile),
            [(AccessKind::Read, "/home/.ssh/id_rsa")]
        );
        let exchange = parse_line(&line(
            10,
            1,
            "/usr/bin/x",
            &format!(
                r#"{{"exchangedata":{{"file1":{},"file2":{}}}}}"#,
                file_json("/p/a", REG),
                file_json("/p/b", REG)
            ),
        ))
        .unwrap();
        assert_eq!(
            kinds_and_paths(&exchange),
            [(AccessKind::Write, "/p/a"), (AccessKind::Write, "/p/b")]
        );
    }

    /// Endpoint Security drops messages when Sentinel falls behind; a gap
    /// in `global_seq_num` is the only sign.
    #[test]
    fn gaps_in_the_sequence_are_reported_as_dropped() {
        let with_seq = |seq: u64| {
            line(10, 1, "/bin/cat", r#"{"exit":{"stat":0}}"#).replacen(
                '{',
                &format!(r#"{{"global_seq_num":{seq},"#),
                1,
            )
        };
        // A restarted eslogger counts from zero again; that is not a drop.
        let input = [1, 2, 5, 0, 1].map(with_seq).join("\n")
            + "\n"
            + &line(10, 1, "/bin/cat", r#"{"exit":{"stat":0}}"#);
        let mut events = 0;
        let mut reports = Vec::new();
        let stats = crate::read_eslogger_lines(
            input.as_bytes(),
            |_| events += 1,
            |m| reports.push(m.to_string()),
        )
        .unwrap();
        assert_eq!(events, 6);
        assert_eq!(stats.unparsed, 2);
        assert_eq!(
            reports,
            ["2 Endpoint Security events dropped: Sentinel fell behind"]
        );
    }

    #[test]
    fn unknown_events_and_missing_optional_fields() {
        assert!(parse_line(&line(10, 1, "/bin/zsh", r#"{"mmap":{}}"#))
            .unwrap()
            .is_empty());
        // No time, no ppid, no executable, no stat.
        let events = parse_line(
            r#"{"process":{"audit_token":{"pid":5}},"event":{"readdir":{"target":{"path":"/x"}}}}"#,
        )
        .unwrap();
        assert!(matches!(
            &events[..],
            [SensorEvent::File {
                pid: 5,
                ppid: 0,
                kind: AccessKind::List,
                ..
            }]
        ));
    }

    #[test]
    fn malformed_lines_are_errors() {
        assert!(parse_line("not json").is_err());
        assert!(parse_line(r#"{"event":{}}"#).is_err());
        assert!(matches!(
            parse_line(&line(10, 1, "/bin/zsh", r#"{"create":{"destination":{}}}"#)),
            Err(ParseError::MissingPath("create"))
        ));
    }

    /// Stopping before the source has started its child must still stop it,
    /// or shutting down waits on eslogger forever.
    #[cfg(target_os = "macos")]
    #[test]
    fn stop_before_run_does_not_hang() {
        use crate::EventSource;
        // `yes` stands in for an eslogger that never stops printing.
        let mut source = live::EsloggerSource::new("/usr/bin/yes");
        let stop = source.stop_handle();
        stop.stop();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let runner = std::thread::spawn(move || {
            let _ = source.run(&mut |_| {}, &mut |_| {});
            let _ = done_tx.send(());
        });
        let finished = done_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .is_ok();
        if !finished {
            // Let the stuck run end so the test process can exit.
            stop.stop();
        }
        runner.join().unwrap();
        assert!(finished, "run kept going after stop");
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    const SAMPLE: &str = r#"{"schema_version":1,"global_seq_num":7,"time":"2026-10-12T10:04:05.123456789Z","event_type":0,"process":{"audit_token":{"pid":10,"pidversion":3},"ppid":1,"executable":{"path":"/bin/cat","path_truncated":false}},"event":{"open":{"fflag":1,"file":{"path":"/p/.env","path_truncated":false,"stat":{"st_mode":33188}}}}}"#;

    /// Arbitrary JSON, as deep as a message could plausibly be.
    fn json() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::from),
            any::<i64>().prop_map(serde_json::Value::from),
            any::<f64>().prop_map(|f| serde_json::json!(f)),
            any::<String>().prop_map(serde_json::Value::from),
        ];
        leaf.prop_recursive(4, 48, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..5).prop_map(serde_json::Value::from),
                proptest::collection::hash_map("[a-z_]{1,12}", inner, 0..5)
                    .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn nothing_panics_on_any_text(line in any::<String>()) {
            let _ = parse_line(&line);
        }

        #[test]
        fn nothing_panics_on_any_json(value in json()) {
            let _ = parse_line(&value.to_string());
        }

        #[test]
        fn the_sample_parses_and_a_damaged_one_never_panics(
            at in 0..SAMPLE.len(),
            len in 0usize..40,
            insert in "[ -~]{0,12}",
        ) {
            prop_assert_eq!(parse_line(SAMPLE).unwrap().len(), 1);
            let mut bytes = SAMPLE.as_bytes().to_vec();
            let end = (at + len).min(bytes.len());
            bytes.splice(at..end, insert.bytes());
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = parse_line(&text);
            }
        }

        #[test]
        fn a_stream_of_any_bytes_is_read_to_the_end(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let mut seen = Vec::new();
            let stats = crate::read_eslogger_lines(std::io::Cursor::new(bytes), |e| seen.push(e), |_| {})
                .expect("an in-memory reader can't fail");
            prop_assert_eq!(stats.events, seen.len() as u64);
        }
    }
}
