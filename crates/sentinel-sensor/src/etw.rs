//! Windows event source: Event Tracing for Windows, real-time session with
//! the `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-File`
//! providers. Needs an elevated (Administrator) process.
//!
//! ETW is notify-only: like `eslogger` on macOS it reports accesses as they
//! happen, so pause rules freeze after the fact and block rules can't refuse.
//! Kernel paths (`\Device\HarddiskVolume3\…`) are mapped to drive letters and
//! reported with forward slashes so the same glob rules work on every OS.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use sentinel_model::{now_ms, AccessKind};

use crate::procs::{same_process, Lru};
use crate::winpath::{slashes, to_dos_path};
use crate::{EventSource, SensorError, SensorEvent, SourceStats, StopHandle};

const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
const KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";

/// WINEVENT_KEYWORD_PROCESS
const PROCESS_KEYWORDS: u64 = 0x10;
/// FILEIO (directory enumeration), CREATE, READ, WRITE, DELETE_PATH,
/// RENAME_SETLINK_PATH, CREATE_NEW_FILE.
const FILE_KEYWORDS: u64 = 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000;

mod event_id {
    pub const PROCESS_START: u16 = 1;
    pub const PROCESS_STOP: u16 = 2;
    pub const CREATE: u16 = 12;
    pub const CLOSE: u16 = 14;
    pub const READ: u16 = 15;
    pub const WRITE: u16 = 16;
    pub const DIR_ENUM: u16 = 20;
    pub const DELETE_PATH: u16 = 26;
    pub const RENAME_PATH: u16 = 27;
    pub const CREATE_NEW_FILE: u16 = 30;
}

/// ETW session names are this plus the pid.
const SESSION_PREFIX: &str = "Sentinel-";

const EVENT_QUEUE: usize = 65_536;
const OPENS_CAP: usize = 100_000;

/// `FILE_DIRECTORY_FILE` in NtCreateFile's CreateOptions.
const FILE_DIRECTORY_FILE: u32 = 0x1;

pub struct EtwSource {
    stopped: Arc<AtomicBool>,
}

impl EtwSource {
    pub fn new() -> Self {
        Self {
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// An open file the kernel told us about, keyed by its FILE_OBJECT pointer.
struct Open {
    path: String,
    is_dir: bool,
    read: bool,
    written: bool,
}

struct State {
    drives: Vec<(String, String)>,
    /// Creates are reported before they complete and failed ones never get a
    /// Close, so this is bounded; what is dropped is the handle unused longest.
    opens: Lru<usize, Open>,
    /// pid → (ppid, executable)
    procs: HashMap<i32, (i32, String)>,
}

impl State {
    fn proc(&self, pid: i32) -> (i32, String) {
        self.procs.get(&pid).cloned().unwrap_or_default()
    }
}

impl EventSource for EtwSource {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(SensorEvent),
        on_unparsed: &mut dyn FnMut(&str),
    ) -> Result<SourceStats, SensorError> {
        let state = Arc::new(Mutex::new(State {
            drives: drive_map(),
            opens: Lru::new(OPENS_CAP),
            procs: HashMap::new(),
        }));
        // Bounded so a stalled consumer drops events instead of growing
        // without limit; drops are counted.
        let (tx, rx) = mpsc::sync_channel::<SensorEvent>(EVENT_QUEUE);
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let process_dropped = Arc::clone(&dropped);
        let file_dropped = Arc::clone(&dropped);

        let process_state = Arc::clone(&state);
        let process_tx = tx.clone();
        let process = Provider::by_guid(KERNEL_PROCESS)
            .any(PROCESS_KEYWORDS)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                let Ok(schema) = locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let mut st = process_state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(event) = on_process(&mut st, record, &parser) {
                    if process_tx.try_send(event).is_err() {
                        process_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .build();

        let file_state = Arc::clone(&state);
        let file_tx = tx;
        let file = Provider::by_guid(KERNEL_FILE)
            .any(FILE_KEYWORDS)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                let Ok(schema) = locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let mut st = file_state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(event) = on_file(&mut st, record, &parser) {
                    if file_tx.try_send(event).is_err() {
                        file_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .build();

        stop_stale_sessions();
        let trace = UserTrace::new()
            .named(format!("{SESSION_PREFIX}{}", std::process::id()))
            .enable(process)
            .enable(file)
            .start_and_process()
            .map_err(|e| SensorError::Spawn {
                program: "ETW trace".into(),
                source: std::io::Error::other(format!("{e:?}")),
            })?;

        let mut stats = SourceStats::default();
        while !self.stopped.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(mut event) => {
                    stats.lines += 1;
                    stats.events += 1;
                    // Looked up here rather than in the ETW callback, which
                    // must return quickly or the kernel drops events.
                    if let SensorEvent::Exec {
                        ts, pid, args, cwd, ..
                    } = &mut event
                    {
                        (*args, *cwd) = command_line(*pid, *ts);
                    }
                    sink(event);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            let lost = dropped.swap(0, Ordering::Relaxed);
            if lost > 0 {
                stats.unparsed += lost;
                on_unparsed(&format!("{lost} ETW events dropped: Sentinel fell behind"));
            }
        }
        let _ = trace.stop();
        Ok(stats)
    }

    fn stop_handle(&self) -> StopHandle {
        let stopped = Arc::clone(&self.stopped);
        StopHandle::new(move || stopped.store(true, Ordering::SeqCst))
    }
}

fn on_process(st: &mut State, record: &EventRecord, parser: &Parser) -> Option<SensorEvent> {
    let ts = now_ms();
    match record.event_id() {
        event_id::PROCESS_START => {
            let pid = parser.try_parse::<u32>("ProcessID").ok()? as i32;
            let ppid = parser.try_parse::<u32>("ParentProcessID").unwrap_or(0) as i32;
            let image: String = parser.try_parse("ImageName").unwrap_or_default();
            let executable = to_dos_path(&st.drives, &image);
            st.procs.insert(pid, (ppid, executable.clone()));
            // The command line is filled in by the consumer thread.
            Some(SensorEvent::Exec {
                ts,
                pid,
                ppid,
                executable,
                args: Vec::new(),
                cwd: None,
            })
        }
        event_id::PROCESS_STOP => {
            let pid = parser.try_parse::<u32>("ProcessID").ok()? as i32;
            st.procs.remove(&pid);
            Some(SensorEvent::Exit { ts, pid })
        }
        _ => None,
    }
}

fn on_file(st: &mut State, record: &EventRecord, parser: &Parser) -> Option<SensorEvent> {
    let pid = record.process_id() as i32;
    if pid == std::process::id() as i32 || pid <= 4 {
        return None;
    }
    let file_object = parser.try_parse::<Pointer>("FileObject").map(|p| *p).ok();
    let id = record.event_id();
    let (kind, path, to_path, is_dir) = match id {
        event_id::CREATE | event_id::CREATE_NEW_FILE => {
            let name: String = parser.try_parse("FileName").ok()?;
            let options = parser.try_parse::<u32>("CreateOptions").unwrap_or(0);
            let path = to_dos_path(&st.drives, &name);
            let is_dir = options & FILE_DIRECTORY_FILE != 0;
            if let Some(fo) = file_object {
                st.opens.insert(
                    fo,
                    Open {
                        path: path.clone(),
                        is_dir,
                        read: false,
                        written: false,
                    },
                );
            }
            if id == event_id::CREATE_NEW_FILE {
                (AccessKind::Create, path, None, is_dir)
            } else {
                // An open alone isn't reported; the reads, writes and
                // listings on it are.
                return None;
            }
        }
        event_id::CLOSE => {
            st.opens.remove(&file_object?);
            return None;
        }
        event_id::READ | event_id::WRITE | event_id::DIR_ENUM => {
            let open = st.opens.get_mut(&file_object?)?;
            let kind = match id {
                event_id::READ if !open.read => {
                    open.read = true;
                    AccessKind::Read
                }
                event_id::WRITE if !open.written => {
                    open.written = true;
                    AccessKind::Write
                }
                event_id::DIR_ENUM if !open.read => {
                    open.read = true;
                    AccessKind::List
                }
                // Already reported for this handle.
                _ => return None,
            };
            (
                kind,
                open.path.clone(),
                None,
                open.is_dir || id == event_id::DIR_ENUM,
            )
        }
        event_id::DELETE_PATH => {
            let raw: String = parser.try_parse("FilePath").ok()?;
            (
                AccessKind::Delete,
                to_dos_path(&st.drives, &raw),
                None,
                false,
            )
        }
        event_id::RENAME_PATH => {
            let raw: String = parser.try_parse("FilePath").ok()?;
            let named = to_dos_path(&st.drives, &raw);
            let source = file_object
                .and_then(|fo| st.opens.get(&fo))
                .map(|o| o.path.clone());
            match source {
                Some(from) if from != named => (AccessKind::Rename, from, Some(named), false),
                _ => (AccessKind::Rename, named, None, false),
            }
        }
        _ => return None,
    };
    let (ppid, executable) = st.proc(pid);
    Some(SensorEvent::File {
        ts: now_ms(),
        pid,
        ppid,
        executable,
        kind,
        path,
        to_path,
        is_dir,
        refused: false,
        size: None,
    })
}

/// A Sentinel that was killed leaves its ETW session running until reboot,
/// keeping the kernel providers on and holding one of the few sessions
/// Windows allows. Stop those whose process is gone.
fn stop_stale_sessions() {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let Ok(out) = std::process::Command::new(format!(r"{system}\System32\logman.exe"))
        .args(["query", "-ets"])
        .output()
    else {
        return;
    };
    let listing = String::from_utf8_lossy(&out.stdout);
    for name in listing.split_whitespace() {
        let Some(pid) = name
            .strip_prefix(SESSION_PREFIX)
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        if pid != std::process::id() && !process_exists(pid) {
            let _ = ferrisetw::trace::stop_trace_by_name(name);
        }
    }
}

fn process_exists(pid: u32) -> bool {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    let pid = Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    system.process(pid).is_some()
}

/// Command line and working directory of the process that started at
/// `started_ms`. This runs well after the start event, so the pid may belong
/// to a newer process by now; its command line isn't this one's.
fn command_line(pid: i32, started_ms: i64) -> (Vec<String>, Option<String>) {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut system = System::new();
    let pid = Pid::from_u32(pid as u32);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always),
    );
    let Some(p) = system
        .process(pid)
        .filter(|p| same_process(started_ms, p.start_time()))
    else {
        return (Vec::new(), None);
    };
    (
        p.cmd()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        p.cwd().map(|c| slashes(&c.to_string_lossy())),
    )
}

/// `\Device\HarddiskVolumeN` → `C:` for every drive letter in use.
fn drive_map() -> Vec<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = [0u16; 1024];
        // SAFETY: NUL-terminated input; the output buffer length is passed.
        let n = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        // The result is a list of NUL-terminated strings; the first is current.
        let end = buf.iter().position(|&c| c == 0).unwrap_or(n as usize);
        out.push((String::from_utf16_lossy(&buf[..end]), drive));
    }
    // Longest device names first so `…Volume1` doesn't match `…Volume10`.
    out.sort_by_key(|(device, _)| std::cmp::Reverse(device.len()));
    out
}
