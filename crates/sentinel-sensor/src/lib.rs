//! OS event sources, normalized to [`SensorEvent`].
//!
//! macOS reads Apple's `eslogger` (Endpoint Security, notify-only). Linux uses
//! `fanotify`, which can also refuse an open before it happens (see [`Gate`]).
//! Windows uses ETW (notify-only). Recorded `eslogger` output can be
//! replayed on any OS, which is how tests and demos run.

pub mod eslogger;
#[cfg(windows)]
mod etw;
#[cfg(target_os = "linux")]
mod fanotify;
mod procs;
mod snapshot;
mod winpath;

use std::io::BufRead;

use sentinel_model::AccessKind;

pub use snapshot::{snapshot, RunningProcess};

/// A process or file-system event, reduced to what the engine needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensorEvent {
    /// A process replaced its image (`execve`). `pid` keeps its value.
    Exec {
        ts: i64,
        pid: i32,
        ppid: i32,
        executable: String,
        args: Vec<String>,
        cwd: Option<String>,
    },
    Fork {
        ts: i64,
        parent: i32,
        child: i32,
    },
    Exit {
        ts: i64,
        pid: i32,
    },
    File {
        ts: i64,
        pid: i32,
        ppid: i32,
        /// Executable path of the acting process.
        executable: String,
        kind: AccessKind,
        path: String,
        to_path: Option<String>,
        is_dir: bool,
        /// The OS refused the access before it happened (Linux block rules).
        refused: bool,
        /// The file's size in bytes, when the access is a read or run of a
        /// file and the OS reports it.
        size: Option<u64>,
    },
}

impl SensorEvent {
    pub fn ts(&self) -> i64 {
        match self {
            SensorEvent::Exec { ts, .. }
            | SensorEvent::Fork { ts, .. }
            | SensorEvent::Exit { ts, .. }
            | SensorEvent::File { ts, .. } => *ts,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SensorError {
    #[error("{0} is not supported on this platform yet")]
    Unsupported(&'static str),
    #[error("could not start {program}: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
    #[error("{program} exited ({status}): {stderr}")]
    Exited {
        program: String,
        status: String,
        stderr: String,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Counters a source reports back, so a silent parser regression (e.g. after
/// an `eslogger` format change) shows up as a rising `unparsed` count.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SourceStats {
    pub lines: u64,
    pub events: u64,
    pub unparsed: u64,
}

/// Read `eslogger` JSON Lines from `reader`, calling `sink` for each event.
/// Lines that fail to parse are counted and skipped, never fatal.
pub fn read_eslogger_lines(
    reader: impl BufRead,
    mut sink: impl FnMut(SensorEvent),
    mut on_unparsed: impl FnMut(&str),
) -> Result<SourceStats, SensorError> {
    let mut stats = SourceStats::default();
    let mut reader = reader;
    let mut buf = Vec::with_capacity(4096);
    let mut last_seq: Option<u64> = None;
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            return Ok(stats);
        }
        // Paths are not guaranteed to be UTF-8; keep going with replacement
        // characters rather than dropping the event.
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines += 1;
        match eslogger::parse_message(line) {
            Ok((seq, events)) => {
                // A lower number is a new eslogger counting from zero.
                if let (Some(last), Some(seq)) = (last_seq, seq) {
                    if seq > last + 1 {
                        let lost = seq - last - 1;
                        stats.unparsed += lost;
                        on_unparsed(&format!(
                            "{lost} Endpoint Security events dropped: Sentinel fell behind"
                        ));
                    }
                }
                last_seq = seq.or(last_seq);
                stats.events += events.len() as u64;
                events.into_iter().for_each(&mut sink);
            }
            Err(e) => {
                stats.unparsed += 1;
                on_unparsed(&e.to_string());
            }
        }
    }
}

/// Replay a recorded `eslogger` capture.
pub fn replay(
    path: &std::path::Path,
    sink: impl FnMut(SensorEvent),
    on_unparsed: impl FnMut(&str),
) -> Result<SourceStats, SensorError> {
    let file = std::fs::File::open(path)?;
    read_eslogger_lines(std::io::BufReader::new(file), sink, on_unparsed)
}

/// A live OS event source.
pub trait EventSource: Send {
    /// Stream events until the source ends or [`StopHandle::stop`] is called.
    fn run(
        &mut self,
        sink: &mut dyn FnMut(SensorEvent),
        on_unparsed: &mut dyn FnMut(&str),
    ) -> Result<SourceStats, SensorError>;

    /// A handle that ends `run` from another thread.
    fn stop_handle(&self) -> StopHandle;
}

#[derive(Clone)]
pub struct StopHandle(std::sync::Arc<dyn Fn() + Send + Sync>);

impl StopHandle {
    pub fn new(stop: impl Fn() + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(stop))
    }

    pub fn stop(&self) {
        (self.0)()
    }
}

/// Decides an access before it happens, where the OS allows that (Linux).
/// Called with a [`SensorEvent::File`] on the sensor thread while the
/// accessing process waits, so it must be fast and must not open files.
/// Returning false refuses the access.
pub type Gate = std::sync::Arc<dyn Fn(&SensorEvent) -> bool + Send + Sync>;

/// Whether this platform's live source honours a [`Gate`].
pub const GATE_SUPPORTED: bool = cfg!(target_os = "linux");

/// The platform's live event source. Needs root (and Full Disk Access on
/// macOS). `gate` is ignored where [`GATE_SUPPORTED`] is false.
pub fn live_source(gate: Option<Gate>) -> Result<Box<dyn EventSource>, SensorError> {
    platform_source(gate)
}

#[cfg(target_os = "macos")]
fn platform_source(_gate: Option<Gate>) -> Result<Box<dyn EventSource>, SensorError> {
    Ok(Box::new(eslogger::live::EsloggerSource::new(
        "/usr/bin/eslogger",
    )))
}

#[cfg(target_os = "linux")]
fn platform_source(gate: Option<Gate>) -> Result<Box<dyn EventSource>, SensorError> {
    Ok(Box::new(fanotify::FanotifySource::new(gate)))
}

#[cfg(windows)]
fn platform_source(_gate: Option<Gate>) -> Result<Box<dyn EventSource>, SensorError> {
    Ok(Box::new(etw::EtwSource::new()))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn platform_source(_gate: Option<Gate>) -> Result<Box<dyn EventSource>, SensorError> {
    Err(SensorError::Unsupported("Live watching"))
}
