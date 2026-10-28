//! Turns sensor events into sessions: follows each agent's process tree,
//! attributes file accesses to it, aggregates them per path and flags
//! protected paths.
//!
//! The engine does no I/O. [`Engine::handle`] derives [`LiveEvent`]s from a
//! sensor event and applies them to its own state; [`Engine::apply`] is the
//! same state update on its own, which is how a journal is restored.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use sentinel_model::{
    Access, AccessKind, Command, LiveEvent, ProcessInfo, RuleAction, RuleHit, SessionId,
    SessionInfo,
};
use sentinel_sensor::{RunningProcess, SensorEvent};
use serde::Serialize;
use uuid::Uuid;

use crate::config::Config;

/// Accesses kept per session for the feed.
const RECENT_CAP: usize = 2_000;
/// Distinct paths kept per session; later new paths are counted, not stored.
const PATHS_CAP: usize = 50_000;
/// Protected hits kept per session; later ones are counted, not stored.
const ALERTS_CAP: usize = 5_000;
/// Ended sessions kept in memory; older ones are dropped (the journal keeps
/// them until it rotates).
const ENDED_SESSIONS_CAP: usize = 500;
/// Process names remembered per path.
const PATH_PROCESSES_CAP: usize = 8;
/// A repeat of the session's previous access within this window counts as
/// the same access. Tools that re-open the same file in a loop would
/// otherwise flood the feed.
const REPEAT_WINDOW_MS: i64 = 2_000;

/// How long a downloaded file counts as "just downloaded".
const DOWNLOAD_TTL_MS: i64 = 10 * 60 * 1_000;
/// A program reading a pipe starts within this long of the one writing it.
const PIPE_WINDOW_MS: i64 = 3_000;
/// Downloaded files and downloader runs remembered per session.
const DOWNLOADS_CAP: usize = 256;
/// Name of the behavioural rule raised when a session runs a download.
const DOWNLOAD_RULE: &str = "Runs a file it downloaded";

/// Programs whose job is to fetch files.
const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "aria2c",
    "certutil",
    "bitsadmin",
    "lwp-download",
];

/// Shells and interpreters: programs that run a file or standard input.
const RUNNERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "ash",
    "csh",
    "tcsh",
    "python",
    "node",
    "bun",
    "deno",
    "perl",
    "ruby",
    "php",
    "powershell",
    "pwsh",
    "cmd",
];

/// What a session's downloaders have fetched, so that running it can be told
/// apart from running anything else the agent wrote (which is its job).
#[derive(Default)]
struct Downloads {
    /// Lowercased paths a downloader wrote, with when.
    files: VecDeque<(String, i64)>,
    /// Parent pid and start time of each downloader run.
    fetchers: VecDeque<(i32, i64)>,
}

impl Downloads {
    fn note_file(&mut self, path: &str, ts: i64) {
        if self.files.len() == DOWNLOADS_CAP {
            self.files.pop_front();
        }
        self.files.push_back((normalize(path), ts));
    }

    fn note_fetcher(&mut self, ppid: i32, ts: i64) {
        if self.fetchers.len() == DOWNLOADS_CAP {
            self.fetchers.pop_front();
        }
        self.fetchers.push_back((ppid, ts));
    }

    /// Does this exec run something just downloaded: the file itself, the
    /// script an interpreter was given, or an interpreter reading standard
    /// input right next to a downloader (`curl … | sh`)?
    fn runs_download(&self, ts: i64, ppid: i32, executable: &str, args: &[String]) -> bool {
        let mut named = vec![normalize(executable)];
        let mut reads_stdin = false;
        // Without argv (fanotify reports the exec before it has one) there is
        // no telling a script from standard input.
        if is_runner(&program_name(executable)) && !args.is_empty() {
            match args.iter().skip(1).find(|a| !a.starts_with('-')) {
                Some(script) => named.push(normalize(script)),
                None => reads_stdin = true,
            }
        }
        let fresh_file = self.files.iter().any(|(file, at)| {
            ts - at <= DOWNLOAD_TTL_MS
                && named.iter().any(|n| {
                    file == n
                        || (!n.starts_with('/')
                            && !n.contains(':')
                            && file.ends_with(&format!("/{}", n.trim_start_matches("./"))))
                })
        });
        fresh_file
            || (reads_stdin
                && self.fetchers.iter().any(|(fetcher_ppid, at)| {
                    *fetcher_ppid == ppid && (ts - at).abs() <= PIPE_WINDOW_MS
                }))
    }
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

/// `C:\Tools\Curl.EXE` → `curl`.
fn program_name(path: &str) -> String {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    [".exe", ".cmd", ".bat", ".com"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .map_or(name.clone(), str::to_string)
}

/// `python3.12` counts as `python`.
fn is_runner(name: &str) -> bool {
    RUNNERS.iter().any(|r| {
        name.strip_prefix(r)
            .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

fn strictness(action: RuleAction) -> u8 {
    match action {
        RuleAction::Alert => 0,
        RuleAction::Pause => 1,
        RuleAction::Block => 2,
    }
}

/// Per-path totals for one session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PathStats {
    pub counts: BTreeMap<AccessKind, u32>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub is_dir: bool,
    /// Name of the protected rule covering the path, if any.
    pub protected: Option<String>,
    /// At least one access was refused by the OS before it happened.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    pub processes: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub info: SessionInfo,
    pub processes: Vec<ProcessInfo>,
    /// Live pid → index into `processes`.
    live: HashMap<i32, usize>,
    pub paths: BTreeMap<String, PathStats>,
    /// New paths not stored because of [`PATHS_CAP`].
    pub dropped_paths: u64,
    pub recent: VecDeque<Access>,
    pub alerts: Vec<Access>,
    /// Protected hits not stored because of [`ALERTS_CAP`].
    pub dropped_alerts: u64,
    /// The access that froze the session, while it is frozen.
    pub paused: Option<Access>,
    last: Option<(i32, AccessKind, String, i64)>,
}

impl Session {
    fn new(info: SessionInfo) -> Self {
        Self {
            info,
            processes: Vec::new(),
            live: HashMap::new(),
            paths: BTreeMap::new(),
            dropped_paths: 0,
            recent: VecDeque::new(),
            alerts: Vec::new(),
            dropped_alerts: 0,
            paused: None,
            last: None,
        }
    }

    pub fn live_pids(&self) -> Vec<i32> {
        let mut pids: Vec<_> = self.live.keys().copied().collect();
        pids.sort_unstable();
        pids
    }

    /// Live processes with what was recorded about them.
    pub fn live_processes(&self) -> Vec<&ProcessInfo> {
        let mut procs: Vec<_> = self.live.values().map(|&i| &self.processes[i]).collect();
        procs.sort_by_key(|p| p.pid);
        procs
    }

    pub fn summary(&self) -> SessionSummary {
        let mut totals = BTreeMap::new();
        for stats in self.paths.values() {
            for (kind, n) in &stats.counts {
                *totals.entry(*kind).or_insert(0u64) += u64::from(*n);
            }
        }
        SessionSummary {
            info: self.info.clone(),
            paths: self.paths.len() as u64 + self.dropped_paths,
            totals,
            alerts: self.alerts.len() as u64 + self.dropped_alerts,
            processes: self.processes.len() as u64,
            live_processes: self.live.len() as u64,
            paused: self.paused.clone(),
        }
    }
}

/// What the session list shows.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    #[serde(flatten)]
    pub info: SessionInfo,
    pub paths: u64,
    pub totals: BTreeMap<AccessKind, u64>,
    pub alerts: u64,
    pub processes: u64,
    pub live_processes: u64,
    pub paused: Option<Access>,
}

/// A request to freeze a session, returned by [`Engine::handle`] for the
/// caller to carry out (the engine itself does no I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeRequest {
    pub session_id: SessionId,
    pub pids: Vec<i32>,
    pub access: Access,
}

#[derive(Debug, Default)]
pub struct Output {
    pub events: Vec<LiveEvent>,
    pub freeze: Option<FreezeRequest>,
}

pub struct Engine {
    config: Config,
    /// Pids of live processes that belong to a session.
    pids: HashMap<i32, SessionId>,
    sessions: HashMap<SessionId, Session>,
    /// Session ids in start order.
    order: Vec<SessionId>,
    /// Sentinel's own pid; its accesses are never recorded.
    own_pid: i32,
    /// What each session's downloaders fetched. Live state only: it is not
    /// journaled, since it only matters for the next ten minutes.
    downloads: HashMap<SessionId, Downloads>,
}

impl Engine {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            pids: HashMap::new(),
            sessions: HashMap::new(),
            order: Vec::new(),
            own_pid: std::process::id() as i32,
            downloads: HashMap::new(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn sessions(&self) -> impl DoubleEndedIterator<Item = &Session> {
        self.order.iter().filter_map(|id| self.sessions.get(id))
    }

    pub fn session(&self, id: &SessionId) -> Option<&Session> {
        self.sessions.get(id)
    }

    /// The session a live process belongs to.
    pub fn session_of(&self, pid: i32) -> Option<SessionId> {
        self.pids.get(&pid).copied()
    }

    /// Pick up processes that were running before Sentinel started.
    pub fn seed(&mut self, processes: &[RunningProcess]) -> Vec<LiveEvent> {
        let mut out = Vec::new();
        for p in parents_first(processes) {
            if p.pid == self.own_pid || self.pids.contains_key(&p.pid) {
                continue;
            }
            let start = out.len();
            if let Some(session_id) = self.session_of(p.ppid) {
                out.push(LiveEvent::ProcessStarted(process_info(
                    session_id,
                    p.pid,
                    p.ppid,
                    &p.executable,
                    &p.args,
                    p.started_at,
                )));
            } else if let Some(agent) = self.config.match_agent(&p.executable, &p.args) {
                out.extend(self.start_session(
                    agent.name,
                    p.pid,
                    p.ppid,
                    &p.executable,
                    &p.args,
                    p.cwd.clone(),
                    p.started_at,
                    true,
                ));
            } else {
                continue;
            }
            for event in &out[start..] {
                self.apply(event);
            }
        }
        out
    }

    pub fn handle(&mut self, event: &SensorEvent) -> Output {
        let mut out = Output::default();
        match event {
            SensorEvent::Fork { ts, parent, child } => {
                // A fork of an untracked parent onto a tracked pid means the
                // old process's exit was missed and the pid was reused.
                if let Some(stale) = self.pids.get(child).copied() {
                    if self.session_of(*parent) != Some(stale) {
                        out.events.extend(self.exit_events(stale, *child, *ts));
                    }
                }
                if let Some(session_id) = self.session_of(*parent) {
                    // The child runs the parent's image until it execs.
                    let parent_info = self.process(session_id, *parent);
                    let (exe, args) = parent_info
                        .map(|p| (p.executable.clone(), p.command.args().to_vec()))
                        .unwrap_or_default();
                    out.events.push(LiveEvent::ProcessStarted(process_info(
                        session_id, *child, *parent, &exe, &args, *ts,
                    )));
                }
            }
            SensorEvent::Exec {
                ts,
                pid,
                ppid,
                executable,
                args,
                cwd,
            } => {
                if *pid == self.own_pid {
                    return out;
                }
                let joined = self.session_of(*pid).or_else(|| self.session_of(*ppid));
                if let Some(session_id) = joined {
                    out.events.push(LiveEvent::ProcessStarted(process_info(
                        session_id, *pid, *ppid, executable, args, *ts,
                    )));
                    let downloads = self.downloads.entry(session_id).or_default();
                    let runs_download = downloads.runs_download(*ts, *ppid, executable, args);
                    if DOWNLOADERS.contains(&program_name(executable).as_str()) {
                        downloads.note_fetcher(*ppid, *ts);
                    }
                    let behaviour = runs_download.then(|| RuleHit {
                        rule: DOWNLOAD_RULE.to_string(),
                        action: self.config.fetch_exec(),
                    });
                    if let Some(access) = self.access(
                        session_id,
                        *ts,
                        *pid,
                        executable,
                        AccessKind::Exec,
                        executable,
                        None,
                        false,
                        behaviour,
                    ) {
                        out.freeze = self.freeze_request(&access);
                        out.events.push(LiveEvent::Access(access));
                    }
                } else if let Some(agent) = self.config.match_agent(executable, args) {
                    out.events.extend(self.start_session(
                        agent.name,
                        *pid,
                        *ppid,
                        executable,
                        args,
                        cwd.clone(),
                        *ts,
                        false,
                    ));
                }
            }
            SensorEvent::Exit { ts, pid } => {
                if let Some(session_id) = self.session_of(*pid) {
                    out.events.extend(self.exit_events(session_id, *pid, *ts));
                }
            }
            SensorEvent::File {
                ts,
                pid,
                ppid,
                executable,
                kind,
                path,
                to_path,
                is_dir,
                refused,
            } => {
                if *pid == self.own_pid {
                    return out;
                }
                let session_id = match self.session_of(*pid) {
                    Some(id) => id,
                    // A child whose fork/exec was missed (e.g. it started
                    // between the snapshot and the first live event).
                    None => match self.session_of(*ppid) {
                        Some(id) => {
                            out.events.push(LiveEvent::ProcessStarted(process_info(
                                id,
                                *pid,
                                *ppid,
                                executable,
                                &[],
                                *ts,
                            )));
                            id
                        }
                        None => return out,
                    },
                };
                for event in &out.events {
                    self.apply(event);
                }
                let applied = out.events.len();
                if matches!(
                    kind,
                    AccessKind::Create | AccessKind::Write | AccessKind::Rename
                ) {
                    let by_downloader = {
                        let by = self
                            .process(session_id, *pid)
                            .map(|p| p.executable.as_str())
                            .filter(|e| !e.is_empty())
                            .unwrap_or(executable.as_str());
                        DOWNLOADERS.contains(&program_name(by).as_str())
                    };
                    if by_downloader {
                        let written = to_path.as_deref().unwrap_or(path);
                        self.downloads
                            .entry(session_id)
                            .or_default()
                            .note_file(written, *ts);
                    }
                }
                if let Some(access) = self.access(
                    session_id,
                    *ts,
                    *pid,
                    executable,
                    *kind,
                    path,
                    to_path.as_deref(),
                    *is_dir,
                    None,
                ) {
                    let access = Access {
                        refused: *refused,
                        ..access
                    };
                    out.freeze = self.freeze_request(&access);
                    out.events.push(LiveEvent::Access(access));
                }
                for event in &out.events[applied..] {
                    self.apply(event);
                }
                return out;
            }
        }
        for event in &out.events {
            self.apply(event);
        }
        out
    }

    /// Record that a session was frozen (or that freezing it failed).
    pub fn paused(&mut self, request: FreezeRequest, result: Result<(), String>) -> LiveEvent {
        let event = match result {
            Ok(()) => LiveEvent::SessionPaused {
                session_id: request.session_id,
                ts: request.access.ts,
                access: Box::new(request.access),
            },
            Err(e) => LiveEvent::SessionResumed {
                session_id: request.session_id,
                ts: request.access.ts,
                how: format!("freeze failed: {e}"),
            },
        };
        self.apply(&event);
        event
    }

    /// Update state from one event. Unknown sessions are created on the fly
    /// only by `SessionStarted`; other events for them are ignored.
    pub fn apply(&mut self, event: &LiveEvent) {
        match event {
            LiveEvent::SessionStarted(info) => {
                if !self.sessions.contains_key(&info.id) {
                    self.order.push(info.id);
                    self.evict_ended();
                }
                self.sessions
                    .entry(info.id)
                    .or_insert_with(|| Session::new(info.clone()));
            }
            LiveEvent::SessionEnded { session_id, ts } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.info.ended_at.get_or_insert(*ts);
                    for pid in s.live.drain().map(|(pid, _)| pid) {
                        self.pids.remove(&pid);
                    }
                }
            }
            LiveEvent::ProcessStarted(p) => {
                let Some(s) = self.sessions.get_mut(&p.session_id) else {
                    return;
                };
                // An exec in a known process replaces its image in place.
                if let Some(&i) = s.live.get(&p.pid) {
                    let existing = &mut s.processes[i];
                    existing.executable = p.executable.clone();
                    existing.command = p.command.clone();
                } else {
                    s.live.insert(p.pid, s.processes.len());
                    s.processes.push(p.clone());
                }
                s.info.ended_at = None;
                self.pids.insert(p.pid, p.session_id);
            }
            LiveEvent::ProcessExited {
                session_id,
                pid,
                ts,
            } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    if let Some(i) = s.live.remove(pid) {
                        s.processes[i].exited_at = Some(*ts);
                    }
                }
                if self.pids.get(pid) == Some(session_id) {
                    self.pids.remove(pid);
                }
            }
            LiveEvent::Access(a) => {
                if let Some(s) = self.sessions.get_mut(&a.session_id) {
                    record(s, a, &self.config);
                }
            }
            LiveEvent::SessionPaused {
                session_id, access, ..
            } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.paused = Some((**access).clone());
                }
            }
            LiveEvent::SessionResumed { session_id, .. } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.paused = None;
                }
            }
            LiveEvent::SensorStatus { .. } | LiveEvent::Unknown => {}
        }
    }

    /// After restoring a journal, sessions still marked as running weren't
    /// seen to end; close them at their last known activity. A session that
    /// was paused is marked resumed: its processes were thawed when the
    /// previous run exited (or are thawed from `frozen.json` at startup).
    pub fn close_restored(&mut self) -> Vec<LiveEvent> {
        let mut out = Vec::new();
        for s in self.sessions.values() {
            if s.paused.is_some() {
                out.push(LiveEvent::SessionResumed {
                    session_id: s.info.id,
                    ts: s.recent.back().map(|a| a.ts).unwrap_or(s.info.started_at),
                    how: "Sentinel restarted".into(),
                });
            }
            if s.info.ended_at.is_none() {
                let last = s.recent.back().map(|a| a.ts).unwrap_or(s.info.started_at);
                out.push(LiveEvent::SessionEnded {
                    session_id: s.info.id,
                    ts: last,
                });
            }
        }
        for event in &out {
            self.apply(event);
        }
        out
    }

    /// `ProcessExited` for `pid`, plus `SessionEnded` if it was the last.
    fn exit_events(&self, session_id: SessionId, pid: i32, ts: i64) -> Vec<LiveEvent> {
        let mut out = vec![LiveEvent::ProcessExited {
            session_id,
            pid,
            ts,
        }];
        if let Some(s) = self.sessions.get(&session_id) {
            if s.live.len() == 1 && s.live.contains_key(&pid) {
                out.push(LiveEvent::SessionEnded { session_id, ts });
            }
        }
        out
    }

    /// Drop the oldest ended sessions beyond [`ENDED_SESSIONS_CAP`].
    fn evict_ended(&mut self) {
        let sessions = &self.sessions;
        self.downloads.retain(|id, _| sessions.contains_key(id));
        let ended = self
            .order
            .iter()
            .filter(|id| {
                self.sessions
                    .get(id)
                    .is_some_and(|s| s.info.ended_at.is_some())
            })
            .count();
        if ended <= ENDED_SESSIONS_CAP {
            return;
        }
        let mut excess = ended - ENDED_SESSIONS_CAP;
        let sessions = &mut self.sessions;
        self.order.retain(|id| {
            let drop = excess > 0 && sessions.get(id).is_some_and(|s| s.info.ended_at.is_some());
            if drop {
                excess -= 1;
                sessions.remove(id);
            }
            !drop
        });
    }

    fn process(&self, session_id: SessionId, pid: i32) -> Option<&ProcessInfo> {
        let s = self.sessions.get(&session_id)?;
        s.live.get(&pid).map(|&i| &s.processes[i])
    }

    #[allow(clippy::too_many_arguments)]
    fn start_session(
        &self,
        agent: String,
        pid: i32,
        ppid: i32,
        executable: &str,
        args: &[String],
        cwd: Option<String>,
        ts: i64,
        joined_late: bool,
    ) -> [LiveEvent; 2] {
        let id = Uuid::now_v7();
        [
            LiveEvent::SessionStarted(SessionInfo {
                id,
                agent,
                root_pid: pid,
                executable: executable.to_string(),
                command: Command::redacted(args),
                cwd,
                started_at: ts,
                ended_at: None,
                joined_late,
            }),
            LiveEvent::ProcessStarted(process_info(id, pid, ppid, executable, args, ts)),
        ]
    }

    /// Build the access for a file event, or `None` if it is noise or a
    /// repeat of the session's previous access.
    #[allow(clippy::too_many_arguments)]
    fn access(
        &self,
        session_id: SessionId,
        ts: i64,
        pid: i32,
        executable: &str,
        kind: AccessKind,
        path: &str,
        to_path: Option<&str>,
        is_dir: bool,
        behaviour: Option<RuleHit>,
    ) -> Option<Access> {
        if path.is_empty() {
            return None;
        }
        let mut protected = self
            .config
            .protected(path, kind)
            .or_else(|| to_path.and_then(|p| self.config.protected(p, AccessKind::Create)));
        // What the session is doing counts as much as which path it names.
        if let Some(b) = behaviour {
            if protected
                .as_ref()
                .is_none_or(|p| strictness(p.action) < strictness(b.action))
            {
                protected = Some(b);
            }
        }
        if protected.is_none()
            && self.config.ignored(path)
            && to_path.is_none_or(|p| self.config.ignored(p))
        {
            return None;
        }
        let session = self.sessions.get(&session_id)?;
        if let Some((last_pid, last_kind, last_path, last_ts)) = &session.last {
            if *last_pid == pid
                && *last_kind == kind
                && last_path == path
                && ts - last_ts < REPEAT_WINDOW_MS
                && to_path.is_none()
            {
                return None;
            }
        }
        let process = self
            .process(session_id, pid)
            .map(display_name)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| basename(executable));
        Some(Access {
            session_id,
            ts,
            pid,
            process: process.to_string(),
            kind,
            path: path.to_string(),
            to_path: to_path.map(String::from),
            is_dir,
            protected,
            refused: false,
        })
    }

    fn freeze_request(&self, access: &Access) -> Option<FreezeRequest> {
        let hit = access.protected.as_ref()?;
        if hit.action == RuleAction::Alert {
            return None;
        }
        let session = self.sessions.get(&access.session_id)?;
        if session.paused.is_some() {
            return None;
        }
        Some(FreezeRequest {
            session_id: access.session_id,
            pids: session
                .live_pids()
                .into_iter()
                .chain(std::iter::once(access.pid))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|&pid| pid > 1 && pid != self.own_pid)
                .collect(),
            access: access.clone(),
        })
    }
}

fn record(s: &mut Session, a: &Access, config: &Config) {
    s.last = Some((a.pid, a.kind, a.path.clone(), a.ts));
    // The hit may come from either end of a rename; mark each path with its
    // own rule.
    let (from_rule, to_rule) = match &a.to_path {
        Some(to) => (
            config.protected(&a.path, a.kind).map(|h| h.rule),
            config.protected(to, AccessKind::Create).map(|h| h.rule),
        ),
        None => (a.protected.as_ref().map(|h| h.rule.clone()), None),
    };
    if let Some(stats) = path_entry(s, &a.path, a.ts, from_rule.is_some()) {
        *stats.counts.entry(a.kind).or_default() += 1;
        stats.first_ts = stats.first_ts.min(a.ts);
        stats.last_ts = stats.last_ts.max(a.ts);
        stats.is_dir |= a.is_dir;
        stats.refused |= a.refused;
        if stats.protected.is_none() {
            stats.protected = from_rule;
        }
        if stats.processes.len() < PATH_PROCESSES_CAP {
            stats.processes.insert(a.process.clone());
        }
    }
    if let Some(to) = &a.to_path {
        if let Some(stats) = path_entry(s, to, a.ts, to_rule.is_some()) {
            *stats.counts.entry(AccessKind::Create).or_default() += 1;
            stats.last_ts = stats.last_ts.max(a.ts);
            stats.is_dir |= a.is_dir;
            if stats.protected.is_none() {
                stats.protected = to_rule;
            }
        }
    }
    if s.recent.len() == RECENT_CAP {
        s.recent.pop_front();
    }
    s.recent.push_back(a.clone());
    if a.protected.is_some() {
        if s.alerts.len() < ALERTS_CAP {
            s.alerts.push(a.clone());
        } else {
            s.dropped_alerts += 1;
        }
    }
}

/// The stats entry for `path`, created if there's room. Protected paths are
/// always kept: they're what the user most needs to see.
fn path_entry<'a>(
    s: &'a mut Session,
    path: &str,
    ts: i64,
    protected: bool,
) -> Option<&'a mut PathStats> {
    if !s.paths.contains_key(path) && s.paths.len() >= PATHS_CAP && !protected {
        s.dropped_paths += 1;
        return None;
    }
    Some(
        s.paths
            .entry(path.to_string())
            .or_insert_with(|| PathStats {
                first_ts: ts,
                last_ts: ts,
                ..Default::default()
            }),
    )
}

/// Order processes so each parent comes before its children, whatever
/// order the OS listed them in (Windows pids aren't monotonic).
fn parents_first(processes: &[RunningProcess]) -> Vec<&RunningProcess> {
    let by_pid: HashMap<i32, &RunningProcess> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(processes.len());
    for p in processes {
        // Walk up to the oldest unseen ancestor, then emit downwards.
        let mut chain = Vec::new();
        let mut cur = Some(p);
        while let Some(c) = cur {
            if !seen.insert(c.pid) {
                break;
            }
            chain.push(c);
            cur = by_pid
                .get(&c.ppid)
                .copied()
                .filter(|parent| parent.pid != c.pid);
        }
        out.extend(chain.into_iter().rev());
    }
    out
}

fn process_info(
    session_id: SessionId,
    pid: i32,
    ppid: i32,
    executable: &str,
    args: &[String],
    ts: i64,
) -> ProcessInfo {
    ProcessInfo {
        session_id,
        pid,
        ppid,
        executable: executable.to_string(),
        command: Command::redacted(args),
        started_at: ts,
        exited_at: None,
    }
}

/// `argv[0]`'s basename when there is one: some agents run from versioned
/// binaries (`…/claude/versions/2.1.296`) whose file name means nothing.
fn display_name(p: &ProcessInfo) -> &str {
    p.command
        .args()
        .first()
        .map(|a| basename(a))
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| basename(&p.executable))
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigFile, ProtectRule};

    const HOME: &str = "/Users/me";
    const CLAUDE: &str = "/Users/me/.local/share/claude/versions/2.1.296";

    fn engine() -> Engine {
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Client work".into(),
                paths: vec!["~/clients/**".into()],
                except: vec![],
                kinds: vec![],
                action: RuleAction::Pause,
            }],
            ..Default::default()
        };
        Engine::new(Config::compile(file, HOME).unwrap())
    }

    fn exec(ts: i64, pid: i32, ppid: i32, exe: &str, args: &[&str]) -> SensorEvent {
        SensorEvent::Exec {
            ts,
            pid,
            ppid,
            executable: exe.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/Users/me/code/app".into()),
        }
    }

    fn file(ts: i64, pid: i32, kind: AccessKind, path: &str) -> SensorEvent {
        SensorEvent::File {
            ts,
            pid,
            ppid: 1,
            executable: "/bin/cat".into(),
            kind,
            path: path.into(),
            to_path: None,
            is_dir: kind == AccessKind::List,
            refused: false,
        }
    }

    fn start_claude(e: &mut Engine) -> SessionId {
        let out = e.handle(&exec(1_000, 100, 50, CLAUDE, &["claude"]));
        match &out.events[0] {
            LiveEvent::SessionStarted(info) => info.id,
            other => panic!("expected a session, got {other:?}"),
        }
    }

    #[test]
    fn agent_exec_starts_a_session_and_children_join() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::Fork {
            ts: 1_100,
            parent: 100,
            child: 101,
        });
        e.handle(&exec(1_101, 101, 100, "/usr/bin/git", &["git", "status"]));
        e.handle(&file(
            1_200,
            101,
            AccessKind::Read,
            "/Users/me/code/app/.git/HEAD",
        ));
        e.handle(&file(
            1_300,
            100,
            AccessKind::List,
            "/Users/me/code/app/src",
        ));

        let s = e.session(&id).unwrap();
        assert_eq!(s.info.agent, "Claude Code");
        assert_eq!(s.live_pids(), vec![100, 101]);
        assert_eq!(s.processes[1].executable, "/usr/bin/git");
        assert!(s.paths.contains_key("/usr/bin/git"), "exec is recorded");
        let head = &s.paths["/Users/me/code/app/.git/HEAD"];
        assert_eq!(head.counts[&AccessKind::Read], 1);
        assert!(head.processes.contains("git"));
        assert!(s.paths["/Users/me/code/app/src"]
            .processes
            .contains("claude"));
        assert!(s.paths["/Users/me/code/app/src"].is_dir);
    }

    #[test]
    fn unrelated_processes_are_ignored() {
        let mut e = engine();
        start_claude(&mut e);
        let out = e.handle(&file(1_200, 999, AccessKind::Read, "/Users/me/.ssh/id_rsa"));
        assert!(out.events.is_empty());
        let out = e.handle(&exec(1_300, 998, 1, "/bin/cat", &["cat", "claude"]));
        assert!(out.events.is_empty());
    }

    #[test]
    fn protected_access_alerts_and_pause_rules_request_a_freeze() {
        let mut e = engine();
        let id = start_claude(&mut e);
        let out = e.handle(&file(
            1_200,
            100,
            AccessKind::Read,
            "/Users/me/code/app/.env",
        ));
        assert!(out.freeze.is_none(), "default rules only alert");
        let out = e.handle(&file(
            1_300,
            100,
            AccessKind::Read,
            "/Users/me/clients/acme/plan.md",
        ));
        let freeze = out.freeze.expect("pause rule");
        assert_eq!(freeze.pids, vec![100]);
        let event = e.paused(freeze, Ok(()));
        assert!(matches!(event, LiveEvent::SessionPaused { .. }));

        let s = e.session(&id).unwrap();
        assert_eq!(s.alerts.len(), 2);
        assert_eq!(
            s.paths["/Users/me/code/app/.env"].protected.as_deref(),
            Some("Environment files")
        );
        assert!(s.paused.is_some());
        // Already frozen: no second request.
        let out = e.handle(&file(
            1_400,
            100,
            AccessKind::Read,
            "/Users/me/clients/acme/b.md",
        ));
        assert!(out.freeze.is_none());
    }

    #[test]
    fn ignored_paths_and_repeats_are_not_in_the_feed() {
        let mut e = engine();
        let id = start_claude(&mut e);
        let out = e.handle(&file(
            1_200,
            100,
            AccessKind::Read,
            "/System/Library/x.dylib",
        ));
        assert!(out.events.is_empty());
        e.handle(&file(
            1_300,
            100,
            AccessKind::Read,
            "/Users/me/code/app/a.ts",
        ));
        let out = e.handle(&file(
            1_400,
            100,
            AccessKind::Read,
            "/Users/me/code/app/a.ts",
        ));
        assert!(out.events.is_empty(), "repeat within the window");
        e.handle(&file(
            9_000,
            100,
            AccessKind::Read,
            "/Users/me/code/app/a.ts",
        ));
        let s = e.session(&id).unwrap();
        assert_eq!(
            s.paths["/Users/me/code/app/a.ts"].counts[&AccessKind::Read],
            2
        );
        assert_eq!(s.recent.len(), 2);
    }

    #[test]
    fn session_ends_when_its_last_process_exits() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::Fork {
            ts: 1_100,
            parent: 100,
            child: 101,
        });
        e.handle(&SensorEvent::Exit {
            ts: 2_000,
            pid: 100,
        });
        assert!(e.session(&id).unwrap().info.ended_at.is_none());
        let out = e.handle(&SensorEvent::Exit {
            ts: 3_000,
            pid: 101,
        });
        assert!(out
            .events
            .iter()
            .any(|ev| matches!(ev, LiveEvent::SessionEnded { ts: 3_000, .. })));
        assert_eq!(e.session(&id).unwrap().info.ended_at, Some(3_000));
        assert_eq!(e.session_of(101), None);
    }

    #[test]
    fn reused_pid_is_not_misattributed() {
        let mut e = engine();
        start_claude(&mut e);
        e.handle(&SensorEvent::Fork {
            ts: 1_100,
            parent: 100,
            child: 101,
        });
        // Exit of 101 missed; an unrelated parent forks a new 101.
        e.handle(&SensorEvent::Fork {
            ts: 5_000,
            parent: 7,
            child: 101,
        });
        assert_eq!(e.session_of(101), None);
    }

    #[test]
    fn seed_picks_up_running_agents_and_children() {
        let mut e = engine();
        let running = [
            RunningProcess {
                pid: 100,
                ppid: 50,
                executable: CLAUDE.into(),
                args: vec!["claude".into()],
                cwd: Some("/Users/me/code".into()),
                started_at: 10,
            },
            RunningProcess {
                pid: 101,
                ppid: 100,
                executable: "/bin/zsh".into(),
                args: vec!["zsh".into()],
                cwd: None,
                started_at: 20,
            },
            RunningProcess {
                pid: 102,
                ppid: 1,
                executable: "/usr/bin/vim".into(),
                args: vec!["vim".into()],
                cwd: None,
                started_at: 30,
            },
        ];
        let events = e.seed(&running);
        assert_eq!(events.len(), 3);
        let s = e.sessions().next().unwrap();
        assert!(s.info.joined_late);
        assert_eq!(s.live_pids(), vec![100, 101]);
        assert_eq!(e.session_of(102), None);
    }

    #[test]
    fn journal_replay_rebuilds_the_same_state() {
        let mut live = engine();
        let id = start_claude(&mut live);
        let mut log = vec![];
        for ev in [
            file(1_200, 100, AccessKind::Read, "/Users/me/code/app/a.ts"),
            file(1_300, 100, AccessKind::Write, "/Users/me/code/app/a.ts"),
            file(1_400, 100, AccessKind::Read, "/Users/me/.aws/credentials"),
        ] {
            log.extend(live.handle(&ev).events);
        }
        let mut restored = engine();
        restored.apply(&LiveEvent::SessionStarted(
            live.session(&id).unwrap().info.clone(),
        ));
        restored.apply(&LiveEvent::ProcessStarted(
            live.session(&id).unwrap().processes[0].clone(),
        ));
        log.iter().for_each(|ev| restored.apply(ev));
        let (a, b) = (live.session(&id).unwrap(), restored.session(&id).unwrap());
        assert_eq!(a.paths, b.paths);
        assert_eq!(a.alerts, b.alerts);
        let closed = restored.close_restored();
        assert_eq!(closed.len(), 1);
        assert_eq!(restored.session(&id).unwrap().info.ended_at, Some(1_400));
    }

    #[test]
    fn stale_pid_on_the_last_process_ends_the_session() {
        let mut e = engine();
        let id = start_claude(&mut e);
        // Exit of 100 missed; pid 100 is reused by an unrelated fork.
        e.handle(&SensorEvent::Fork {
            ts: 5_000,
            parent: 7,
            child: 100,
        });
        assert_eq!(e.session(&id).unwrap().info.ended_at, Some(5_000));
    }

    #[test]
    fn rename_into_a_protected_path_marks_the_destination() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::File {
            ts: 1_200,
            pid: 100,
            ppid: 50,
            executable: CLAUDE.into(),
            kind: AccessKind::Rename,
            path: "/Users/me/tmp/x".into(),
            to_path: Some("/Users/me/clients/acme/x".into()),
            is_dir: false,
            refused: false,
        });
        let s = e.session(&id).unwrap();
        assert_eq!(s.paths["/Users/me/tmp/x"].protected, None);
        assert_eq!(
            s.paths["/Users/me/clients/acme/x"].protected.as_deref(),
            Some("Client work")
        );
        assert_eq!(s.alerts.len(), 1);
    }

    #[test]
    fn refused_accesses_are_marked() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::File {
            ts: 1_200,
            pid: 100,
            ppid: 50,
            executable: CLAUDE.into(),
            kind: AccessKind::Read,
            path: "/Users/me/.ssh/id_rsa".into(),
            to_path: None,
            is_dir: false,
            refused: true,
        });
        let s = e.session(&id).unwrap();
        assert!(s.alerts[0].refused);
        assert!(s.paths["/Users/me/.ssh/id_rsa"].refused);
    }

    #[test]
    fn seed_handles_children_listed_before_parents() {
        let mut e = engine();
        let child = RunningProcess {
            pid: 5,
            ppid: 900,
            executable: "/bin/zsh".into(),
            args: vec!["zsh".into()],
            cwd: None,
            started_at: 20,
        };
        let agent = RunningProcess {
            pid: 900,
            ppid: 1,
            executable: CLAUDE.into(),
            args: vec!["claude".into()],
            cwd: None,
            started_at: 10,
        };
        e.seed(&[child, agent]);
        assert_eq!(e.sessions().next().unwrap().live_pids(), vec![5, 900]);
    }

    /// A downloader child of the agent writing `path`.
    fn download(e: &mut Engine, ts: i64, pid: i32, path: &str) {
        e.handle(&exec(
            ts,
            pid,
            100,
            "/usr/bin/curl",
            &["curl", "-o", path, "https://x.example/s.sh"],
        ));
        e.handle(&file(ts + 10, pid, AccessKind::Create, path));
    }

    #[test]
    fn running_a_file_a_downloader_wrote_freezes_the_session() {
        let mut e = engine();
        let id = start_claude(&mut e);
        download(&mut e, 2_000, 101, "/tmp/s.sh");
        let out = e.handle(&exec(3_000, 102, 100, "/bin/bash", &["bash", "/tmp/s.sh"]));
        let freeze = out.freeze.expect("pause by default");
        assert_eq!(freeze.access.kind, AccessKind::Exec);
        let hit = freeze.access.protected.as_ref().unwrap();
        assert_eq!(hit.rule, "Runs a file it downloaded");
        assert_eq!(hit.action, RuleAction::Pause);
        assert!(freeze.pids.contains(&102));
        e.paused(freeze, Ok(()));
        assert!(e.session(&id).unwrap().paused.is_some());
    }

    #[test]
    fn running_the_download_directly_or_by_relative_name_counts() {
        for (exe, args) in [
            ("/tmp/s.sh", vec!["/tmp/s.sh"]),
            ("/bin/sh", vec!["sh", "./s.sh"]),
            ("/usr/bin/python3.12", vec!["python3.12", "/tmp/s.sh"]),
        ] {
            let mut e = engine();
            start_claude(&mut e);
            download(&mut e, 2_000, 101, "/tmp/s.sh");
            let out = e.handle(&exec(3_000, 102, 100, exe, &args));
            assert!(out.freeze.is_some(), "{exe} {args:?}");
        }
    }

    #[test]
    fn piping_a_download_into_a_shell_freezes_the_session() {
        let mut e = engine();
        start_claude(&mut e);
        e.handle(&exec(
            2_000,
            101,
            100,
            "/usr/bin/curl",
            &["curl", "-s", "https://x.example/i.sh"],
        ));
        let out = e.handle(&exec(2_050, 102, 100, "/bin/sh", &["sh"]));
        assert!(out.freeze.is_some());
        // Not a pipe: an interpreter given something to run, or one started
        // by someone else long after.
        let mut e = engine();
        start_claude(&mut e);
        e.handle(&exec(
            2_000,
            101,
            100,
            "/usr/bin/curl",
            &["curl", "-s", "https://x.example/d"],
        ));
        let out = e.handle(&exec(
            2_050,
            102,
            100,
            "/usr/bin/python3",
            &["python3", "-m", "json.tool"],
        ));
        assert!(out.freeze.is_none());
        let out = e.handle(&exec(9_000, 103, 100, "/bin/sh", &["sh"]));
        assert!(out.freeze.is_none());
        // An exec reported before its argv is known says nothing.
        let out = e.handle(&exec(2_060, 104, 100, "/bin/sh", &[]));
        assert!(out.freeze.is_none());
    }

    #[test]
    fn running_what_the_agent_wrote_itself_is_normal() {
        let mut e = engine();
        start_claude(&mut e);
        // The agent's own pid writes a script and runs it.
        e.handle(&file(2_000, 100, AccessKind::Create, "/tmp/build.sh"));
        let out = e.handle(&exec(
            3_000,
            102,
            100,
            "/bin/bash",
            &["bash", "/tmp/build.sh"],
        ));
        assert!(out.freeze.is_none());
        // A download that wasn't run, and an old one that was.
        download(&mut e, 4_000, 103, "/tmp/data.json");
        let out = e.handle(&exec(
            5_000,
            104,
            100,
            "/bin/cat",
            &["cat", "/tmp/data.json"],
        ));
        assert!(out.freeze.is_none());
        let out = e.handle(&exec(
            4_000 + 11 * 60 * 1_000,
            105,
            100,
            "/bin/sh",
            &["sh", "/tmp/data.json"],
        ));
        assert!(out.freeze.is_none(), "downloaded more than ten minutes ago");
    }

    #[test]
    fn download_rule_follows_the_fetch_exec_setting() {
        let file_cfg: ConfigFile = toml::from_str("[fetch_exec]\naction = \"alert\"").unwrap();
        let mut e = Engine::new(Config::compile(file_cfg, HOME).unwrap());
        start_claude(&mut e);
        download(&mut e, 2_000, 101, "/tmp/s.sh");
        let out = e.handle(&exec(3_000, 102, 100, "/bin/bash", &["bash", "/tmp/s.sh"]));
        assert!(out.freeze.is_none());
        let LiveEvent::Access(a) = out.events.last().unwrap() else {
            panic!("expected an access");
        };
        assert_eq!(a.protected.as_ref().unwrap().action, RuleAction::Alert);
    }
}
