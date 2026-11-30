//! Turns sensor events into sessions: follows each agent's process tree,
//! attributes file accesses to it, aggregates them per path and flags
//! protected paths.
//!
//! The engine does no I/O. [`Engine::handle`] derives [`LiveEvent`]s from a
//! sensor event and applies them to its own state; [`Engine::apply`] is the
//! same state update on its own, which is how a journal is restored.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use sentinel_model::{
    Access, AccessKind, Command, LiveEvent, ProcessInfo, RuleAction, RuleHit, SessionId,
    SessionInfo,
};
use sentinel_sensor::{RunningProcess, SensorEvent};
use serde::Serialize;
use uuid::Uuid;

use crate::config::{strictness, Config};
use crate::detect;

/// Accesses kept per session for the feed.
const RECENT_CAP: usize = 2_000;
/// Distinct paths kept per session; later new paths are counted, not stored.
const PATHS_CAP: usize = 50_000;
/// Most recent protected hits kept per session, ordered by event time.
const ALERTS_CAP: usize = 5_000;
/// Ended sessions kept in memory; older ones are dropped (the journal keeps
/// them until it rotates).
const ENDED_SESSIONS_CAP: usize = 500;
/// Entries (paths, processes, feed items, alerts) held across all ended
/// sessions: about 260 MB, measured at roughly 650 bytes an entry. Each
/// session is capped on its own, but 500 full ones would not fit in memory;
/// the oldest go first. The newest ended session stays however big it is.
const ENDED_WEIGHT_BUDGET: usize = 400_000;
/// Exited processes kept per session; older ones are counted, not stored.
/// Long sessions run thousands of short commands.
const EXITED_PROCESSES_CAP: usize = 2_000;
/// Process names remembered per path.
const PATH_PROCESSES_CAP: usize = 8;

/// Files a session downloaded that are remembered, to notice one being run.
const DOWNLOADS_CAP: usize = 64;

/// The rule behind an alert for running a file the session just downloaded.
const DOWNLOADED_RUN: &str = "Downloaded code run";
/// A repeat of the session's previous access within this window counts as
/// the same access. Tools that re-open the same file in a loop would
/// otherwise flood the feed.
const REPEAT_WINDOW_MS: i64 = 2_000;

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
    /// Latest event time, including processes that never touched a file.
    last_activity: i64,
    pub processes: Vec<ProcessInfo>,
    /// Exited processes no longer stored because of [`EXITED_PROCESSES_CAP`].
    pub dropped_processes: u64,
    /// Live pid → index into `processes`.
    live: HashMap<i32, usize>,
    pub paths: BTreeMap<String, PathStats>,
    /// New paths not stored because of [`PATHS_CAP`].
    pub dropped_paths: u64,
    /// Sum of every stored path's counts, kept as they change so the session
    /// list doesn't walk every path.
    totals: BTreeMap<AccessKind, u64>,
    pub recent: VecDeque<Access>,
    pub alerts: VecDeque<Access>,
    /// Protected hits not stored because of [`ALERTS_CAP`].
    pub dropped_alerts: u64,
    /// The access that froze the session, while it is frozen.
    pub paused: Option<Access>,
    /// Files `curl` or `wget` wrote in this session: normalized path →
    /// (path as reported, when). Not rebuilt from the journal.
    downloaded: HashMap<String, (String, i64)>,
    last: Option<(i32, AccessKind, String, i64)>,
}

impl Session {
    fn new(info: SessionInfo) -> Self {
        Self {
            last_activity: info.started_at,
            info,
            processes: Vec::new(),
            dropped_processes: 0,
            live: HashMap::new(),
            paths: BTreeMap::new(),
            dropped_paths: 0,
            totals: BTreeMap::new(),
            recent: VecDeque::new(),
            alerts: VecDeque::new(),
            dropped_alerts: 0,
            paused: None,
            downloaded: HashMap::new(),
            last: None,
        }
    }

    /// Remember that a download program wrote `path`, forgetting the oldest
    /// once there are too many.
    fn note_download(&mut self, path: &str, ts: i64) {
        let key = normalized(path);
        if self.downloaded.len() >= DOWNLOADS_CAP && !self.downloaded.contains_key(key) {
            let oldest = self
                .downloaded
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.downloaded.remove(&oldest);
            }
        }
        self.downloaded
            .insert(key.to_string(), (path.to_string(), ts));
    }

    /// How much this session holds in memory, in entries.
    pub fn weight(&self) -> usize {
        self.paths.len() + self.processes.len() + self.recent.len() + self.alerts.len()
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

    /// Drop the oldest exited processes once there are twice the cap, so
    /// trimming costs O(1) per process over time.
    fn trim_processes(&mut self) {
        let exited = self.processes.len() - self.live.len();
        if exited <= 2 * EXITED_PROCESSES_CAP {
            return;
        }
        let mut excess = exited - EXITED_PROCESSES_CAP;
        let mut kept = Vec::with_capacity(self.processes.len() - excess);
        let mut live = HashMap::with_capacity(self.live.len());
        let live_at: HashMap<usize, i32> = self.live.iter().map(|(&pid, &i)| (i, pid)).collect();
        for (i, p) in std::mem::take(&mut self.processes).into_iter().enumerate() {
            match live_at.get(&i) {
                Some(&pid) => {
                    live.insert(pid, kept.len());
                    kept.push(p);
                }
                None if excess > 0 => excess -= 1,
                None => kept.push(p),
            }
        }
        self.dropped_processes += (exited - EXITED_PROCESSES_CAP) as u64;
        self.processes = kept;
        self.live = live;
    }

    pub fn summary(&self) -> SessionSummary {
        SessionSummary {
            info: self.info.clone(),
            paths: self.paths.len() as u64 + self.dropped_paths,
            totals: self.totals.clone(),
            alerts: self.alerts.len() as u64 + self.dropped_alerts,
            processes: self.processes.len() as u64 + self.dropped_processes,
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
    config: Arc<Config>,
    /// Pids of live processes that belong to a session.
    pids: HashMap<i32, SessionId>,
    sessions: HashMap<SessionId, Session>,
    /// Session ids in start order.
    order: Vec<SessionId>,
    /// Sentinel's own pid; its accesses are never recorded.
    own_pid: i32,
    /// [`ENDED_WEIGHT_BUDGET`]; a field so tests can use a small one.
    ended_weight_budget: usize,
}

impl Engine {
    pub fn new(config: Config) -> Self {
        Self {
            config: Arc::new(config),
            pids: HashMap::new(),
            sessions: HashMap::new(),
            order: Vec::new(),
            own_pid: std::process::id() as i32,
            ended_weight_budget: ENDED_WEIGHT_BUDGET,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The rules, shared with whatever needs to match paths without holding
    /// the engine.
    pub fn shared_config(&self) -> Arc<Config> {
        Arc::clone(&self.config)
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

    /// Start a session for an agent Sentinel launched itself, so there is no
    /// exec to see. It is named after the agent rule that matches, or the
    /// program. Returns the events, already applied, to publish.
    pub fn begin_session(
        &mut self,
        pid: i32,
        ppid: i32,
        executable: &str,
        args: &[String],
        cwd: Option<String>,
        ts: i64,
    ) -> Vec<LiveEvent> {
        let agent = self
            .config
            .match_agent(executable, args)
            .map(|m| m.name)
            .unwrap_or_else(|| basename(executable).to_string());
        let events = self.start_session(agent, pid, ppid, executable, args, cwd, ts, false);
        for event in &events {
            self.apply(event);
        }
        events.into()
    }

    /// A network connection by the session `pid` belongs to, reported by the
    /// proxy rather than a sensor. `target` is `host:port`. A `hold` hit
    /// flags a connection waiting for the user; it only shows as an alert,
    /// since what waits is the connection, not the process.
    pub fn connection(&mut self, ts: i64, pid: i32, target: &str, hold: Option<RuleHit>) -> Output {
        let mut out = Output::default();
        let Some(session_id) = self.session_of(pid) else {
            return out;
        };
        let executable = self
            .process(session_id, pid)
            .map(|p| p.executable.clone())
            .unwrap_or_default();
        if let Some(access) = self.access_hit(
            session_id,
            ts,
            pid,
            &executable,
            AccessKind::Connect,
            target,
            None,
            false,
            hold,
        ) {
            out.events.push(LiveEvent::Access(access));
        }
        for event in &out.events {
            self.apply(event);
        }
        out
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
                    // Running a file the session just downloaded: the file
                    // is what the alert is about, so it carries the hit.
                    let ran = self.downloaded_run(session_id, executable, args, cwd.as_deref());
                    let hit = ran.as_ref().map(|_| RuleHit {
                        rule: DOWNLOADED_RUN.to_string(),
                        action: self.config.download_run_action(),
                    });
                    let direct = ran
                        .as_deref()
                        .is_some_and(|file| normalized(file) == normalized(executable));
                    if let Some(access) = self.access_hit(
                        session_id,
                        *ts,
                        *pid,
                        executable,
                        AccessKind::Exec,
                        executable,
                        None,
                        false,
                        hit.clone().filter(|_| direct),
                    ) {
                        out.freeze = self.freeze_request(&access);
                        out.events.push(LiveEvent::Access(access));
                    }
                    if let (Some(file), false) = (ran, direct) {
                        if let Some(access) = self.access_hit(
                            session_id,
                            *ts,
                            *pid,
                            executable,
                            AccessKind::Exec,
                            &file,
                            None,
                            false,
                            hit,
                        ) {
                            out.freeze = out.freeze.take().or_else(|| self.freeze_request(&access));
                            out.events.push(LiveEvent::Access(access));
                        }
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
                size,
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
                if detect::is_fetcher(executable) {
                    let written = match kind {
                        AccessKind::Write | AccessKind::Create => Some(path),
                        AccessKind::Rename => to_path.as_ref(),
                        _ => None,
                    };
                    if let (Some(file), Some(s)) = (written, self.sessions.get_mut(&session_id)) {
                        s.note_download(file, *ts);
                    }
                }
                let applied = out.events.len();
                if let Some(access) = self.access(
                    session_id,
                    *ts,
                    *pid,
                    executable,
                    *kind,
                    path,
                    to_path.as_deref(),
                    *is_dir,
                ) {
                    let access = Access {
                        refused: *refused,
                        size: *size,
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
                    s.last_activity = s.last_activity.max(*ts);
                    for (pid, index) in s.live.drain() {
                        // A recovered session may have no individual exit events.
                        s.processes[index].exited_at = Some(*ts);
                        if self.pids.get(&pid) == Some(session_id) {
                            self.pids.remove(&pid);
                        }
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
                    s.trim_processes();
                    s.live.insert(p.pid, s.processes.len());
                    s.processes.push(p.clone());
                }
                s.info.ended_at = None;
                s.last_activity = s.last_activity.max(p.started_at);
                self.pids.insert(p.pid, p.session_id);
            }
            LiveEvent::ProcessExited {
                session_id,
                pid,
                ts,
            } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.last_activity = s.last_activity.max(*ts);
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
                    s.last_activity = s.last_activity.max(a.ts);
                    record(s, a, &self.config);
                }
            }
            LiveEvent::SessionPaused {
                session_id,
                access,
                ts,
            } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.last_activity = s.last_activity.max(*ts);
                    s.paused = Some((**access).clone());
                }
            }
            LiveEvent::SessionResumed { session_id, ts, .. } => {
                if let Some(s) = self.sessions.get_mut(session_id) {
                    s.last_activity = s.last_activity.max(*ts);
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
                    ts: s.last_activity,
                    how: "Sentinel restarted".into(),
                });
            }
            if s.info.ended_at.is_none() {
                out.push(LiveEvent::SessionEnded {
                    session_id: s.info.id,
                    ts: s.last_activity,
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

    /// Drop the oldest ended sessions beyond [`ENDED_SESSIONS_CAP`], and
    /// while the ended ones together hold more than the weight budget.
    fn evict_ended(&mut self) {
        // Oldest first.
        let ended: Vec<SessionId> = self
            .order
            .iter()
            .filter(|id| {
                self.sessions
                    .get(id)
                    .is_some_and(|s| s.info.ended_at.is_some())
            })
            .copied()
            .collect();
        let mut weight: usize = ended.iter().map(|id| self.sessions[id].weight()).sum();
        let mut excess = ended.len().saturating_sub(ENDED_SESSIONS_CAP);
        let mut dropped = HashSet::new();
        // The newest ended session is never dropped here.
        for id in ended.iter().take(ended.len().saturating_sub(1)) {
            if excess == 0 && weight <= self.ended_weight_budget {
                break;
            }
            weight -= self.sessions[id].weight();
            excess = excess.saturating_sub(1);
            dropped.insert(*id);
        }
        if dropped.is_empty() {
            return;
        }
        let sessions = &mut self.sessions;
        self.order.retain(|id| {
            let drop = dropped.contains(id);
            if drop {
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

    /// The file this exec runs if the session downloaded it: the program
    /// itself, or a script given to a shell or interpreter. Returns the path
    /// as it was reported when downloaded.
    fn downloaded_run(
        &self,
        session_id: SessionId,
        executable: &str,
        args: &[String],
        cwd: Option<&str>,
    ) -> Option<String> {
        let downloaded = &self.sessions.get(&session_id)?.downloaded;
        if downloaded.is_empty() {
            return None;
        }
        if let Some((file, _)) = downloaded.get(normalized(executable)) {
            return Some(file.clone());
        }
        // The interpreter is the program, or `argv[0]` when it was started
        // through something else (`env node app.js`).
        let interpreter = if detect::is_runner(executable) {
            executable
        } else {
            args.first().filter(|a| detect::is_runner(a))?
        };
        let detect::Entry::Script(script) = detect::entry(interpreter, args.get(1..)?) else {
            return None;
        };
        let full = match cwd {
            Some(dir) if !is_absolute(script) => join(dir, script),
            _ => script.to_string(),
        };
        downloaded
            .get(normalized(&full))
            .map(|(file, _)| file.clone())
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
    ) -> Option<Access> {
        self.access_hit(
            session_id, ts, pid, executable, kind, path, to_path, is_dir, None,
        )
    }

    /// [`Engine::access`], also flagged with `extra` if that is stricter than
    /// what the protected rules say about the path.
    #[allow(clippy::too_many_arguments)]
    fn access_hit(
        &self,
        session_id: SessionId,
        ts: i64,
        pid: i32,
        executable: &str,
        kind: AccessKind,
        path: &str,
        to_path: Option<&str>,
        is_dir: bool,
        extra: Option<RuleHit>,
    ) -> Option<Access> {
        if path.is_empty() {
            return None;
        }
        let protected = self
            .config
            .protected(path, kind)
            .or_else(|| to_path.and_then(|p| self.config.protected(p, AccessKind::Create)));
        let protected = match (protected, extra) {
            (Some(hit), Some(extra)) if strictness(extra.action) > strictness(hit.action) => {
                Some(extra)
            }
            (None, extra) => extra,
            (hit, _) => hit,
        };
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
            size: None,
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
    if let Some(stats) = count(s, &a.path, a.kind, a, from_rule.is_some()) {
        stats.refused |= a.refused;
        if stats.protected.is_none() {
            stats.protected = from_rule;
        }
    }
    if let Some(to) = &a.to_path {
        if let Some(stats) = count(s, to, AccessKind::Create, a, to_rule.is_some()) {
            if stats.protected.is_none() {
                stats.protected = to_rule;
            }
        }
    }
    keep_recent(&mut s.recent, a, RECENT_CAP);
    if a.protected.is_some() {
        if s.alerts.len() == ALERTS_CAP {
            s.dropped_alerts += 1;
        }
        keep_recent(&mut s.alerts, a, ALERTS_CAP);
    }
}

fn keep_recent(history: &mut VecDeque<Access>, a: &Access, cap: usize) {
    if history.len() == cap {
        if a.ts < history[0].ts {
            return;
        }
        history.pop_front();
    }
    if history.back().is_none_or(|latest| latest.ts <= a.ts) {
        history.push_back(a.clone());
    } else {
        let index = history.partition_point(|item| item.ts <= a.ts);
        history.insert(index, a.clone());
    }
}

/// Count a `kind` access to `path` and return its stats entry, created if
/// there's room. Protected paths are always kept: they're what the user most
/// needs to see.
fn count<'a>(
    s: &'a mut Session,
    path: &str,
    kind: AccessKind,
    access: &Access,
    protected: bool,
) -> Option<&'a mut PathStats> {
    if !s.paths.contains_key(path) && s.paths.len() >= PATHS_CAP && !protected {
        s.dropped_paths += 1;
        return None;
    }
    *s.totals.entry(kind).or_default() += 1;
    let stats = s
        .paths
        .entry(path.to_string())
        .or_insert_with(|| PathStats {
            first_ts: access.ts,
            last_ts: access.ts,
            ..Default::default()
        });
    *stats.counts.entry(kind).or_default() += 1;
    stats.first_ts = stats.first_ts.min(access.ts);
    stats.last_ts = stats.last_ts.max(access.ts);
    stats.is_dir |= access.is_dir;
    if stats.processes.len() < PATH_PROCESSES_CAP {
        stats.processes.insert(access.process.clone());
    }
    Some(stats)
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

fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || path.as_bytes().get(1) == Some(&b':')
}

/// `path` relative to `dir`, with `.` and `..` applied.
fn join(dir: &str, path: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A path as the same file is spelled everywhere: macOS reports `/tmp` as
/// `/private/tmp`.
pub(crate) fn normalized(path: &str) -> &str {
    path.strip_prefix("/private")
        .filter(|rest| {
            matches!(
                rest.strip_prefix('/').and_then(|s| s.split('/').next()),
                Some("tmp" | "var" | "etc")
            )
        })
        .unwrap_or(path)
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
            size: None,
        }
    }

    /// A file event from a given program (`file` is always `cat`).
    fn file_by(ts: i64, pid: i32, exe: &str, kind: AccessKind, path: &str) -> SensorEvent {
        SensorEvent::File {
            ts,
            pid,
            ppid: 1,
            executable: exe.into(),
            kind,
            path: path.into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        }
    }

    fn strict_engine() -> Engine {
        let file = ConfigFile {
            preset: crate::config::Preset::Strict,
            ..Default::default()
        };
        Engine::new(Config::compile(file, HOME).unwrap())
    }

    /// The accesses in `out` on `path`.
    fn accesses<'a>(out: &'a Output, path: &str) -> Vec<&'a Access> {
        out.events
            .iter()
            .filter_map(|e| match e {
                LiveEvent::Access(a) if a.path == path => Some(a),
                _ => None,
            })
            .collect()
    }

    /// Claude's child `pid` downloads `path` with curl.
    fn download(e: &mut Engine, pid: i32, path: &str) {
        e.handle(&SensorEvent::Fork {
            ts: 1_100,
            parent: 100,
            child: pid,
        });
        e.handle(&exec(
            1_101,
            pid,
            100,
            "/usr/bin/curl",
            &["curl", "-o", path, "https://example.com/r.sh"],
        ));
        e.handle(&file_by(
            1_150,
            pid,
            "/usr/bin/curl",
            AccessKind::Write,
            path,
        ));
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
    fn running_a_downloaded_file_alerts_on_that_file() {
        let mut e = engine();
        let id = start_claude(&mut e);
        download(&mut e, 101, "/tmp/.r");
        e.handle(&SensorEvent::Fork {
            ts: 1_200,
            parent: 100,
            child: 102,
        });
        let out = e.handle(&exec(1_201, 102, 100, "/bin/sh", &["sh", "/tmp/.r"]));
        assert!(out.freeze.is_none(), "standard only alerts");
        let ran = accesses(&out, "/tmp/.r");
        assert_eq!(ran.len(), 1);
        assert_eq!(ran[0].kind, AccessKind::Exec);
        let hit = ran[0].protected.as_ref().unwrap();
        assert_eq!(
            (hit.rule.as_str(), hit.action),
            ("Downloaded code run", RuleAction::Alert)
        );
        // The shell itself is not marked.
        assert!(accesses(&out, "/bin/sh")[0].protected.is_none());

        let s = e.session(&id).unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(
            s.paths["/tmp/.r"].protected.as_deref(),
            Some("Downloaded code run")
        );
        assert!(s.paths["/bin/sh"].protected.is_none());
    }

    #[test]
    fn strict_pauses_on_downloaded_code() {
        let mut e = strict_engine();
        start_claude(&mut e);
        download(&mut e, 101, "/tmp/.r");
        e.handle(&SensorEvent::Fork {
            ts: 1_200,
            parent: 100,
            child: 102,
        });
        let out = e.handle(&exec(
            1_201,
            102,
            100,
            "/bin/bash",
            &["bash", "-e", "/tmp/.r"],
        ));
        let freeze = out.freeze.expect("strict pauses");
        assert_eq!(freeze.access.path, "/tmp/.r");
        assert!(freeze.pids.contains(&102));
    }

    #[test]
    fn downloaded_files_are_matched_by_relative_and_private_paths() {
        let mut e = engine();
        let id = start_claude(&mut e);
        // Written in the folder the shell later runs in.
        download(&mut e, 101, "/Users/me/code/app/i.sh");
        for (pid, args) in [(102, &["sh", "i.sh"][..]), (103, &["bash", "./i.sh"][..])] {
            let out = e.handle(&exec(1_300 + i64::from(pid), pid, 100, "/bin/sh", args));
            let ran = accesses(&out, "/Users/me/code/app/i.sh");
            assert_eq!(ran.len(), 1, "{args:?}");
            assert!(ran[0].protected.is_some(), "{args:?}");
        }
        // macOS reports /tmp as /private/tmp.
        download(&mut e, 104, "/private/tmp/x");
        let out = e.handle(&exec(1_400, 105, 100, "/bin/sh", &["sh", "/tmp/x"]));
        let ran = accesses(&out, "/private/tmp/x");
        assert_eq!(ran.len(), 1);
        assert!(ran[0].protected.is_some());
        assert_eq!(e.session(&id).unwrap().alerts.len(), 3);
    }

    #[test]
    fn a_downloaded_program_run_directly_carries_the_hit() {
        let mut e = engine();
        start_claude(&mut e);
        download(&mut e, 101, "/tmp/payload");
        let out = e.handle(&exec(1_300, 102, 100, "/tmp/payload", &["payload"]));
        let ran = accesses(&out, "/tmp/payload");
        assert_eq!(ran.len(), 1, "one access, not two");
        assert!(ran[0].protected.is_some());
    }

    #[test]
    fn a_downloaded_data_file_given_to_a_script_is_not_flagged() {
        let mut e = strict_engine();
        let id = start_claude(&mut e);
        download(&mut e, 101, "/Users/me/code/app/data.json");
        // The script is `analyze.py`; `data.json` is only what it reads.
        for (pid, exe, args) in [
            (
                102,
                "/usr/bin/python3",
                &["python3", "analyze.py", "data.json"][..],
            ),
            (
                103,
                "/usr/local/bin/node",
                &["node", "-r", "dotenv/config", "app.js", "data.json"][..],
            ),
            (104, "/bin/sh", &["sh", "-c", "wc -l", "data.json"][..]),
            (
                105,
                "/usr/bin/python3",
                &["python3", "-m", "json.tool", "data.json"][..],
            ),
        ] {
            let out = e.handle(&exec(1_300 + i64::from(pid), pid, 100, exe, args));
            assert!(out.freeze.is_none(), "{args:?} froze the session");
            assert!(
                accesses(&out, "/Users/me/code/app/data.json").is_empty(),
                "{args:?}"
            );
        }
        assert!(e.session(&id).unwrap().alerts.is_empty());
    }

    #[test]
    fn running_something_else_is_not_flagged() {
        let mut e = engine();
        let id = start_claude(&mut e);
        // Nothing downloaded yet.
        let out = e.handle(&exec(1_050, 99, 100, "/bin/sh", &["sh", "/tmp/.r"]));
        assert!(accesses(&out, "/tmp/.r").is_empty());
        download(&mut e, 101, "/tmp/.r");
        // A different file, a non-interpreter, and `-c` text are all fine.
        for (pid, exe, args) in [
            (102, "/bin/sh", &["sh", "build.sh"][..]),
            (103, "/bin/cat", &["cat", "/tmp/.r"][..]),
            (104, "/bin/sh", &["sh", "-c", "echo hi"][..]),
        ] {
            let out = e.handle(&exec(1_300 + i64::from(pid), pid, 100, exe, args));
            assert!(out.freeze.is_none());
        }
        assert!(e.session(&id).unwrap().alerts.is_empty());
    }

    #[test]
    fn only_download_programs_in_a_session_count_as_downloads() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::Fork {
            ts: 1_100,
            parent: 100,
            child: 101,
        });
        e.handle(&exec(1_101, 101, 100, "/usr/bin/git", &["git", "pull"]));
        e.handle(&file_by(
            1_150,
            101,
            "/usr/bin/git",
            AccessKind::Write,
            "/tmp/x",
        ));
        // curl outside any session.
        e.handle(&file_by(
            1_160,
            900,
            "/usr/bin/curl",
            AccessKind::Write,
            "/tmp/y",
        ));
        for (pid, file) in [(102, "/tmp/x"), (103, "/tmp/y")] {
            let out = e.handle(&exec(1_200, pid, 100, "/bin/sh", &["sh", file]));
            assert!(accesses(&out, file).is_empty(), "{file}");
        }
        assert!(e.session(&id).unwrap().alerts.is_empty());
    }

    #[test]
    fn remembered_downloads_are_capped_and_forget_the_oldest() {
        let mut e = engine();
        let id = start_claude(&mut e);
        for i in 0..(DOWNLOADS_CAP as i64 + 10) {
            e.handle(&file_by(
                2_000 + i,
                100,
                "/usr/bin/curl",
                AccessKind::Write,
                &format!("/tmp/d{i}"),
            ));
        }
        assert_eq!(e.session(&id).unwrap().downloaded.len(), DOWNLOADS_CAP);
        let out = e.handle(&exec(9_000, 101, 100, "/bin/sh", &["sh", "/tmp/d0"]));
        assert!(accesses(&out, "/tmp/d0").is_empty(), "oldest was forgotten");
        let out = e.handle(&exec(9_001, 102, 100, "/bin/sh", &["sh", "/tmp/d73"]));
        assert_eq!(accesses(&out, "/tmp/d73").len(), 1);
    }

    #[test]
    fn a_launched_agent_gets_a_session_and_connections_are_recorded() {
        let mut e = engine();
        let events = e.begin_session(
            200,
            1,
            "/opt/bin/mytool",
            &["mytool".to_string(), "--go".to_string()],
            Some("/Users/me/code/app".into()),
            5_000,
        );
        let id = match &events[0] {
            LiveEvent::SessionStarted(info) => {
                assert_eq!(
                    info.agent, "mytool",
                    "no rule matches: named after the program"
                );
                info.id
            }
            other => panic!("expected a session, got {other:?}"),
        };
        assert_eq!(e.session_of(200), Some(id));

        let out = e.connection(5_100, 200, "api.example.com:443", None);
        assert!(out.freeze.is_none());
        let [LiveEvent::Access(a)] = &out.events[..] else {
            panic!("one access expected: {:?}", out.events);
        };
        assert_eq!(
            (a.kind, a.path.as_str()),
            (AccessKind::Connect, "api.example.com:443")
        );
        assert!(a.protected.is_none());

        let hold = RuleHit {
            rule: "Unknown outbound host".into(),
            action: RuleAction::Pause,
        };
        let out = e.connection(5_200, 200, "evil.example:443", Some(hold));
        assert!(
            out.freeze.is_none(),
            "a held connection doesn't freeze the process"
        );
        let s = e.session(&id).unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(
            s.paths["evil.example:443"].protected.as_deref(),
            Some("Unknown outbound host")
        );
        assert_eq!(
            s.paths["api.example.com:443"].counts[&AccessKind::Connect],
            1
        );
        // A pid outside any session is ignored.
        assert!(e
            .connection(5_300, 999, "x.example:443", None)
            .events
            .is_empty());
    }

    #[test]
    fn a_launched_agent_that_matches_a_rule_takes_its_name() {
        let mut e = engine();
        let events = e.begin_session(300, 1, CLAUDE, &["claude".to_string()], None, 1_000);
        let LiveEvent::SessionStarted(info) = &events[0] else {
            panic!("{events:?}");
        };
        assert_eq!(info.agent, "Claude Code");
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
    fn secrets_pause_the_session_by_default() {
        let mut e = engine();
        start_claude(&mut e);
        for (n, path) in [
            "/Users/me/code/app/.env",
            "/Users/me/.ssh/id_rsa",
            "/Users/me/.aws/credentials",
        ]
        .into_iter()
        .enumerate()
        {
            let mut e = engine();
            start_claude(&mut e);
            let out = e.handle(&file(1_200 + n as i64, 100, AccessKind::Read, path));
            assert!(out.freeze.is_some(), "{path}");
        }
        // An example file is not a secret.
        let out = e.handle(&file(
            1_500,
            100,
            AccessKind::Read,
            "/Users/me/code/app/.env.example",
        ));
        assert!(out.freeze.is_none());
    }

    #[test]
    fn protected_access_alerts_and_pause_rules_request_a_freeze() {
        let mut e = engine();
        let id = start_claude(&mut e);
        let out = e.handle(&file(1_200, 100, AccessKind::Read, "/Users/me/.npmrc"));
        assert!(out.freeze.is_none(), "this default rule only alerts");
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
            s.paths["/Users/me/.npmrc"].protected.as_deref(),
            Some("Registry and git tokens")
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
    fn restored_processes_close_at_the_last_observed_activity() {
        let mut e = engine();
        let id = start_claude(&mut e);
        e.handle(&SensorEvent::Fork {
            ts: 2_000,
            parent: 100,
            child: 101,
        });
        e.handle(&SensorEvent::Exit {
            ts: 3_000,
            pid: 101,
        });
        e.handle(&SensorEvent::Fork {
            ts: 4_000,
            parent: 100,
            child: 102,
        });
        e.handle(&file(2_500, 100, AccessKind::Read, "/project/notes.txt"));
        e.close_restored();
        let session = e.session(&id).unwrap();
        assert_eq!(session.info.ended_at, Some(4_000));
        let exits: Vec<_> = session
            .processes
            .iter()
            .map(|p| (p.pid, p.exited_at))
            .collect();
        assert_eq!(
            exits,
            [(100, Some(4_000)), (101, Some(3_000)), (102, Some(4_000))]
        );
        assert!(e.close_restored().is_empty());
    }

    #[test]
    fn a_late_session_end_leaves_a_reused_pid_with_its_current_owner() {
        let mut e = engine();
        let old = start_claude(&mut e);
        for event in e.start_session(
            "Codex".into(),
            100,
            50,
            "/bin/codex",
            &[],
            None,
            2_000,
            false,
        ) {
            e.apply(&event);
        }
        let current = e.session_of(100).unwrap();
        assert_ne!(current, old);
        e.apply(&LiveEvent::SessionEnded {
            session_id: old,
            ts: 1_500,
        });
        assert_eq!(e.session_of(100), Some(current));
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
            size: None,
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
    fn ended_sessions_are_dropped_oldest_first_once_they_hold_too_much() {
        let mut e = engine();
        let mut ids = Vec::new();
        for n in 0..7 {
            let pid = 100 + n;
            let ts = 1_000 * (i64::from(n) + 1);
            let out = e.handle(&exec(ts, pid, 50, CLAUDE, &["claude"]));
            let LiveEvent::SessionStarted(info) = &out.events[0] else {
                panic!("expected a session, got {:?}", out.events[0]);
            };
            ids.push(info.id);
            if n < 6 {
                for i in 0..100 {
                    let path = format!("/Users/me/code/s{n}/f{i}");
                    e.handle(&file(ts + 1 + i64::from(i), pid, AccessKind::Read, &path));
                }
                e.handle(&SensorEvent::Exit { ts: ts + 500, pid });
            }
            if n == 0 {
                // Room for two sessions like this one, and not three.
                let weight = e.session(&ids[0]).unwrap().weight();
                assert!(weight >= 100, "weight {weight}");
                e.ended_weight_budget = 2 * weight + weight / 2;
            }
        }
        // Each new session trims the ended ones before it: 0, 1, 2 and 3 went.
        let kept: Vec<bool> = ids.iter().map(|id| e.session(id).is_some()).collect();
        assert_eq!(kept, [false, false, false, false, true, true, true]);
        // The newest ended session stays however big it is.
        e.ended_weight_budget = 1;
        e.handle(&exec(9_000, 200, 50, CLAUDE, &["claude"]));
        assert!(e.session(&ids[5]).is_some(), "newest ended session kept");
        assert!(e.session(&ids[4]).is_none());
    }

    #[test]
    fn exited_processes_are_capped_but_counted() {
        let mut e = engine();
        let id = start_claude(&mut e);
        let n = 6_000;
        for i in 0..n {
            let pid = 1_000 + i;
            let ts = 2_000 + i64::from(i);
            e.handle(&SensorEvent::Fork {
                ts,
                parent: 100,
                child: pid,
            });
            e.handle(&SensorEvent::Exit { ts, pid });
        }
        e.handle(&SensorEvent::Fork {
            ts: 9_000,
            parent: 100,
            child: 99_999,
        });
        e.handle(&file(9_001, 99_999, AccessKind::Read, "/Users/me/code/a"));
        let s = e.session(&id).unwrap();
        assert!(
            s.processes.len() <= 2 * EXITED_PROCESSES_CAP + s.live_pids().len(),
            "{} kept",
            s.processes.len()
        );
        assert_eq!(s.summary().processes, u64::from(n as u32) + 2);
        assert_eq!(s.live_pids(), vec![100, 99_999]);
        assert!(
            s.processes.iter().any(|p| p.pid == 1_000 + n - 1),
            "newest kept"
        );
        assert_eq!(s.paths["/Users/me/code/a"].processes.len(), 1);
    }

    #[test]
    fn running_totals_match_the_stored_paths() {
        let mut e = engine();
        let id = start_claude(&mut e);
        let mut ts = 2_000;
        // Past the cap, so some new paths are counted as dropped.
        for i in 0..PATHS_CAP + 10 {
            ts += 1;
            e.handle(&file(
                ts,
                100,
                AccessKind::Read,
                &format!("/Users/me/code/f{i}"),
            ));
        }
        e.handle(&file(ts + 1, 100, AccessKind::Write, "/Users/me/code/f1"));
        e.handle(&SensorEvent::File {
            ts: ts + 2,
            pid: 100,
            ppid: 50,
            executable: CLAUDE.into(),
            kind: AccessKind::Rename,
            path: "/Users/me/code/f2".into(),
            to_path: Some("/Users/me/clients/acme/f2".into()),
            is_dir: false,
            refused: false,
            size: None,
        });
        let s = e.session(&id).unwrap();
        let mut recount = BTreeMap::new();
        for stats in s.paths.values() {
            for (kind, n) in &stats.counts {
                *recount.entry(*kind).or_insert(0u64) += u64::from(*n);
            }
        }
        assert!(s.dropped_paths > 0);
        assert_eq!(s.summary().totals, recount);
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
            size: None,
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
}
