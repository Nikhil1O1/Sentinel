//! Shared state between the sensor thread and the web server: the engine,
//! the journal and the live broadcast.
//!
//! The sensor thread may be answering Linux fanotify permission events, so
//! nothing it calls may open a file: journal and frozen-pid writes go to a
//! writer thread over a channel. Events are published while the engine lock
//! is held, so the journal and the live stream see them in the order the
//! engine applied them.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;

use sentinel_core::freeze::{self, Signal};
use sentinel_core::journal::Journal;
use sentinel_core::{Engine, FreezeRequest, Ledger};
use sentinel_model::{now_ms, LiveEvent, RuleAction, RuleHit, SessionId};
use sentinel_sensor::{RunningProcess, SensorEvent};
use serde::Serialize;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// "live", "replay", "demo" or "journal".
    pub mode: &'static str,
    pub watching: bool,
    pub message: Option<String>,
    /// Pause rules actually freeze processes (off for replays and demos).
    pub freeze_enabled: bool,
    pub unparsed: u64,
    pub version: &'static str,
    pub platform: &'static str,
}

/// Pids Sentinel has stopped, across all sessions, kept outside the hub so
/// the panic hook can thaw them.
static FROZEN: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// Thaw every process Sentinel stopped. Safe to call from a panic hook.
pub fn thaw_all_frozen() {
    let pids: Vec<i32> = match FROZEN.lock() {
        Ok(mut f) => std::mem::take(&mut *f).into_iter().collect(),
        Err(e) => std::mem::take(&mut *e.into_inner()).into_iter().collect(),
    };
    let _ = freeze::signal_all(&pids, Signal::Continue);
}

/// Thaw pids recorded by a previous run that didn't exit cleanly.
pub fn thaw_from_file(path: &std::path::Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let pids: Vec<i32> = serde_json::from_str(&text).unwrap_or_default();
    if !pids.is_empty() {
        eprintln!(
            "sentinel: resuming {} processes left frozen by a previous run",
            pids.len()
        );
        let _ = freeze::signal_all(&pids, Signal::Continue);
    }
    let _ = std::fs::remove_file(path);
}

/// What [`Hub::release`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Released {
    Yes,
    NotPaused,
    /// Paused again, on a different access than the one given.
    PausedAgain,
}

enum LedgerMsg {
    Event(LiveEvent),
    /// Answered once everything sent before it has been applied; only tests
    /// ask (`sync_ledger`).
    #[cfg_attr(not(test), allow(dead_code))]
    Sync(mpsc::Sender<()>),
}

enum Write {
    Event(LiveEvent),
    Frozen(Vec<i32>),
    Flush(mpsc::Sender<()>),
}

pub struct Hub {
    engine: Mutex<Engine>,
    /// Every path any session touched. Separate from the engine so that
    /// answering a query never holds up the sensor (or, on Linux, a gated
    /// open); a thread applies events to it a batch at a time.
    ledger: Arc<Mutex<Ledger>>,
    ledger_tx: Mutex<mpsc::Sender<LedgerMsg>>,
    writer: Option<Mutex<mpsc::Sender<Write>>>,
    tx: broadcast::Sender<LiveEvent>,
    status: Mutex<Status>,
    freeze_enabled: bool,
    /// Pids stopped per session.
    frozen: Mutex<HashMap<SessionId, BTreeSet<i32>>>,
}

impl Hub {
    pub fn new(engine: Engine, mode: &'static str, freeze: bool) -> Arc<Self> {
        let ledger = Ledger::new(engine.shared_config());
        Self::build(engine, ledger, None, mode, freeze)
    }

    /// A hub over an engine and ledger both restored from the journal.
    pub fn restored(engine: Engine, ledger: Ledger, mode: &'static str, freeze: bool) -> Arc<Self> {
        Self::build(engine, ledger, None, mode, freeze)
    }

    /// A hub that journals every event and records frozen pids in
    /// `frozen_file`, both from a background writer thread.
    pub fn with_journal(
        engine: Engine,
        ledger: Ledger,
        journal: Journal,
        frozen_file: PathBuf,
        freeze: bool,
    ) -> Arc<Self> {
        Self::build(engine, ledger, Some((journal, frozen_file)), "live", freeze)
    }

    fn build(
        engine: Engine,
        ledger: Ledger,
        journal: Option<(Journal, PathBuf)>,
        mode: &'static str,
        freeze: bool,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(4096);
        let ledger = Arc::new(Mutex::new(ledger));
        let (ltx, lrx) = mpsc::channel();
        let fed = Arc::clone(&ledger);
        std::thread::spawn(move || ledger_loop(fed, lrx));
        let writer = journal.map(|(journal, frozen_file)| {
            let (wtx, wrx) = mpsc::channel();
            std::thread::spawn(move || write_loop(journal, frozen_file, wrx));
            Mutex::new(wtx)
        });
        Arc::new(Self {
            engine: Mutex::new(engine),
            ledger,
            ledger_tx: Mutex::new(ltx),
            writer,
            tx,
            status: Mutex::new(Status {
                mode,
                watching: false,
                message: None,
                freeze_enabled: freeze,
                unparsed: 0,
                version: env!("CARGO_PKG_VERSION"),
                platform: std::env::consts::OS,
            }),
            freeze_enabled: freeze,
            frozen: Mutex::new(HashMap::new()),
        })
    }

    pub fn engine(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The ledger of everything sessions touched. Held only while a query
    /// walks it, never together with the engine.
    pub fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until the ledger has applied everything published so far.
    #[cfg(test)]
    pub fn sync_ledger(&self) {
        let (done_tx, done_rx) = mpsc::channel();
        let sent = self
            .ledger_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(LedgerMsg::Sync(done_tx))
            .is_ok();
        if sent {
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        }
    }

    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn freeze_enabled(&self) -> bool {
        self.freeze_enabled
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.tx.subscribe()
    }

    pub fn set_watching(&self, watching: bool, message: Option<String>) {
        {
            let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.watching = watching;
            s.message.clone_from(&message);
        }
        let _ = self.tx.send(LiveEvent::SensorStatus {
            running: watching,
            message,
        });
    }

    pub fn count_unparsed(&self) {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unparsed += 1;
    }

    pub fn handle(&self, event: &SensorEvent) {
        let mut engine = self.engine();
        let out = engine.handle(event);
        let mut events = out.events;
        // Processes that join a frozen session (forked just before the
        // freeze, reported late) are frozen too.
        if self.freeze_enabled {
            for e in &events {
                if let LiveEvent::ProcessStarted(p) = e {
                    if engine
                        .session(&p.session_id)
                        .is_some_and(|s| s.paused.is_some())
                    {
                        let _ = self.stop(p.session_id, &[p.pid]);
                    }
                }
            }
        }
        if let Some(request) = out.freeze {
            // An open the OS already refused needs no freeze; every other
            // pause or block hit does.
            let refused = request.access.refused;
            if !refused {
                events.push(self.freeze(&mut engine, request));
            }
        }
        self.publish_locked(&events);
    }

    /// Publish events already applied to the engine (seeding, restore).
    pub fn publish(&self, events: &[LiveEvent]) {
        let _engine = self.engine();
        self.publish_locked(events);
    }

    /// Start a session for an agent Sentinel launched itself, and publish it.
    pub fn begin_session(
        &self,
        pid: i32,
        ppid: i32,
        executable: &str,
        args: &[String],
        cwd: Option<String>,
    ) -> Option<SessionId> {
        let mut engine = self.engine();
        let events = engine.begin_session(pid, ppid, executable, args, cwd, now_ms());
        self.publish_locked(&events);
        match events.first() {
            Some(LiveEvent::SessionStarted(info)) => Some(info.id),
            _ => None,
        }
    }

    /// Record a network connection by the agent session `pid` belongs to;
    /// `hold` flags one that is waiting for the user.
    pub fn connection(&self, pid: i32, target: &str, hold: Option<RuleHit>) {
        let mut engine = self.engine();
        let out = engine.connection(now_ms(), pid, target, hold);
        self.publish_locked(&out.events);
    }

    /// Seed from a snapshot taken once the source is live, for agents that
    /// started while it was starting up. A listed process may have exited,
    /// and had its exit handled, before this runs; those are ended again.
    pub fn seed_late(&self, running: &[RunningProcess]) {
        let seeded = {
            let mut engine = self.engine();
            let seeded = engine.seed(running);
            self.publish_locked(&seeded);
            seeded
        };
        for event in &seeded {
            if let LiveEvent::ProcessStarted(p) = event {
                if !same_process(p.pid, p.started_at) {
                    self.handle(&SensorEvent::Exit {
                        ts: now_ms(),
                        pid: p.pid,
                    });
                }
            }
        }
    }

    fn publish_locked(&self, events: &[LiveEvent]) {
        {
            let ledger = self.ledger_tx.lock().unwrap_or_else(|e| e.into_inner());
            for event in events {
                if matches!(event, LiveEvent::Access(_) | LiveEvent::SessionStarted(_)) {
                    let _ = ledger.send(LedgerMsg::Event(event.clone()));
                }
            }
        }
        if let Some(writer) = &self.writer {
            let writer = writer.lock().unwrap_or_else(|e| e.into_inner());
            for event in events {
                let _ = writer.send(Write::Event(event.clone()));
            }
        }
        for event in events {
            let _ = self.tx.send(event.clone());
        }
    }

    /// Wait until everything published so far is on disk.
    pub fn flush(&self) {
        if let Some(writer) = &self.writer {
            let (done_tx, done_rx) = mpsc::channel();
            let sent = writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(Write::Flush(done_tx))
                .is_ok();
            if sent {
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
        }
    }

    fn freeze(&self, engine: &mut Engine, mut request: FreezeRequest) -> LiveEvent {
        let result = if self.freeze_enabled {
            // Freeze only processes still the ones recorded: a pid that
            // exited unnoticed may now belong to something else.
            if let Some(s) = engine.session(&request.session_id) {
                let started: HashMap<i32, i64> = s
                    .live_processes()
                    .into_iter()
                    .map(|p| (p.pid, p.started_at))
                    .collect();
                request
                    .pids
                    .retain(|pid| started.get(pid).is_none_or(|&t| same_process(*pid, t)));
            }
            if request.pids.is_empty() {
                Err("none of its processes are still running".to_string())
            } else {
                self.stop(request.session_id, &request.pids)
            }
        } else {
            Ok(())
        };
        engine.paused(request, result)
    }

    fn stop(&self, session: SessionId, pids: &[i32]) -> Result<(), String> {
        // Windows counts suspends, so a pid stopped twice would stay frozen
        // after one resume; stop each pid once.
        let new: Vec<i32> = {
            let all = FROZEN.lock().unwrap_or_else(|e| e.into_inner());
            pids.iter().filter(|p| !all.contains(p)).copied().collect()
        };
        let result = freeze::signal_all(&new, Signal::Stop)
            .map(|_| ())
            .map_err(|e| e.to_string());
        if result.is_ok() {
            self.frozen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(session)
                .or_default()
                .extend(pids);
            FROZEN
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(pids);
            self.save_frozen();
        }
        result
    }

    fn save_frozen(&self) {
        if let Some(writer) = &self.writer {
            let pids = FROZEN
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .copied()
                .collect();
            let _ = writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(Write::Frozen(pids));
        }
    }

    /// Decide an access before it happens (Linux): refuse it when a process
    /// in a watched session opens a path under a `block` rule. Under a
    /// `pause` rule the session is stopped before the open is answered, so
    /// the open returns into a frozen process instead of one that has read
    /// the file and moved on; the engine records the pause when the event
    /// arrives, and finds those pids already frozen.
    pub fn gate(&self, event: &SensorEvent) -> bool {
        let SensorEvent::File {
            pid,
            ppid,
            path,
            kind,
            ..
        } = event
        else {
            return true;
        };
        let engine = self.engine();
        let Some(id) = engine.session_of(*pid).or_else(|| engine.session_of(*ppid)) else {
            return true;
        };
        match engine.config().protected(path, *kind).map(|hit| hit.action) {
            Some(RuleAction::Block) => false,
            Some(RuleAction::Pause) if self.freeze_enabled => {
                if let Some(s) = engine.session(&id).filter(|s| s.paused.is_none()) {
                    let pids: BTreeSet<i32> = s
                        .live_processes()
                        .into_iter()
                        .filter(|p| same_process(p.pid, p.started_at))
                        .map(|p| p.pid)
                        .chain([*pid])
                        .collect();
                    let pids: Vec<i32> = pids.into_iter().collect();
                    // A failure is reported by the engine's own freeze.
                    let _ = self.stop(id, &pids);
                }
                true
            }
            _ => true,
        }
    }

    /// Thaw (or kill) a paused session. With `paused_at`, only if it is still
    /// paused on the access at that time: the one the person deciding saw.
    pub fn release(
        &self,
        id: &SessionId,
        kill: bool,
        paused_at: Option<i64>,
    ) -> Result<Released, String> {
        let mut engine = self.engine();
        let Some(session) = engine.session(id) else {
            return Ok(Released::NotPaused);
        };
        let Some(access) = &session.paused else {
            return Ok(Released::NotPaused);
        };
        if paused_at.is_some_and(|ts| ts != access.ts) {
            return Ok(Released::PausedAgain);
        }
        // Kill only processes still the ones recorded: a pid that exited
        // unnoticed may now belong to something else.
        let live: Vec<i32> = session
            .live_processes()
            .into_iter()
            .filter(|p| same_process(p.pid, p.started_at))
            .map(|p| p.pid)
            .collect();
        let frozen: Vec<i32> = self
            .frozen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if self.freeze_enabled {
            if kill {
                // Errors mean the processes are already gone.
                let _ = freeze::signal_all(&live, Signal::Kill);
            }
            // Killed processes are still stopped; SIGCONT lets them die.
            let _ = freeze::signal_all(&frozen, Signal::Continue);
            let mut all = FROZEN.lock().unwrap_or_else(|e| e.into_inner());
            frozen.iter().for_each(|pid| {
                all.remove(pid);
            });
            drop(all);
            self.save_frozen();
        }
        let event = LiveEvent::SessionResumed {
            session_id: *id,
            ts: now_ms(),
            how: if kill { "killed" } else { "resumed" }.to_string(),
        };
        engine.apply(&event);
        self.publish_locked(&[event]);
        Ok(Released::Yes)
    }

    /// Thaw every paused session; called on shutdown so nothing stays frozen.
    pub fn release_all(&self) {
        let paused: Vec<SessionId> = self
            .engine()
            .sessions()
            .filter(|s| s.paused.is_some())
            .map(|s| s.info.id)
            .collect();
        for id in paused {
            let _ = self.release(&id, false, None);
        }
        thaw_all_frozen();
        self.save_frozen();
    }
}

/// Whether `pid` is still the process that was recorded as starting at
/// `started_at` (ms): a reused pid belongs to a process that started later.
fn same_process(pid: i32, started_at: i64) -> bool {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid as u32);
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    system
        .process(pid)
        // Start times have one-second resolution.
        .is_some_and(|p| (p.start_time() as i64) * 1000 <= started_at + 1000)
}

/// Apply events to the ledger in batches, so a burst of accesses takes the
/// ledger's lock once, and a query waits for at most one batch.
fn ledger_loop(ledger: Arc<Mutex<Ledger>>, rx: mpsc::Receiver<LedgerMsg>) {
    const BATCH: usize = 1024;
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(m) => batch.push(m),
                Err(_) => break,
            }
        }
        let mut done = Vec::new();
        {
            let mut ledger = ledger.lock().unwrap_or_else(|e| e.into_inner());
            for msg in batch {
                match msg {
                    // A bug in the ledger must not stop it taking later events.
                    LedgerMsg::Event(event) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            ledger.apply(&event)
                        }));
                    }
                    LedgerMsg::Sync(tx) => done.push(tx),
                }
            }
        }
        for tx in done {
            let _ = tx.send(());
        }
    }
}

fn write_loop(mut journal: Journal, frozen_file: PathBuf, rx: mpsc::Receiver<Write>) {
    let mut failed = false;
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Write::Event(event)) => {
                if let Err(e) = journal.append(&event) {
                    if !failed {
                        eprintln!("sentinel: journal write failed: {e}");
                    }
                    failed = true;
                }
            }
            Ok(Write::Frozen(pids)) => {
                let result = if pids.is_empty() {
                    match std::fs::remove_file(&frozen_file) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                        _ => Ok(()),
                    }
                } else {
                    let tmp = frozen_file.with_extension("tmp");
                    std::fs::write(&tmp, serde_json::to_vec(&pids).unwrap_or_default())
                        .and_then(|_| std::fs::rename(&tmp, &frozen_file))
                };
                if let Err(e) = result {
                    eprintln!("sentinel: could not record frozen processes: {e}");
                }
            }
            Ok(Write::Flush(done)) => {
                let _ = journal.flush();
                let _ = done.send(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = journal.flush();
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = journal.flush();
                return;
            }
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use sentinel_core::config::{ConfigFile, ProtectRule};
    use sentinel_core::ledger::{Filter, Shape};
    use sentinel_core::Config;
    use sentinel_model::AccessKind;

    fn pausing_config() -> Config {
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Clients".into(),
                paths: vec!["/clients/**".into()],
                except: vec![],
                kinds: vec![],
                action: RuleAction::Pause,
            }],
            ..Default::default()
        };
        Config::compile(file, "/home/me").unwrap()
    }

    fn hub(freeze: bool) -> Arc<Hub> {
        Hub::new(Engine::new(pausing_config()), "test", freeze)
    }

    /// Sensors stamp events with the wall clock, which freezing checks
    /// against each process's real start time.
    fn exec(pid: i32, ppid: i32, exe: &str) -> SensorEvent {
        SensorEvent::Exec {
            ts: now_ms(),
            pid,
            ppid,
            executable: exe.into(),
            args: vec![exe.into()],
            cwd: None,
        }
    }

    /// A process that idles for a while.
    fn sleeper() -> std::process::Child {
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("ping");
            c.args(["-n", "30", "127.0.0.1"]);
            c
        } else {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            c
        };
        cmd.stdout(std::process::Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn freezes_on_pause_hit_and_late_children_then_resumes() {
        let mut agent = sleeper();
        let mut child = sleeper();
        let (a, c) = (agent.id() as i32, child.id() as i32);
        let h = hub(true);
        h.handle(&exec(a, 1, "/usr/local/bin/claude"));
        h.handle(&SensorEvent::File {
            ts: now_ms(),
            pid: a,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/clients/x".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        });
        let id = h.engine().sessions().next().unwrap().info.id;
        assert!(h.engine().session(&id).unwrap().paused.is_some());
        // A child reported after the freeze is stopped too.
        h.handle(&SensorEvent::Fork {
            ts: now_ms(),
            parent: a,
            child: c,
        });
        assert!(h.frozen.lock().unwrap()[&id].contains(&c));
        // Reported again: already frozen, so it isn't stopped a second time.
        h.handle(&SensorEvent::Fork {
            ts: 4,
            parent: a,
            child: c,
        });
        assert_eq!(h.release(&id, false, None).unwrap(), Released::Yes);
        assert!(h.engine().session(&id).unwrap().paused.is_none());
        assert_eq!(
            h.release(&id, false, None).unwrap(),
            Released::NotPaused,
            "not paused any more"
        );
        for p in [&mut agent, &mut child] {
            p.kill().unwrap();
            p.wait().unwrap();
        }
    }

    #[cfg(unix)]
    /// Whether the child `pid` is stopped, waiting up to `wait`.
    fn stopped_within(pid: i32, wait: Duration) -> bool {
        let deadline = std::time::Instant::now() + wait;
        loop {
            let mut status = 0;
            // SAFETY: plain syscall on our own child.
            let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WUNTRACED) };
            if r == pid && libc::WIFSTOPPED(status) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    #[test]
    fn late_seeding_adds_running_processes_but_not_exited_ones() {
        let mut agent = sleeper();
        let mut gone = std::process::Command::new("true").spawn().unwrap();
        gone.wait().unwrap();
        let (a, g) = (agent.id() as i32, gone.id() as i32);
        let h = hub(false);
        h.handle(&exec(a, 1, "/usr/local/bin/claude"));
        // The snapshot listed `g`, but it exited (and its exit was handled)
        // before the snapshot was seeded.
        let listed = |pid| RunningProcess {
            pid,
            ppid: a,
            executable: "/bin/sleep".into(),
            args: vec![],
            cwd: None,
            started_at: now_ms() - 1_000,
        };
        h.seed_late(&[listed(g)]);
        assert_eq!(h.engine().session_of(g), None);
        let mut child = sleeper();
        let c = child.id() as i32;
        h.seed_late(&[listed(c)]);
        assert!(h.engine().session_of(c).is_some());
        agent.kill().unwrap();
        child.kill().unwrap();
        let _ = agent.wait();
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn freeze_skips_a_pid_now_owned_by_another_program() {
        let mut agent = sleeper();
        let mut other = sleeper();
        let (a, o) = (agent.id() as i32, other.id() as i32);
        let h = hub(true);
        let now = now_ms();
        h.handle(&SensorEvent::Exec {
            ts: now,
            pid: a,
            ppid: 1,
            executable: "/usr/local/bin/claude".into(),
            args: vec!["claude".into()],
            cwd: None,
        });
        // The agent forked `o` an hour ago; that child's exit was missed and
        // the pid now belongs to a program that started just now.
        h.handle(&SensorEvent::Fork {
            ts: now - 3_600_000,
            parent: a,
            child: o,
        });
        h.handle(&SensorEvent::File {
            ts: now,
            pid: a,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/clients/x".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        });
        assert!(
            stopped_within(a, Duration::from_secs(2)),
            "the agent is frozen"
        );
        let other_stopped = stopped_within(o, Duration::from_millis(300));
        let id = h.engine().sessions().next().unwrap().info.id;
        h.release(&id, false, None).unwrap();
        for p in [&mut agent, &mut other] {
            p.kill().unwrap();
            p.wait().unwrap();
        }
        assert!(!other_stopped, "an unrelated program was frozen");
    }

    #[test]
    fn gate_only_refuses_block_rules_inside_sessions() {
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Keys".into(),
                paths: vec!["/keys/**".into()],
                except: vec![],
                kinds: vec![],
                action: RuleAction::Block,
            }],
            ..Default::default()
        };
        let h = Hub::new(
            Engine::new(Config::compile(file, "/home/me").unwrap()),
            "test",
            false,
        );
        h.handle(&exec(500, 1, "/usr/local/bin/claude"));
        let open = |pid| SensorEvent::File {
            ts: 2,
            pid,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/keys/k".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        };
        assert!(!h.gate(&open(500)));
        assert!(h.gate(&open(600)), "not an agent process");
    }
    #[cfg(unix)]
    #[test]
    fn a_pause_hit_is_frozen_before_the_open_is_answered() {
        let mut agent = sleeper();
        let a = agent.id() as i32;
        let h = hub(true);
        h.handle(&exec(a, 1, "/usr/local/bin/claude"));
        let open = SensorEvent::File {
            ts: now_ms(),
            pid: a,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/clients/x".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        };
        assert!(h.gate(&open), "a pause rule lets the open through");
        assert!(stopped_within(a, Duration::from_secs(2)));
        // The event that follows records the pause without stopping again.
        h.handle(&open);
        let id = h.engine().sessions().next().unwrap().info.id;
        assert!(h.engine().session(&id).unwrap().paused.is_some());
        assert_eq!(h.release(&id, false, None).unwrap(), Released::Yes);
        assert!(!state_of(a).starts_with('T'), "resumed");
        agent.kill().unwrap();
        agent.wait().unwrap();
    }

    #[cfg(unix)]
    /// The one-letter process state from `ps`, e.g. "T" for stopped.
    fn state_of(pid: i32) -> String {
        let out = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[cfg(unix)]
    #[test]
    fn thaw_from_file_resumes_recorded_pids_and_removes_the_file() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        freeze::signal_all(&[pid], Signal::Stop).unwrap();
        assert!(stopped_within(pid, Duration::from_secs(2)));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("frozen.json");
        std::fs::write(&file, format!("[{pid}]")).unwrap();

        thaw_from_file(&file);
        assert!(!file.exists());
        std::thread::sleep(Duration::from_millis(200));
        assert!(!state_of(pid).starts_with('T'), "{}", state_of(pid));
        child.kill().unwrap();
        let _ = child.wait();

        // Unreadable, empty and garbled files are all harmless.
        thaw_from_file(&dir.path().join("missing.json"));
        std::fs::write(&file, "not json").unwrap();
        thaw_from_file(&file);
        assert!(!file.exists());
    }

    fn journaled_hub(dir: &std::path::Path, freeze: bool) -> (Arc<Hub>, PathBuf, PathBuf) {
        let (journal_path, frozen) = (dir.join("journal.jsonl"), dir.join("frozen.json"));
        let engine = Engine::new(pausing_config());
        let ledger = Ledger::new(engine.shared_config());
        let hub = Hub::with_journal(
            engine,
            ledger,
            Journal::open(&journal_path).unwrap(),
            frozen.clone(),
            freeze,
        );
        (hub, journal_path, frozen)
    }

    #[test]
    fn journaled_events_restore_the_session_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (h, journal_path, _) = journaled_hub(dir.path(), false);
        h.handle(&exec(4242, 1, "/usr/local/bin/claude"));
        h.handle(&SensorEvent::File {
            ts: now_ms(),
            pid: 4242,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/home/me/.aws/credentials".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        });
        h.flush();

        let mut restored = Engine::new(pausing_config());
        let mut restored_ledger = Ledger::new(restored.shared_config());
        let skipped = sentinel_core::journal::load(&journal_path, |e| {
            restored.apply(&e);
            restored_ledger.apply(&e);
        })
        .unwrap();
        assert_eq!(skipped, 0);
        let s = restored.sessions().next().expect("session restored");
        assert_eq!(s.info.agent, "Claude Code");
        assert_eq!(s.summary().alerts, 1);

        // What was recorded live and what the journal rebuilds agree.
        h.sync_ledger();
        let view = |l: &Ledger| {
            let v = l.view("/home/me", &Filter::default(), Shape::Map).unwrap();
            serde_json::to_value(v.node).unwrap()
        };
        let live = view(&h.ledger());
        assert_eq!(live["files"], 1);
        assert_eq!(live["hit"], 1);
        assert_eq!(live, view(&restored_ledger));
    }

    #[test]
    fn the_ledger_follows_what_is_published_without_the_engine_lock() {
        let h = hub(false);
        h.handle(&exec(4242, 1, "/usr/local/bin/claude"));
        h.handle(&SensorEvent::File {
            ts: now_ms(),
            pid: 4242,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/home/me/Pictures/a.jpg".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: Some(2_048),
        });
        h.sync_ledger();
        // Holding the engine does not stop a query.
        let _engine = h.engine();
        let v = h
            .ledger()
            .view("/home/me", &Filter::default(), Shape::Map)
            .unwrap();
        assert_eq!((v.node.files, v.node.bytes), (1, 2_048));
        assert_eq!(v.node.agents, ["Claude Code"]);
    }

    /// The pids recorded in `frozen_file`, once `holds(pids)` is true. The
    /// record is process-wide, so tests running in parallel add their own
    /// pids to it; each test only looks for its own.
    fn recorded_when(path: &std::path::Path, holds: impl Fn(&[i32]) -> bool) -> bool {
        for _ in 0..150 {
            let pids: Vec<i32> = std::fs::read_to_string(path)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
            if holds(&pids) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn frozen_pids_are_recorded_while_paused_and_cleared_on_release() {
        let mut agent = sleeper();
        let a = agent.id() as i32;
        let dir = tempfile::tempdir().unwrap();
        let (h, _, frozen) = journaled_hub(dir.path(), true);
        h.handle(&exec(a, 1, "/usr/local/bin/claude"));
        h.handle(&SensorEvent::File {
            ts: now_ms(),
            pid: a,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/clients/x".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        });
        let paused = recorded_when(&frozen, |p| p.contains(&a));
        let id = h.engine().sessions().next().unwrap().info.id;
        let released = h.release(&id, false, None).unwrap();
        let cleared = recorded_when(&frozen, |p| !p.contains(&a));
        agent.kill().unwrap();
        let _ = agent.wait();
        assert!(paused, "pause records the stopped pid");
        assert_eq!(released, Released::Yes);
        assert!(cleared, "resuming drops it from the record");
    }
}
