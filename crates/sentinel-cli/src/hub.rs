//! Shared state between the sensor thread and the web server: the engine,
//! the journal and the live broadcast.

use std::sync::{Arc, Mutex, MutexGuard};

use sentinel_core::freeze::{self, Signal};
use sentinel_core::journal::Journal;
use sentinel_core::{Engine, FreezeRequest};
use sentinel_model::{now_ms, LiveEvent, SessionId};
use sentinel_sensor::SensorEvent;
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

pub struct Hub {
    engine: Mutex<Engine>,
    journal: Option<Mutex<Journal>>,
    tx: broadcast::Sender<LiveEvent>,
    status: Mutex<Status>,
}

impl Hub {
    pub fn new(
        engine: Engine,
        journal: Option<Journal>,
        mode: &'static str,
        freeze: bool,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(4096);
        Arc::new(Self {
            engine: Mutex::new(engine),
            journal: journal.map(Mutex::new),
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
        })
    }

    pub fn engine(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        if let Some(request) = out.freeze {
            events.push(self.freeze(&mut engine, request));
        }
        drop(engine);
        self.publish(&events);
    }

    /// Events already applied to the engine (seeding, restore).
    pub fn publish(&self, events: &[LiveEvent]) {
        if events.is_empty() {
            return;
        }
        if let Some(journal) = &self.journal {
            let mut j = journal.lock().unwrap_or_else(|e| e.into_inner());
            for event in events {
                if let Err(e) = j.append(event) {
                    eprintln!("sentinel: journal write failed: {e}");
                    break;
                }
            }
        }
        for event in events {
            let _ = self.tx.send(event.clone());
        }
    }

    pub fn flush(&self) {
        if let Some(journal) = &self.journal {
            let _ = journal.lock().unwrap_or_else(|e| e.into_inner()).flush();
        }
    }

    fn freeze(&self, engine: &mut Engine, request: FreezeRequest) -> LiveEvent {
        let result = if self.status().freeze_enabled {
            freeze::signal_all(&request.pids, Signal::Stop)
                .map(|_| ())
                .map_err(|e| e.to_string())
        } else {
            Ok(())
        };
        engine.paused(request, result)
    }

    /// Decide an access before it happens (Linux): refuse it when a process
    /// in a watched session opens a path under a `block` rule.
    pub fn gate(&self, event: &SensorEvent) -> bool {
        let SensorEvent::File {
            pid, ppid, path, ..
        } = event
        else {
            return true;
        };
        let engine = self.engine();
        if engine
            .session_of(*pid)
            .or_else(|| engine.session_of(*ppid))
            .is_none()
        {
            return true;
        }
        engine
            .config()
            .protected(path)
            .is_none_or(|hit| hit.action != sentinel_model::RuleAction::Block)
    }

    /// Thaw (or kill) a paused session. Returns false if it isn't paused.
    pub fn release(&self, id: &SessionId, kill: bool) -> Result<bool, String> {
        let mut engine = self.engine();
        let Some(session) = engine.session(id) else {
            return Ok(false);
        };
        if session.paused.is_none() {
            return Ok(false);
        }
        let pids = session.live_pids();
        if self.status().freeze_enabled {
            if kill {
                freeze::signal_all(&pids, Signal::Kill).map_err(|e| e.to_string())?;
            }
            // Killed processes are already stopped; SIGCONT lets them die.
            freeze::signal_all(&pids, Signal::Continue).map_err(|e| e.to_string())?;
        }
        let event = LiveEvent::SessionResumed {
            session_id: *id,
            ts: now_ms(),
            how: if kill { "killed" } else { "resumed" }.to_string(),
        };
        engine.apply(&event);
        drop(engine);
        self.publish(&[event]);
        Ok(true)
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
            let _ = self.release(&id, false);
        }
    }
}
