mod demo;
mod hook;
mod hub;
mod paths;
mod peer;
mod proxy;
mod run;
mod server;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use sentinel_core::journal::{self, Journal};
use sentinel_core::{Config, Engine, Ledger};
use sentinel_sensor::RunningProcess;

use crate::hub::Hub;
use crate::server::AppState;

/// Watches AI coding tools and shows which files and folders they touch.
#[derive(Parser)]
#[command(name = "sentinel", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(clap::Args, Clone)]
struct ServeArgs {
    /// Port for the local web UI (always bound to 127.0.0.1).
    #[arg(long, default_value_t = 7878)]
    port: u16,
}

#[derive(clap::Args, Clone)]
struct ConfigArgs {
    /// Config file [default: ~/.config/sentinel/config.toml].
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Watch live (needs root or, on Windows, Administrator; on macOS also Full
    /// Disk Access for the terminal).
    Watch {
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        config: ConfigArgs,
        /// Where the event journal is kept.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Treat pause rules as alerts instead of freezing processes.
        #[arg(long)]
        no_freeze: bool,
    },
    /// Show the sessions recorded in the journal, without watching.
    Serve {
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        config: ConfigArgs,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Load a recorded `eslogger --format json` capture and show it.
    Replay {
        capture: PathBuf,
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        config: ConfigArgs,
        /// Home directory the capture was recorded under, for `~` in rules.
        #[arg(long)]
        home: Option<String>,
    },
    /// Show made-up sessions, to try the UI without root.
    Demo {
        #[command(flatten)]
        serve: ServeArgs,
        /// Play the activity back over a minute instead of all at once.
        #[arg(long)]
        live: bool,
    },
    /// Integrations that check tool calls before they run.
    Hook {
        #[command(subcommand)]
        which: HookCmd,
    },
    /// Print the rules in force (defaults merged with the config file).
    Rules {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Start an AI agent with its network going through Sentinel's proxy
    /// and the `block` paths unreadable (macOS).
    Run {
        /// Port for the page that shows its connections; if it is taken (say
        /// by another agent) a free one is used. Not the watcher's 7878.
        #[arg(long, default_value_t = 7879)]
        port: u16,
        #[command(flatten)]
        config: ConfigArgs,
        /// Don't sandbox the agent: set the proxy variables and log, but
        /// nothing forces programs to use the proxy or hides block paths.
        #[arg(long)]
        no_sandbox: bool,
        /// Also stop the agent resolving names itself (closes a channel for
        /// leaking data in DNS lookups, but some tools then can't connect).
        #[arg(long)]
        block_dns: bool,
        /// Hold connections to unknown hosts until you allow them (also
        /// what `preset = "strict"` does).
        #[arg(long)]
        strict_network: bool,
        /// Hosts that always pass, besides the built-in ones; `*.example.com`
        /// matches subdomains.
        #[arg(long, value_delimiter = ',')]
        allow_host: Vec<String>,
        /// The agent's command, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Make an agent's usual command (`claude`, `codex`, ...) start with
    /// `sentinel run`.
    Shims {
        #[command(subcommand)]
        action: ShimCmd,
    },
}

#[derive(Subcommand)]
enum ShimCmd {
    /// Put wrappers in ~/.sentinel/bin; add that folder to the front of PATH.
    Install {
        #[command(flatten)]
        config: ConfigArgs,
        /// Commands to wrap [default: the agents Sentinel knows].
        names: Vec<String>,
    },
    /// Remove the wrappers.
    Uninstall,
}

#[derive(Subcommand)]
enum HookCmd {
    /// Claude Code PreToolUse hook: reads the tool call on stdin.
    ClaudeCode {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Gemini CLI BeforeTool hook: reads the tool call on stdin.
    GeminiCli {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Cursor beforeReadFile / beforeShellExecution hook.
    Cursor {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Codex PreToolUse hook: reads the tool call on stdin.
    Codex {
        #[command(flatten)]
        config: ConfigArgs,
    },
    /// Print the settings that install a hook.
    PrintConfig {
        #[arg(value_enum, default_value = "claude-code")]
        agent: hook::Agent,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Cmd::Watch {
            serve,
            config,
            data_dir,
            no_freeze,
        } => watch(serve, config, data_dir, no_freeze),
        Cmd::Serve {
            serve,
            config,
            data_dir,
        } => {
            let home = paths::user_home();
            let mut engine = Engine::new(load_config(&config, &home)?);
            let explicit = data_dir.is_some();
            let data_dir = data_dir.unwrap_or_else(|| paths::default_data_dir(&home));
            let journal_path = data_dir.join("journal.jsonl");
            if !explicit {
                let system = paths::system_data_dir();
                if let Some(other) = paths::history_elsewhere(&journal_path, system.as_deref()) {
                    anyhow::bail!(
                        "the history `sudo sentinel watch` recorded is in {}, which only root \
                         can read; run `sudo sentinel serve`",
                        other.display()
                    );
                }
            }
            let mut ledger = Ledger::new(engine.shared_config());
            restore(&mut engine, &mut ledger, &journal_path)?;
            engine.close_restored();
            run_server(Hub::restored(engine, ledger, "journal", false), serve)
        }
        Cmd::Replay {
            capture,
            serve,
            config,
            home,
        } => {
            let home = home.unwrap_or_else(paths::user_home);
            let hub = Hub::new(Engine::new(load_config(&config, &home)?), "replay", false);
            let stats =
                sentinel_sensor::replay(&capture, |e| hub.handle(&e), |_| hub.count_unparsed())
                    .with_context(|| format!("reading {}", capture.display()))?;
            eprintln!(
                "sentinel: replayed {} events from {} lines ({} unparsed)",
                stats.events, stats.lines, stats.unparsed
            );
            run_server(hub, serve)
        }
        Cmd::Demo { serve, live } => {
            let config = Config::compile(demo::config_file(), demo::HOME)?;
            let hub = Hub::new(Engine::new(config), "demo", false);
            let events = demo::events();
            if live {
                let feeder = Arc::clone(&hub);
                std::thread::spawn(move || {
                    feeder.set_watching(true, Some("demo".into()));
                    let gap = Duration::from_millis(60_000 / events.len().max(1) as u64);
                    for e in events {
                        feeder.handle(&e);
                        std::thread::sleep(gap);
                    }
                });
            } else {
                events.iter().for_each(|e| hub.handle(e));
                hub.set_watching(true, Some("demo".into()));
            }
            run_server(hub, serve)
        }
        Cmd::Hook { which } => {
            let (agent, config) = match which {
                HookCmd::ClaudeCode { config } => (hook::Agent::ClaudeCode, config),
                HookCmd::GeminiCli { config } => (hook::Agent::GeminiCli, config),
                HookCmd::Cursor { config } => (hook::Agent::Cursor, config),
                HookCmd::Codex { config } => (hook::Agent::Codex, config),
                HookCmd::PrintConfig { agent } => {
                    println!("{}", hook::settings_snippet(agent));
                    return Ok(());
                }
            };
            let home = paths::user_home();
            hook::run(
                agent,
                load_config(&config, &home),
                &config_path(&config, &home),
            )
        }
        Cmd::Rules { config } => {
            let home = paths::user_home();
            let config = load_config(&config, &home)?;
            print!("{}", toml::to_string_pretty(&config.effective)?);
            Ok(())
        }
        Cmd::Run {
            port,
            config,
            no_sandbox,
            block_dns,
            strict_network,
            allow_host,
            command,
        } => {
            let home = paths::user_home();
            let config = load_config(&config, &home)?;
            let code = run::run(
                run::RunOptions {
                    port,
                    no_sandbox,
                    block_dns,
                    strict_network,
                    allow_host,
                    argv: command,
                },
                config,
                &home,
            )?;
            std::process::exit(code);
        }
        Cmd::Shims { action } => {
            let home = paths::user_home();
            match action {
                ShimCmd::Install { config, names } => {
                    let names = if names.is_empty() {
                        run::default_shim_names(&load_config(&config, &home)?)
                    } else {
                        names
                    };
                    let exe = std::env::current_exe().context("finding this program")?;
                    for line in run::install_shims(&home, &exe, &names)? {
                        println!("{line}");
                    }
                    println!(
                        "\nPut the wrappers first on your PATH, for example in ~/.zshrc:\n  \
                         export PATH=\"{}:$PATH\"\n\
                         Then `claude` and the rest start with `sentinel run`. Programs started \
                         by full path, and desktop apps, don't.",
                        run::shim_dir(&home).display()
                    );
                }
                ShimCmd::Uninstall => {
                    for line in run::uninstall_shims(&home)? {
                        println!("{line}");
                    }
                }
            }
            Ok(())
        }
    }
}

fn config_path(args: &ConfigArgs, home: &str) -> PathBuf {
    args.config
        .clone()
        .unwrap_or_else(|| paths::default_config(home))
}

fn load_config(args: &ConfigArgs, home: &str) -> anyhow::Result<Config> {
    let path = config_path(args, home);
    Config::load(&path, home).with_context(|| format!("loading {}", path.display()))
}

fn restore(engine: &mut Engine, ledger: &mut Ledger, path: &Path) -> anyhow::Result<()> {
    let skipped = journal::load(path, |e| {
        engine.apply(&e);
        ledger.apply(&e);
    })
    .with_context(|| format!("reading {}", path.display()))?;
    if skipped > 0 {
        eprintln!("sentinel: skipped {skipped} unreadable journal lines");
    }
    Ok(())
}

fn watch(
    serve: ServeArgs,
    config: ConfigArgs,
    data_dir: Option<PathBuf>,
    no_freeze: bool,
) -> anyhow::Result<()> {
    let home = paths::user_home();
    let config = load_config(&config, &home)?;
    if !paths::is_root() {
        eprintln!(
            "sentinel: not running as {}; the OS will refuse the event stream",
            paths::ROOT
        );
    }
    let data_dir = data_dir.unwrap_or_else(|| paths::default_data_dir(&home));
    paths::create_private_dir(&data_dir)
        .with_context(|| format!("creating {}", data_dir.display()))?;
    let journal_path = data_dir.join("journal.jsonl");
    let frozen_path = data_dir.join("frozen.json");
    // A previous run that was killed may have left agents stopped.
    hub::thaw_from_file(&frozen_path);
    let default_hook = std::panic::take_hook();
    // Only a panic on the main thread ends Sentinel; other threads' panics
    // are handled where they happen, with the hub's state kept consistent.
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some("main") {
            hub::thaw_all_frozen();
        }
        default_hook(info);
    }));
    let mut engine = Engine::new(config);
    let mut ledger = Ledger::new(engine.shared_config());
    restore(&mut engine, &mut ledger, &journal_path)?;
    let closed = engine.close_restored();

    let blocks = engine
        .config()
        .effective
        .protect
        .iter()
        .any(|r| r.action == sentinel_model::RuleAction::Block);
    if blocks && !sentinel_sensor::GATE_SUPPORTED {
        eprintln!(
            "sentinel: block rules can't stop accesses on this OS yet; they act as pause rules"
        );
    }
    let journal = Journal::open(&journal_path)
        .with_context(|| format!("opening {}", journal_path.display()))?;
    let freeze = !no_freeze && cfg!(any(unix, windows));
    let gated = blocks && sentinel_sensor::GATE_SUPPORTED;
    let hub = Hub::with_journal(engine, ledger, journal, frozen_path, freeze);
    hub.publish(&closed);
    // Only ask the OS to hold opens for us when a block rule needs it: every
    // open on the machine waits for the gate.
    let gate: Option<sentinel_sensor::Gate> = gated.then(|| {
        let hub = Arc::clone(&hub);
        Arc::new(move |e: &sentinel_sensor::SensorEvent| hub.gate(e)) as sentinel_sensor::Gate
    });
    let mut source = sentinel_sensor::live_source(gate)?;

    let running = sentinel_sensor::snapshot();
    let seeded = hub.engine().seed(&running);
    hub.publish(&seeded);
    warn_if_inside_session(&hub, &running);

    // An agent launched between that snapshot and the source going live is
    // in neither, so look again once the first event arrives. Not on the
    // sensor thread, which may be holding up a gated open.
    let (live_tx, live_rx) = std::sync::mpsc::channel::<()>();
    let late_hub = Arc::clone(&hub);
    std::thread::spawn(move || {
        if live_rx.recv().is_ok() {
            late_hub.seed_late(&sentinel_sensor::snapshot());
        }
    });

    let stop = source.stop_handle();
    let sensor_hub = Arc::clone(&hub);
    let sensor = std::thread::spawn(move || {
        sensor_hub.set_watching(true, None);
        let mut live_tx = Some(live_tx);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source.run(
                &mut |e| {
                    sensor_hub.handle(&e);
                    if let Some(tx) = live_tx.take() {
                        let _ = tx.send(());
                    }
                },
                &mut |_| sensor_hub.count_unparsed(),
            )
        }));
        let message = match &result {
            Ok(Ok(_)) => "event source ended".to_string(),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the event source crashed".to_string(),
        };
        // Nothing is watching any more, so nothing should stay frozen.
        sensor_hub.release_all();
        eprintln!("sentinel: {message}");
        sensor_hub.set_watching(false, Some(message));
        sensor_hub.flush();
    });

    let result = run_server(Arc::clone(&hub), serve);
    stop.stop();
    let _ = sensor.join();
    hub.release_all();
    hub.flush();
    result
}

/// If Sentinel was started from inside an agent's session (say, a terminal
/// Claude Code opened), freezing that session would also freeze the shell
/// Sentinel runs under.
fn warn_if_inside_session(hub: &Hub, running: &[RunningProcess]) {
    let engine = hub.engine();
    let mut pid = std::process::id() as i32;
    for _ in 0..64 {
        let Some(p) = running.iter().find(|p| p.pid == pid) else {
            return;
        };
        if let Some(id) = engine.session_of(p.ppid) {
            let agent = engine
                .session(&id)
                .map(|s| s.info.agent.clone())
                .unwrap_or_default();
            eprintln!(
                "sentinel: warning: started from inside a {agent} session; \
                 pausing it would also pause the terminal running Sentinel"
            );
            return;
        }
        pid = p.ppid;
    }
}

/// How long open connections get to finish once shutdown starts.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

fn run_server(hub: Arc<Hub>, serve: ServeArgs) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async move {
        let listener = server::bind(serve.port)
            .await
            .with_context(|| format!("listening on 127.0.0.1:{}", serve.port))?;
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let port = listener.local_addr()?.port();
        let state = AppState::new(hub, port, stop_rx);
        eprintln!("sentinel: open {}", state.login_link());
        eprintln!("sentinel: each link works once; press Enter for a new one");

        // Enter on the terminal prints a fresh single-use link.
        let links = state.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0) {
                eprintln!("sentinel: open {}", links.login_link());
                line.clear();
            }
        });

        let mut server = tokio::spawn(server::serve(listener, state));
        tokio::select! {
            result = &mut server => return result?,
            _ = server::shutdown_signal() => {}
        }
        eprintln!("sentinel: stopping");
        let _ = stop_tx.send(true);
        match tokio::time::timeout(SHUTDOWN_GRACE, &mut server).await {
            Ok(result) => result?,
            Err(_) => {
                server.abort();
                Ok(())
            }
        }
    })
}
