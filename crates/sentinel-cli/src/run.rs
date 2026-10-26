//! `sentinel run -- <agent>`: start an AI agent so that its network goes
//! through Sentinel's proxy and the paths the `block` rules cover can't be
//! read. On macOS the agent runs inside a sandbox profile that denies all
//! outbound network except to this machine; the proxy is the only way out,
//! and the agent's children inherit the sandbox. `sentinel shims` makes the
//! agent's usual command start this way.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context};
use sentinel_core::config::{BlockPaths, Preset};
use sentinel_core::network::HostPolicy;
use sentinel_core::{Config, Engine};
use sentinel_model::{AccessKind, RuleAction, RuleHit};
use sentinel_sensor::SensorEvent;

use crate::hub::Hub;
use crate::proxy::{Held, Proxy, Report};
use crate::server::{self, AppState};

/// The rule a held connection is flagged with.
const HELD_RULE: &str = "Unknown outbound host";

pub struct RunOptions {
    pub port: u16,
    pub no_sandbox: bool,
    pub block_dns: bool,
    pub strict_network: bool,
    pub allow_host: Vec<String>,
    /// The command to run and its arguments.
    pub argv: Vec<String>,
}

/// `"…"` for a sandbox profile, or nothing for a string that can't be one.
fn quote(s: &str) -> Option<String> {
    (!s.chars().any(|c| c.is_control()))
        .then(|| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// A path as the sandbox may see it: it matches real paths, so a symlinked
/// spelling (`/tmp`, `/var`) needs the real one as well.
fn spellings(path: &str) -> Vec<String> {
    let mut out = vec![path.to_string()];
    if let Ok(real) = std::fs::canonicalize(path) {
        let real = real.to_string_lossy().into_owned();
        if real != path {
            out.push(real);
        }
    }
    out
}

/// The sandbox profile: everything allowed except outbound network (this
/// machine stays reachable, apart from the Sentinel page and the Docker
/// socket, which would be a way around the proxy), and the `block` paths.
/// Later rules win, so the denies come after the allows.
pub fn sandbox_profile(block: &BlockPaths, ui_port: u16, home: &str, block_dns: bool) -> String {
    let mut p = String::new();
    p.push_str("(version 1)\n(allow default)\n(deny network-outbound)\n");
    p.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
    p.push_str("(allow network-outbound (remote unix-socket))\n");
    p.push_str(&format!(
        "(deny network-outbound (remote ip \"localhost:{ui_port}\"))\n"
    ));
    let docker = format!("{home}/.docker/run/docker.sock");
    for socket in [
        "/var/run/docker.sock",
        "/private/var/run/docker.sock",
        docker.as_str(),
    ] {
        if let Some(q) = quote(socket) {
            p.push_str(&format!(
                "(deny network-outbound (remote unix-socket (path-literal {q})))\n"
            ));
        }
    }
    if block_dns {
        p.push_str(
            "(deny network-outbound (remote unix-socket \
             (path-literal \"/private/var/run/mDNSResponder\")))\n",
        );
    }
    for path in block.deny.iter().flat_map(|p| spellings(p)) {
        if let Some(q) = quote(&path) {
            p.push_str(&format!("(deny file-read* file-write* (subpath {q}))\n"));
        }
    }
    for path in block.allow.iter().flat_map(|p| spellings(p)) {
        if let Some(q) = quote(&path) {
            p.push_str(&format!("(allow file-read* file-write* (subpath {q}))\n"));
        }
    }
    p
}

/// The environment that points an agent's programs at the proxy.
pub fn proxy_env(proxy_port: u16) -> Vec<(String, String)> {
    let url = format!("http://127.0.0.1:{proxy_port}");
    let no_proxy = "localhost,127.0.0.1,::1".to_string();
    let mut env = Vec::new();
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        env.push((name.to_string(), url.clone()));
        env.push((name.to_ascii_lowercase(), url.clone()));
    }
    env.push(("NO_PROXY".into(), no_proxy.clone()));
    env.push(("no_proxy".into(), no_proxy));
    // Node 24+ only uses the proxy variables when asked to.
    env.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    // Lets a shim in the agent's PATH see it is already inside Sentinel.
    env.push(("SENTINEL_RUN".into(), "1".into()));
    env
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// The program `name` runs: itself if it has a `/`, else the first match on
/// `path`, leaving out `skip` (the folder of shims, so a shim never finds
/// itself).
pub fn resolve_program(name: &str, path: &OsStr, skip: Option<&Path>) -> Option<PathBuf> {
    if name.contains('/') {
        let program = PathBuf::from(name);
        return is_executable(&program).then_some(program);
    }
    std::env::split_paths(path)
        .filter(|dir| skip != Some(dir.as_path()))
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

pub fn shim_dir(home: &str) -> PathBuf {
    Path::new(home).join(".sentinel").join("bin")
}

const SHIM_MARKER: &str = "# sentinel-shim";

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn shim_script(sentinel: &Path, name: &str) -> String {
    format!(
        "#!/bin/sh\n{SHIM_MARKER}\nexec {} run -- {} \"$@\"\n",
        sh_quote(&sentinel.to_string_lossy()),
        sh_quote(name)
    )
}

fn is_shim(path: &Path) -> bool {
    std::fs::read_to_string(path).is_ok_and(|text| text.lines().nth(1) == Some(SHIM_MARKER))
}

/// Commands that start an agent, from the agent rules: the plain names (not
/// path patterns) they match.
pub fn default_shim_names(config: &Config) -> Vec<String> {
    let mut names: Vec<String> = config
        .effective
        .agents
        .iter()
        .flat_map(|a| a.matches.iter())
        .filter(|m| !m.contains(['/', '\\', '*']))
        .cloned()
        .collect();
    names.dedup();
    names
}

/// Write a shim for each name into the shim folder. Returns what was done,
/// one line per name; a name that is already a file that isn't a shim is
/// left alone.
pub fn install_shims(home: &str, sentinel: &Path, names: &[String]) -> anyhow::Result<Vec<String>> {
    let dir = shim_dir(home);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut report = Vec::new();
    for name in names {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            report.push(format!("skipped {name:?}: not a plain command name"));
            continue;
        }
        let path = dir.join(name);
        if path.exists() && !is_shim(&path) {
            report.push(format!("skipped {name}: {} isn't a shim", path.display()));
            continue;
        }
        std::fs::write(&path, shim_script(sentinel, name))
            .with_context(|| format!("writing {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        report.push(format!("installed {name}"));
    }
    Ok(report)
}

/// Remove the shims (only files Sentinel wrote) and the folder if it is empty.
pub fn uninstall_shims(home: &str) -> anyhow::Result<Vec<String>> {
    let dir = shim_dir(home);
    let mut report = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(report);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if is_shim(&path) {
            std::fs::remove_file(&path)?;
            report.push(format!("removed {}", entry.file_name().to_string_lossy()));
        }
    }
    let _ = std::fs::remove_dir(&dir);
    Ok(report)
}

/// Run `argv` under Sentinel; returns the exit code to exit with.
pub fn run(opts: RunOptions, config: Config, home: &str) -> anyhow::Result<i32> {
    let shims = shim_dir(home);
    let path = std::env::var_os("PATH").unwrap_or_default();
    let name = opts.argv.first().context("no command given")?;
    let Some(program) = resolve_program(name, &path, Some(&shims)) else {
        bail!("can't find {name:?} on your PATH");
    };

    // Already inside a sentinel run: the sandbox and proxy are in force for
    // this program too, and a second sandbox can't be applied inside one.
    if std::env::var_os("SENTINEL_RUN").is_some() {
        return exec_directly(&program, &opts.argv);
    }
    if !opts.no_sandbox && !cfg!(target_os = "macos") {
        bail!(
            "the sandbox that confines the network is only available on macOS for now; \
             --no-sandbox runs the agent with the proxy set but nothing enforces it"
        );
    }

    let block = config.block_paths();
    let mut allow = config.network_allow().to_vec();
    allow.extend(opts.allow_host.iter().cloned());
    let hold_unknown = opts.strict_network || config.effective.preset == Preset::Strict;
    let runtime = tokio::runtime::Runtime::new()?;
    let hub = Hub::new(Engine::new(config), "run", false);
    let held = Arc::new(Held::default());
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let child_pid = Arc::new(AtomicI32::new(0));

    // Everything that can fail before the agent starts.
    let (ui, ui_port, proxy_listener, link, state) = runtime.block_on(async {
        // Several agents can run at once; the later ones take a free port.
        let ui = match server::bind(opts.port).await {
            Err(e) if is_addr_in_use(&e) => server::bind(0).await?,
            other => other?,
        };
        let ui_port = ui.local_addr()?.port();
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let state = AppState::new(Arc::clone(&hub), ui_port, stop_rx).with_held(Arc::clone(&held));
        let link = state.login_link();
        forward_signals(Arc::clone(&child_pid))?;
        anyhow::Ok((ui, ui_port, proxy_listener, link, state))
    })?;
    let proxy_port = proxy_listener.local_addr()?.port();

    let mut command = if opts.no_sandbox {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut c = Command::new(&program);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            c.arg0(name);
        }
        c
    } else {
        let profile = sandbox_profile(&block, ui_port, home, opts.block_dns);
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg(&program);
        c
    };
    command.args(&opts.argv[1..]).envs(proxy_env(proxy_port));
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    eprintln!("sentinel: open {link}");
    eprintln!(
        "sentinel: network goes through 127.0.0.1:{proxy_port}{}{}",
        if hold_unknown {
            "; unknown hosts wait for your answer there"
        } else {
            ""
        },
        if opts.no_sandbox {
            "; --no-sandbox: nothing forces programs to use it"
        } else {
            ""
        }
    );
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {}", program.display()))?;
    let root_pid = child.id() as i32;
    child_pid.store(root_pid, Ordering::SeqCst);

    let session = hub.begin_session(
        root_pid,
        std::process::id() as i32,
        &program.to_string_lossy(),
        &opts.argv,
        cwd,
    );
    hub.set_watching(true, Some("launched by sentinel run".into()));

    let policy = HostPolicy::new(&allow, hold_unknown);
    let reporter = Arc::clone(&hub);
    let report: Report = Box::new(move |target, held| {
        let hold = held.then(|| RuleHit {
            rule: HELD_RULE.to_string(),
            action: RuleAction::Pause,
        });
        reporter.connection(root_pid, target, hold);
    });
    let proxy = Proxy::new(
        policy,
        Arc::clone(&held),
        session.unwrap_or_default(),
        report,
    );
    let server = runtime.spawn(server::serve(ui, state));
    let proxy_task = runtime.spawn(proxy.serve(proxy_listener));

    let status = child.wait()?;
    hub.handle(&SensorEvent::Exit {
        ts: sentinel_model::now_ms(),
        pid: root_pid,
    });
    summarize(&hub, session.as_ref());
    let _ = stop_tx.send(true);
    proxy_task.abort();
    server.abort();
    drop(runtime);

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return Ok(128 + signal);
        }
    }
    Ok(status.code().unwrap_or(1))
}

fn is_addr_in_use(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
}

/// Pass SIGTERM and SIGHUP on to the agent. Ctrl-C reaches it from the
/// terminal directly, so it is only caught here, to keep Sentinel alive
/// until the agent has finished.
#[cfg(unix)]
fn forward_signals(child: Arc<AtomicI32>) -> anyhow::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        loop {
            let sig = tokio::select! {
                _ = term.recv() => libc::SIGTERM,
                _ = hup.recv() => libc::SIGHUP,
                _ = int.recv() => continue,
            };
            let pid = child.load(Ordering::SeqCst);
            if pid > 1 {
                // SAFETY: plain kill(2) on a pid this process started.
                unsafe { libc::kill(pid, sig) };
            }
        }
    });
    Ok(())
}

#[cfg(not(unix))]
fn forward_signals(_child: Arc<AtomicI32>) -> anyhow::Result<()> {
    Ok(())
}

/// Replace this process with the program (it is already under Sentinel).
fn exec_directly(program: &Path, argv: &[String]) -> anyhow::Result<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(program).arg0(&argv[0]).args(&argv[1..]).exec();
        bail!("starting {}: {err}", program.display());
    }
    #[cfg(not(unix))]
    {
        let status = Command::new(program).args(&argv[1..]).status()?;
        Ok(status.code().unwrap_or(1))
    }
}

/// What the agent reached, once it has finished.
fn summarize(hub: &Hub, session: Option<&sentinel_model::SessionId>) {
    let engine = hub.engine();
    let Some(s) = session.and_then(|id| engine.session(id)) else {
        return;
    };
    let hosts: Vec<_> = s
        .paths
        .iter()
        .filter(|(_, stats)| stats.counts.contains_key(&AccessKind::Connect))
        .collect();
    if hosts.is_empty() {
        eprintln!("sentinel: the agent made no network connections through the proxy");
        return;
    }
    eprintln!("sentinel: hosts the agent connected to:");
    for (target, stats) in hosts {
        let note = if stats.protected.is_some() {
            "  (was held)"
        } else {
            ""
        };
        eprintln!("  {target}{note}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::config::{ConfigFile, ProtectRule};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| i.to_string()).collect()
    }

    #[test]
    fn the_profile_denies_network_and_block_paths_in_order() {
        let block = BlockPaths {
            deny: s(&["/Users/me/.ssh", "/Users/me/we\"ird"]),
            allow: s(&["/Users/me/.ssh/known_hosts"]),
        };
        let p = sandbox_profile(&block, 7879, "/Users/me", false);
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} in\n{p}"));
        assert!(p.starts_with("(version 1)\n(allow default)\n(deny network-outbound)\n"));
        // Denies come after the allows they carve out of.
        assert!(at("(allow network-outbound (remote ip \"localhost:*\"))") < at("localhost:7879"));
        assert!(
            at("(deny file-read* file-write* (subpath \"/Users/me/.ssh\"))")
                < at("(allow file-read* file-write* (subpath \"/Users/me/.ssh/known_hosts\"))")
        );
        assert!(
            p.contains(r#"(subpath "/Users/me/we\"ird")"#),
            "quotes are escaped"
        );
        assert!(p.contains("/Users/me/.docker/run/docker.sock"));
        assert!(!p.contains("mDNSResponder"), "DNS stays open by default");
        assert!(sandbox_profile(&block, 1, "/h", true).contains("mDNSResponder"));
    }

    #[test]
    fn paths_that_cant_be_quoted_are_left_out() {
        let block = BlockPaths {
            deny: s(&["/bad\npath", "/fine"]),
            allow: vec![],
        };
        let p = sandbox_profile(&block, 1, "/h", false);
        assert!(!p.contains("bad") && p.contains("(subpath \"/fine\")"));
    }

    #[test]
    fn proxy_env_points_everything_at_the_proxy() {
        let env: std::collections::HashMap<_, _> = proxy_env(4321).into_iter().collect();
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"] {
            assert_eq!(env[name], "http://127.0.0.1:4321", "{name}");
        }
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1");
        assert_eq!(env["SENTINEL_RUN"], "1");
        assert_eq!(env["NODE_USE_ENV_PROXY"], "1");
    }

    #[cfg(unix)]
    fn make(dir: &Path, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn programs_are_found_on_the_path_but_never_in_the_shim_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let (shims, real, other) = (
            tmp.path().join("shims"),
            tmp.path().join("real"),
            tmp.path().join("other"),
        );
        for d in [&shims, &real, &other] {
            std::fs::create_dir(d).unwrap();
        }
        make(&shims, "claude", 0o755);
        let actual = make(&real, "claude", 0o755);
        make(&other, "plain", 0o644);
        let path = std::env::join_paths([&shims, &real, &other]).unwrap();

        assert_eq!(
            resolve_program("claude", &path, Some(&shims)),
            Some(actual.clone())
        );
        assert_eq!(
            resolve_program("claude", &path, None),
            Some(shims.join("claude")),
            "without the exclusion the shim would be found first"
        );
        assert_eq!(
            resolve_program("plain", &path, None),
            None,
            "not executable"
        );
        assert_eq!(resolve_program("missing", &path, None), None);
        assert_eq!(
            resolve_program(actual.to_str().unwrap(), &path, None),
            Some(actual)
        );
        assert_eq!(resolve_program("/no/such/thing", &path, None), None);
    }

    #[cfg(unix)]
    #[test]
    fn shims_are_installed_once_and_removed_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_str().unwrap();
        let exe = Path::new("/opt/sentinel's/sentinel");
        let report = install_shims(home, exe, &s(&["claude", "codex", "../evil", ""])).unwrap();
        assert_eq!(report[0], "installed claude");
        assert!(
            report[2].contains("not a plain command name") && report[3].contains("not a plain")
        );

        let script = std::fs::read_to_string(shim_dir(home).join("claude")).unwrap();
        assert_eq!(
            script,
            "#!/bin/sh\n# sentinel-shim\nexec '/opt/sentinel'\\''s/sentinel' run -- 'claude' \"$@\"\n"
        );
        assert!(!tmp.path().join(".sentinel/evil").exists());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(shim_dir(home).join("claude"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);

        // Running it again is fine; a file that isn't ours is not touched.
        std::fs::write(shim_dir(home).join("aider"), "mine").unwrap();
        let report = install_shims(home, exe, &s(&["claude", "aider"])).unwrap();
        assert_eq!(report[0], "installed claude");
        assert!(report[1].contains("isn't a shim"));
        assert_eq!(
            std::fs::read_to_string(shim_dir(home).join("aider")).unwrap(),
            "mine"
        );

        let report = uninstall_shims(home).unwrap();
        assert_eq!(report.len(), 2, "{report:?}");
        assert!(
            shim_dir(home).join("aider").exists(),
            "not ours, so it stays"
        );
        assert!(!shim_dir(home).join("claude").exists());
        std::fs::remove_file(shim_dir(home).join("aider")).unwrap();
        assert!(uninstall_shims(home).unwrap().is_empty());
    }

    #[test]
    fn shim_names_come_from_the_agent_rules() {
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "x".into(),
                paths: vec!["/x/**".into()],
                except: vec![],
                action: RuleAction::Alert,
            }],
            ..Default::default()
        };
        let names = default_shim_names(&Config::compile(file, "/Users/me").unwrap());
        for expected in [
            "claude",
            "codex",
            "gemini",
            "aider",
            "opencode",
            "agy",
            "cursor-agent",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "{expected} in {names:?}"
            );
        }
        assert!(names.iter().all(|n| !n.contains('/')));
    }

    /// The profile against the real macOS sandbox.
    #[cfg(target_os = "macos")]
    mod sandbox {
        use super::*;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn run_in(profile: &str, program: &str, args: &[&str]) -> (i32, String) {
            let out = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", profile, program])
                .args(args)
                .output()
                .unwrap();
            (
                out.status.code().unwrap_or(-1),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            )
        }

        /// A loopback server that answers one request with "ok".
        fn server() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            });
            port
        }

        #[test]
        fn the_internet_and_the_sentinel_page_are_out_but_this_machine_is_not() {
            let (open, ui) = (server(), server());
            let profile = sandbox_profile(&BlockPaths::default(), ui, "/Users/me", false);
            let url = |port: u16| format!("http://127.0.0.1:{port}/");

            let (code, out) = run_in(&profile, "/usr/bin/curl", &["-s", "-m", "5", &url(open)]);
            assert_eq!((code, out.as_str()), (0, "ok"), "loopback works");
            let (code, _) = run_in(&profile, "/usr/bin/curl", &["-s", "-m", "5", &url(ui)]);
            assert_ne!(code, 0, "the Sentinel page is off limits");
            let (code, _) = run_in(
                &profile,
                "/usr/bin/curl",
                &["-s", "-m", "5", "http://1.1.1.1/"],
            );
            assert_eq!(code, 7, "outbound is refused at once, not timed out");
            // Children inherit it.
            let (code, _) = run_in(
                &profile,
                "/bin/sh",
                &["-c", "/usr/bin/curl -s -m 5 http://1.1.1.1/"],
            );
            assert_eq!(code, 7);
        }

        #[test]
        fn block_paths_are_refused_except_what_is_carved_out() {
            let tmp = tempfile::tempdir().unwrap();
            // The temp dir is a symlinked /var path; the profile adds the real one.
            let dir = tmp.path().join("keys");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("secret"), "s3cret").unwrap();
            std::fs::write(dir.join("known_hosts"), "hosts").unwrap();
            std::fs::write(tmp.path().join("elsewhere"), "fine").unwrap();
            let block = BlockPaths {
                deny: vec![dir.to_string_lossy().into_owned()],
                allow: vec![dir.join("known_hosts").to_string_lossy().into_owned()],
            };
            let profile = sandbox_profile(&block, 1, "/Users/me", false);
            let cat = |path: PathBuf| run_in(&profile, "/bin/cat", &[path.to_str().unwrap()]);

            let (code, out) = cat(dir.join("secret"));
            assert_ne!(code, 0);
            assert!(out.contains("Operation not permitted"), "{out}");
            assert_eq!(cat(dir.join("known_hosts")), (0, "hosts".to_string()));
            assert_eq!(cat(tmp.path().join("elsewhere")), (0, "fine".to_string()));
        }

        #[test]
        fn dns_can_be_closed() {
            if std::env::var_os("SENTINEL_OFFLINE_TESTS").is_some() {
                return;
            }
            let resolve = r#"import socket,sys
try:
    socket.getaddrinfo("example.com", 443); print("resolved")
except OSError:
    print("failed")"#;
            let open = sandbox_profile(&BlockPaths::default(), 1, "/h", false);
            let closed = sandbox_profile(&BlockPaths::default(), 1, "/h", true);
            let (_, out) = run_in(&open, "/usr/bin/python3", &["-I", "-c", resolve]);
            if out.trim() == "failed" {
                return; // this machine has no DNS to begin with
            }
            assert_eq!(out.trim(), "resolved");
            let (_, out) = run_in(&closed, "/usr/bin/python3", &["-I", "-c", resolve]);
            assert_eq!(out.trim(), "failed");
        }
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    /// The text inside a `"…"` literal as the sandbox reads it, or `None` if
    /// the literal isn't well formed.
    fn unquote(literal: &str) -> Option<String> {
        let inner = literal.strip_prefix('"')?.strip_suffix('"')?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(chars.next()?),
                '"' => return None,
                c => out.push(c),
            }
        }
        Some(out)
    }

    /// Every string literal in a profile is closed, and none holds a control
    /// character: a path can't break out of its quotes into the rules.
    fn literals_are_sound(profile: &str) -> Result<(), String> {
        let mut in_string = false;
        let mut escaped = false;
        for c in profile.chars() {
            if in_string {
                if c.is_control() {
                    return Err(format!("control character {c:?} inside a string"));
                }
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_string = false,
                    _ => {}
                }
            } else if c == '"' {
                in_string = true;
            }
        }
        if in_string {
            Err("a string is never closed".into())
        } else {
            Ok(())
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn a_quoted_string_reads_back_as_itself_or_is_refused(text in any::<String>()) {
            match quote(&text) {
                Some(q) => prop_assert_eq!(unquote(&q), Some(text)),
                None => prop_assert!(text.chars().any(|c| c.is_control())),
            }
        }

        #[test]
        fn no_path_can_break_out_of_the_profile(
            deny in proptest::collection::vec(any::<String>(), 0..4),
            allow in proptest::collection::vec(any::<String>(), 0..4),
            home in any::<String>(),
            port in any::<u16>(),
            dns in any::<bool>(),
        ) {
            let profile = sandbox_profile(&BlockPaths { deny, allow }, port, &home, dns);
            prop_assert_eq!(literals_are_sound(&profile), Ok(()));
            prop_assert!(profile.starts_with("(version 1)\n(allow default)\n(deny network-outbound)\n"));
        }

        #[test]
        fn a_path_with_quotes_and_parentheses_is_one_literal(
            name in "[a-z]{1,5}[\")(\\\\ ;a-z]{0,10}",
        ) {
            let dir = format!("/Users/me/{name}");
            let profile = sandbox_profile(
                &BlockPaths { deny: vec![dir.clone()], allow: vec![] },
                7879,
                "/Users/me",
                false,
            );
            let rule = format!("(deny file-read* file-write* (subpath {}))", quote(&dir).unwrap());
            prop_assert!(profile.contains(&rule), "{profile}");
        }

        #[test]
        fn the_proxy_environment_names_the_port_in_every_variable(port in 1u16..) {
            let env = proxy_env(port);
            let url = format!("http://127.0.0.1:{port}");
            for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                for name in [name.to_string(), name.to_ascii_lowercase()] {
                    let value = env.iter().find(|(n, _)| *n == name).map(|(_, v)| v);
                    prop_assert_eq!(value, Some(&url), "{}", name);
                }
            }
            // Local addresses stay direct, so the agent can reach this machine.
            let no_proxy = env.iter().find(|(n, _)| n == "NO_PROXY").map(|(_, v)| v.as_str());
            prop_assert_eq!(no_proxy, Some("localhost,127.0.0.1,::1"));
        }
    }

    #[cfg(unix)]
    mod shell {
        use super::*;

        proptest! {
            // One shell per case, so fewer of them.
            #![proptest_config(ProptestConfig::with_cases(24))]

            #[test]
            fn a_quoted_name_reaches_the_program_exactly(name in "[ -~]{1,24}") {
                let script = format!("printf %s {}", sh_quote(&name));
                let out = std::process::Command::new("sh").arg("-c").arg(&script).output().unwrap();
                prop_assert_eq!(String::from_utf8_lossy(&out.stdout), name.as_str());
            }

            #[test]
            fn the_shim_passes_the_name_and_the_arguments_through(
                name in "[a-zA-Z0-9 '\"$`;&|<>*?._-]{1,16}",
            ) {
                // Run the shim with a stand-in `sentinel` that prints its arguments.
                let dir = tempfile::tempdir().unwrap();
                let fake = dir.path().join("it's here");
                std::fs::write(&fake, "#!/bin/sh\nfor a in \"$@\"; do printf '<%s>' \"$a\"; done\n").unwrap();
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
                }
                let script = dir.path().join("shim");
                std::fs::write(&script, shim_script(&fake, &name)).unwrap();
                let out = std::process::Command::new("sh")
                    .arg(&script)
                    .args(["first arg", "$HOME"])
                    .output()
                    .unwrap();
                prop_assert_eq!(
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    format!("<run><--><{name}><first arg><$HOME>")
                );
            }
        }
    }
}
