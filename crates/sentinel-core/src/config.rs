//! Which programs count as AI agents, which paths are protected, and which
//! are noise. Built-in defaults, optionally extended by a TOML file.

use std::path::Path;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use sentinel_model::{AccessKind, RuleAction, RuleHit};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid pattern {pattern:?} in {rule:?}: {source}")]
    Pattern {
        rule: String,
        pattern: String,
        source: globset::Error,
    },
}

/// The config file as written by the user.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Drop the built-in agents, protected paths and ignore list instead of
    /// extending them.
    #[serde(default)]
    pub replace_defaults: bool,
    #[serde(default, rename = "agent")]
    pub agents: Vec<AgentRule>,
    #[serde(default, rename = "protect")]
    pub protect: Vec<ProtectRule>,
    #[serde(default)]
    pub ignore: Vec<String>,
    /// What to do when an agent runs code it just downloaded (`curl | sh`,
    /// download then run). Defaults to `pause`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_exec: Option<FetchExecRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchExecRule {
    pub action: RuleAction,
}

/// A program that starts an AI session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRule {
    pub name: String,
    /// A bare name matches the executable's basename, `argv[0]`'s basename, or
    /// the script an interpreter runs (`node …/codex`). A pattern containing
    /// `/` is a glob over the executable's full path.
    #[serde(rename = "match")]
    pub matches: Vec<String>,
}

impl AgentRule {
    fn from_raw(name: &str, patterns: &[&str]) -> Self {
        Self {
            name: name.to_string(),
            matches: patterns.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectRule {
    pub name: String,
    pub paths: Vec<String>,
    /// Patterns inside `paths` that are not protected (e.g. `.env.example`).
    #[serde(default)]
    pub except: Vec<String>,
    #[serde(default)]
    pub action: RuleAction,
    /// Only these kinds of access count (e.g. `["write", "create"]`); empty
    /// means every kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<AccessKind>,
}

const INTERPRETERS: &[&str] = &["node", "bun", "deno", "python", "python3", "ruby", "perl"];

fn default_agents() -> Vec<AgentRule> {
    vec![
        AgentRule::from_raw(
            "Claude Code",
            &[
                "claude",
                "**/.local/share/claude/versions/*",
                "**/@anthropic-ai/claude-code/**",
            ],
        ),
        AgentRule::from_raw("Antigravity", &["agy"]),
        AgentRule::from_raw("Codex", &["codex", "**/@openai/codex/**"]),
        AgentRule::from_raw("Gemini CLI", &["gemini", "**/@google/gemini-cli/**"]),
        AgentRule::from_raw("Cursor Agent", &["cursor-agent"]),
        AgentRule::from_raw("Aider", &["aider"]),
        AgentRule::from_raw("opencode", &["opencode"]),
        AgentRule::from_raw("ChatGPT", &["/Applications/ChatGPT.app/**"]),
        AgentRule::from_raw("Claude", &["/Applications/Claude.app/**"]),
    ]
}

fn protect(name: &str, action: RuleAction, paths: &[&str], except: &[&str]) -> ProtectRule {
    ProtectRule {
        name: name.to_string(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        except: except.iter().map(|s| s.to_string()).collect(),
        action,
        kinds: Vec::new(),
    }
}

/// A rule that only counts changes, not reads.
fn protect_writes(name: &str, action: RuleAction, paths: &[&str]) -> ProtectRule {
    ProtectRule {
        kinds: vec![
            AccessKind::Write,
            AccessKind::Create,
            AccessKind::Delete,
            AccessKind::Rename,
        ],
        ..protect(name, action, paths, &[])
    }
}

/// Secrets pause the session; `.env` files only alert, since agents read
/// them all the time (sending one over the network is caught by the hooks).
fn default_protect() -> Vec<ProtectRule> {
    use RuleAction::{Alert, Block, Pause};
    vec![
        // An agent that can rewrite its own hook or Sentinel's config can
        // switch the protection off.
        protect_writes(
            "Agent and Sentinel settings",
            Block,
            &[
                "~/.config/sentinel/**",
                "~/.sentinel/**",
                "~/.claude/settings*.json",
                "**/.claude/settings*.json",
                "~/.gemini/settings.json",
                "**/.gemini/settings.json",
                "~/.cursor/hooks.json",
                "**/.cursor/hooks.json",
                "~/.codex/**",
                "**/.codex/**",
            ],
        ),
        protect_writes(
            "Persistence",
            Pause,
            &[
                "~/.bashrc",
                "~/.bash_profile",
                "~/.bash_login",
                "~/.profile",
                "~/.zshrc",
                "~/.zshenv",
                "~/.zprofile",
                "~/.config/fish/**",
                "~/.ssh/config",
                "~/.ssh/authorized_keys",
                "~/Documents/PowerShell/**",
                "~/Documents/WindowsPowerShell/**",
                "~/Library/LaunchAgents/**",
                "/Library/LaunchAgents/**",
                "/Library/LaunchDaemons/**",
                "~/.config/systemd/user/**",
                "~/.config/autostart/**",
                "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**",
                "**/.git/hooks/**",
            ],
        ),
        protect(
            "SSH keys",
            Pause,
            &["~/.ssh/**"],
            &["~/.ssh/known_hosts*", "~/.ssh/config", "~/.ssh/*.pub"],
        ),
        protect(
            "Cloud credentials",
            Pause,
            &[
                "~/.aws/**",
                "~/.config/gcloud/**",
                "~/.azure/**",
                "~/.kube/config",
                "~/.docker/config.json",
            ],
            &[],
        ),
        protect(
            "Environment files",
            Alert,
            &["**/.env", "**/.env.*"],
            &["**/.env.example", "**/.env.sample", "**/.env.template"],
        ),
        protect(
            "Private keys",
            Pause,
            &[
                "**/*.pem",
                "**/*.p12",
                "**/*.pfx",
                "**/id_rsa",
                "**/id_ed25519",
                "**/id_ecdsa",
            ],
            // Certificate bundles that tools read on every run.
            &[
                "**/node_modules/**",
                "**/site-packages/**",
                "**/cacert.pem",
                "**/ca-bundle*.pem",
                "**/*.pub",
            ],
        ),
        protect(
            "Registry and git tokens",
            Pause,
            &[
                "~/.npmrc",
                "~/.pypirc",
                "~/.netrc",
                "~/.git-credentials",
                "~/.config/gh/hosts.yml",
            ],
            &[],
        ),
        protect(
            "Keychains and password stores",
            Pause,
            &[
                "~/Library/Keychains/**",
                "~/.local/share/keyrings/**",
                "~/.password-store/**",
                "~/.gnupg/**",
            ],
            &[],
        ),
        protect(
            "Windows credentials",
            Pause,
            &[
                "~/AppData/Roaming/Microsoft/Credentials/**",
                "~/AppData/Local/Microsoft/Credentials/**",
                "~/AppData/Roaming/Microsoft/Protect/**",
                "~/AppData/Local/Microsoft/Vault/**",
            ],
            &[],
        ),
        protect(
            "System credentials",
            Pause,
            &[
                "/etc/shadow",
                "/etc/gshadow",
                "/etc/sudoers",
                "/etc/sudoers.d/**",
                "/etc/ssh/ssh_host_*_key",
            ],
            &[],
        ),
        protect(
            "Browser profiles",
            Pause,
            &[
                "~/Library/Application Support/Google/Chrome/**",
                "~/Library/Application Support/BraveSoftware/**",
                "~/Library/Application Support/Microsoft Edge/**",
                "~/Library/Application Support/Firefox/**",
                "~/Library/Safari/**",
                "~/Library/Cookies/**",
                "~/.config/google-chrome/**",
                "~/.config/chromium/**",
                "~/.config/BraveSoftware/**",
                "~/.mozilla/**",
                "~/snap/firefox/**",
                "~/AppData/Local/Google/Chrome/User Data/**",
                "~/AppData/Local/Microsoft/Edge/User Data/**",
                "~/AppData/Local/BraveSoftware/**",
                "~/AppData/Roaming/Mozilla/Firefox/**",
            ],
            &[],
        ),
    ]
}

fn default_ignore() -> Vec<String> {
    [
        "/System/**",
        "/usr/lib/**",
        "/usr/libexec/**",
        "/usr/share/**",
        "/Library/Apple/**",
        "/Library/Preferences/**",
        "/private/var/db/**",
        "/private/var/folders/**",
        "/private/var/run/**",
        "/private/etc/**",
        "/dev/**",
        "/proc/**",
        "/sys/**",
        "/lib/**",
        "/lib64/**",
        "/usr/lib64/**",
        "/etc/ld.so.cache",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
        "/etc/localtime",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/host.conf",
        "~/.cache/**",
        "?:/Windows/**",
        "?:/ProgramData/Microsoft/**",
        "~/AppData/Local/Microsoft/Windows/**",
        "/Applications/*.app/Contents/**",
        "/opt/homebrew/Cellar/**",
        "/opt/homebrew/lib/**",
        "/opt/homebrew/share/**",
        "~/Library/Caches/**",
        "~/Library/Preferences/**",
        "~/.local/share/claude/**",
        "**/.git/objects/**",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Rules compiled for matching.
pub struct Config {
    /// The file as loaded.
    pub file: ConfigFile,
    /// Defaults merged with the file: the rules actually in force.
    pub effective: ConfigFile,
    home: String,
    agents: Vec<CompiledAgent>,
    protect: Vec<CompiledProtect>,
    ignore: GlobSet,
    fetch_exec: RuleAction,
}

struct CompiledAgent {
    name: String,
    names: Vec<String>,
    paths: GlobSet,
}

struct CompiledProtect {
    name: String,
    action: RuleAction,
    kinds: Vec<AccessKind>,
    paths: GlobSet,
    except: GlobSet,
}

/// What made a process an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMatch {
    pub name: String,
}

impl Config {
    /// Built-in defaults only.
    pub fn defaults(home: &str) -> Result<Self, ConfigError> {
        Self::compile(ConfigFile::default(), home)
    }

    /// Load `path` if it exists, otherwise the defaults.
    pub fn load(path: &Path, home: &str) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::compile(toml::from_str(&text)?, home),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::defaults(home),
            Err(source) => Err(ConfigError::Read {
                path: path.display().to_string(),
                source,
            }),
        }
    }

    pub fn compile(file: ConfigFile, home: &str) -> Result<Self, ConfigError> {
        // Windows paths are handled with forward slashes throughout.
        let home = home.replace('\\', "/").trim_end_matches('/').to_string();
        let (mut agents, mut protect, mut ignore) = if file.replace_defaults {
            (vec![], vec![], vec![])
        } else {
            (default_agents(), default_protect(), default_ignore())
        };
        agents.extend(file.agents.iter().cloned());
        protect.extend(file.protect.iter().cloned());
        ignore.extend(file.ignore.iter().cloned());
        // Dropping the defaults means the user wants only their own rules.
        let fetch_exec = file.fetch_exec.map_or(
            if file.replace_defaults {
                RuleAction::Alert
            } else {
                RuleAction::Pause
            },
            |f| f.action,
        );
        let effective = ConfigFile {
            replace_defaults: file.replace_defaults,
            agents: agents.clone(),
            protect: protect.clone(),
            ignore: ignore.clone(),
            fetch_exec: Some(FetchExecRule { action: fetch_exec }),
        };

        let agents = agents
            .into_iter()
            .map(|rule| {
                let (paths, names): (Vec<_>, Vec<_>) =
                    rule.matches.iter().partition(|p| p.contains('/'));
                Ok(CompiledAgent {
                    paths: glob_set(&rule.name, &paths, &home)?,
                    names: names.into_iter().cloned().collect(),
                    name: rule.name,
                })
            })
            .collect::<Result<_, ConfigError>>()?;
        let protect = protect
            .into_iter()
            .map(|rule| {
                Ok(CompiledProtect {
                    paths: glob_set(&rule.name, &rule.paths, &home)?,
                    except: glob_set(&rule.name, &rule.except, &home)?,
                    action: rule.action,
                    kinds: rule.kinds,
                    name: rule.name,
                })
            })
            .collect::<Result<_, ConfigError>>()?;
        let ignore = glob_set("ignore", &ignore, &home)?;
        Ok(Self {
            file,
            effective,
            home,
            agents,
            protect,
            ignore,
            fetch_exec,
        })
    }

    /// What to do when an agent runs something it just downloaded.
    pub fn fetch_exec(&self) -> RuleAction {
        self.fetch_exec
    }

    pub fn home(&self) -> &str {
        &self.home
    }

    /// Does this exec start an agent?
    pub fn match_agent(&self, executable: &str, args: &[String]) -> Option<AgentMatch> {
        let exe_name = basename(executable);
        let argv0 = args.first().map(|a| basename(a));
        let script = (INTERPRETERS.contains(&exe_name)
            || argv0.is_some_and(|a| INTERPRETERS.contains(&a)))
        .then(|| args.iter().skip(1).find(|a| !a.starts_with('-')))
        .flatten();
        self.agents.iter().find_map(|agent| {
            let by_name = agent.names.iter().any(|n| {
                n == exe_name
                    || Some(n.as_str()) == argv0
                    || script.is_some_and(|s| basename(s) == n)
            });
            let by_path =
                agent.paths.is_match(executable) || script.is_some_and(|s| agent.paths.is_match(s));
            (by_name || by_path).then(|| AgentMatch {
                name: agent.name.clone(),
            })
        })
    }

    /// The strictest protected rule covering `kind` of access to `path`
    /// (block, then pause, then alert); among equals, the first one listed.
    pub fn protected(&self, path: &str, kind: AccessKind) -> Option<RuleHit> {
        self.protect
            .iter()
            .filter(|rule| {
                (rule.kinds.is_empty() || rule.kinds.contains(&kind))
                    && rule.paths.is_match(path)
                    && !rule.except.is_match(path)
            })
            .fold(None::<&CompiledProtect>, |best, rule| match best {
                Some(b) if strictness(b.action) >= strictness(rule.action) => Some(b),
                _ => Some(rule),
            })
            .map(|rule| RuleHit {
                rule: rule.name.clone(),
                action: rule.action,
            })
    }

    /// Noise that isn't recorded (unless it's also protected).
    pub fn ignored(&self, path: &str) -> bool {
        self.ignore.is_match(path)
    }
}

fn strictness(action: RuleAction) -> u8 {
    match action {
        RuleAction::Alert => 0,
        RuleAction::Pause => 1,
        RuleAction::Block => 2,
    }
}

/// File name without directory or a Windows program extension, so `claude`
/// matches `claude.exe` and `C:\\…\\codex.cmd`.
fn basename(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    [".exe", ".cmd", ".bat", ".EXE", ".CMD", ".BAT"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .unwrap_or(name)
}

/// Compile patterns, expanding `~` and adding the `/private` spelling that
/// macOS reports for `/tmp`, `/var` and `/etc`.
fn glob_set(rule: &str, patterns: &[impl AsRef<str>], home: &str) -> Result<GlobSet, ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let pattern = pattern.as_ref();
        for expanded in expand(pattern, home) {
            builder.add(
                compile_glob(&expanded).map_err(|source| ConfigError::Pattern {
                    rule: rule.to_string(),
                    pattern: pattern.to_string(),
                    source,
                })?,
            );
        }
    }
    builder.build().map_err(|source| ConfigError::Pattern {
        rule: rule.to_string(),
        pattern: "(set)".to_string(),
        source,
    })
}

/// Windows and macOS file systems are case-insensitive by default, so
/// `~/.SSH/ID_RSA` must not slip past a rule for `~/.ssh/**`.
const CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

fn compile_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(CASE_INSENSITIVE)
        .build()
}

fn expand(pattern: &str, home: &str) -> Vec<String> {
    let pattern = if pattern == "~" {
        home.to_string()
    } else if let Some(rest) = pattern.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else {
        pattern.to_string()
    };
    let mut out = vec![pattern.clone()];
    for prefix in ["/tmp", "/var", "/etc"] {
        if pattern == prefix || pattern.starts_with(&format!("{prefix}/")) {
            out.push(format!("/private{pattern}"));
        }
    }
    // `dir/**` should also match `dir` itself, so listing the directory counts.
    if let Some(dir) = out[0].strip_suffix("/**") {
        if !dir.is_empty() && !dir.ends_with("**") {
            out.push(dir.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/Users/me";

    fn config() -> Config {
        Config::defaults(HOME).unwrap()
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn detects_claude_native_install() {
        let c = config();
        let m = c.match_agent(
            "/Users/me/.local/share/claude/versions/2.1.296",
            &args(&["claude", "-p", "hi"]),
        );
        assert_eq!(m.unwrap().name, "Claude Code");
    }

    #[test]
    fn detects_by_basename_and_interpreter_script() {
        let c = config();
        assert_eq!(
            c.match_agent("/Users/me/.local/bin/agy", &args(&["agy"]))
                .unwrap()
                .name,
            "Antigravity"
        );
        assert_eq!(
            c.match_agent(
                "/opt/homebrew/bin/node",
                &args(&[
                    "node",
                    "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"
                ])
            )
            .unwrap()
            .name,
            "Codex"
        );
        assert_eq!(
            c.match_agent(
                "/opt/homebrew/bin/node",
                &args(&["node", "--no-warnings", "/usr/local/bin/gemini"])
            )
            .unwrap()
            .name,
            "Gemini CLI"
        );
    }

    #[test]
    fn windows_paths_and_extensions() {
        let c = Config::defaults(r"C:\Users\me").unwrap();
        assert_eq!(
            c.match_agent(r"C:\Users\me\.local\bin\claude.exe", &args(&["claude"]))
                .unwrap()
                .name,
            "Claude Code"
        );
        assert_eq!(
            c.protected("C:/Users/me/.ssh/id_ed25519", AccessKind::Read)
                .unwrap()
                .rule,
            "SSH keys"
        );
        assert!(c
            .protected(
                "C:/Users/me/AppData/Roaming/Microsoft/Credentials/ABC",
                AccessKind::Read
            )
            .is_some());
        assert!(c.ignored("C:/Windows/System32/kernel32.dll"));
        if CASE_INSENSITIVE {
            assert!(c
                .protected("C:/USERS/ME/.SSH/ID_RSA", AccessKind::Read)
                .is_some());
        }
    }

    #[test]
    fn does_not_match_arguments_of_ordinary_programs() {
        let c = config();
        assert!(c
            .match_agent("/bin/cat", &args(&["cat", "claude"]))
            .is_none());
        assert!(c
            .match_agent("/usr/bin/git", &args(&["git", "log"]))
            .is_none());
    }

    #[test]
    fn protected_paths() {
        let c = config();
        let rule = |p: &str| c.protected(p, AccessKind::Read).map(|h| h.rule);
        assert_eq!(
            rule("/Users/me/.ssh/id_ed25519").as_deref(),
            Some("SSH keys")
        );
        assert_eq!(rule("/Users/me/.ssh").as_deref(), Some("SSH keys"));
        assert_eq!(rule("/Users/me/.ssh/known_hosts"), None);
        assert_eq!(
            rule("/Users/me/code/app/.env").as_deref(),
            Some("Environment files")
        );
        assert_eq!(
            rule("/Users/me/code/app/.env.local").as_deref(),
            Some("Environment files")
        );
        assert_eq!(rule("/Users/me/code/app/.env.example"), None);
        assert_eq!(
            rule("/Users/me/.aws/credentials").as_deref(),
            Some("Cloud credentials")
        );
        assert_eq!(rule("/Users/me/code/app/src/main.ts"), None);
        // `~` is the configured home, not whatever user runs the process.
        assert_eq!(
            rule("/var/root/.ssh/id_rsa").as_deref(),
            Some("Private keys")
        );
        assert_eq!(rule("/var/root/.ssh/config"), None);
    }

    #[test]
    fn ignore_list() {
        let c = config();
        assert!(c.ignored("/System/Library/Frameworks/Foundation.framework/Foundation"));
        assert!(c.ignored("/Users/me/code/app/.git/objects/ab/cdef"));
        assert!(!c.ignored("/Users/me/code/app/.git/HEAD"));
        assert!(!c.ignored("/Users/me/code/app/src/main.ts"));
        assert!(c.ignored("/private/etc/hosts"));
    }

    #[test]
    fn user_config_extends_and_private_prefix() {
        let file: ConfigFile = toml::from_str(
            r#"
            ignore = ["/tmp/scratch/**"]

            [[agent]]
            name = "My agent"
            match = ["my-agent"]

            [[protect]]
            name = "Client work"
            paths = ["~/clients/**"]
            action = "pause"
            "#,
        )
        .unwrap();
        let c = Config::compile(file, HOME).unwrap();
        assert_eq!(
            c.match_agent("/usr/local/bin/my-agent", &[]).unwrap().name,
            "My agent"
        );
        let hit = c
            .protected("/Users/me/clients/acme/contract.pdf", AccessKind::Read)
            .unwrap();
        assert_eq!(
            (hit.rule.as_str(), hit.action),
            ("Client work", RuleAction::Pause)
        );
        assert!(c.ignored("/private/tmp/scratch/x"));
        // Defaults are still there.
        assert!(c
            .protected("/Users/me/.ssh/id_rsa", AccessKind::Read)
            .is_some());
    }

    #[test]
    fn strictest_rule_wins_over_an_earlier_default() {
        let file: ConfigFile = toml::from_str(
            r#"
            [[protect]]
            name = "Keys"
            paths = ["~/.ssh/**"]
            action = "block"
            "#,
        )
        .unwrap();
        let c = Config::compile(file, HOME).unwrap();
        let hit = c
            .protected("/Users/me/.ssh/id_ed25519", AccessKind::Read)
            .unwrap();
        assert_eq!((hit.rule.as_str(), hit.action), ("Keys", RuleAction::Block));
        // Equal strictness: the first listed (the default) is reported.
        assert_eq!(
            c.protected("/Users/me/.aws/config", AccessKind::Read)
                .unwrap()
                .rule,
            "Cloud credentials"
        );
    }

    #[test]
    fn secrets_pause_but_env_files_only_alert() {
        let c = config();
        let action = |p: &str, k| c.protected(p, k).map(|h| h.action);
        let read = AccessKind::Read;
        assert_eq!(
            action("/Users/me/.ssh/id_ed25519", read),
            Some(RuleAction::Pause)
        );
        assert_eq!(
            action("/Users/me/.aws/credentials", read),
            Some(RuleAction::Pause)
        );
        assert_eq!(action("/Users/me/app/.env", read), Some(RuleAction::Alert));
        // Public keys, known_hosts and certificate bundles are noise.
        assert_eq!(action("/Users/me/.ssh/id_ed25519.pub", read), None);
        assert_eq!(action("/Users/me/.ssh/known_hosts", read), None);
        assert_eq!(action("/Users/me/app/node_modules/x/cert.pem", read), None);
        assert_eq!(
            action("/Users/me/app/deploy/server.pem", read),
            Some(RuleAction::Pause)
        );
    }

    #[test]
    fn settings_and_startup_files_guard_writes_only() {
        let c = config();
        let hit = |p: &str, k| c.protected(p, k).map(|h| (h.rule, h.action));
        for path in [
            "/Users/me/.claude/settings.json",
            "/Users/me/code/app/.claude/settings.local.json",
            "/Users/me/.config/sentinel/config.toml",
            "/Users/me/.codex/config.toml",
            "/Users/me/.cursor/hooks.json",
        ] {
            assert_eq!(hit(path, AccessKind::Read), None, "{path}");
            for kind in [AccessKind::Write, AccessKind::Create, AccessKind::Delete] {
                let (rule, action) = hit(path, kind).unwrap();
                assert_eq!(
                    (rule.as_str(), action),
                    ("Agent and Sentinel settings", RuleAction::Block),
                    "{path}"
                );
            }
        }
        for path in ["/Users/me/.zshrc", "/Users/me/app/.git/hooks/pre-commit"] {
            assert_eq!(hit(path, AccessKind::Read), None, "{path}");
            assert_eq!(
                hit(path, AccessKind::Write).unwrap().0,
                "Persistence",
                "{path}"
            );
        }
    }

    #[test]
    fn authorized_keys_is_persistence_when_written() {
        let rule = |k| {
            config()
                .protected("/Users/me/.ssh/authorized_keys", k)
                .map(|h| h.rule)
        };
        assert_eq!(rule(AccessKind::Write).as_deref(), Some("Persistence"));
        assert_eq!(rule(AccessKind::Read).as_deref(), Some("SSH keys"));
    }

    #[test]
    fn fetch_exec_defaults_and_overrides() {
        assert_eq!(config().fetch_exec(), RuleAction::Pause);
        let file: ConfigFile = toml::from_str(
            "[fetch_exec]
action = \"block\"",
        )
        .unwrap();
        assert_eq!(
            Config::compile(file, HOME).unwrap().fetch_exec(),
            RuleAction::Block
        );
        let none = ConfigFile {
            replace_defaults: true,
            ..Default::default()
        };
        assert_eq!(
            Config::compile(none, HOME).unwrap().fetch_exec(),
            RuleAction::Alert
        );
        // The effective config round-trips through TOML, as `sentinel rules` prints it.
        let text = toml::to_string_pretty(&config().effective).unwrap();
        let again: ConfigFile = toml::from_str(&text).unwrap();
        assert_eq!(again, config().effective);
    }

    #[test]
    fn replace_defaults_and_bad_input() {
        let c = Config::compile(
            ConfigFile {
                replace_defaults: true,
                ..Default::default()
            },
            HOME,
        )
        .unwrap();
        assert!(c
            .protected("/Users/me/.ssh/id_rsa", AccessKind::Read)
            .is_none());
        assert!(toml::from_str::<ConfigFile>("unknown_key = 1").is_err());
        let bad = ConfigFile {
            ignore: vec!["a[".into()],
            ..Default::default()
        };
        assert!(matches!(
            Config::compile(bad, HOME),
            Err(ConfigError::Pattern { .. })
        ));
    }
}
