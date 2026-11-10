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
    #[error("invalid host {pattern:?} in [network] allow: {reason}")]
    Host {
        pattern: String,
        reason: &'static str,
    },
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
    /// By default a session that touches the most sensitive built-in paths
    /// (SSH keys, `.env` files, private keys, cloud credentials) is paused.
    /// `strict` also pauses one that runs a file it just downloaded, blocks
    /// changes to agent and Sentinel settings and pauses changes to
    /// persistence points; `relaxed` only alerts, as before. Rules of your
    /// own keep the action you give them. With `replace_defaults` there are
    /// no built-in paths left, so it only affects downloaded code.
    #[serde(default)]
    pub preset: Preset,
    #[serde(default, rename = "agent")]
    pub agents: Vec<AgentRule>,
    #[serde(default, rename = "protect")]
    pub protect: Vec<ProtectRule>,
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default, skip_serializing_if = "HookConfig::is_default")]
    pub hook: HookConfig,
}

/// How the agent hooks behave beyond the protected rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    /// Once a session has touched a protected file, or a tool handed it text
    /// written to steer it, ask before a call that can send data to a host
    /// that isn't trusted (the built-in hosts and `[network] allow`).
    #[serde(default = "yes")]
    pub send_lock: bool,
}

fn yes() -> bool {
    true
}

impl Default for HookConfig {
    fn default() -> Self {
        Self { send_lock: true }
    }
}

impl HookConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What an agent started with `sentinel run` may reach.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Hosts that always pass, added to the built-in ones (`*.example.com`
    /// matches subdomains).
    #[serde(default)]
    pub allow: Vec<String>,
}

/// How hard the built-in rules act.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// Built-in rules only alert.
    Relaxed,
    /// The secrets (keys, `.env` files, cloud credentials) pause the session.
    #[default]
    Standard,
    /// Also pauses on a downloaded file being run, blocks changes to agent
    /// and Sentinel settings and pauses on persistence points.
    Strict,
}

/// Built-in rules that `standard` raises from alert, and to what.
const STANDARD_RULES: &[(&str, RuleAction)] = &[
    ("SSH keys", RuleAction::Pause),
    ("Environment files", RuleAction::Pause),
    ("Private keys", RuleAction::Pause),
    ("Cloud credentials", RuleAction::Pause),
];

/// Built-in rules that `strict` raises from alert, and to what.
const STRICT_RULES: &[(&str, RuleAction)] = &[
    ("SSH keys", RuleAction::Pause),
    ("Environment files", RuleAction::Pause),
    ("Private keys", RuleAction::Pause),
    ("Cloud credentials", RuleAction::Pause),
    ("Agent and Sentinel settings", RuleAction::Block),
    ("Agent instructions", RuleAction::Pause),
    ("Persistence", RuleAction::Pause),
];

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
        // By where they are installed: `copilot` and `amp` are also the
        // names of unrelated programs.
        AgentRule::from_raw("Copilot CLI", &["**/@github/copilot/**"]),
        AgentRule::from_raw("Amp", &["**/@sourcegraph/amp/**"]),
        AgentRule::from_raw("Qwen Code", &["qwen", "**/@qwen-code/qwen-code/**"]),
        AgentRule::from_raw("Cline", &["cline"]),
        AgentRule::from_raw("Crush", &["crush"]),
        AgentRule::from_raw("Droid", &["droid"]),
        AgentRule::from_raw("ChatGPT", &["/Applications/ChatGPT.app/**"]),
        AgentRule::from_raw("Claude", &["/Applications/Claude.app/**"]),
    ]
}

fn protect(name: &str, paths: &[&str], except: &[&str]) -> ProtectRule {
    ProtectRule {
        name: name.to_string(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        except: except.iter().map(|s| s.to_string()).collect(),
        action: RuleAction::Alert,
        kinds: Vec::new(),
    }
}

/// A rule that only counts changes, not reads.
fn protect_writes(name: &str, paths: &[&str]) -> ProtectRule {
    ProtectRule {
        kinds: vec![
            AccessKind::Write,
            AccessKind::Create,
            AccessKind::Delete,
            AccessKind::Rename,
        ],
        ..protect(name, paths, &[])
    }
}

/// All alert; the preset raises some (see [`STANDARD_RULES`], [`STRICT_RULES`]).
fn default_protect() -> Vec<ProtectRule> {
    vec![
        // An agent that can rewrite its own hook or Sentinel's config can
        // switch the protection off.
        protect_writes(
            "Agent and Sentinel settings",
            &[
                "~/.config/sentinel/**",
                "~/.sentinel/**",
                "~/.claude/settings*.json",
                "**/.claude/settings*.json",
                "~/.gemini/settings.json",
                "**/.gemini/settings.json",
                "~/.cursor/hooks.json",
                "**/.cursor/hooks.json",
                // Codex keeps its sessions and logs here too; only the
                // files that hold its hooks.
                "~/.codex/config.toml",
                "**/.codex/config.toml",
                "~/.codex/hooks.json",
                "**/.codex/hooks.json",
                // The MCP servers an agent starts: a new entry is a program
                // it will run and take instructions from.
                "**/.mcp.json",
                "~/.cursor/mcp.json",
                "**/.cursor/mcp.json",
                "~/Library/Application Support/Claude/claude_desktop_config.json",
                "~/AppData/Roaming/Claude/claude_desktop_config.json",
            ],
        ),
        // What an agent is told at the start of every session, and the
        // skills and commands it can call: text planted here steers later
        // sessions.
        protect_writes(
            "Agent instructions",
            &[
                "**/CLAUDE.md",
                "**/CLAUDE.local.md",
                "**/AGENTS.md",
                "**/GEMINI.md",
                "**/.cursorrules",
                "**/.cursor/rules/**",
                "**/.windsurfrules",
                "**/.github/copilot-instructions.md",
                "**/.claude/skills/**",
                "**/.claude/commands/**",
                "**/.claude/agents/**",
                "~/.codex/prompts/**",
            ],
        ),
        protect_writes(
            "Persistence",
            &[
                "~/.bashrc",
                "~/.bash_profile",
                "~/.bash_login",
                "~/.profile",
                "~/.zshrc",
                "~/.zshenv",
                "~/.zprofile",
                "~/.zlogin",
                "~/.zlogout",
                "~/.bash_logout",
                "~/.ssh/rc",
                // Git runs the programs these name (hooks path, pager,
                // ssh command, aliases).
                "~/.gitconfig",
                "~/.config/git/config",
                // Run when the folder is entered or opened.
                "**/.envrc",
                "**/.vscode/tasks.json",
                "/etc/cron.d/**",
                "/etc/crontab",
                "/var/spool/cron/**",
                "/var/at/tabs/**",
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
            &["~/.ssh/**"],
            &["~/.ssh/known_hosts*", "~/.ssh/config", "~/.ssh/*.pub"],
        ),
        protect(
            "Cloud credentials",
            &[
                "~/.aws/**",
                "~/.config/gcloud/**",
                "~/.azure/**",
                "~/.kube/config",
                "~/.docker/config.json",
                "~/.terraform.d/credentials.tfrc.json",
                "~/.vault-token",
                "~/.config/doctl/config.yaml",
                "~/.fly/config.yml",
                "~/.oci/**",
            ],
            &[],
        ),
        protect(
            "Environment files",
            &["**/.env", "**/.env.*"],
            &["**/.env.example", "**/.env.sample", "**/.env.template"],
        ),
        protect(
            "Private keys",
            &[
                "**/*.pem",
                "**/*.p12",
                "**/*.pfx",
                "**/id_rsa",
                "**/id_ed25519",
                "**/id_ecdsa",
                "**/id_dsa",
                "**/*.ppk",
                "**/*.jks",
                "**/*.keystore",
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
            &[
                "~/.npmrc",
                "~/.pypirc",
                "~/.netrc",
                "~/.git-credentials",
                "~/.config/gh/hosts.yml",
                "~/.cargo/credentials",
                "~/.cargo/credentials.toml",
                "~/.gem/credentials",
                "~/.m2/settings.xml",
                "~/.gradle/gradle.properties",
                "~/.composer/auth.json",
            ],
            &[],
        ),
        protect(
            "Keychains and password stores",
            &[
                "~/Library/Keychains/**",
                "~/.local/share/keyrings/**",
                "~/.password-store/**",
                "~/.gnupg/**",
                "**/*.kdbx",
            ],
            &[],
        ),
        // Commands typed with a password or token in them stay here.
        protect(
            "Shell history",
            &[
                "~/.bash_history",
                "~/.zsh_history",
                "~/.local/share/fish/fish_history",
                "~/.psql_history",
                "~/.mysql_history",
                "~/.python_history",
                "~/.node_repl_history",
                "~/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/**",
            ],
            &[],
        ),
        protect(
            "Crypto wallets",
            &[
                "~/.bitcoin/**",
                "~/Library/Application Support/Bitcoin/**",
                "~/.ethereum/keystore/**",
                "~/Library/Ethereum/keystore/**",
                "~/.config/solana/**",
                "~/.electrum/**",
                "~/Library/Application Support/Exodus/**",
                "~/AppData/Roaming/Exodus/**",
            ],
            &[],
        ),
        protect(
            "Windows credentials",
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
    download_run: RuleAction,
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
    /// The fixed folder or file each pattern starts from (`~/.ssh` for
    /// `~/.ssh/**`); none for patterns that match anywhere (`**/.env`).
    roots: Vec<String>,
}

impl CompiledProtect {
    /// Whether the rule applies to `kind` of access.
    fn counts(&self, kind: AccessKind) -> bool {
        self.kinds.is_empty() || self.kinds.contains(&kind)
    }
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
        for host in &file.network.allow {
            crate::network::check_pattern(host).map_err(|reason| ConfigError::Host {
                pattern: host.clone(),
                reason,
            })?;
        }
        let home = home.replace('\\', "/").trim_end_matches('/').to_string();
        let (mut agents, mut protect, mut ignore) = if file.replace_defaults {
            (vec![], vec![], vec![])
        } else {
            (default_agents(), default_protect(), default_ignore())
        };
        let raised = match file.preset {
            Preset::Relaxed => &[][..],
            Preset::Standard => STANDARD_RULES,
            Preset::Strict => STRICT_RULES,
        };
        for rule in &mut protect {
            if let Some(&(_, action)) = raised.iter().find(|(n, _)| *n == rule.name) {
                rule.action = action;
            }
        }
        agents.extend(file.agents.iter().cloned());
        protect.extend(file.protect.iter().cloned());
        ignore.extend(file.ignore.iter().cloned());
        let effective = ConfigFile {
            replace_defaults: file.replace_defaults,
            preset: file.preset,
            agents: agents.clone(),
            protect: protect.clone(),
            ignore: ignore.clone(),
            network: file.network.clone(),
            hook: file.hook.clone(),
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
                    roots: rule
                        .paths
                        .iter()
                        .flat_map(|p| expand(p, &home))
                        .filter_map(|p| fixed_root(&p))
                        .collect(),
                    paths: glob_set(&rule.name, &rule.paths, &home)?,
                    except: glob_set(&rule.name, &rule.except, &home)?,
                    action: rule.action,
                    kinds: rule.kinds,
                    name: rule.name,
                })
            })
            .collect::<Result<_, ConfigError>>()?;
        let ignore = glob_set("ignore", &ignore, &home)?;
        let download_run = match file.preset {
            Preset::Relaxed | Preset::Standard => RuleAction::Alert,
            Preset::Strict => RuleAction::Pause,
        };
        Ok(Self {
            file,
            effective,
            home,
            agents,
            protect,
            ignore,
            download_run,
        })
    }

    pub fn home(&self) -> &str {
        &self.home
    }

    /// What running a file the same session just downloaded does.
    pub fn download_run_action(&self) -> RuleAction {
        self.download_run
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
        self.strictest(path, Some(kind))
    }

    /// The strictest rule covering `path` for any kind of access: what the
    /// page shows as protecting it.
    pub fn covered(&self, path: &str) -> Option<RuleHit> {
        self.strictest(path, None)
    }

    fn strictest(&self, path: &str, kind: Option<AccessKind>) -> Option<RuleHit> {
        self.protect
            .iter()
            .filter(|rule| {
                kind.is_none_or(|k| rule.counts(k))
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

    /// The strictest rule protecting something inside `dir`, for a search
    /// that reads everything under it (`grep -r … ~` reaches `~/.ssh`).
    /// Patterns that match anywhere, like `**/.env`, are left out: every
    /// folder could hold one.
    pub fn protected_inside(&self, dir: &str) -> Option<RuleHit> {
        let fold = |s: &str| {
            if CASE_INSENSITIVE {
                s.to_lowercase()
            } else {
                s.to_string()
            }
        };
        let prefix = fold(&format!("{}/", dir.trim_end_matches('/')));
        self.protect
            .iter()
            .filter(|rule| {
                rule.counts(AccessKind::Read)
                    && rule.roots.iter().any(|r| fold(r).starts_with(&prefix))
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

    /// Hosts the config adds to the built-in always-pass list.
    pub fn network_allow(&self) -> &[String] {
        &self.effective.network.allow
    }

    /// The folders and files a sandbox has to refuse to enforce the `block`
    /// rules, and the files inside them it must still allow (`except`
    /// entries that name one file). Only rules covering a whole folder or
    /// file can be expressed this way; a pattern like `**/.env` or
    /// `~/work/**/key` is left to the watcher and the hooks. An exception
    /// only lets a path through if every other block rule that covers it
    /// excepts it too.
    pub fn block_paths(&self) -> BlockPaths {
        // Each block rule's roots and exceptions, in every spelling.
        let rules: Vec<(Vec<String>, Vec<String>)> = self
            .effective
            .protect
            .iter()
            // The sandbox denies reads and writes alike, so a rule that only
            // guards writes is left to the watcher and hooks.
            .filter(|r| r.action == RuleAction::Block && r.kinds.is_empty())
            .map(|rule| {
                let paths = |patterns: &[String]| -> Vec<String> {
                    patterns
                        .iter()
                        .filter_map(|p| subtree_root(p))
                        .flat_map(|p| expand(&p, &self.home))
                        .collect()
                };
                (paths(&rule.paths), paths(&rule.except))
            })
            .collect();
        let mut out = BlockPaths::default();
        for (i, (roots, excepts)) in rules.iter().enumerate() {
            for root in roots {
                push_new(&mut out.deny, root.clone());
            }
            for except in excepts {
                let blocked_elsewhere = rules.iter().enumerate().any(|(j, (roots, excepts))| {
                    j != i
                        && roots.iter().any(|r| is_within(except, r))
                        && !excepts.iter().any(|e| is_within(except, e))
                });
                if !blocked_elsewhere {
                    push_new(&mut out.allow, except.clone());
                }
            }
        }
        out
    }

    /// Noise that isn't recorded (unless it's also protected).
    pub fn ignored(&self, path: &str) -> bool {
        self.ignore.is_match(path)
    }
}

pub fn strictness(action: RuleAction) -> u8 {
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

/// What a sandbox must refuse (`deny`) and still allow inside it (`allow`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BlockPaths {
    pub deny: Vec<String>,
    pub allow: Vec<String>,
}

fn push_new(list: &mut Vec<String>, path: String) {
    if !list.contains(&path) {
        list.push(path);
    }
}

/// The folder or file a pattern covers entirely: `~/.ssh/**` and `~/.ssh` are
/// `~/.ssh`, `~/work/**/key` and `**/.env` are none.
fn subtree_root(pattern: &str) -> Option<String> {
    let base = pattern.strip_suffix("/**").unwrap_or(pattern);
    let base = base.trim_end_matches('/');
    (!base.is_empty() && !base.contains(['*', '?', '[', '{'])).then(|| base.to_string())
}

/// Is `path` the folder `root` or something inside it?
fn is_within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The part of a pattern before its first wildcard, cut back to a whole
/// path component: `/home/me/.ssh/**` -> `/home/me/.ssh`.
fn fixed_root(pattern: &str) -> Option<String> {
    let fixed = match pattern.find(['*', '?', '[', '{']) {
        Some(i) => &pattern[..pattern[..i].rfind('/')?],
        None => pattern,
    };
    let fixed = fixed.trim_end_matches('/');
    (!fixed.is_empty()).then(|| fixed.to_string())
}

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
pub const CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

fn compile_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(CASE_INSENSITIVE)
        .build()
}

/// `pattern` with `~` expanded, and the `/private` spelling that macOS
/// reports for `/tmp`, `/var` and `/etc` added.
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
    // `dir/**` should also match `dir` itself, so listing the directory counts,
    // in each spelling.
    let dirs: Vec<String> = out
        .iter()
        .filter_map(|p| p.strip_suffix("/**"))
        .filter(|dir| !dir.is_empty() && !dir.ends_with("**"))
        .map(String::from)
        .collect();
    out.extend(dirs);
    out
}

/// A `[[protect]]` entry that covers `path` (and everything inside it, for a
/// folder), ready to paste into the config file. `~` stands for `home`.
pub fn protect_snippet(path: &str, is_dir: bool, action: RuleAction, home: &str) -> String {
    let home = home.trim_end_matches('/');
    let shown = match path.strip_prefix(home) {
        Some("") if !home.is_empty() => "~".to_string(),
        Some(rest) if !home.is_empty() && rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    };
    let mut pattern = glob_escape(&shown);
    if is_dir && !pattern.ends_with('/') {
        pattern.push_str("/**");
    }
    let name = match path.trim_end_matches('/').rsplit('/').next() {
        Some(base) if !base.is_empty() => base,
        _ => "Protected path",
    };
    let action = match action {
        RuleAction::Alert => "alert",
        RuleAction::Pause => "pause",
        RuleAction::Block => "block",
    };
    format!(
        "[[protect]]\nname = {}\npaths = [{}]\naction = \"{action}\"\n",
        toml_string(name),
        toml_string(&pattern)
    )
}

/// `s` as a pattern that matches only itself: glob characters are put in a
/// character class, which is how globset spells a literal one.
fn glob_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '*' | '?' | '[' | ']' | '{' | '}' | '\\' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    out
}

/// `s` as a TOML basic string.
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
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
    fn load_reads_a_file_and_falls_back_to_defaults_when_there_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let missing = Config::load(&path, HOME).unwrap();
        assert_eq!(missing.effective.protect, config().effective.protect);

        std::fs::write(
            &path,
            "[[protect]]\nname = \"Clients\"\npaths = [\"~/clients/**\"]\naction = \"pause\"\n",
        )
        .unwrap();
        let loaded = Config::load(&path, HOME).unwrap();
        let hit = loaded
            .protected("/Users/me/clients/acme", AccessKind::Read)
            .unwrap();
        assert_eq!(
            (hit.rule.as_str(), hit.action),
            ("Clients", RuleAction::Pause)
        );
    }

    #[test]
    fn load_reports_bad_toml_and_unreadable_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "protect = [[[").unwrap();
        assert!(matches!(
            Config::load(&path, HOME),
            Err(ConfigError::Toml(_))
        ));
        // A directory where the file should be is a read error, not "missing".
        assert!(matches!(
            Config::load(dir.path(), HOME),
            Err(ConfigError::Read { .. })
        ));
    }

    #[test]
    fn folders_holding_protected_paths() {
        // Defaults: ~/.ssh/** among others, and **/.env, which has no folder.
        let c = config();
        let hit = |dir| c.protected_inside(dir).map(|h| h.rule);
        assert_eq!(hit("/Users/me").as_deref(), Some("SSH keys"));
        assert_eq!(hit("/").as_deref(), Some("SSH keys"));
        assert_eq!(
            hit("/Users/me/.ssh"),
            None,
            "the folder itself is a direct hit"
        );
        assert_eq!(hit("/Users/me/code/app"), None);
        assert_eq!(hit("/Users/meg"), None);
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
    fn listing_a_protected_folder_by_its_private_name() {
        let c = config();
        // macOS reports /etc as /private/etc; `dir/**` also covers `dir`.
        assert!(c.protected("/etc/sudoers.d", AccessKind::Read).is_some());
        assert!(c
            .protected("/private/etc/sudoers.d", AccessKind::Read)
            .is_some());
        assert!(c
            .protected("/private/etc/sudoers.d/admins", AccessKind::Read)
            .is_some());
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
    fn secrets_pause_by_default_and_relaxed_only_alerts() {
        let relaxed: ConfigFile = toml::from_str("preset = \"relaxed\"").unwrap();
        let relaxed = Config::compile(relaxed, HOME).unwrap();
        let standard = Config::defaults(HOME).unwrap();
        assert_eq!(standard.effective.preset, Preset::Standard);
        for path in [
            "/Users/me/.ssh/id_ed25519",
            "/Users/me/app/.env",
            "/Users/me/app/.env.local",
            "/Users/me/certs/site.pem",
            "/Users/me/.aws/credentials",
        ] {
            let action = |c: &Config| c.protected(path, AccessKind::Read).unwrap().action;
            assert_eq!(action(&standard), RuleAction::Pause, "{path}");
            assert_eq!(action(&relaxed), RuleAction::Alert, "{path}");
        }
        // Examples, public keys and the rest of the defaults are as before.
        for path in [
            "/Users/me/app/.env.example",
            "/Users/me/.ssh/id_ed25519.pub",
        ] {
            assert_eq!(standard.protected(path, AccessKind::Read), None, "{path}");
        }
        for path in [
            "/Users/me/.npmrc",
            "/Users/me/Library/Keychains/login.keychain-db",
        ] {
            let hit = standard.protected(path, AccessKind::Read).unwrap();
            assert_eq!(hit.action, RuleAction::Alert, "{path}");
        }
        // Only strict also pauses a run of a downloaded file, blocks settings
        // changes and pauses persistence points.
        assert_eq!(standard.download_run_action(), RuleAction::Alert);
        assert_eq!(relaxed.download_run_action(), RuleAction::Alert);
        let settings = "/Users/me/.claude/settings.json";
        assert_eq!(
            standard
                .protected(settings, AccessKind::Write)
                .unwrap()
                .action,
            RuleAction::Alert
        );
        assert_eq!(
            standard
                .protected("/Users/me/.zshrc", AccessKind::Write)
                .unwrap()
                .action,
            RuleAction::Alert
        );
    }

    #[test]
    fn strict_preset_pauses_the_sensitive_defaults() {
        let strict: ConfigFile = toml::from_str("preset = \"strict\"").unwrap();
        let c = Config::compile(strict, HOME).unwrap();
        for path in [
            "/Users/me/.ssh/id_ed25519",
            "/Users/me/app/.env",
            "/Users/me/certs/site.pem",
            "/Users/me/.aws/credentials",
        ] {
            assert_eq!(
                c.protected(path, AccessKind::Read).unwrap().action,
                RuleAction::Pause,
                "{path}"
            );
        }
        // The rest stay alerts.
        assert_eq!(
            c.protected("/Users/me/.npmrc", AccessKind::Read)
                .unwrap()
                .action,
            RuleAction::Alert
        );
        assert_eq!(c.download_run_action(), RuleAction::Pause);
        // The rules in force show the raised actions.
        assert_eq!(c.effective.preset, Preset::Strict);
        assert!(c
            .effective
            .protect
            .iter()
            .any(|r| r.name == "SSH keys" && r.action == RuleAction::Pause));

        // Without the preset the secrets pause too, and only strict goes
        // further.
        let standard = Config::defaults(HOME).unwrap();
        assert_eq!(
            standard
                .protected("/Users/me/.ssh/id_ed25519", AccessKind::Read)
                .unwrap()
                .action,
            RuleAction::Pause
        );
        assert_eq!(standard.download_run_action(), RuleAction::Alert);
    }

    #[test]
    fn public_keys_and_certificate_bundles_are_not_secrets() {
        let c = config();
        let rule = |p: &str| c.protected(p, AccessKind::Read).map(|h| h.rule);
        assert_eq!(rule("/Users/me/.ssh/id_ed25519.pub"), None);
        assert_eq!(rule("/Users/me/.ssh/known_hosts"), None);
        assert_eq!(rule("/Users/me/app/node_modules/x/cert.pem"), None);
        assert_eq!(
            rule("/Users/me/app/deploy/server.pem").as_deref(),
            Some("Private keys")
        );
    }

    #[test]
    fn settings_and_startup_files_guard_writes_only() {
        let strict: ConfigFile = toml::from_str("preset = \"strict\"").unwrap();
        let strict = Config::compile(strict, HOME).unwrap();
        let standard = config();
        for path in [
            "/Users/me/.claude/settings.json",
            "/Users/me/code/app/.claude/settings.local.json",
            "/Users/me/.config/sentinel/config.toml",
            "/Users/me/.codex/config.toml",
            "/Users/me/.codex/hooks.json",
            "/Users/me/code/app/.codex/hooks.json",
            "/Users/me/.cursor/hooks.json",
        ] {
            assert_eq!(standard.protected(path, AccessKind::Read), None, "{path}");
            for kind in [AccessKind::Write, AccessKind::Create, AccessKind::Delete] {
                let hit = |c: &Config| {
                    let h = c.protected(path, kind).unwrap();
                    (h.rule, h.action)
                };
                let name = "Agent and Sentinel settings".to_string();
                assert_eq!(hit(&standard), (name.clone(), RuleAction::Alert), "{path}");
                assert_eq!(hit(&strict), (name, RuleAction::Block), "{path}");
            }
            // The page still says what covers it.
            assert!(standard.covered(path).is_some(), "{path}");
        }
        // Codex's own sessions are its business.
        assert_eq!(
            standard.protected("/Users/me/.codex/sessions/x.jsonl", AccessKind::Write),
            None
        );
        for path in ["/Users/me/.zshrc", "/Users/me/app/.git/hooks/pre-commit"] {
            assert_eq!(standard.protected(path, AccessKind::Read), None, "{path}");
            let hit = strict.protected(path, AccessKind::Write).unwrap();
            assert_eq!(
                (hit.rule.as_str(), hit.action),
                ("Persistence", RuleAction::Pause),
                "{path}"
            );
        }
        // Write-only rules don't become sandbox denies, which stop reads too.
        assert_eq!(strict.block_paths(), BlockPaths::default());
        // Nor do they count for a recursive read of the folder above.
        assert_eq!(standard.protected_inside("/Users/me/.cursor"), None);
    }

    #[test]
    fn authorized_keys_is_persistence_when_written() {
        let relaxed: ConfigFile = toml::from_str("preset = \"relaxed\"").unwrap();
        let relaxed = Config::compile(relaxed, HOME).unwrap();
        let rule = |c: &Config, k| {
            c.protected("/Users/me/.ssh/authorized_keys", k)
                .map(|h| h.rule)
        };
        // Among rules that only alert, the first listed is the one reported.
        assert_eq!(
            rule(&relaxed, AccessKind::Write).as_deref(),
            Some("Persistence")
        );
        assert_eq!(
            rule(&relaxed, AccessKind::Read).as_deref(),
            Some("SSH keys")
        );
        // By default the SSH rule pauses, which is stricter, so it is reported.
        assert_eq!(
            rule(&config(), AccessKind::Write).as_deref(),
            Some("SSH keys")
        );
    }

    #[test]
    fn strict_preset_leaves_your_own_rules_alone() {
        let file: ConfigFile = toml::from_str(
            r#"
            preset = "strict"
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

        // With no built-in rules, strict only changes downloaded code.
        let file: ConfigFile =
            toml::from_str("preset = \"strict\"\nreplace_defaults = true").unwrap();
        let c = Config::compile(file, HOME).unwrap();
        assert!(c
            .protected("/Users/me/.ssh/id_ed25519", AccessKind::Read)
            .is_none());
        assert_eq!(c.download_run_action(), RuleAction::Pause);
        assert!(toml::from_str::<ConfigFile>("preset = \"loose\"").is_err());
    }

    #[test]
    fn block_rules_become_sandbox_paths() {
        let file: ConfigFile = toml::from_str(
            r#"
            [[protect]]
            name = "Keys"
            paths = ["~/.ssh/**", "~/.kube/config"]
            except = ["~/.ssh/known_hosts", "**/*.pub"]
            action = "block"

            [[protect]]
            name = "Anywhere"
            paths = ["**/.env", "~/work/**/key"]
            action = "block"

            [[protect]]
            name = "Pausing"
            paths = ["~/clients/**"]
            action = "pause"
            "#,
        )
        .unwrap();
        let paths = Config::compile(file, HOME).unwrap().block_paths();
        assert_eq!(
            paths.deny,
            ["/Users/me/.ssh", "/Users/me/.kube/config"],
            "only whole folders and files, only block rules"
        );
        assert_eq!(paths.allow, ["/Users/me/.ssh/known_hosts"]);
        // Nothing blocks by default.
        assert_eq!(
            Config::defaults(HOME).unwrap().block_paths(),
            BlockPaths::default()
        );
    }

    #[test]
    fn a_network_host_that_could_never_match_is_an_error() {
        for bad in ["https://corp.example", "corp.example:443", "corp.example/x"] {
            let file: ConfigFile =
                toml::from_str(&format!("[network]\nallow = [\"{bad}\"]")).unwrap();
            assert!(
                matches!(Config::compile(file, HOME), Err(ConfigError::Host { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn block_paths_include_private_spellings_and_network_hosts_load() {
        let file: ConfigFile = toml::from_str(
            r#"
            [network]
            allow = ["*.corp.example"]

            [[protect]]
            name = "Scratch"
            paths = ["/tmp/secrets/**"]
            action = "block"
            "#,
        )
        .unwrap();
        let c = Config::compile(file, HOME).unwrap();
        assert_eq!(
            c.block_paths().deny,
            ["/tmp/secrets", "/private/tmp/secrets"]
        );
        assert_eq!(c.network_allow(), ["*.corp.example"]);
        assert!(Config::defaults(HOME).unwrap().network_allow().is_empty());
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

    #[test]
    fn a_snippet_protects_exactly_what_it_was_made_for() {
        let cases = [
            ("/Users/me/Documents/taxes", true, "~/Documents/taxes/**"),
            (
                "/Users/me/Documents/return.pdf",
                false,
                "~/Documents/return.pdf",
            ),
            ("/Users/me", true, "~/**"),
            ("/Volumes/Backup/photos", true, "/Volumes/Backup/photos/**"),
            (
                "/Users/me/[draft] a*b?.pdf",
                false,
                "~/[[]draft[]] a[*]b[?].pdf",
            ),
            ("/Users/me/we\"ird {name}", true, "~/we\"ird [{]name[}]/**"),
        ];
        for (path, is_dir, shown) in cases {
            for action in [RuleAction::Alert, RuleAction::Pause, RuleAction::Block] {
                let snippet = protect_snippet(path, is_dir, action, HOME);
                let file: ConfigFile =
                    toml::from_str(&snippet).unwrap_or_else(|e| panic!("{snippet}: {e}"));
                assert_eq!(file.protect.len(), 1, "{snippet}");
                assert_eq!(file.protect[0].action, action);
                assert_eq!(file.protect[0].paths, [shown], "{snippet}");
                // And the rule really covers the path, and not its neighbours.
                let config = Config::compile(file, HOME).unwrap();
                let hit = config
                    .protected(path, AccessKind::Read)
                    .unwrap_or_else(|| panic!("{snippet}"));
                assert_eq!(hit.action, action);
                if is_dir {
                    assert!(config
                        .protected(&format!("{path}/inside/x.txt"), AccessKind::Read)
                        .is_some());
                } else {
                    assert!(
                        config
                            .protected(&format!("{path}x"), AccessKind::Read)
                            .is_none(),
                        "{snippet}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_snippet_names_the_rule_after_the_file() {
        let snippet = protect_snippet("/Users/me/Documents/taxes", true, RuleAction::Pause, HOME);
        assert!(snippet.contains("name = \"taxes\""), "{snippet}");
        let root = protect_snippet("/", true, RuleAction::Alert, HOME);
        assert!(root.contains("name = \"Protected path\""), "{root}");
    }
}
