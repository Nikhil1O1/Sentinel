//! Which programs count as AI agents, which paths are protected, and which
//! are noise. Built-in defaults, optionally extended by a TOML file.

use std::path::Path;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use sentinel_model::{RuleAction, RuleHit};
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectRule {
    pub name: String,
    pub paths: Vec<String>,
    /// Patterns inside `paths` that are not protected (e.g. `.env.example`).
    #[serde(default)]
    pub except: Vec<String>,
    #[serde(default)]
    pub action: RuleAction,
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

fn protect(name: &str, paths: &[&str], except: &[&str]) -> ProtectRule {
    ProtectRule {
        name: name.to_string(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        except: except.iter().map(|s| s.to_string()).collect(),
        action: RuleAction::Alert,
    }
}

fn default_protect() -> Vec<ProtectRule> {
    vec![
        protect("SSH keys", &["~/.ssh/**"], &["~/.ssh/known_hosts"]),
        protect(
            "Cloud credentials",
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
            ],
            &[],
        ),
        protect(
            "Registry and git tokens",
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
}

struct CompiledAgent {
    name: String,
    names: Vec<String>,
    paths: GlobSet,
}

struct CompiledProtect {
    name: String,
    action: RuleAction,
    paths: GlobSet,
    except: GlobSet,
    /// The fixed folder or file each pattern starts from (`~/.ssh` for
    /// `~/.ssh/**`); none for patterns that match anywhere (`**/.env`).
    roots: Vec<String>,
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
        let effective = ConfigFile {
            replace_defaults: file.replace_defaults,
            agents: agents.clone(),
            protect: protect.clone(),
            ignore: ignore.clone(),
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
        })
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

    /// The strictest protected rule covering `path` (block, then pause, then
    /// alert); among equals, the first one listed.
    pub fn protected(&self, path: &str) -> Option<RuleHit> {
        self.protect
            .iter()
            .filter(|rule| rule.paths.is_match(path) && !rule.except.is_match(path))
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
            .filter(|rule| rule.roots.iter().any(|r| fold(r).starts_with(&prefix)))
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
            c.protected("C:/Users/me/.ssh/id_ed25519").unwrap().rule,
            "SSH keys"
        );
        assert!(c
            .protected("C:/Users/me/AppData/Roaming/Microsoft/Credentials/ABC")
            .is_some());
        assert!(c.ignored("C:/Windows/System32/kernel32.dll"));
        if CASE_INSENSITIVE {
            assert!(c.protected("C:/USERS/ME/.SSH/ID_RSA").is_some());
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
        let rule = |p: &str| c.protected(p).map(|h| h.rule);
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
        assert!(c.protected("/etc/sudoers.d").is_some());
        assert!(c.protected("/private/etc/sudoers.d").is_some());
        assert!(c.protected("/private/etc/sudoers.d/admins").is_some());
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
        let hit = c.protected("/Users/me/clients/acme/contract.pdf").unwrap();
        assert_eq!(
            (hit.rule.as_str(), hit.action),
            ("Client work", RuleAction::Pause)
        );
        assert!(c.ignored("/private/tmp/scratch/x"));
        // Defaults are still there.
        assert!(c.protected("/Users/me/.ssh/id_rsa").is_some());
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
        let hit = c.protected("/Users/me/.ssh/id_ed25519").unwrap();
        assert_eq!((hit.rule.as_str(), hit.action), ("Keys", RuleAction::Block));
        // Equal strictness: the first listed (the default) is reported.
        assert_eq!(
            c.protected("/Users/me/.aws/config").unwrap().rule,
            "Cloud credentials"
        );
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
        assert!(c.protected("/Users/me/.ssh/id_rsa").is_none());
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
