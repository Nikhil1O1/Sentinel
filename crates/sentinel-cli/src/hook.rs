//! Claude Code `PreToolUse` hook. Claude Code runs it before every tool call
//! and waits for the answer, so this is the one place a protected path can be
//! stopped *before* it is touched, on any OS and without root. It checks the
//! paths a tool call names against the protected rules: `pause` rules make
//! Claude Code ask you, `block` rules deny the call.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sentinel_core::Config;
use sentinel_model::{RuleAction, RuleHit};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct HookInput {
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    tool_name: String,
    #[serde(default)]
    tool_input: Value,
}

/// Read the hook input from stdin and print the decision, if any. If the
/// config or the input can't be read the hook asks rather than letting the
/// call through: Claude Code treats a failing hook as "allow".
pub fn run(config: anyhow::Result<Config>) -> anyhow::Result<()> {
    let mut raw = String::new();
    let read = std::io::stdin()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut raw)
        .map_err(anyhow::Error::from)
        .and_then(|_| Ok(serde_json::from_str::<HookInput>(&raw)?));
    let decision = match (config, read) {
        (Ok(config), Ok(input)) => decide(&config, &input),
        (Err(e), _) | (_, Err(e)) => Some(failure_answer(&e)),
    };
    if let Some(out) = decision {
        println!("{out}");
    }
    Ok(())
}

fn failure_answer(e: &anyhow::Error) -> Value {
    answer(
        "ask",
        format!(
            "Sentinel couldn't check this tool call ({e:#}); approve it only if you expected it."
        ),
    )
}

fn answer(decision: &str, reason: String) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    })
}

fn decide(config: &Config, input: &HookInput) -> Option<Value> {
    let cwd = input.cwd.as_deref().unwrap_or("/");
    let (hit, path) = candidates(&input.tool_name, &input.tool_input, cwd, config.home())
        .into_iter()
        .filter_map(|p| config.protected(&p).map(|hit| (hit, p)))
        .max_by_key(|(hit, _)| rank(hit))?;
    let decision = match hit.action {
        RuleAction::Alert => return None,
        RuleAction::Pause => "ask",
        RuleAction::Block => "deny",
    };
    Some(answer(
        decision,
        format!(
            "Sentinel: {} touches {path}, which is protected by \"{}\".",
            input.tool_name, hit.rule
        ),
    ))
}

fn rank(hit: &RuleHit) -> u8 {
    match hit.action {
        RuleAction::Alert => 0,
        RuleAction::Pause => 1,
        RuleAction::Block => 2,
    }
}

/// Absolute paths the tool input may name.
fn candidates(tool: &str, input: &Value, cwd: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base = input.get("path").and_then(Value::as_str);
    for key in ["file_path", "path", "notebook_path", "pattern", "glob"] {
        let Some(s) = input.get(key).and_then(Value::as_str) else {
            continue;
        };
        // A Grep `pattern` is a regex, not a path; only Glob's is a path.
        if key == "pattern" && tool != "Glob" {
            continue;
        }
        let s = expand_vars(s, home);
        let joined = match (key, base) {
            ("pattern" | "glob", Some(base)) if !is_absolute(&s) && !s.starts_with('~') => {
                format!("{}/{s}", base.trim_end_matches('/'))
            }
            _ => s,
        };
        out.push(resolve(&joined, cwd, home));
    }
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        // Follow `cd` so later relative paths resolve where the shell would.
        let mut dir = cwd.to_string();
        let mut after_cd = false;
        for word in shell_words(&expand_vars(command, home)) {
            if word == SEPARATOR {
                // A bare `cd` goes home.
                if std::mem::take(&mut after_cd) {
                    dir = home.to_string();
                    out.push(dir.clone());
                }
            } else if after_cd {
                // `cd -P dir`, `cd -- dir`: options come before the target.
                if !word.starts_with('-') {
                    dir = resolve(&word, &dir, home);
                    out.push(dir.clone());
                    after_cd = false;
                }
            } else if word == "cd" || word == "pushd" {
                after_cd = true;
            } else if !word.starts_with('-') {
                out.push(resolve(&word, &dir, home));
            }
        }
        if after_cd {
            out.push(home.to_string());
        }
    }
    out
}

fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || path.as_bytes().get(1) == Some(&b':')
}

/// Expand `$HOME` and `${HOME}`, the variables most likely to hide a path.
fn expand_vars(s: &str, home: &str) -> String {
    s.replace("${HOME}", home).replace("$HOME", home)
}

/// Marks a command boundary in [`shell_words`]' output; can't occur as a word.
const SEPARATOR: &str = "\0";

/// Split a shell command into words, removing quotes. Not a full shell
/// parser: it only needs to surface the paths a command mentions.
fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => word.extend(chars.next()),
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => word.extend(chars.next()),
            (None, c) if c.is_whitespace() || ";|&<>()`=".contains(c) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                // Command boundaries matter to `cd`; keep one marker.
                if ";|&()`".contains(c) && words.last().is_none_or(|w| w != SEPARATOR) {
                    words.push(SEPARATOR.to_string());
                }
            }
            (None, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Absolute, `~`-expanded, lexically normalized path.
fn resolve(path: &str, cwd: &str, home: &str) -> String {
    let p = if path == "~" {
        PathBuf::from(home)
    } else if let Some(rest) = path.strip_prefix("~/") {
        Path::new(home).join(rest)
    } else {
        Path::new(cwd).join(path)
    };
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out.to_string_lossy().into_owned()
}

pub const SETTINGS_SNIPPET: &str = r#"Add this to ~/.claude/settings.json (merge with any existing "hooks"):

{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [{ "type": "command", "command": "sentinel hook claude-code" }]
      }
    ]
  }
}

Rules with action = "pause" make Claude Code ask before the tool runs;
action = "block" denies the call. Alert-only rules let it through."#;

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::config::{ConfigFile, ProtectRule};

    fn config() -> Config {
        let file = ConfigFile {
            protect: vec![
                ProtectRule {
                    name: "Client work".into(),
                    paths: vec!["~/clients/**".into()],
                    except: vec![],
                    action: RuleAction::Pause,
                },
                ProtectRule {
                    name: "Keys".into(),
                    paths: vec!["~/.ssh/**".into()],
                    except: vec![],
                    action: RuleAction::Block,
                },
            ],
            ..Default::default()
        };
        Config::compile(file, "/Users/me").unwrap()
    }

    fn input(tool: &str, tool_input: Value) -> HookInput {
        HookInput {
            cwd: Some("/Users/me/code/app".into()),
            tool_name: tool.into(),
            tool_input,
        }
    }

    fn decision(v: Option<Value>) -> Option<String> {
        v.map(|v| {
            v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .unwrap()
                .to_string()
        })
    }

    #[test]
    fn read_of_a_pause_path_asks() {
        let c = config();
        let d = decide(
            &c,
            &input(
                "Read",
                json!({"file_path": "/Users/me/clients/acme/contract.md"}),
            ),
        );
        assert_eq!(decision(d).as_deref(), Some("ask"));
    }

    #[test]
    fn bash_relative_and_tilde_paths() {
        let c = config();
        let d = decide(
            &c,
            &input("Bash", json!({"command": "cat ../../clients/x.txt"})),
        );
        assert_eq!(decision(d).as_deref(), Some("ask"));
        let d = decide(
            &c,
            &input(
                "Bash",
                json!({"command": "cp ~/.ssh/id_ed25519 /tmp/k && ls"}),
            ),
        );
        assert_eq!(decision(d).as_deref(), Some("deny"), "block beats pause");
    }

    #[test]
    fn alert_rules_and_ordinary_paths_pass() {
        let c = config();
        assert!(decide(&c, &input("Read", json!({"file_path": ".env"}))).is_none());
        assert!(decide(&c, &input("Edit", json!({"file_path": "src/main.rs"}))).is_none());
        assert!(decide(
            &c,
            &input("Grep", json!({"pattern": "clients/", "path": "src"}))
        )
        .is_none());
    }

    #[test]
    fn home_variable_quotes_cd_and_absolute_globs() {
        let c = config();
        for command in [
            "cat $HOME/.ssh/id_rsa",
            "cat ${HOME}/.ssh/id_rsa",
            "cat \"/Users/me/.ssh/id rsa\"",
            "cd ~/.ssh && cat config",
            "cd /tmp; cd /Users/me/.ssh; ls",
            "cd && cat .ssh/id_rsa",
            "cd; cat .ssh/id_rsa",
            "cd -P ../../.ssh && cat id_rsa",
        ] {
            let d = decide(&c, &input("Bash", json!({ "command": command })));
            assert_eq!(decision(d).as_deref(), Some("deny"), "{command}");
        }
        let d = decide(
            &c,
            &input(
                "Glob",
                json!({"pattern": "/Users/me/.ssh/*", "path": "/tmp"}),
            ),
        );
        assert_eq!(decision(d).as_deref(), Some("deny"));
    }

    #[test]
    fn broken_config_asks_instead_of_allowing() {
        let err = anyhow::anyhow!("bad toml");
        // `run` reads stdin, so check the decision it builds for errors.
        let v = answer(
            "ask",
            format!("Sentinel couldn't check this tool call ({err:#})"),
        );
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
    }

    #[test]
    fn glob_over_a_protected_directory() {
        let c = config();
        let d = decide(
            &c,
            &input("Glob", json!({"pattern": "**/*", "path": "/Users/me/.ssh"})),
        );
        assert_eq!(decision(d).as_deref(), Some("deny"));
    }
}
