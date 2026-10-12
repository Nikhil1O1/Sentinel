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

/// Read the hook input from stdin and print the decision, if any.
pub fn run(config: &Config) -> anyhow::Result<()> {
    let mut raw = String::new();
    std::io::stdin()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut raw)?;
    let input: HookInput = serde_json::from_str(&raw)?;
    if let Some(out) = decide(config, &input) {
        println!("{out}");
    }
    Ok(())
}

fn decide(config: &Config, input: &HookInput) -> Option<Value> {
    let cwd = input.cwd.as_deref().unwrap_or("/");
    let (hit, path) = candidates(&input.tool_name, &input.tool_input)
        .into_iter()
        .map(|c| resolve(&c, cwd, config.home()))
        .filter_map(|p| config.protected(&p).map(|hit| (hit, p)))
        .max_by_key(|(hit, _)| rank(hit))?;
    let decision = match hit.action {
        RuleAction::Alert => return None,
        RuleAction::Pause => "ask",
        RuleAction::Block => "deny",
    };
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": format!(
                "Sentinel: {} touches {path}, which is protected by \"{}\".",
                input.tool_name, hit.rule
            ),
        }
    }))
}

fn rank(hit: &RuleHit) -> u8 {
    match hit.action {
        RuleAction::Alert => 0,
        RuleAction::Pause => 1,
        RuleAction::Block => 2,
    }
}

/// Strings in the tool input that may name a path.
fn candidates(tool: &str, input: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["file_path", "path", "notebook_path", "pattern", "glob"] {
        if let Some(s) = input.get(key).and_then(Value::as_str) {
            // A Grep `pattern` is a regex, not a path; only Glob's is a path.
            if key == "pattern" && tool != "Glob" {
                continue;
            }
            match (key, input.get("path").and_then(Value::as_str)) {
                ("pattern" | "glob", Some(base)) => {
                    out.push(format!("{}/{s}", base.trim_end_matches('/')))
                }
                _ => out.push(s.to_string()),
            }
        }
    }
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        out.extend(shell_words(command));
    }
    out
}

/// Split a shell command into word-like tokens. Not a shell parser: it only
/// needs to surface the paths a command mentions.
fn shell_words(command: &str) -> Vec<String> {
    command
        .split(|c: char| c.is_whitespace() || ";|&<>()`'\"=".contains(c))
        .filter(|w| !w.is_empty() && !w.starts_with('-') && !w.starts_with('$'))
        .map(String::from)
        .collect()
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
    fn glob_over_a_protected_directory() {
        let c = config();
        let d = decide(
            &c,
            &input("Glob", json!({"pattern": "**/*", "path": "/Users/me/.ssh"})),
        );
        assert_eq!(decision(d).as_deref(), Some("deny"));
    }
}
