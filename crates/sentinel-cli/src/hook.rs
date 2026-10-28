//! Pre-tool hooks for AI agents that have them: Claude Code (`PreToolUse`),
//! Gemini CLI (`BeforeTool`) and Cursor (`beforeReadFile`,
//! `beforeShellExecution`). The agent runs the hook before each tool call and
//! waits for the answer, so this is where a protected path can be stopped
//! *before* it is touched, on any OS and without root. The hook checks the
//! paths a call names against the protected rules: `pause` rules ask you
//! where the agent supports asking (and deny where it doesn't), `block`
//! rules deny.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sentinel_core::Config;
use sentinel_model::{AccessKind, RuleAction, RuleHit};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Agent {
    ClaudeCode,
    GeminiCli,
    Cursor,
}

#[derive(Deserialize, Default)]
struct HookInput {
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    tool_name: String,
    #[serde(default)]
    tool_input: Value,
    // Cursor sends per-event fields instead of tool_name/tool_input.
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    workspace_roots: Vec<String>,
}

/// One tool call, normalized across agents.
struct Call {
    tool: String,
    input: Value,
    cwd: String,
    /// Cursor's hook event, which decides the answer's shape.
    event: Option<String>,
}

impl Call {
    fn from(input: HookInput) -> Self {
        let cwd = input
            .cwd
            .or_else(|| input.workspace_roots.first().cloned())
            .unwrap_or_else(|| "/".into());
        let event = input.hook_event_name;
        let (tool, args) = match event.as_deref() {
            Some("beforeReadFile") => ("Read".to_string(), json!({ "file_path": input.file_path })),
            Some("beforeShellExecution") => {
                ("Shell".to_string(), json!({ "command": input.command }))
            }
            _ => (input.tool_name, input.tool_input),
        };
        Self {
            tool,
            input: args,
            cwd,
            event,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Allow,
    Ask(String),
    Deny(String),
}

/// Read the hook input from stdin and print the agent's answer. If the
/// config or the input can't be read the hook asks (or denies) rather than
/// letting the call through: agents treat a failing hook as "allow".
pub fn run(agent: Agent, config: anyhow::Result<Config>) -> anyhow::Result<()> {
    let mut raw = String::new();
    let read = std::io::stdin()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut raw)
        .map_err(anyhow::Error::from)
        .and_then(|_| Ok(serde_json::from_str::<HookInput>(&raw)?));
    let (verdict, event) = match (config, read) {
        (Ok(config), Ok(input)) => {
            let call = Call::from(input);
            (decide(&config, &call), call.event)
        }
        (Err(e), _) | (_, Err(e)) => (failure(&e), None),
    };
    if let Some(out) = render(agent, event.as_deref(), verdict) {
        println!("{out}");
    }
    Ok(())
}

fn failure(e: &anyhow::Error) -> Verdict {
    Verdict::Ask(format!(
        "Sentinel couldn't check this tool call ({e:#}); approve it only if you expected it."
    ))
}

/// The agent-specific answer, or `None` for "no objection".
fn render(agent: Agent, event: Option<&str>, verdict: Verdict) -> Option<Value> {
    match agent {
        Agent::ClaudeCode => {
            let (decision, reason) = match verdict {
                Verdict::Allow => return None,
                Verdict::Ask(r) => ("ask", r),
                Verdict::Deny(r) => ("deny", r),
            };
            Some(json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason,
                }
            }))
        }
        // Gemini CLI has no "ask": a pause rule denies with a reason the
        // agent relays, so you can approve by changing the rule.
        Agent::GeminiCli => match verdict {
            Verdict::Allow => None,
            Verdict::Ask(r) | Verdict::Deny(r) => Some(json!({ "decision": "deny", "reason": r })),
        },
        // Cursor treats missing or invalid output from a permission hook as
        // a block, so it always gets an answer. File reads can't "ask".
        Agent::Cursor => {
            let can_ask = event != Some("beforeReadFile");
            let (permission, reason) = match verdict {
                Verdict::Allow => return Some(json!({ "permission": "allow" })),
                Verdict::Ask(r) if can_ask => ("ask", r),
                Verdict::Ask(r) | Verdict::Deny(r) => ("deny", r),
            };
            Some(
                json!({ "permission": permission, "user_message": reason, "agent_message": reason }),
            )
        }
    }
}

fn decide(config: &Config, call: &Call) -> Verdict {
    let Some((hit, path)) = candidates(&call.tool, &call.input, &call.cwd, config.home())
        .into_iter()
        .filter_map(|p| config.protected(&p, AccessKind::Read).map(|hit| (hit, p)))
        .max_by_key(|(hit, _)| rank(hit))
    else {
        return Verdict::Allow;
    };
    let reason = format!(
        "Sentinel: {} touches {path}, which is protected by \"{}\".",
        call.tool, hit.rule
    );
    match hit.action {
        RuleAction::Alert => Verdict::Allow,
        RuleAction::Pause => Verdict::Ask(reason),
        RuleAction::Block => Verdict::Deny(reason),
    }
}

fn rank(hit: &RuleHit) -> u8 {
    match hit.action {
        RuleAction::Alert => 0,
        RuleAction::Pause => 1,
        RuleAction::Block => 2,
    }
}

/// Tool-input keys that hold a path, across Claude Code and Gemini CLI.
const PATH_KEYS: &[&str] = &[
    "file_path",
    "absolute_path",
    "path",
    "dir_path",
    "directory",
    "notebook_path",
];

/// Absolute paths the tool input may name.
fn candidates(tool: &str, input: &Value, cwd: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base = ["path", "dir_path", "directory"]
        .iter()
        .find_map(|k| input.get(*k).and_then(Value::as_str));
    let strings = PATH_KEYS
        .iter()
        .chain(&["pattern", "glob"])
        .filter_map(|key| Some((*key, input.get(*key)?.as_str()?.to_string())));
    // Gemini's read_many_files takes a list.
    let listed = input
        .get("paths")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| Some(("path", v.as_str()?.to_string())));
    for (key, s) in strings.chain(listed).collect::<Vec<_>>() {
        // A grep `pattern` is a regex, not a path; only a glob's is a path.
        if key == "pattern" && !tool.eq_ignore_ascii_case("glob") {
            continue;
        }
        let s = expand_vars(&s, home);
        let joined = match (key, base) {
            ("pattern" | "glob", Some(base)) if !is_absolute(&s) && !s.starts_with('~') => {
                format!("{}/{s}", base.trim_end_matches('/'))
            }
            _ => s,
        };
        out.push(resolve(&joined, cwd, home));
    }
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        let command = expand_vars(command, home);
        // A backslash escapes in sh but is a path separator in PowerShell
        // and cmd, and the hook can't always tell which shell runs the
        // command, so read it both ways.
        for backslash_escapes in [true, false] {
            out.extend(command_paths(&command, backslash_escapes, cwd, home));
        }
    }
    out
}

/// Paths a shell command names.
fn command_paths(command: &str, backslash_escapes: bool, cwd: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    {
        // Follow `cd` so later relative paths resolve where the shell would.
        let mut dir = cwd.to_string();
        let mut after_cd = false;
        for word in shell_words(command, backslash_escapes) {
            if word == SEPARATOR {
                // A bare `cd` goes home.
                if std::mem::take(&mut after_cd) {
                    dir = home.to_string();
                    out.push(dir.clone());
                }
            } else if after_cd {
                // `cd -P dir`, `cd -- dir`, cmd's `cd /d dir`: options come
                // before the target.
                if !word.starts_with('-') && !word.eq_ignore_ascii_case("/d") {
                    dir = resolve(&word, &dir, home);
                    out.push(dir.clone());
                    after_cd = false;
                }
            } else if ["cd", "pushd", "chdir", "set-location", "sl"]
                .iter()
                .any(|c| word.eq_ignore_ascii_case(c))
            {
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
    path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':')
}

/// Expand the variables most likely to hide the home directory, in sh
/// (`$HOME`, `${HOME}`), PowerShell (`$env:USERPROFILE`) and cmd
/// (`%USERPROFILE%`) spelling.
fn expand_vars(s: &str, home: &str) -> String {
    let mut s = s.to_string();
    for name in ["HOME", "USERPROFILE"] {
        for var in [
            format!("${{env:{name}}}"),
            format!("$env:{name}"),
            format!("${{{name}}}"),
            format!("%{name}%"),
            format!("${name}"),
        ] {
            s = replace_var(&s, &var, home);
        }
    }
    s
}

/// Replace `var` (matched case-insensitively, as PowerShell and cmd do)
/// where it isn't the start of a longer name such as `$HOMEPATH`.
fn replace_var(s: &str, var: &str, value: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let var = var.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut rest = 0;
    let mut from = 0;
    while let Some(i) = lower[from..].find(&var).map(|i| i + from) {
        let end = i + var.len();
        let longer = !var.ends_with(['}', '%'])
            && lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !longer {
            out.push_str(&s[rest..i]);
            out.push_str(value);
            rest = end;
        }
        from = end;
    }
    out.push_str(&s[rest..]);
    out
}

/// Marks a command boundary in [`shell_words`]' output; can't occur as a word.
const SEPARATOR: &str = "\0";

/// Split a shell command into words, removing quotes. Not a full shell
/// parser: it only needs to surface the paths a command mentions. With
/// `backslash_escapes` a backslash quotes the next character as in sh;
/// without, it is an ordinary character as in PowerShell and cmd.
fn shell_words(command: &str, backslash_escapes: bool) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            // Inside double quotes sh only lets a backslash escape these.
            (Some('"'), '\\')
                if backslash_escapes && chars.peek().is_some_and(|n| "$`\"\\\n".contains(*n)) =>
            {
                word.extend(chars.next())
            }
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') if backslash_escapes => word.extend(chars.next()),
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
    let drive = if cfg!(windows) {
        msys_drive(path)
    } else {
        None
    };
    let p = if path == "~" {
        PathBuf::from(home)
    } else if let Some(rest) = path.strip_prefix("~/").or(path.strip_prefix("~\\")) {
        Path::new(home).join(rest)
    } else if let Some(drive) = drive {
        PathBuf::from(drive)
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

/// Git Bash's `/c/Users/me` spelling of `C:/Users/me`.
fn msys_drive(path: &str) -> Option<String> {
    let rest = path.strip_prefix('/')?;
    let mut chars = rest.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    let tail = chars.as_str();
    (tail.is_empty() || tail.starts_with('/')).then(|| {
        format!(
            "{}:/{}",
            letter.to_ascii_uppercase(),
            tail.trim_start_matches('/')
        )
    })
}

/// How to install the hook for each agent.
pub fn settings_snippet(agent: Agent) -> &'static str {
    match agent {
        Agent::ClaudeCode => {
            r#"Add to ~/.claude/settings.json (merge with any existing "hooks"):

{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "sentinel hook claude-code" }] }
    ]
  }
}

pause rules make Claude Code ask before the tool runs; block rules deny it."#
        }
        Agent::GeminiCli => {
            r#"Add to ~/.gemini/settings.json (merge with any existing "hooks"):

{
  "hooks": {
    "BeforeTool": [
      { "matcher": ".*", "hooks": [{ "type": "command", "command": "sentinel hook gemini-cli" }] }
    ]
  }
}

Gemini CLI can't ask, so pause and block rules both deny, with a reason."#
        }
        Agent::Cursor => {
            r#"Add to ~/.cursor/hooks.json (merge with any existing hooks):

{
  "version": 1,
  "hooks": {
    "beforeReadFile": [{ "command": "sentinel hook cursor", "failClosed": true }],
    "beforeShellExecution": [{ "command": "sentinel hook cursor", "failClosed": true }]
  }
}

pause rules ask before shell commands and deny file reads (Cursor can't ask
for reads); block rules deny both."#
        }
    }
}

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
                    kinds: vec![],
                    action: RuleAction::Pause,
                },
                ProtectRule {
                    name: "Keys".into(),
                    paths: vec!["~/.ssh/**".into()],
                    except: vec![],
                    kinds: vec![],
                    action: RuleAction::Block,
                },
            ],
            ..Default::default()
        };
        Config::compile(file, "/Users/me").unwrap()
    }

    fn input(tool: &str, tool_input: Value) -> Call {
        Call::from(HookInput {
            cwd: Some("/Users/me/code/app".into()),
            tool_name: tool.into(),
            tool_input,
            ..Default::default()
        })
    }

    /// Claude Code's decision for a verdict.
    fn decision(v: Verdict) -> Option<String> {
        render(Agent::ClaudeCode, None, v).map(|v| {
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
        assert_eq!(
            decide(&c, &input("Read", json!({"file_path": ".env"}))),
            Verdict::Allow
        );
        assert_eq!(
            decide(&c, &input("Edit", json!({"file_path": "src/main.rs"}))),
            Verdict::Allow
        );
        assert_eq!(
            decide(
                &c,
                &input("Grep", json!({"pattern": "clients/", "path": "src"}))
            ),
            Verdict::Allow
        );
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
    fn broken_config_never_allows() {
        let v = || failure(&anyhow::anyhow!("bad toml"));
        assert_eq!(decision(v()).as_deref(), Some("ask"));
        assert_eq!(
            render(Agent::GeminiCli, None, v()).unwrap()["decision"],
            "deny"
        );
        assert_eq!(
            render(Agent::Cursor, Some("beforeReadFile"), v()).unwrap()["permission"],
            "deny"
        );
    }

    #[test]
    fn gemini_cli_tool_calls() {
        let c = config();
        let read = input(
            "read_file",
            json!({"absolute_path": "/Users/me/clients/a.md"}),
        );
        let v = render(Agent::GeminiCli, None, decide(&c, &read)).unwrap();
        assert_eq!(v["decision"], "deny");
        assert!(v["reason"].as_str().unwrap().contains("Client work"));
        let many = input(
            "read_many_files",
            json!({"paths": ["src/a.rs", "~/.ssh/id_rsa"]}),
        );
        assert!(matches!(decide(&c, &many), Verdict::Deny(_)));
        let shell = input("run_shell_command", json!({"command": "cat ~/.ssh/config"}));
        assert!(matches!(decide(&c, &shell), Verdict::Deny(_)));
        let fine = input(
            "read_file",
            json!({"absolute_path": "/Users/me/code/app/a.rs"}),
        );
        assert_eq!(render(Agent::GeminiCli, None, decide(&c, &fine)), None);
    }

    #[test]
    fn cursor_events() {
        let c = config();
        let event = |name: &str, extra: Value| {
            let mut v = json!({"hook_event_name": name, "workspace_roots": ["/Users/me/code/app"]});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            Call::from(serde_json::from_value(v).unwrap())
        };
        let read = event(
            "beforeReadFile",
            json!({"file_path": "/Users/me/clients/a.md", "content": "x"}),
        );
        let v = render(Agent::Cursor, read.event.as_deref(), decide(&c, &read)).unwrap();
        assert_eq!(v["permission"], "deny", "reads can't ask");
        let shell = event(
            "beforeShellExecution",
            json!({"command": "cat ../../clients/a.md", "cwd": "/Users/me/code/app"}),
        );
        let v = render(Agent::Cursor, shell.event.as_deref(), decide(&c, &shell)).unwrap();
        assert_eq!(v["permission"], "ask");
        let fine = event(
            "beforeReadFile",
            json!({"file_path": "/Users/me/code/app/a.rs"}),
        );
        let v = render(Agent::Cursor, fine.event.as_deref(), decide(&c, &fine)).unwrap();
        assert_eq!(v["permission"], "allow");
    }

    #[test]
    fn windows_shell_spellings_of_home() {
        assert_eq!(
            expand_vars(
                r"type %UserProfile%\x $env:USERPROFILE ${env:home} $HOMEPATH",
                "H"
            ),
            r"type H\x H H $HOMEPATH"
        );
        assert_eq!(
            shell_words(r#"type "C:\Users\me\.ssh\id_rsa" C:\a"#, false),
            [r"type", r"C:\Users\me\.ssh\id_rsa", r"C:\a"]
        );
        // sh keeps a backslash in double quotes unless it escapes `"$\``.
        assert_eq!(
            shell_words(r#"cat "C:\x \"y\"" a\ b"#, true),
            ["cat", r#"C:\x "y""#, "a b"]
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_in_tool_calls() {
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Keys".into(),
                paths: vec!["~/.ssh/**".into()],
                except: vec![],
                kinds: vec![],
                action: RuleAction::Block,
            }],
            ..Default::default()
        };
        let c = Config::compile(file, r"C:\Users\me").unwrap();
        let call = |tool: &str, input: Value| {
            decide(
                &c,
                &Call::from(HookInput {
                    cwd: Some(r"C:\Users\me\code\app".into()),
                    tool_name: tool.into(),
                    tool_input: input,
                    ..Default::default()
                }),
            )
        };
        for path in [
            r"C:\Users\me\.ssh\id_rsa",
            r"..\..\.ssh\id_rsa",
            "c:/users/ME/.SSH/id_rsa",
        ] {
            let d = call("Read", json!({ "file_path": path }));
            assert!(matches!(d, Verdict::Deny(_)), "{path}");
        }
        for (tool, command) in [
            ("Bash", r#"cat "C:\Users\me\.ssh\id_rsa""#),
            ("Bash", "cat /c/Users/me/.ssh/id_rsa"),
            ("Bash", "cat $USERPROFILE/.ssh/id_rsa"),
            ("PowerShell", r"Get-Content C:\Users\me\.ssh\id_rsa"),
            ("PowerShell", r"Get-Content $env:USERPROFILE\.ssh\id_rsa"),
            ("PowerShell", r"Get-Content ~\.ssh\id_rsa"),
            ("PowerShell", r"Set-Location ..\..\.ssh; Get-Content id_rsa"),
            ("PowerShell", r"cmd /c type %USERPROFILE%\.ssh\id_rsa"),
            ("PowerShell", r"cd /d C:\Users\me\.ssh && type id_rsa"),
        ] {
            let d = call(tool, json!({ "command": command }));
            assert!(matches!(d, Verdict::Deny(_)), "{command}");
        }
        for command in [r"Get-ChildItem src\lib", "ls /c/Users/me/code"] {
            let d = call("PowerShell", json!({ "command": command }));
            assert_eq!(d, Verdict::Allow, "{command}");
        }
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
