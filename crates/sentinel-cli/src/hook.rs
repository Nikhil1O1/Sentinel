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

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use sentinel_core::config::CASE_INSENSITIVE;
use sentinel_core::Config;
use sentinel_model::{RuleAction, RuleHit};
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
/// `config_path` is where the rules live, which tool calls may not change
/// without asking.
pub fn run(agent: Agent, config: anyhow::Result<Config>, config_path: &Path) -> anyhow::Result<()> {
    let mut raw = String::new();
    let read = std::io::stdin()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut raw)
        .map_err(anyhow::Error::from)
        .and_then(|_| Ok(serde_json::from_str::<HookInput>(&raw)?));
    let guard = guarded(config_path).map_err(anyhow::Error::from);
    let (verdict, event) = match (config, guard, read) {
        (Ok(config), Ok(guard), Ok(input)) => {
            let call = Call::from(input);
            (decide(&config, &guard, &call), call.event)
        }
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => (failure(&e), None),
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

fn decide(config: &Config, guard: &GlobSet, call: &Call) -> Verdict {
    let home = config.home();
    let paths: Vec<String> = candidates(&call.tool, &call.input, &call.cwd, home)
        .into_iter()
        .map(forward)
        .collect();
    let touched = paths.iter().filter_map(|p| {
        let hit = config.protected(p)?;
        let reason = format!(
            "Sentinel: {} touches {p}, which is protected by \"{}\".",
            call.tool, hit.rule
        );
        Some((hit, reason))
    });
    let searched = searched_folders(&call.tool, &call.input, &call.cwd, home)
        .into_iter()
        .map(forward)
        .filter_map(|dir| {
            let hit = config.protected_inside(&dir)?;
            let reason = format!(
                "Sentinel: {} searches {dir}, which holds files protected by \"{}\".",
                call.tool, hit.rule
            );
            Some((hit, reason))
        });
    let by_rule = match touched.chain(searched).max_by_key(|(hit, _)| rank(hit)) {
        None => Verdict::Allow,
        Some((hit, reason)) => match hit.action {
            RuleAction::Alert => Verdict::Allow,
            RuleAction::Pause => Verdict::Ask(reason),
            RuleAction::Block => Verdict::Deny(reason),
        },
    };
    if matches!(by_rule, Verdict::Deny(_)) || READ_ONLY_TOOLS.contains(&call.tool.as_str()) {
        return by_rule;
    }
    match paths.iter().find(|p| guard.is_match(p)) {
        Some(path) => Verdict::Ask(format!(
            "Sentinel: {} may change {path}, which can turn Sentinel's checks off.",
            call.tool
        )),
        None => by_rule,
    }
}

/// Agent settings that can remove this hook, wherever they are.
const HOOK_SETTINGS: &[&str] = &[
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
    "**/.gemini/settings.json",
    "**/.cursor/hooks.json",
];

/// Tools that only read. Any other tool that names a guarded file, a shell
/// command included, may change it.
const READ_ONLY_TOOLS: &[&str] = &[
    "Read",
    "NotebookRead",
    "Glob",
    "Grep",
    "LS",
    "read_file",
    "read_many_files",
    "glob",
    "search_file_content",
    "list_directory",
];

/// Files whose change would switch Sentinel's checks off: the rules at
/// `config_path` (and the folder holding them) and the agents' hook settings.
fn guarded(config_path: &Path) -> Result<GlobSet, globset::Error> {
    let mut patterns: Vec<String> = HOOK_SETTINGS.iter().map(|p| p.to_string()).collect();
    for path in std::iter::once(config_path.to_path_buf()).chain(real_path(config_path)) {
        patterns.push(globset::escape(&forward(
            path.to_string_lossy().into_owned(),
        )));
        if let Some(dir) = path.parent() {
            patterns.push(globset::escape(&forward(
                dir.to_string_lossy().into_owned(),
            )));
        }
    }
    let mut set = GlobSetBuilder::new();
    for pattern in patterns {
        set.add(
            GlobBuilder::new(&pattern)
                .literal_separator(true)
                .case_insensitive(CASE_INSENSITIVE)
                .build()?,
        );
    }
    set.build()
}

/// Paths as rules and recorded accesses spell them: with `/` on Windows too.
fn forward(path: String) -> String {
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path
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
        out.extend(spellings(&joined, cwd, home));
    }
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        for (dir, words) in simple_commands(&expand_vars(command, home), cwd, home) {
            let is_cd = is_cd(&words[0]);
            // A bare `cd` goes home.
            if is_cd && cd_target(&words).is_none() {
                out.push(home.to_string());
            }
            for word in words.iter().skip(usize::from(is_cd)) {
                if !word.starts_with('-') {
                    out.extend(spellings(word, &dir, home));
                }
            }
        }
    }
    out
}

/// Programs that read everything under the folders they're given.
const RECURSIVE_COMMANDS: &[&str] = &[
    "rg", "ag", "ack", "find", "fd", "du", "tree", "tar", "zip", "rsync", "scp",
];

/// `-r`, `-R`, `-rn`, `--recursive`: how grep, cp, ls and others recurse.
fn recursive_flag(word: &str) -> bool {
    word == "--recursive"
        || word.strip_prefix('-').is_some_and(|f| {
            !f.starts_with('-')
                && f.chars().all(|c| c.is_ascii_alphanumeric())
                && f.contains(['r', 'R'])
        })
}

/// Folders the tool searches through, everything under them included.
fn searched_folders(tool: &str, input: &Value, cwd: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base = ["path", "dir_path", "directory"]
        .iter()
        .find_map(|k| input.get(*k).and_then(Value::as_str))
        .map(|b| expand_vars(b, home));
    let base = base.as_deref().unwrap_or(cwd);
    if ["Grep", "search_file_content"].contains(&tool) {
        out.extend(spellings(base, cwd, home));
    }
    if tool.eq_ignore_ascii_case("glob") {
        let pattern = input
            .get("pattern")
            .and_then(Value::as_str)
            .map(|p| expand_vars(p, home))
            .unwrap_or_default();
        if pattern.contains("**") {
            let joined = absolute(&pattern, &resolve(base, cwd, home), home);
            let joined = joined.to_string_lossy();
            let before = &joined[..joined.find("**").unwrap_or(joined.len())];
            out.extend(spellings(before.trim_end_matches('/'), cwd, home));
        }
    }
    if let Some(command) = input.get("command").and_then(Value::as_str) {
        for (dir, words) in simple_commands(&expand_vars(command, home), cwd, home) {
            let program = words[0].rsplit('/').next().unwrap_or_default();
            if !RECURSIVE_COMMANDS.contains(&program) && !words.iter().any(|w| recursive_flag(w)) {
                continue;
            }
            let folders: Vec<String> = words[1..]
                .iter()
                .filter(|w| !w.starts_with('-'))
                .flat_map(|w| spellings(w, &dir, home))
                .filter(|p| Path::new(p).is_dir())
                .collect();
            // Without a folder they search the one they run in.
            if folders.is_empty() {
                out.push(dir);
            } else {
                out.extend(folders);
            }
        }
    }
    out
}

fn is_cd(word: &str) -> bool {
    word == "cd" || word == "pushd"
}

/// `cd -P dir`, `cd -- dir`: options come before the target.
fn cd_target(words: &[String]) -> Option<&String> {
    words[1..].iter().find(|w| !w.starts_with('-'))
}

/// The commands in a command line, each with its words and the folder it
/// runs in: `cd` changes that folder for the commands after it, as the
/// shell would.
fn simple_commands(command: &str, cwd: &str, home: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let mut dir = cwd.to_string();
    let mut words = Vec::new();
    for word in shell_words(command)
        .into_iter()
        .chain([SEPARATOR.to_string()])
    {
        if word != SEPARATOR {
            words.push(word);
            continue;
        }
        if words.is_empty() {
            continue;
        }
        let words = std::mem::take(&mut words);
        let here = dir.clone();
        if is_cd(&words[0]) {
            dir = match cd_target(&words) {
                Some(target) => resolve(target, &dir, home),
                None => home.to_string(),
            };
        }
        out.push((here, words));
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
    shell_words_in(command, cfg!(windows))
}

/// [`shell_words`]; on Windows a backslash separates folders instead of
/// escaping the next character.
fn shell_words_in(command: &str, windows: bool) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (_, '\\') if windows => word.push('\\'),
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

/// Absolute and `~`-expanded, with any `.` and `..` still in it.
fn absolute(path: &str, cwd: &str, home: &str) -> PathBuf {
    if path == "~" {
        PathBuf::from(home)
    } else if let Some(rest) = path.strip_prefix("~/") {
        Path::new(home).join(rest)
    } else {
        Path::new(cwd).join(path)
    }
}

/// `.` and `..` applied by name, without looking at the disk.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Absolute, `~`-expanded, lexically normalized path.
fn resolve(path: &str, cwd: &str, home: &str) -> String {
    lexical(&absolute(path, cwd, home))
        .to_string_lossy()
        .into_owned()
}

/// Every form of a path the rules should see: as written, with its
/// wildcards expanded on disk, and with symlinks resolved.
fn spellings(path: &str, cwd: &str, home: &str) -> Vec<String> {
    let raw = absolute(path, cwd, home);
    let written = lexical(&raw);
    let expanded = expand_glob(&written);
    let real = std::iter::once(&raw)
        .chain(&expanded)
        .filter_map(|p| real_path(p));
    let mut out: Vec<String> = std::iter::once(written.clone())
        .chain(expanded.iter().cloned())
        .chain(real)
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `path` with symlinks resolved as far as it exists on disk, `..` applied
/// after each link as the kernel does: a link inside a project can point
/// into a protected folder.
fn real_path(path: &Path) -> Option<PathBuf> {
    let parts: Vec<Component> = path.components().collect();
    (1..=parts.len()).rev().find_map(|n| {
        let real = std::fs::canonicalize(parts[..n].iter().collect::<PathBuf>()).ok()?;
        Some(lexical(&real.join(parts[n..].iter().collect::<PathBuf>())))
    })
}

/// Most paths one wildcard path is expanded to.
const GLOB_LIMIT: usize = 1024;

/// The paths a wildcard path (`~/.ss?/id_rsa`, `~/.{ssh,x}/*`) names on disk,
/// so a pattern can't hide a protected path. A part that matches nothing is
/// kept as written, as the shell does; so are `**` and what follows it.
fn expand_glob(path: &Path) -> Vec<PathBuf> {
    let is_glob = |s: &str| s.contains(['*', '?', '[', '{']);
    if !is_glob(&path.to_string_lossy()) {
        return Vec::new();
    }
    let mut found = vec![PathBuf::new()];
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        let name = part.as_os_str().to_string_lossy();
        if name == "**" {
            let rest: PathBuf = std::iter::once(part).chain(parts.by_ref()).collect();
            found.iter_mut().for_each(|p| p.push(&rest));
            break;
        }
        let matcher = is_glob(&name)
            .then(|| {
                GlobBuilder::new(&name)
                    .case_insensitive(CASE_INSENSITIVE)
                    .build()
                    .ok()
            })
            .flatten()
            .map(|g| g.compile_matcher());
        let Some(matcher) = matcher else {
            found.iter_mut().for_each(|p| p.push(part));
            continue;
        };
        let mut next = Vec::new();
        for dir in &found {
            let before = next.len();
            if let Ok(entries) = std::fs::read_dir(dir) {
                next.extend(
                    entries
                        .flatten()
                        .map(|e| e.file_name())
                        .filter(|n| matcher.is_match(n))
                        .map(|n| dir.join(n)),
                );
            }
            if next.len() == before {
                next.push(dir.join(part));
            }
            if next.len() >= GLOB_LIMIT {
                break;
            }
        }
        next.truncate(GLOB_LIMIT);
        found = next;
    }
    found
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
        let d = check(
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
        let d = check(
            &c,
            &input("Bash", json!({"command": "cat ../../clients/x.txt"})),
        );
        assert_eq!(decision(d).as_deref(), Some("ask"));
        let d = check(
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
            check(&c, &input("Read", json!({"file_path": ".env"}))),
            Verdict::Allow
        );
        assert_eq!(
            check(&c, &input("Edit", json!({"file_path": "src/main.rs"}))),
            Verdict::Allow
        );
        assert_eq!(
            check(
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
            let d = check(&c, &input("Bash", json!({ "command": command })));
            assert_eq!(decision(d).as_deref(), Some("deny"), "{command}");
        }
        let d = check(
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
        let v = render(Agent::GeminiCli, None, check(&c, &read)).unwrap();
        assert_eq!(v["decision"], "deny");
        assert!(v["reason"].as_str().unwrap().contains("Client work"));
        let many = input(
            "read_many_files",
            json!({"paths": ["src/a.rs", "~/.ssh/id_rsa"]}),
        );
        assert!(matches!(check(&c, &many), Verdict::Deny(_)));
        let shell = input("run_shell_command", json!({"command": "cat ~/.ssh/config"}));
        assert!(matches!(check(&c, &shell), Verdict::Deny(_)));
        let fine = input(
            "read_file",
            json!({"absolute_path": "/Users/me/code/app/a.rs"}),
        );
        assert_eq!(render(Agent::GeminiCli, None, check(&c, &fine)), None);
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
        let v = render(Agent::Cursor, read.event.as_deref(), check(&c, &read)).unwrap();
        assert_eq!(v["permission"], "deny", "reads can't ask");
        let shell = event(
            "beforeShellExecution",
            json!({"command": "cat ../../clients/a.md", "cwd": "/Users/me/code/app"}),
        );
        let v = render(Agent::Cursor, shell.event.as_deref(), check(&c, &shell)).unwrap();
        assert_eq!(v["permission"], "ask");
        let fine = event(
            "beforeReadFile",
            json!({"file_path": "/Users/me/code/app/a.rs"}),
        );
        let v = render(Agent::Cursor, fine.event.as_deref(), check(&c, &fine)).unwrap();
        assert_eq!(v["permission"], "allow");
    }

    /// The verdict with the config at its default place.
    fn check(c: &Config, call: &Call) -> Verdict {
        let guard = guarded(Path::new("/Users/me/.config/sentinel/config.toml")).unwrap();
        decide(c, &guard, call)
    }

    #[test]
    fn changes_to_sentinel_or_hook_settings_ask() {
        let c = config();
        for (tool, args) in [
            (
                "Write",
                json!({"file_path": "/Users/me/.config/sentinel/config.toml", "content": "replace_defaults = true"}),
            ),
            ("Edit", json!({"file_path": ".claude/settings.local.json"})),
            (
                "Bash",
                json!({"command": "echo '{}' > ~/.claude/settings.json"}),
            ),
            ("Bash", json!({"command": "rm -r ~/.config/sentinel"})),
            (
                "replace",
                json!({"file_path": "/Users/me/.gemini/settings.json"}),
            ),
            (
                "Write",
                json!({"file_path": "/Users/me/.cursor/hooks.json"}),
            ),
        ] {
            let v = check(&c, &input(tool, args.clone()));
            assert!(matches!(v, Verdict::Ask(_)), "{tool} {args}: {v:?}");
        }
        // Gemini can't ask, so it refuses.
        let v = check(
            &c,
            &input(
                "write_file",
                json!({"file_path": "/Users/me/.gemini/settings.json"}),
            ),
        );
        assert_eq!(
            render(Agent::GeminiCli, None, v).unwrap()["decision"],
            "deny"
        );
        // Reading them is fine, and a block rule still wins.
        for (tool, args) in [
            (
                "Read",
                json!({"file_path": "/Users/me/.claude/settings.json"}),
            ),
            (
                "read_file",
                json!({"absolute_path": "/Users/me/.config/sentinel/config.toml"}),
            ),
        ] {
            assert_eq!(
                check(&c, &input(tool, args.clone())),
                Verdict::Allow,
                "{args}"
            );
        }
        let v = check(
            &c,
            &input(
                "Bash",
                json!({"command": "cp ~/.ssh/id_rsa ~/.claude/settings.json"}),
            ),
        );
        assert!(matches!(v, Verdict::Deny(_)), "{v:?}");
    }

    /// A real home whose `.ssh` is under a block rule, and a project with a
    /// `keys` link into it.
    fn disk_home() -> (tempfile::TempDir, Config, String) {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_rsa"), "k").unwrap();
        std::fs::create_dir_all(home.join("code/app/src")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("code/app/keys")).unwrap();
        let home = home.to_string_lossy().into_owned();
        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Keys".into(),
                paths: vec!["~/.ssh/**".into()],
                except: vec![],
                action: RuleAction::Block,
            }],
            ..Default::default()
        };
        (dir, Config::compile(file, &home).unwrap(), home)
    }

    fn call_in(home: &str, tool: &str, tool_input: Value) -> Call {
        Call::from(HookInput {
            cwd: Some(format!("{home}/code/app")),
            tool_name: tool.into(),
            tool_input,
            ..Default::default()
        })
    }

    #[cfg(unix)]
    #[test]
    fn links_into_a_protected_folder() {
        let (_dir, c, home) = disk_home();
        for (tool, input) in [
            (
                "Read",
                json!({"file_path": format!("{home}/code/app/keys/id_rsa")}),
            ),
            ("Bash", json!({"command": "cat keys/id_rsa"})),
            ("Bash", json!({"command": "cd keys && cat id_rsa"})),
            ("Bash", json!({"command": "ls keys"})),
            // The kernel applies `..` after following the link.
            ("Bash", json!({"command": "cat keys/../.ssh/id_rsa"})),
        ] {
            let v = check(&c, &call_in(&home, tool, input.clone()));
            assert!(matches!(v, Verdict::Deny(_)), "{input}: {v:?}");
        }
    }

    #[test]
    fn wildcards_that_reach_a_protected_folder() {
        let (_dir, c, home) = disk_home();
        for (tool, input) in [
            ("Bash", json!({"command": "cat ~/.ss?/id_rsa"})),
            ("Bash", json!({"command": "cat ~/.{ssh,x}/id_rsa"})),
            ("Bash", json!({"command": "cat ~/.s*/*"})),
            ("Glob", json!({"pattern": ".s*/*", "path": home})),
        ] {
            let v = check(&c, &call_in(&home, tool, input.clone()));
            assert!(matches!(v, Verdict::Deny(_)), "{input}: {v:?}");
        }
        for (tool, input) in [
            ("Bash", json!({"command": "cat ~/code/*/README.md"})),
            ("Glob", json!({"pattern": "src/**/*.rs"})),
        ] {
            let v = check(&c, &call_in(&home, tool, input.clone()));
            assert_eq!(v, Verdict::Allow, "{input}");
        }
    }

    #[test]
    fn recursive_searches_from_a_folder_above_a_protected_one() {
        let (_dir, c, home) = disk_home();
        for (tool, input) in [
            ("Bash", json!({"command": "grep -r PRIVATE ~"})),
            ("Bash", json!({"command": "grep -rn PRIVATE ~/"})),
            ("Bash", json!({"command": "rg PRIVATE ~"})),
            ("Bash", json!({"command": "find ~ -name 'id_*'"})),
            ("Bash", json!({"command": "cd ~ && grep -R PRIVATE"})),
            ("Grep", json!({"pattern": "PRIVATE", "path": home})),
            ("Glob", json!({"pattern": "**/id_rsa", "path": home})),
        ] {
            let v = check(&c, &call_in(&home, tool, input.clone()));
            assert!(matches!(v, Verdict::Deny(_)), "{input}: {v:?}");
        }
        for (tool, input) in [
            ("Bash", json!({"command": "grep -r TODO src"})),
            ("Bash", json!({"command": "rg TODO"})),
            ("Bash", json!({"command": "ls -la ~"})),
            ("Grep", json!({"pattern": "TODO"})),
            ("Glob", json!({"pattern": "*.md", "path": home})),
        ] {
            let v = check(&c, &call_in(&home, tool, input.clone()));
            assert_eq!(v, Verdict::Allow, "{input}");
        }
    }

    #[test]
    fn backslashes_are_separators_on_windows() {
        assert_eq!(
            shell_words_in(r#"type C:\Users\me\.ssh\id_rsa "C:\a b\c""#, true),
            ["type", r"C:\Users\me\.ssh\id_rsa", r"C:\a b\c"]
        );
        // Elsewhere a backslash escapes, as in the shell.
        assert_eq!(
            shell_words_in(r"cat ~/.s\sh/id_rsa", false),
            ["cat", "~/.ssh/id_rsa"]
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_match_rules() {
        let c = Config::compile(
            sentinel_core::config::ConfigFile {
                protect: vec![ProtectRule {
                    name: "Keys".into(),
                    paths: vec!["~/.ssh/**".into()],
                    except: vec![],
                    action: RuleAction::Block,
                }],
                ..Default::default()
            },
            r"C:\Users\me",
        )
        .unwrap();
        let call = |tool: &str, input: Value| {
            Call::from(HookInput {
                cwd: Some(r"C:\Users\me\code".into()),
                tool_name: tool.into(),
                tool_input: input,
                ..Default::default()
            })
        };
        for (tool, input) in [
            ("Read", json!({"file_path": r"C:\Users\me\.ssh\id_rsa"})),
            ("Bash", json!({"command": r"type C:\Users\me\.ssh\id_rsa"})),
            ("Bash", json!({"command": r"type ..\.ssh\id_rsa"})),
        ] {
            let v = check(&c, &call(tool, input.clone()));
            assert!(matches!(v, Verdict::Deny(_)), "{input}: {v:?}");
        }
    }

    #[test]
    fn glob_over_a_protected_directory() {
        let c = config();
        let d = check(
            &c,
            &input("Glob", json!({"pattern": "**/*", "path": "/Users/me/.ssh"})),
        );
        assert_eq!(decision(d).as_deref(), Some("deny"));
    }
}
