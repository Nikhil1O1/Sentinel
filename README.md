# Sentinel

Watches AI coding tools (Claude Code, Codex, Antigravity, Gemini CLI, …) and
shows, per session, every folder they list and every file they read, change,
create or delete. Protected paths raise alerts, freeze the tool until you
decide, or are refused outright where the OS allows it.

Everything stays on your machine. See [docs/PLAN.md](docs/PLAN.md) for the
design.

## Build

```sh
cd ui && npm install && npm run build && cd ..
cargo build --release
```

The UI is embedded in the `sentinel` binary.

On Windows, the default `x86_64-pc-windows-msvc` Rust toolchain needs the
Visual Studio Build Tools ("Desktop development with C++"). The
`x86_64-pc-windows-gnu` toolchain works too, but its bundled `dlltool` needs
an assembler (`as`) on `PATH`, e.g. from WinLibs
(`winget install BrechtSanders.WinLibs.POSIX.UCRT`).

## Use

```sh
sentinel demo                 # made-up sessions, no root needed
sudo sentinel watch           # live (macOS: give your terminal Full Disk Access;
                              # Windows: run from an Administrator terminal)
sudo sentinel serve           # browse recorded history without watching
sentinel replay capture.jsonl # load a recorded `eslogger --format json` capture
sentinel rules                # print the rules in force
sentinel run -- claude        # launch an agent with its network and block paths confined (macOS)
sentinel shims install        # make plain `claude`, `codex`, ... start that way
```

Open the `http://127.0.0.1:7878/auth?token=…` link Sentinel prints.

## What AI has seen

The first page in the sidebar shows everything any AI tool has touched on this
machine, across all sessions, as a folder tree beside a map of coloured blocks.
Colour says what a file is (secrets, documents, photos, video, audio, mail,
browser data, code); block size is the number of files, or the amount of data
you switch to with **Bytes**. Filter by AI tool, time, read or changed, and
"outside the project" (what an AI touched beyond the folder it was started in);
click a kind in the legend to see only those files.

Select a file or folder to see who touched it and when. **Make a rule** gives
you a `[[protect]]` entry to paste into your config; the page never edits it.
It reaches back as far as Sentinel's event log, and sizes are recorded from
now on (macOS and Linux).

## Rules

`~/.config/sentinel/config.toml` (on Windows
`%USERPROFILE%\.config\sentinel\config.toml`) extends the built-in rules.
Patterns always use `/`, also on Windows (`C:/work/**`):

```toml
ignore = ["~/scratch/**"]   # top-level keys come before any [[table]]
preset = "strict"           # "standard" (default): the built-in SSH key, .env, private
                            # key and cloud credential rules pause the tool;
                            # "relaxed": they only alert; "strict": see below

[[protect]]
name = "Client work"
paths = ["~/clients/**"]
action = "pause"        # alert | pause | block

[[protect]]
name = "Deploy config"
paths = ["~/deploy/**"]
kinds = ["write", "create", "delete", "rename"]   # only changes count; default: every kind
action = "block"

[[agent]]
name = "My agent"
match = ["my-agent"]    # program name, or a glob over the full path

[network]
allow = ["*.corp.example"]   # hosts `sentinel run` always lets through
```

By default, a session that reads or changes an SSH key, a `.env` file, a
private key or a cloud credential file is paused until you decide;
`preset = "relaxed"` makes those alerts again. `strict` also pauses a session
that runs a file it just downloaded with `curl` or `wget` (otherwise an alert),
blocks changes to agent and Sentinel settings and pauses changes to persistence
points. Rules you write keep the action you give them.

Two built-in rules only count changes. **Agent and Sentinel settings**
(`~/.claude/settings*.json`, `~/.codex/hooks.json`, `~/.config/sentinel/**`,
…) guards the files that could switch Sentinel or an agent's hook off; strict
**blocks** changes to them. **Persistence** (shell startup files,
`~/.ssh/authorized_keys`, launch agents, systemd user units, the Windows
Startup folder, git hooks) is where code goes to run again later; strict
**pauses** on changes. Both alert otherwise. Run `sentinel rules` to see
everything in force.

## Launching an agent through Sentinel (network and block paths, macOS)

Watching can't stop an agent sending what it read to the internet. `sentinel
run -- <command>` starts the agent inside a macOS sandbox that allows no
outbound network except to a proxy Sentinel runs for that agent; everything it
launches inherits that. The proxy records every host the agent connects to
(shown in the session's Network tab and the feed) and passes the connection on.
It sees where a connection goes, not what is in an HTTPS tunnel.

```sh
sentinel run -- claude
sentinel run --strict-network -- codex    # hold unknown hosts until you allow them
```

- **Unknown hosts.** The agent's own services and package registries always
  pass; `[network] allow` and `--allow-host` add more (bare host names such as
  `example.com` or `*.example.com`; a URL or `host:port` is refused).
  With `--strict-network`, or `preset = "strict"`, any other host is **held**:
  the agent waits while the page Sentinel prints (not the watcher's) asks you to
  allow or refuse it, once for all of its connections to that host. A refusal
  lasts for the run. Unanswered, it is refused after two minutes. A request
  from inside the agent can't answer for you.
- **Only the proxy and name lookups.** Inside the sandbox the agent can reach
  this machine's own TCP ports and nothing else on the network, and no unix
  socket but the one names are looked up through, so a tmux or container
  daemon outside the sandbox can't be asked to run things for it. The proxy
  doesn't forward to this machine either.
- **`block` rules are enforced before access.** Folders and files that a
  `block` rule covers whole (`~/.ssh/**`) can't be read or written inside the
  sandbox, which the macOS watcher can't do on its own. Patterns that only
  match by name (`**/.env`) are left to the watcher and the hooks.
- **Make it automatic.** `sentinel shims install` puts a wrapper for each known
  agent in `~/.sentinel/bin`; put that folder first on your `PATH` and `claude`,
  `codex`, ... start through `sentinel run` (`sentinel shims uninstall` removes
  them). A program started by full path, and desktop apps, are not covered.
- **Flags.** `--no-sandbox` only sets the proxy variables and logs (nothing
  forces programs to use it). `--block-dns` also stops the agent resolving
  names itself, which closes a way to leak data in lookups but breaks tools that
  don't send hostnames to the proxy. `--port` picks the page's port (a free one
  is used if it is taken).

It protects against what the agent runs, not against you: you can always start
the agent without it. macOS only for now; Linux and Windows aren't supported.

## Agent hooks (stop access before it happens)

Claude Code, Codex, Gemini CLI and Cursor can run a command before each tool
call.
`sentinel hook <agent>` is that command: it refuses tool calls that touch a
`block` path and asks first (where the agent can ask) for `pause` paths. It
needs no root and works on every OS. It reads Windows spellings of paths too
(`C:\Users\me`, Git Bash's `/c/Users/me`, `~\`, `$env:USERPROFILE`,
`%USERPROFILE%`).

```sh
sentinel hook print-config claude-code   # or codex, gemini-cli, cursor
```

The hook also asks before a shell command that downloads code and runs it
straight away: `curl … | sh`, `curl -o f … && sh f`, `sh -c "$(curl …)"`,
`bash <(curl …)`, `irm … | iex`, `curl … > f; sh f`, `iex (irm …)`,
`certutil -urlcache … && a.exe`, `powershell -enc …`, and decoded text piped
into a shell (`base64 -d | sh`). This is the shape of the attack in
[How abliterated models can get you pwned](https://projectdiscovery.io/research/how-abliterated-models-can-get-you-pwned),
where a tampered model's one innocent-looking command fetches a script that
reads `.env` files and SSH keys. A download that is only read (`curl … | jq`,
`curl … | python3 -m json.tool`) is left alone. Gemini CLI and Codex can't ask,
so they refuse these. In the live view, running a file a session downloaded raises an
alert for agents without hooks too.

It also asks before a command sends a protected file over the network, even
when that file's rule only alerts: `curl -d @.env`, `curl -F f=@key`,
`wget --post-file`, `cat .env | nc`, `scp .env host:`, or a `python -c` /
`node -e` one-liner that opens the file and uses the network. Keys a command
only logs in with (`ssh -i`, `curl --cert`) don't count. Paths inside code
given as text (`bash -c "…"`, `python -c "…"`, `eval`, `cmd /c`, `$(…)`) are
checked like any other.

A command is also checked for what it changes: `>` and `>>`, `tee`, `cp`, `mv`,
`rm`, `sed -i`, `dd of=`, a download's output file, `Set-Content` and the like.
A rule that only counts changes (shell startup files, agent settings, your own
`kinds = ["write", …]`) asks when a command would change what it covers, and a
command that only reads it passes. MCP tools are checked by every value in their
arguments that looks like a path; one that uploads or sends (`upload`, `send`,
`post`, `email`, …) is sending the paths it is given, so those ask like `curl -d
@file`, and one that only reads (`read`, `get`, `list`, …) may look at the
guarded settings.

Reading the files that guard Sentinel's checks (`cat ~/.claude/settings.json`,
`jq`, `grep`, `ls`) passes; a command that could change one still asks.

Codex needs its hook trusted once: after adding the snippet to
`~/.codex/hooks.json` (merge it with any hooks already there), run `/hooks` in
Codex and approve it. Codex runs a call even when a hook asks about it, so
where Claude Code would ask, Codex is refused with the reason, and you run the
command yourself or change the rule. Shell commands and `apply_patch` edits are
checked, and so are the paths in an MCP tool's arguments.

## Platforms

| | Watch | Pause | Refuse before access |
|---|---|---|---|
| macOS | `eslogger` | yes | agent hooks (Claude Code, Codex, Gemini CLI, Cursor) |
| Linux | `fanotify` | yes | yes (`block` rules), plus agent hooks |
| Windows | ETW (untested) | yes | agent hooks |

`sentinel run` (network confinement and sandboxed `block` paths) is macOS only
for now.

Watch mode on macOS and Windows reports accesses after they happen, so a pause
stops what comes next, not the read that triggered it. Hooks (and, on Linux,
`block` rules) are what stop an access beforehand.
