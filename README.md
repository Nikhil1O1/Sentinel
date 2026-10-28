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
sentinel serve                # browse recorded history without watching
sentinel replay capture.jsonl # load a recorded `eslogger --format json` capture
sentinel rules                # print the rules in force
```

Open the `http://127.0.0.1:7878/auth?token=…` link Sentinel prints.

## Rules

`~/.config/sentinel/config.toml` (on Windows
`%USERPROFILE%\.config\sentinel\config.toml`) extends the built-in rules.
Patterns always use `/`, also on Windows (`C:/work/**`):

```toml
ignore = ["~/scratch/**"]   # top-level keys come before any [[table]]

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

[fetch_exec]            # an agent running code it just downloaded
action = "pause"        # alert | pause | block (default: pause)
```

### Built-in protection

Out of the box, SSH keys, private keys, cloud and registry credentials,
keychains and browser profiles **pause** the session. `.env` files only alert,
because agents read them constantly; a hook still stops one being sent over
the network. Two write-only rules guard the guards: agent and Sentinel
settings (`~/.claude/settings*.json`, `~/.codex/**`, `~/.config/sentinel/**`,
…) are **blocked** from changes, so an agent can't remove its own hook, and
shell startup files, `~/.ssh/authorized_keys`, launch agents and git hooks
**pause** on writes. Run `sentinel rules` to see everything in force.

Pausing is deliberately blunt: tools an agent runs read credentials too
(`git push` over SSH, `npm` reading `~/.npmrc`), and watch mode can't tell
them from the agent. If that is noisy, add the path to a rule's `except` or
set its `action` to `alert` in your config.

## Agent hooks (stop access before it happens)

Claude Code, Codex CLI, Gemini CLI and Cursor can run a command before each
tool call. `sentinel hook <agent>` is that command: it refuses tool calls that
touch a `block` path and asks first (where the agent can ask) for `pause`
paths. It needs no root and works on every OS.

```sh
sentinel hook print-config claude-code   # or codex, gemini-cli, cursor
```

Beyond the paths a call names, the hook reads shell commands (bash, PowerShell
and cmd) and notices:

- files handed to a program (`curl -d @.env`, `-F f=@~/.ssh/id`), inline code
  (`python -c`, `bash -c`, `node -e`), `cd`, redirections and symlinks;
- **fetch-and-execute**: `curl … | sh`, `iwr … | iex`, `eval "$(curl …)"`,
  `base64 -d | sh`, encoded PowerShell, and a download that is then run or
  `chmod +x`'d. These follow the `[fetch_exec]` action;
- a protected file **sent over the network** (`curl`, `nc`, `scp`, …), even if
  its rule only alerts;
- changes to the agent's own settings (see above).

Codex and Gemini CLI can't ask from a hook, so a pause there is a denial.
It's a static reading of what a call says: code that builds a path at run time
(`open("." + "env")`) or a downloaded script that reads secrets itself is not
visible to the hook. That is what watch mode is for: it freezes a session that
runs a file its downloader just wrote, or that starts a shell right beside a
`curl`, before the script has read anything.

## Platforms

| | Watch | Pause | Refuse before access |
|---|---|---|---|
| macOS | `eslogger` | yes | agent hooks (Claude Code, Codex, Gemini CLI, Cursor) |
| Linux | `fanotify` | yes | yes (`block` rules), plus agent hooks |
| Windows | ETW (untested) | yes | agent hooks |

Watch mode on macOS and Windows reports accesses after they happen, so a pause
stops what comes next, not the read that triggered it. Hooks (and, on Linux,
`block` rules) are what stop an access beforehand.
