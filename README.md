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

## Use

```sh
sentinel demo                 # made-up sessions, no root needed
sudo sentinel watch           # live (macOS: give your terminal Full Disk Access)
sentinel serve                # browse recorded history without watching
sentinel replay capture.jsonl # load a recorded `eslogger --format json` capture
sentinel rules                # print the rules in force
```

Open the `http://127.0.0.1:7878/auth?token=…` link Sentinel prints.

## Rules

`~/.config/sentinel/config.toml` extends the built-in rules:

```toml
ignore = ["~/scratch/**"]   # top-level keys come before any [[table]]

[[protect]]
name = "Client work"
paths = ["~/clients/**"]
action = "pause"        # alert | pause | block

[[agent]]
name = "My agent"
match = ["my-agent"]    # program name, or a glob over the full path
```

## Agent hooks (stop access before it happens)

Claude Code, Gemini CLI and Cursor can run a command before each tool call.
`sentinel hook <agent>` is that command: it refuses tool calls that touch a
`block` path and asks first (where the agent can ask) for `pause` paths. It
needs no root and works on every OS.

```sh
sentinel hook print-config claude-code   # or gemini-cli, cursor
```

## Platforms

| | Watch | Pause | Refuse before access |
|---|---|---|---|
| macOS | `eslogger` | yes | agent hooks (Claude Code, Gemini CLI, Cursor) |
| Linux | `fanotify` | yes | yes (`block` rules), plus agent hooks |
| Windows | ETW (untested) | yes | agent hooks |
