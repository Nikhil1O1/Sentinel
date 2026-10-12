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
[[protect]]
name = "Client work"
paths = ["~/clients/**"]
action = "pause"        # alert | pause | block

[[agent]]
name = "My agent"
match = ["my-agent"]    # program name, or a glob over the full path

ignore = ["~/scratch/**"]
```

## Claude Code hook

`sentinel hook print-config` prints the settings that make Claude Code ask
before touching a `pause` path and refuse a `block` path, before the access
happens.

## Platforms

| | Watch | Pause | Refuse before access |
|---|---|---|---|
| macOS | `eslogger` | yes | Claude Code hook only |
| Linux | `fanotify` | yes | yes (`block` rules) |
| Windows | ETW (untested) | yes | Claude Code hook only |
