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
sudo sentinel serve           # browse recorded history without watching
sentinel replay capture.jsonl # load a recorded `eslogger --format json` capture
sentinel rules                # print the rules in force
sentinel run -- claude        # launch an agent with its network and block paths confined (macOS)
sentinel shims install        # make plain `claude`, `codex`, ... start that way
```

Open the `http://127.0.0.1:7878/auth?token=…` link Sentinel prints.

## Rules

`~/.config/sentinel/config.toml` extends the built-in rules:

```toml
ignore = ["~/scratch/**"]   # top-level keys come before any [[table]]
preset = "strict"           # built-in SSH key, .env, private key and cloud
                            # credential rules pause the tool instead of alerting

[[protect]]
name = "Client work"
paths = ["~/clients/**"]
action = "pause"        # alert | pause | block

[[agent]]
name = "My agent"
match = ["my-agent"]    # program name, or a glob over the full path

[network]
allow = ["*.corp.example"]   # hosts `sentinel run` always lets through
```

`strict` also pauses a session that runs a file it just downloaded with `curl`
or `wget`; without it that is an alert. Rules you write keep the action you
give them.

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
  pass; `[network] allow` and `--allow-host` add more.
  With `--strict-network`, or `preset = "strict"`, any other host is **held**:
  the agent waits while the page Sentinel prints (not the watcher's) asks you to
  allow or refuse it. A refusal lasts for the run. Unanswered, it is refused
  after two minutes. A request from inside the agent can't answer for you.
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

Claude Code, Gemini CLI and Cursor can run a command before each tool call.
`sentinel hook <agent>` is that command: it refuses tool calls that touch a
`block` path and asks first (where the agent can ask) for `pause` paths. It
needs no root and works on every OS.

```sh
sentinel hook print-config claude-code   # or gemini-cli, cursor
```

The hook also asks before a shell command that downloads code and runs it
straight away: `curl … | sh`, `curl -o f … && sh f`, `sh -c "$(curl …)"`,
`bash <(curl …)`, `irm … | iex`. This is the shape of the attack in
[How abliterated models can get you pwned](https://projectdiscovery.io/research/how-abliterated-models-can-get-you-pwned),
where a tampered model's one innocent-looking command fetches a script that
reads `.env` files and SSH keys. A download that is only read (`curl … | jq`,
`curl … | python3 -m json.tool`) is left alone. Gemini CLI can't ask, so it
refuses these. In the live view, running a file a session downloaded raises an
alert for agents without hooks too.

## Platforms

| | Watch | Pause | Refuse before access |
|---|---|---|---|
| macOS | `eslogger` | yes | agent hooks (Claude Code, Gemini CLI, Cursor) |
| Linux | `fanotify` | yes | yes (`block` rules), plus agent hooks |
| Windows | ETW (untested) | yes | agent hooks |

`sentinel run` (network confinement and sandboxed `block` paths) is macOS only
for now.
