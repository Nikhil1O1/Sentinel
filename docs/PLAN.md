# Sentinel plan

## In plain English

Sentinel runs in the background like antivirus software for AI tools. When an AI
coding tool starts (Claude Code, `agy`, the ChatGPT app, …) it notices, follows
everything that tool launches, and records every folder it lists and every file
it reads, changes, creates or deletes.

You look at it in your browser at a local address. Each AI session appears as a
folder map of what it touched, with a live feed and the list of things you've
marked as protected (SSH keys, cloud credentials, `.env` files, a client
folder). Touching a protected item raises an alert. Later phases freeze the AI
and ask you before it continues.

It runs on your machine only. Nothing is uploaded.

### Phases
1. **Watch and show (macOS first).** Background watcher, per-session folder
   map, live feed, protected-item alerts.
2. **Pause.** Freeze the AI when it touches a protected item and ask you.
   Claude Code can be stopped *before* the access through its hook system;
   other tools are frozen as fast as the OS reports the access.
3. **Linux and Windows watchers.** Linux can also stop access before it happens
   without any approvals; Windows starts with watch-and-freeze.
4. **Before-access protection for every tool on macOS** (needs Apple's
   Endpoint Security approval), and an optional network filter that holds
   outgoing AI traffic until it's checked.

---

## Technical design

### Components
| Crate | Role |
|---|---|
| `sentinel-model` | Shared types: access kinds, sessions, live events; credential masking for command lines. |
| `sentinel-sensor` | OS event sources normalized to `SensorEvent` (exec/fork/exit/file access). macOS: `eslogger` JSON. Linux (`fanotify`) and Windows (ETW) are stubs for now. Also replays recorded `eslogger` output. |
| `sentinel-core` | Engine: process tree, agent detection, path filtering, protected-path rules, SQLite store. |
| `sentinel-cli` | `sentinel` binary: `watch` (sensor + web server), `replay`, `serve`. Local web server with JSON API and Server-Sent Events. |
| `ui/` | React + Tailwind web page served by `sentinel`. |

### Event source (macOS, phase 1)
`sudo eslogger exec fork exit open create rename unlink readdir truncate`.
Root and Full Disk Access are required. `eslogger` is notify-only and its JSON is
not a stable API; the parser reads only the fields it needs and tolerates
missing ones, and counts lines it can't parse so a format change is visible.
The `env` array on exec events is never read (it holds secrets). `write` and
`close` events are not subscribed (`write` fires per `write()` call); writes
come from `open` with `FWRITE` and from `truncate`. Opens of directories are
dropped; listings come from `readdir`.

### Agent detection
An exec whose executable path or `argv[0]`/`argv[1]` basename matches an agent
rule starts a session (unless its parent is already in one). Children join
their parent's session via fork/exec. Processes already running at startup are
picked up from a process snapshot.

### Storage
SQLite (WAL). `sessions`, `processes`, `accesses` (one row per session × path
with per-kind counts), `events` (append-only log, consecutive duplicates
collapsed), `alerts`.

### Web server
Binds `127.0.0.1` only. A random token is printed at startup as a one-time link
that sets an `HttpOnly` cookie; every API call needs it. Requests whose `Host`
isn't the loopback address are refused (DNS rebinding).

### Known gaps
- Agents launched before Sentinel are detected but their earlier accesses are lost.
- `eslogger` delivers events asynchronously, so phase 2's freeze can lose the race against a fast read-and-send.
- Running as root via `sudo` means `~` in rules must resolve to the invoking user's home (`SUDO_USER`), not root's.
