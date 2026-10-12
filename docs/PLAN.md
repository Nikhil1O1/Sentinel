# Sentinel plan

## In plain English

Sentinel runs in the background like antivirus software for AI tools. When an AI
coding tool starts (Claude Code, `agy`, Codex, the ChatGPT app, …) it notices,
follows everything that tool launches, and records every folder it lists and
every file it reads, changes, creates or deletes.

You look at it in your browser at a local address. Each AI session appears as a
folder map of what it touched, with a live feed and the list of things you've
marked as protected (SSH keys, cloud credentials, `.env` files, a client
folder). Touching a protected item raises an alert; items you mark "pause"
freeze the AI tool until you press Resume or Stop; items you mark "block" are
refused outright where the operating system allows it.

It runs on your machine only. Nothing is uploaded.

### Phases and where they stand
1. **Watch and show (macOS).** Done. Background watcher, per-session folder
   map, live feed, protected-item alerts, history kept across restarts.
2. **Pause.** Done. The AI tool is frozen when it touches a "pause" item and
   waits for you. Claude Code can also be stopped *before* the access through
   its hook system.
3. **Linux and Windows.** Done, with limits. Linux watches and can refuse
   "block" items before they're opened (on kernels built with that feature).
   Windows watches and freezes; it can't refuse in advance.
4. **Before-access protection for every tool on macOS.** Waiting on Apple's
   Endpoint Security approval, which only Apple can grant. The optional network
   filter is not planned.

---

## Technical design

### Components
| Crate | Role |
|---|---|
| `sentinel-model` | Shared types: access kinds, sessions, live events; credential masking for command lines. |
| `sentinel-sensor` | OS event sources normalized to `SensorEvent` (exec/fork/exit/file access). macOS: `eslogger` JSON. Linux: `fanotify`. Windows: ETW. Also replays recorded `eslogger` output. |
| `sentinel-core` | Config and rules, the engine (process tree, sessions, per-path aggregation), the JSONL event journal, freezing. |
| `sentinel-cli` | `sentinel` binary: `watch`, `serve`, `replay`, `demo`, `hook claude-code`, `rules`. Local web server with JSON API and Server-Sent Events; embeds the UI. |
| `ui/` | React + Tailwind web page, built into the binary. |

### Event sources
| OS | Source | Before-access? | Notes |
|---|---|---|---|
| macOS | `sudo eslogger exec fork exit open create rename unlink readdir truncate` | No | Root + Full Disk Access. JSON is not a stable API; the parser reads only what it needs and counts lines it can't parse. The exec `env` array is never read. |
| Linux | `fanotify`, `FAN_MARK_FILESYSTEM` on each local filesystem | Yes, for `block` rules (`FAN_OPEN_PERM`) | Execs are permission events so the parent pid is read before the program runs. Kernels without `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` (e.g. Docker Desktop) fall back to notify-only. Creates, deletes and renames are not reported yet (need `FAN_REPORT_DFID_NAME`). |
| Windows | ETW: Microsoft-Windows-Kernel-Process and Kernel-File | No | Administrator. Kernel device paths mapped to drive letters, reported with `/`. Untested on real Windows so far (compiles and lints only). |

### Agent detection
An exec whose executable path, `argv[0]` basename or interpreter script
(`node …/codex.js`) matches an agent rule starts a session, unless its parent is
already in one. Children join through fork/exec, or through their parent pid
when those were missed. Processes already running at startup are picked up from
a process snapshot. A session ends when its last process exits.

### Rules
Defaults (SSH keys, cloud credentials, `.env`, private keys, registry tokens,
keychains, browser profiles, OS credential stores) plus
`~/.config/sentinel/config.toml`. The strictest matching rule wins
(block > pause > alert). `~` is the invoking user's home, also under `sudo`.

### Pausing
On a `pause` (or, where refusing isn't possible, `block`) hit the engine asks
for a freeze; the hub stops every live process in the session (SIGSTOP on Unix,
thread suspension on Windows). Resume / Stop come from the web UI; requests
coming from a process inside a watched session are refused. Paused sessions are
thawed when Sentinel exits.

### Storage
Every live event is appended to `journal.jsonl` (owner-only, rotated at 256 MB)
and replayed through the engine on start. Data dir: `/Library/Application
Support/Sentinel` (macOS, root), `/var/lib/sentinel` (Linux, root),
`%ProgramData%\Sentinel` (Windows), else `~/.sentinel`.

### Web server
Binds `127.0.0.1` only. A random token is printed at startup as a one-time link
that sets an `HttpOnly`, `SameSite=Strict` cookie; every API call needs it.
Requests whose `Host` isn't loopback are refused (DNS rebinding), POSTs with a
foreign `Origin` are refused.

### Claude Code hook
`sentinel hook claude-code` is a `PreToolUse` hook: it checks the paths a tool
call names (file paths, Glob patterns, words of Bash commands) against the
rules and answers `ask` for pause rules and `deny` for block rules, so Claude
Code stops before the access on any OS, without root.

### Known gaps
- Agents launched before Sentinel are detected but their earlier accesses are lost.
- On macOS and Windows the OS reports an access after it happened, so a freeze
  stops what comes next, not the access that triggered it.
- Linux notify-only mode can miss the parent of very short-lived commands.
- Windows source is untested on a real machine.
