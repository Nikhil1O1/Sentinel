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
1. **Watch and show (macOS).** Done and checked on a real Mac under `sudo`.
   Background watcher, per-session folder map, live feed, protected-item
   alerts, history kept across restarts.
2. **Pause.** Done. The AI tool is frozen when it touches a "pause" item and
   waits for you. Claude Code can also be stopped *before* the access through
   its hook system.
3. **Linux and Windows.** Done, with limits. Linux watches and can refuse
   "block" items before they're opened (on kernels built with that feature).
   Windows watches and freezes; it can't refuse in advance.
4. **Before-access protection beyond Claude Code.** Partly done. Gemini CLI
   and Cursor are now stopped before the access through their own hook
   systems, on every OS. Stopping *any* program in advance on macOS still
   needs Apple's Endpoint Security approval, which only Apple can grant. The
   optional network filter is not planned.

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
| macOS | `sudo eslogger exec fork exit open create rename unlink readdir truncate clone copyfile link exchangedata` | No | Root + Full Disk Access. JSON is not a stable API; the parser reads only what it needs and counts lines it can't parse. The exec `env` array is never read. A clone, copyfile or hard link counts as reading its source (`cp -c` opens nothing). eslogger runs in its own process group (it hides its own group's events), and a gap in `global_seq_num` is reported as dropped events. |
| Linux | `fanotify`, `FAN_MARK_FILESYSTEM` on each local filesystem | Yes, for `block` rules (`FAN_OPEN_PERM`) | Execs are permission events so the parent pid is read before the program runs. Kernels without `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` (e.g. Docker Desktop) fall back to notify-only. Linux reports no forks, so the first time a process appears its unseen ancestors are reported as forks (subshells never exec); a pid whose `/proc` start time changed is a new process. The event queue is unlimited, reads stay within the open-file limit, and new mounts are marked as they appear. Creates, deletes and renames are not reported yet (need `FAN_REPORT_DFID_NAME`). |
| Windows | ETW: Microsoft-Windows-Kernel-Process and Kernel-File | No | Administrator. Kernel device paths mapped to drive letters, reported with `/`. Untested on real Windows so far (compiles and lints only). |

### Agent detection
An exec whose executable path, `argv[0]` basename or interpreter script
(`node …/codex.js`) matches an agent rule starts a session, unless its parent is
already in one. Children join through fork/exec, or through their parent pid
when those were missed. Processes already running at startup are picked up from
a process snapshot, taken again once the event source is live so an agent
launched in between isn't missed. A session ends when its last process exits.

### Rules
Defaults (SSH keys, cloud credentials, `.env`, private keys, registry tokens,
keychains, browser profiles, OS credential stores) plus
`~/.config/sentinel/config.toml`. The strictest matching rule wins
(block > pause > alert). `~` is the invoking user's home, also under `sudo`.

### Pausing
On a `pause` (or, where refusing isn't possible, `block`) hit the engine asks
for a freeze; the hub stops every live process in the session (SIGSTOP on Unix,
thread suspension on Windows). Children reported after the freeze are stopped
too. Resume / Stop come from the web UI; requests from a process inside a
watched session, or from a process Sentinel can't identify, are refused. Stop
only kills processes whose start time still matches (no reused pids). Paused
sessions are thawed when Sentinel exits (Ctrl-C, SIGTERM, SIGHUP, panic).

### Storage
Every live event is appended to `journal.jsonl` (owner-only on Unix, rotated
at 256 MB, three rotated files kept) by a writer thread and replayed through
the engine on start. Ended sessions are kept in memory up to 500 of them and
about 400,000 entries (paths, processes, feed items, alerts) together; the
oldest go first and stay in the journal until it rotates. Pids Sentinel has stopped are recorded in `frozen.json`
and thawed on the next start if Sentinel was killed. Data dir: `/Library/Application
Support/Sentinel` (macOS, root), `/var/lib/sentinel` (Linux, root),
`%ProgramData%\Sentinel` (Windows), else `~/.sentinel`.

### Web server
Binds `127.0.0.1` only. A single-use login link is printed at startup (press
Enter for another); it is exchanged for a separate random secret in an
`HttpOnly`, `SameSite=Strict` cookie that every API call needs.
Requests whose `Host` isn't loopback are refused (DNS rebinding), POSTs with a
foreign `Origin` are refused.

### Agent hooks
`sentinel hook claude-code|gemini-cli|cursor` runs as the agent's pre-tool hook
(Claude Code `PreToolUse`, Gemini CLI `BeforeTool`, Cursor `beforeReadFile` /
`beforeShellExecution`). It checks the paths a call names (file paths, path
lists, glob patterns, words of shell commands, following `cd`) against the
rules, also with symlinks resolved and wildcards expanded on disk. A search
that reads everything under a folder (`grep -r`, `rg`, `find`, the Grep tool,
`**` globs) counts as touching what is protected inside it, for rules with a
fixed folder (`~/.ssh/**`, not `**/.env`). Block rules deny; pause rules ask where the agent can ask (Claude Code, Cursor shell
commands) and deny where it can't (Gemini CLI, Cursor file reads). Unreadable config or input never results in "allow". A call that may
change Sentinel's config or an agent's hook settings (any tool but the
read-only ones, shell commands included) asks first, or is denied where the
agent can't ask, so an agent can't switch the checks off.

### Known gaps
- Agents launched before Sentinel are detected but their earlier accesses are lost.
- On macOS and Windows the OS reports an access after it happened, so a freeze
  stops what comes next, not the access that triggered it.
- Linux `block` rules match the path being opened: a hard link or rename to an
  unprotected name isn't refused (creates/renames aren't reported yet).
- Linux notify-only mode (kernels without permission events) can miss the
  parent or command line of very short-lived commands.
- The login cookie is scoped to `127.0.0.1`, so other servers on loopback see
  it too; it can't resume a session from inside a watched one, but it can read
  the API.
- The Windows source compiles and lints but hasn't run on a real machine; its
  journal relies on `%ProgramData%` permissions rather than owner-only mode.
- A session whose start has rotated out of every kept journal file (about
  1 GB of history) is not restored.
