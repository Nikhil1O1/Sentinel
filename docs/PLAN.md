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
4. **Downloaded code.** Done. When an AI tool downloads something and runs it
   (the way a tampered model can get a machine to hand over its secrets), the
   agent hooks ask first, and the live view raises an alert when a session
   runs a file it just downloaded. A one-line "strict" setting turns the
   sensitive built-in alerts (SSH keys, `.env` files, private keys, cloud
   credentials) and that alert into pauses.
5. **Launching agents through Sentinel (macOS).** Done. `sentinel run --
   claude` starts the agent so that its only way onto the network is a local
   proxy Sentinel runs, which shows every host it connects to and, in strict
   mode, holds unknown ones until you allow them. The same launch makes the
   paths you marked "block" unreadable before the agent can touch them, which
   the watcher can't do on macOS. `sentinel shims install` makes the usual
   command start this way. Not done: looking inside HTTPS traffic, holding a
   host only after a protected read, Linux and Windows.
6. **Before-access protection beyond Claude Code.** Partly done. Gemini CLI
   and Cursor are now stopped before the access through their own hook
   systems, on every OS. Stopping *any* program in advance on macOS still
   needs Apple's Endpoint Security approval, which only Apple can grant (a
   program launched with `sentinel run` doesn't need it, for `block` paths
   that cover a whole folder or file). A system-wide network filter is not
   planned.

---

## Technical design

### Components
| Crate | Role |
|---|---|
| `sentinel-model` | Shared types: access kinds, sessions, live events; credential masking for command lines. |
| `sentinel-sensor` | OS event sources normalized to `SensorEvent` (exec/fork/exit/file access). macOS: `eslogger` JSON. Linux: `fanotify`. Windows: ETW. Also replays recorded `eslogger` output. |
| `sentinel-core` | Config and rules, the engine (process tree, sessions, per-path aggregation), the JSONL event journal, freezing, the program lists behind download-then-run detection (`detect`) and the host policy behind `sentinel run` (`network`). |
| `sentinel-cli` | `sentinel` binary: `watch`, `serve`, `replay`, `demo`, `hook claude-code`, `rules`, `run` (sandbox launcher and proxy), `shims`. Local web server with JSON API and Server-Sent Events; embeds the UI. |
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

`preset = "strict"` raises the actions of the "SSH keys", "Environment files",
"Private keys" and "Cloud credentials" built-ins from alert to pause (rules in
the config file keep their own) and makes "Downloaded code run" a pause. With
`replace_defaults` there are no built-ins to raise, so it only affects that
rule.

### Downloaded code
Fetching code and running it straight away is how a tampered model's single
command can take a machine's secrets, so it is checked in both places.

- **Watcher (engine).** A `curl` or `wget` process that writes or renames a
  file in a session has the file remembered for that session (newest 64, not
  rebuilt from the journal). A later exec in the session that runs one of those
  files, directly or as the script given to a shell or interpreter, is
  recorded as an exec of the downloaded file with the hit "Downloaded code
  run": an alert, or a freeze under `strict`. The hit goes on the downloaded
  file, not on `/bin/sh`. Paths are compared with macOS's `/private/tmp` and
  `/tmp` spellings treated alike. This needs no hook, so it covers Codex and
  scripts run outside a tool call.
- **Hook.** For a shell command the hook asks (Gemini CLI: refuses) when
  - a fetcher's output is piped into a shell or interpreter that reads its code
    from its input (`sh`, `bash -s -- -y`, `python3 -`, `iex`), not one given a
    script or `-c` text (`python3 -m json.tool`, `node parse.js`);
  - a file a fetcher writes (`-o`, `-O`, `--output`, wget's `-O` or the URL's
    name) is later run, directly or by a shell or interpreter, on the same
    line, following `cd`;
  - a shell, `eval` or `source` is handed the output of a fetch
    (`sh -c "$(curl …)"`, `bash <(curl …)`);
  - or the text given to `sh -c` / `eval` (up to three levels) does any of
    that. `sudo`, `env` and similar prefixes are looked through.

  This is regardless of `preset`: the hook can only ask, and a `block` rule
  still denies first. Fetchers are `curl`, `wget`, `irm`, `iwr`; runners are
  the common shells and interpreters plus `eval` and `iex` (`detect.rs`).

### Launching agents (`sentinel run`)
Unprivileged; it hosts its own hub and web server (default port 7879, a free
port if taken, never the watcher's 7878) because it can't write the root
watcher's journal, so its sessions show in its own page, not the watcher's.
It starts the command under `sandbox-exec` with a profile that
- allows everything, then denies outbound network, then allows this machine
  (`localhost:*` and unix sockets, which keeps DNS working), then denies the
  Sentinel page's port and the Docker socket (a way around the proxy);
  `--block-dns` also denies the `mDNSResponder` socket;
- denies reads and writes of every folder or file a `block` rule covers whole
  (patterns like `**/.env` can't be expressed and are left to the watcher and
  hooks), with `except` entries that name one file allowed again; later rules
  win, so the denies come after the allows. Paths are given in their real and
  symlink-resolved spellings, since the sandbox matches real paths.

The agent gets `HTTP(S)_PROXY`/`ALL_PROXY`, `NO_PROXY=localhost,127.0.0.1,::1`,
`NODE_USE_ENV_PROXY=1` and `SENTINEL_RUN=1`. Children inherit the sandbox, so
the proxy is the only way out whatever the program does with its proxy settings:
a program that ignores them fails to connect rather than going around. A
`sentinel run` started inside one (a shim called by the agent) runs its program
directly, because a second sandbox can't be applied.

The proxy (`proxy.rs`) takes `CONNECT host:port` and plain `http://` requests
(rewritten for the server, one request per connection). Per host,
`network::HostPolicy` decides: known hosts (built-ins such as `*.anthropic.com`,
`api.openai.com`, `registry.npmjs.org`, `github.com`; `[network] allow`;
`--allow-host`; loopback) and hosts already used pass; with `--strict-network`
or `preset = "strict"` anything else is held. `raw.githubusercontent.com` is
deliberately not built in. The first connection to each host is recorded as an
`Access` of kind `connect` with path `host:port`; a held one carries the hit
"Unknown outbound host" (pause), but it is the connection that waits, not the
process, so nothing is frozen. The session is the one for the launched process
(named after the matching agent rule, else the program); connections are
attributed to it, not to individual children.

Held connections are listed at `GET /api/connections` and answered with `POST
/api/connections/{id}/allow|deny`, behind the same cookie and the same
"not from inside a watched session" peer check as resume and kill (applied
whether or not freezing is on). Unanswered holds are refused after two
minutes. The UI shows them as a banner and the hosts in a Network tab.

`sentinel shims install [names]` writes `~/.sentinel/bin/<name>` =
`exec <sentinel> run -- <name> "$@"` for each agent rule that is a plain
program name; `run` finds the real program on `PATH` without that folder, so a
shim never calls itself. `shims uninstall` removes only files it wrote.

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
- `sentinel run` is macOS only (it needs `sandbox-exec`, which Apple deprecates
  but ships). It records where connections go, not what they carry or how
  much: an upload to a host that always passes (`github.com`) or was allowed is
  invisible, and HTTPS isn't opened. Holding applies to every unknown host
  under strict mode, not only after the agent read something protected. DNS
  lookups still work by default, so data can leak in hostnames unless
  `--block-dns` is used; other unix sockets stay reachable. Only the first
  connection to a host is recorded, and plain `http://` through the proxy is one
  request per connection. Agents started by full path, desktop apps, and
  anything not started through `run` are unaffected; so is you running the agent
  without it.
- Download-then-run is a heuristic over what a command line or the process
  tree shows, not a guarantee. Not caught: fetch and use inside one
  interpreter call (`python3 -c "…urllib…"`), a download that is only run later
  by something outside the session (a login item, cron), downloaders other
  than `curl`/`wget`/`irm`/`iwr` (`git clone`, `scp`, `nc`, `/dev/tcp`), the
  `>` redirect form (`curl … > f && sh f`), paths the hook can't see through
  (variables other than `$HOME`, runtime-built names), and `curl … | sh` in
  the watcher (only the hook sees a pipe). What the script then reads is still
  watched by the protected rules, which is the backstop. Nothing here sees the
  upload itself.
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
