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
   runs a file it just downloaded. The sensitive built-ins (SSH keys, `.env`
   files, private keys, cloud credentials) pause the session by default; a
   one-line "strict" setting also turns that alert into a pause, and "relaxed"
   makes the secrets alerts again.
5. **Launching agents through Sentinel (macOS).** Done. `sentinel run --
   claude` starts the agent so that its only way onto the network is a local
   proxy Sentinel runs, which shows every host it connects to and, in strict
   mode, holds unknown ones until you allow them. The same launch makes the
   paths you marked "block" unreadable before the agent can touch them, which
   the watcher can't do on macOS. `sentinel shims install` makes the usual
   command start this way. Not done: looking inside HTTPS traffic, holding a
   host only after a protected read, Linux and Windows.
6. **Before-access protection beyond Claude Code.** Partly done. Gemini CLI,
   Cursor and Codex are now stopped before the access through their own hook
   systems, on every OS. Stopping *any* program in advance on macOS still
   needs Apple's Endpoint Security approval, which only Apple can grant (a
   program launched with `sentinel run` doesn't need it, for `block` paths
   that cover a whole folder or file). A system-wide network filter is not
   planned.
7. **What AI has seen.** Done. One page that shows everything any AI tool has
   touched on this machine, across all sessions: a folder tree beside a map of
   coloured blocks, like TreeSize. Colour says what a file is (secrets,
   documents, photos, video, audio, mail, browser data, code); block size is
   the number of files or the amount of data. Filters narrow it by AI tool,
   time, read versus changed, and "outside the project"; any file or folder
   can be turned into a rule to paste into the settings. File sizes are
   recorded from now on, on macOS and Linux. Not done: sizes on Windows, the
   page changing your settings itself, and history older than what the event
   log keeps.

---

## Technical design

### Components
| Crate | Role |
|---|---|
| `sentinel-model` | Shared types: access kinds, sessions, live events; credential masking for command lines. |
| `sentinel-sensor` | OS event sources normalized to `SensorEvent` (exec/fork/exit/file access, with the file's size where the OS gives it). macOS: `eslogger` JSON. Linux: `fanotify`. Windows: ETW. Also replays recorded `eslogger` output. |
| `sentinel-core` | Config and rules, the engine (process tree, sessions, per-path aggregation), the JSONL event journal, freezing, the program lists behind download-then-run detection (`detect`), the host policy behind `sentinel run` (`network`), the tree of every path any session touched (`ledger`) and the kinds of file it colours by (`category`). |
| `sentinel-cli` | `sentinel` binary: `watch`, `serve`, `replay`, `demo`, `hook claude-code`, `rules`, `run` (sandbox launcher and proxy), `shims`. Local web server with JSON API and Server-Sent Events; embeds the UI. |
| `ui/` | React + Tailwind web page, built into the binary. |

### Event sources
| OS | Source | Before-access? | Notes |
|---|---|---|---|
| macOS | `sudo eslogger exec fork exit open create rename unlink readdir truncate clone copyfile link exchangedata` | No | Root + Full Disk Access. JSON is not a stable API; the parser reads only what it needs and counts lines it can't parse. The exec `env` array is never read. A clone, copyfile or hard link counts as reading its source (`cp -c` opens nothing). eslogger runs in its own process group (it hides its own group's events), and a gap in `global_seq_num` is reported as dropped events. |
| Linux | `fanotify`, `FAN_MARK_FILESYSTEM` on each local filesystem | Yes, for `block` rules (`FAN_OPEN_PERM`) | Execs are permission events so the parent pid is read before the program runs. Kernels without `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` (e.g. Docker Desktop) fall back to notify-only. Linux reports no forks, so the first time a process appears its unseen ancestors are reported as forks (subshells never exec); a pid whose `/proc` start time changed is a new process. The event queue is unlimited, reads stay within the open-file limit, and new mounts are marked as they appear. Creates, deletes and renames are not reported yet (need `FAN_REPORT_DFID_NAME`). |
| Windows | ETW: Microsoft-Windows-Kernel-Process and Kernel-File | No | Administrator (an elevated token). Kernel device paths mapped to drive letters, reported with `/`, the startup snapshot too. ETW sessions left by a Sentinel that was killed are stopped at start (`logman query -ets`, then each `Sentinel-<pid>` whose pid is gone). Untested on real Windows so far (compiles and lints only). |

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

A rule can list `kinds` (`["write", "create", "delete", "rename"]`); it then
only counts those kinds of access, empty meaning all. Two built-ins do that:
"Agent and Sentinel settings" (the files that hold Sentinel's config and the
agents' hooks) and "Persistence" (shell startup files, `authorized_keys`,
launch agents, systemd user units, the Startup folder, git hooks). A rename's
destination is checked as a create. The page's "which rule covers this" ignores
kinds. The hook takes a tool's paths as writes when its name says it writes
(`Write`, `Edit`, `replace`, ...) and a shell command's as reads, except the
ones it is seen to change (below).

The built-ins start as alerts, and `preset` raises some of them. `standard`
(the default) makes "SSH keys", "Environment files", "Private keys" and "Cloud
credentials" pause, so a session that reads one is frozen until you decide;
`relaxed` leaves them alerts. `strict` does that and also makes "Persistence" a
pause and "Agent and Sentinel settings" a block, and makes "Downloaded code run"
a pause (rules in the config file keep their own action). With
`replace_defaults` there are no built-ins to raise, so a preset only affects
"Downloaded code run". Write-only `block` rules aren't sandbox paths for `sentinel run`, whose
denies stop reads too.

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
- **Hook.** For a shell command the hook asks (Gemini CLI and Codex: refuse) when
  - a fetcher's output is piped into a shell or interpreter that reads its code
    from its input (`sh`, `bash -s -- -y`, `python3 -`, `iex`), not one given a
    script or `-c` text (`python3 -m json.tool`, `node parse.js`);
  - a file a fetcher writes (`-o`, `-O`, `--output`, wget's `-O` or the URL's
    name, a `>` or `>>` redirect, PowerShell's `-OutFile`/`-Destination`,
    the file after the URL in `certutil -urlcache` and `bitsadmin /transfer`)
    is later run (a bare `a.exe` counts, as Windows runs it from the folder), directly or by a shell or interpreter, on the same
    line, following `cd`;
  - a shell, `eval` or `source` is handed the output of a fetch
    (`sh -c "$(curl …)"`, `bash <(curl …)`);
  - `iex` is on the line with a download (`iex (irm …)`, `iex ((New-Object
    Net.WebClient).DownloadString(…))`);
  - decoded text is piped into a shell or interpreter that reads its code from
    its input (`base64 -d | sh`, `xxd -r`, `openssl enc -d`): nothing was
    downloaded, but nobody could read the code first;
  - inline code of an interpreter uses the network and `exec(`/`eval(`s what
    it got (`python3 -c "exec(urlopen(…).read())"`);
  - or the text given to `sh -c` / `eval` / `powershell -enc` (up to three
    levels; the encoded text is UTF-16LE base64, decoded) does any of
    that, including a file downloaded earlier on the line. `NAME=value`
    settings and prefixes such as `sudo` (with its options), `env`, `timeout`
    and `nice` are looked through, and so is a `(…)` or `{ …; }` group before
    a pipe (`(curl …) | sh`, `echo "$(curl …)" | sh`).

  Only a shell's or interpreter's first operand is its script: after
  `curl -o data.json … && python3 analyze.py data.json` it is `analyze.py`
  that runs, so that is not flagged. Code given in an option (`-c`, `-e`, `-m`)
  isn't a script either. The watcher uses the same rule (`detect::entry`).

  This is regardless of `preset`: the hook can only ask, and a `block` rule
  still denies first. Fetchers are `curl`, `wget`, `irm`, `iwr`, `certutil`,
  `bitsadmin`, `Start-BitsTransfer`; runners are
  the common shells and interpreters plus `eval` and `iex` (`detect.rs`).

### Launching agents (`sentinel run`)
Unprivileged; it hosts its own hub and web server (default port 7879, a free
port if taken, never the watcher's 7878) because it can't write the root
watcher's journal, so its sessions show in its own page, not the watcher's.
It starts the command under `sandbox-exec` with a profile that
- allows everything, then denies outbound network, then allows this machine's
  TCP ports (`localhost:*`) and the one unix socket names are looked up
  through (`mDNSResponder`), then denies the Sentinel page's port.
  Every other unix socket is closed: a program outside the sandbox that
  listens on one (tmux, a container runtime) could be asked to run anything
  unsandboxed. `--block-dns` closes the lookup socket too. The order of these
  rules matters (the sandbox only applies the page's deny after a unix-socket
  rule; `run.rs` says why and the tests check it);
- denies reads and writes of every folder or file a `block` rule covers whole
  (patterns like `**/.env` can't be expressed and are left to the watcher and
  hooks), with `except` entries that name one file allowed again, unless
  another block rule covers it and doesn't except it. Rules are ordered from
  the shallowest path to the deepest, so a deeper rule decides and a deny
  follows an allow of the same path. Paths are given in their real and
  symlink-resolved spellings, since the sandbox matches real paths.

The agent gets `HTTP(S)_PROXY`/`ALL_PROXY`, `NO_PROXY=localhost,127.0.0.1,::1`,
`NODE_USE_ENV_PROXY=1` and `SENTINEL_RUN=1`. Children inherit the sandbox, so
the proxy is the only way out whatever the program does with its proxy settings:
a program that ignores them fails to connect rather than going around. A
`sentinel run` started inside one (a shim called by the agent) runs its program
directly, because a second sandbox can't be applied. The marker is only
believed when the process really is inside a sandbox (`sandbox_check`), since
anything can set it; otherwise it is ignored with a note.

The proxy (`proxy.rs`) takes `CONNECT host:port` and plain `http://` requests
(rewritten for the server, one request per connection). Per host,
`network::HostPolicy` decides: known hosts (built-ins such as `*.anthropic.com`,
`api.openai.com`, `registry.npmjs.org`, `github.com`; `[network] allow`;
`--allow-host`) and hosts already used pass; with `--strict-network`
or `preset = "strict"` anything else is held. Allowed hosts must be bare names
(`example.com`, `*.example.com`): a URL or `host:port` is an error, not a
silent non-match. `raw.githubusercontent.com` and Google's storage hosts are
deliberately not built in. This machine itself (`localhost`, loopback
addresses, and any name that resolves to one) is refused: the agent reaches
it directly, and through the proxy it would reach what the sandbox blocks (the
Sentinel page). The first connection to each host is recorded as an
`Access` of kind `connect` with path `host:port`; a held one carries the hit
"Unknown outbound host" (pause), but it is the connection that waits, not the
process, so nothing is frozen. The session is the one for the launched process
(named after the matching agent rule, else the program); connections are
attributed to it, not to individual children.

Held connections are listed at `GET /api/connections` and answered with `POST
/api/connections/{id}/allow|deny`, behind the same cookie and the same
"not from inside a watched session" peer check as resume and kill (applied
whether or not freezing is on). Connections to one host share one question
and one answer; one that hangs up while waiting stops being held. Unanswered
holds are refused after two minutes. The UI shows them as a banner and the
hosts in a Network tab.

`sentinel shims install [names]` writes `~/.sentinel/bin/<name>` =
`exec <sentinel> run -- <name> "$@"` for each agent rule that is a plain
program name; `run` finds the real program on `PATH` without that folder, so a
shim never calls itself. `shims uninstall` removes only files it wrote.

### What AI has seen
The engine forgets ended sessions and keeps paths per session, so a question
across all of them needs its own record: the **ledger** (`ledger.rs`).

- **Feeding it.** It is fed the same `LiveEvent`s the journal records (session
  starts and accesses), so replaying the journal rebuilds it (`restore` fills
  the engine and the ledger from one pass). In the hub it lives behind its own
  mutex and a thread applies events to it in batches, sent from
  `publish_locked`, the one place every event passes. Queries never take the
  engine's lock, which Linux holds for every gated `open`.
- **What it holds.** A trie of path components (a root above `/` and Windows
  drive letters). A path touched by an agent keeps one entry per agent and
  inside/outside the session's working folder: which kinds of access, first and
  last time, how many. That is what makes filters combine exactly (Codex, and
  changed, and last week, and outside its project). It also keeps the latest
  size, the rule it matched, whether it was refused, whether it was deleted or
  moved away, its category, and the last session. Case is folded where the OS is
  case-insensitive, and `/private/tmp` is `/tmp`. Connections are not paths.
- **Renames and temporary files.** A rename marks the source gone and creates
  the destination with the source's size, each end with its own rule. A path
  that was created and then went away without ever being read (an editor's
  save) is hidden and is the first to be dropped. Something that existed and
  was deleted stays, marked.
- **Limits.** About 250,000 paths (roughly 80 MB). Over that it compacts to 90%:
  temporary paths first, then those touched longest ago. Protected paths and
  secrets are never dropped. What was dropped is counted and shown. A session
  whose start has rotated out of the journal is recorded as "Unknown tool".
- **Queries.** `view` walks a subtree once to weigh it, opens the folders
  holding the most first until a budget of about 2,000 nodes is spent (the
  treemap) or one level (a row of the tree), and sums the rest into "N more".
  A 255,000-file ledger answers in about 40 ms (release build; the
  `--ignored` timing test in `ledger.rs`). Each returned path also says which
  rule covers it *now*, which can be newer than the rule it matched then.
- **Sizes.** `SensorEvent::File` and `Access` carry `size`. eslogger reports the
  size in the stat of an open, clone, copy or hard link source, and fanotify
  fstats the file it was handed. A write's size, taken at open, is from before
  the write, so only reads (and, on Linux, the close after a write) carry one.
  Windows and programs that are run (exec) carry none. Journals from before
  this have none; the page counts those as files without a size.
- **Categories (`category.rs`).** From the path alone: secrets (key files,
  `.env`, credential folders, shell history, and data files named for
  passwords), documents, photos, video, audio, mail and chat, browser data,
  code and text, apps and system (programs, dependencies, build output, the
  AI tools' own folders), other. A secret-sounding name only counts for data
  files, so `auth.ts` is code.
- **The page.** `#/seen/<encoded path>`. A folder tree (lazy: each open folder
  is asked for its own children) beside a squarified treemap (`treemap.ts`);
  folders that only hold one folder are drawn as one block. Click selects,
  double-click or Enter opens, Backspace goes up. Filters and the kinds legend
  go to the server; the answer is cached per ledger generation. The page
  refreshes when new accesses arrive, at most every few seconds, and only
  while it is visible.
- **Protecting what you find.** The detail panel asks `/api/seen/rule` for a
  `[[protect]]` entry (`config::protect_snippet`: `~` for home, `/**` for a
  folder, glob and TOML characters escaped; a test compiles the output). The
  page never writes the config. Agent hooks read it on the next call; the
  watcher on its next start.

### Pausing
On a `pause` (or, where refusing isn't possible, `block`) hit the engine asks
for a freeze; the hub stops every live process in the session (SIGSTOP on Unix,
thread suspension on Windows). On Linux with permission events the session is
stopped before the open is answered, so the process that opened the file is
frozen before it reads any of it. Children reported after the freeze are stopped
too, each pid once: Windows counts suspends, so a pid suspended twice would
stay frozen after one resume. Resume / Stop come from the web UI; requests from a process inside a
watched session, or from a process Sentinel can't identify, are refused. Stop
only kills processes whose start time still matches (no reused pids). Paused
sessions are thawed when Sentinel exits (Ctrl-C, SIGTERM, SIGHUP, panic).

### Storage
Every live event is appended to `journal.jsonl` (owner-only on Unix, rotated
at 256 MB, three rotated files kept) by a writer thread and replayed through
the engine on start. The ledger is memory only and rebuilt from the journal at start, so after a restart it holds what the journal holds; while running it can hold more. Ended sessions are kept in memory up to 500 of them and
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

`GET /api/seen` (a folder's tree across all sessions, with `path`, `size`,
`agent`, `since`, `only`, `outside`, `category` and `depth`), `GET
/api/seen/search` and `GET /api/seen/rule` are read-only and sit behind the same
cookie as the rest.

### Agent hooks
`sentinel hook claude-code|codex|gemini-cli|cursor` runs as the agent's pre-tool
hook (Claude Code and Codex `PreToolUse`, Gemini CLI `BeforeTool`, Cursor
`beforeReadFile` / `beforeShellExecution`). It checks the paths a call names (file paths, path
lists, glob patterns, words of shell commands, following `cd`) against the
rules, also with symlinks resolved and wildcards expanded on disk. A search
that reads everything under a folder (`grep -r`, `rg`, `find`, the Grep tool,
`**` globs) counts as touching what is protected inside it, for rules with a
fixed folder (`~/.ssh/**`, not `**/.env`). Block rules deny; pause rules ask where the agent can ask (Claude Code, Cursor shell
commands) and deny where it can't (Gemini CLI, Codex, Cursor file reads). Unreadable config or input never results in "allow". A call that may
change Sentinel's config or an agent's hook settings (any tool but the
read-only ones, shell commands included) asks first, or is denied where the
agent can't ask, so an agent can't switch the checks off. A shell command
that only reads them does not: every word that names one has to be an operand
of a program that only reads (`cat`, `jq`, `grep`, `ls`, `diff`, ...), with
nothing redirected into one and no code given as text that names one.
Paths are also read from curl's `@file` forms, `--opt=value`, `file://` URLs,
`$(…)`, code given to a shell or interpreter as text (shells recursively, three
deep; other languages by their string literals) and `cmd /c`. A protected
path given to a network program (`curl`, `wget`, `irm`/`iwr`, `nc`, `socat`,
`ssh`, `scp`, `sftp`, `rsync`, ...) or piped into one, or named in inline code
that uses the network, asks whatever the rule's action (a `block` rule still
denies). Options whose file the program keeps (`ssh -i`, `curl -o`/`--cert`)
are left out.

**What a shell command changes.** The files a command is seen to change are
checked as changes, so a rule that only counts changes ("Persistence", "Agent
and Sentinel settings", `kinds` of your own) hits `echo … >> ~/.zshrc` and
`cp x ~/deploy/y`, and a command that only reads those paths passes. Seen as a
change: where `>`, `>>`, `&>` or `>|` go; the operands of `tee`, `sponge`,
`truncate`, `chmod`, `chown`, `touch`, `mkdir`, `rm`, `rmdir`, `unlink`,
`shred`; the sources (rename) and last operand (create) of `mv`; the last
operand (write or create) of `cp`, `rsync`, `scp`, `install`, `ln`; `dd of=`;
the operands of `sed`, `perl` or `ruby` with `-i`; the file `curl`/`wget` save
to; PowerShell's and cmd's `Set-Content`, `Add-Content`, `Out-File`,
`Remove-Item`, `New-Item`, `Copy-Item`, `Move-Item`, `Rename-Item`, `del`,
`copy`, `move`, `ren`; and, in code given to an interpreter, the string literals
when it has a write call (`'w'`, `write`, `unlink`, `rename`, ...).

**MCP tools** (`mcp__server__tool`, or `server__tool`) take whatever arguments
their server defines, so every string in them that looks like a path (one
line, no spaces unless it starts like a path, also `file://` URLs and
`$HOME`) is one, under any key and nested; text the tool works on (`content`,
`text`, `body`, `message`, `query`, ...) isn't. A tool whose name says it
sends (`upload`, `send`, `post`, `email`, `attach`, `share`, `put`, ...) is
sending the paths it is given, so they ask like `curl -d @file`, whatever the
rule's action. One whose name says it only reads (`read`, `get`, `list`,
`search`, ... with nothing that changes) may look at the guarded settings. The
hook can't see what a tool sends in its text arguments, or what it reads from a
folder it isn't told.

Codex (`~/.codex/hooks.json` or a project's `.codex/hooks.json`; it skips a
new or changed hook until you trust it with `/hooks`) sends shell commands as
`Bash`, file edits as `apply_patch` with the whole patch as `tool_input.command`,
and MCP tools by their `mcp__…` name. The hook reads an edit's files from the
patch headers (`*** Add|Update|Delete File:`, `*** Move to:`) and checks them as
writes. Codex runs a call anyway when a hook answers "ask" (it marks the hook as
failed), so every ask is answered with a deny and a reason that says why. Codex
has no read tool, so its reads are shell commands, `sed -n '1,200p' file`
included among the ones that only read. A search that names a file (`rg x file`)
covers that file, not the folder it runs in.

### Hook: commands without a protected path, and session state
`hook/risk.rs` asks about commands that name no protected file but give
something away or let something in: the environment or a secret-named
variable sent to a network program (a login header to a known host passes),
programs that print a stored credential, a shell given to a connection,
packages from outside the registry, `crontab`/`launchctl`/`systemctl
enable`/`schtasks`, git settings that name a program, an agent adding an MCP
server or extension or running another agent unattended, and stopping
Sentinel. It also fills in variables a command sets itself, and supplies
container mounts (`-v`, `--mount`) and `git show rev:path` paths to the path
checks. "Known" hosts are `network::HostPolicy::is_known`: the built-ins
plus `[network] allow`.

`hook/scripts.rs` finds what a shell command runs from files: a script named
by path or given to a shell or interpreter (`detect::entry`, shebang for
`./x`), `make`'s recipes for the named or first target and their
prerequisites (simple `$(VAR)` filled in) and every `$(shell …)` or `!=` make runs while reading the file, `package.json` scripts with their
`pre`/`post` and install scripts, and base64 decoded in the command. Each is
judged by `judge_at` as a command, up to `SCRIPT_DEPTH` (2) levels, files up
to 256 KiB. A clone, pull or submodule update followed by something that runs
project code is asked about (`cloned_then_run`), since the files don't exist
yet. Writes into agent instruction files are scanned for planted text too.

`hook/state.rs` keeps marks per agent session (`session_id`, Cursor's
`conversation_id`) in `~/.sentinel/hook/<id>.json`: the first protected read
and the first sign of planted instructions. Marks are only added. A marked
session's calls that can send data somewhere unknown ask (`[hook] send_lock`,
default on). Under `sentinel run` (`SENTINEL_RUN` and a loopback
`HTTP_PROXY`), a protected read also sends the proxy a request for
`lock.sentinel.invalid`, which makes its policy hold every unknown host,
already-used ones included. Anything in the sandbox can send that request; it
only makes the proxy stricter.

`hook/scan.rs` looks at text for planted instructions: a phrase list over
lower-cased, whitespace-collapsed text, Unicode tag characters (4 or more),
runs of 4 zero-width characters or 32 in all, and bidi controls. Claude
Code's `PostToolUse` (over `tool_response`) and `SessionStart` (the
instruction files in the working folder and home) use it; a finding becomes
`systemMessage` plus `additionalContext` and a mark, never a block.

In the hook, built-ins that only alert because programs read them constantly
(`HOOK_ASK_RULES`: registry tokens, keychains, browser profiles, system and
Windows credentials, shell history, wallets, and Persistence changes) are
raised to pause unless `preset = "relaxed"`; AI tools' own login files are
asked about the same way, with no watcher rule.

### Known gaps
- Shell changes are the ones listed above. Not seen: what a program writes
  (`python3 build.py`), what a script reads at run time from somewhere other
  than its own text (a file it downloads, `$1`), Makefile features beyond
  simple variables (includes, pattern rules, functions other than `shell`), `git checkout`/`restore`/`apply`,
  `tar -x`, `unzip`, and programs not named there. The watcher records those.
- `sentinel run` is macOS only (it needs `sandbox-exec`, which Apple deprecates
  but ships). It records where connections go, not what they carry or how
  much: an upload to a host that always passes (`github.com`) or was allowed is
  invisible, and HTTPS isn't opened. Holding applies to every unknown host
  under strict mode, not only after the agent read something protected. DNS
  lookups still work by default, so data can leak in hostnames unless
  `--block-dns` is used. Unix sockets and the machine's own TCP ports are the
  ways out that were closed or checked; a local daemon reachable over a
  loopback port (`DOCKER_HOST=tcp://localhost:…`) still is, and asking another
  program to act for the agent by other means (Apple Events, `open`) has not
  been tested. Only the first
  connection to a host is recorded, and plain `http://` through the proxy is one
  request per connection. Agents started by full path, desktop apps, and
  anything not started through `run` are unaffected; so is you running the agent
  without it.
- The hook's injection scan is a phrase and character list: it misses
  rephrased instructions and flags text that discusses them. Only Claude
  Code sends tool results to a hook. Reads of a protected file the hook
  didn't see (a script's) don't mark the session; the watcher sees those but
  doesn't tell the hook or the proxy. An approved send is asked about again
  next time; nothing records the answer.
- Still not seen by the hook: a two-step attack whose first step names
  nothing protected (writing `run.sh` without a network call, then running
  it), build tools (`make`, `npm run`), what a `Task` subagent is asked to
  do, data in an MCP tool's text arguments, and `curl -o f; chmod +x f` when
  `f` is run in a later call.
- Download-then-run is a heuristic over what a command line or the process
  tree shows, not a guarantee. Not caught: fetch and use in one interpreter
  call other than `exec`/`eval` of what it got (writing it to a file and
  running that), a download that is only run later by something outside the
  session (a login item, cron), downloaders other than the listed ones
  (`git clone`, `scp`, `nc`, `/dev/tcp`, `DownloadFile` followed by
  `Start-Process`), decoding to a file that is run later, paths the hook
  can't see through
  (variables other than `$HOME`, runtime-built names), and `curl … | sh` in
  the watcher (only the hook sees a pipe). What the script then reads is still
  watched by the protected rules, which is the backstop. The hook sees an
  upload only on the command line (a protected file given or piped to a
  network program); a script that reads and sends one is caught by the
  rules on the read, not the send. A folder sent whole (`rsync -a . host:`)
  isn't looked inside.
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
- The Windows source compiles and lints but hasn't run on a real machine.
  When elevated, `watch` replaces the data folder's inherited permissions with
  SYSTEM and Administrators only (`icacls`), since `%ProgramData%` lets every
  user read by default.
- Write-only rules can't refuse in advance on Linux: an open permission event
  is taken as a read (the open's flags aren't read), and writes are seen when
  the file is closed. They pause or alert after the fact like on macOS.
- A session whose start has rotated out of every kept journal file (about
  1 GB of history) is not restored.
- "What AI has seen" only knows what the sensors reported: opens, not reads,
  so a file opened and never read counts as read; a path's category comes from
  its name, not its contents; sizes are missing on Windows, for writes and for
  anything recorded before they were captured; "outside the project" is
  unknown where a session's working folder is (Windows). Numbers shrink after
  a restart to what the journal holds, and, over the cap, the oldest ordinary
  paths are dropped.
