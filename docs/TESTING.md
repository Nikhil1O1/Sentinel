# Testing

CI (`.github/workflows/ci.yml`) runs on every push to `main` and every pull
request: `cargo fmt --check`, `cargo clippy -D warnings` and `cargo test` on
macOS, Linux and Windows; a build on the minimum Rust version; the UI's
typecheck, tests and build on Node 22; coverage (an artifact, not a gate); and
the Linux sensor smoke test in a privileged container.

## Running it locally

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd ui && nvm use 22 && npm ci && npm run typecheck && npm test
cargo llvm-cov --workspace --summary-only     # needs cargo-llvm-cov
```

The UI tests run TypeScript directly and need Node 22.18 or newer. The UI
type-checks as three projects so that Node's types don't reach browser code:
`tsconfig.json` (`src/`), `tsconfig.node.json` (`vite.config.ts`) and
`tsconfig.test.json` (`test/`).

## What is where

| Kind | Where | What it covers |
| --- | --- | --- |
| Unit | `mod tests` in each source file | One function or module at a time |
| Properties | `mod props` in `redact.rs`, `network.rs`, `detect.rs`, `eslogger.rs`, `hook.rs`, `proxy.rs`, `run.rs` | Never panics on any input, secrets never survive redaction, quoting round-trips, lookalike hosts aren't trusted |
| Binary | `crates/sentinel-cli/tests/` | The real `sentinel` in a throwaway home: `hook`, `rules`, `shims`, `demo`, `run`, `replay`, `serve`, `watch` without root |
| Replay | `crates/sentinel-core/tests/replay.rs`, `crates/sentinel-sensor/tests/capture.rs` | A recorded eslogger capture (`tests/fixtures/agent-run.jsonl`) through the parser, the engine and the journal; runs on every OS |
| Contract | `server.rs` (`contract`) and `ui/test/contract.test.ts` | The JSON the server sends against the types in `ui/src/lib/api.ts` |
| Explorer | `ledger.rs`, `category.rs`, `ui/test/treemap.test.ts`, `ui/test/seen.test.ts` | Filters that combine, renames and temporary files, compaction, replay equals live; the treemap as geometry (areas, no overlap); query strings and tree rows |
| Fuzz | `fuzz/` | Parsers and the journal, with `cargo-fuzz` on nightly; weekly in `fuzz.yml` |
| Linux sensor | `scripts/linux-smoke.sh` | fanotify with a fake agent, as root in Docker; exits non-zero on any failed check |

## The UI contract

`ui/test/fixtures/*.json` are samples of every response the UI reads, written
by a Rust test that drives the server from a fixed scenario. Two checks keep
the sides together:

- The Rust test fails if the server's JSON no longer matches the files.
- `contract.test.ts` fails if a file has a field `api.ts` doesn't declare, a
  wrong kind of value, or is missing one. Its shapes are typed so that
  `tsc` fails when `api.ts` gains or loses a field.

After a deliberate change to what the server sends:

```sh
UPDATE_FIXTURES=1 cargo test -p sentinel-cli contract
```

then update `ui/src/lib/api.ts` and `ui/test/contract.test.ts` until
`npm run typecheck && npm test` pass.

## Notes

- Tests that need a real sandbox, `SIGSTOP` or `curl` run only where those
  exist (macOS sandbox tests on macOS, process tests on Unix).
- `SENTINEL_OFFLINE_TESTS=1` skips the one test that needs DNS.
- The sandbox tests (`run.rs`, `tests/run.rs`) run the real profile, including
  the order of its rules: moving a rule can silently let a connection through
  that the profile text appears to deny, and these tests are what notices.
- How fast the ledger answers near its cap is a timing test, run by hand:
  `cargo test -p sentinel-core --release -- --ignored --nocapture full_ledger`.
- The explorer page is checked in a browser against `sentinel demo --port
  7996` (never the watcher's port): the tree, the treemap, the filters, the
  keyboard (arrows in both, Enter, Backspace), the rule panel, light and dark.
- The Windows sensor (ETW) has never run on a real machine; CI checks that it
  compiles and lints.
