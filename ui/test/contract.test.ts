// The JSON the Rust server sends (test/fixtures, written by the server's own
// test) against the types in src/lib/api.ts. Each shape below is typed so
// that it must name every field of its interface: adding or removing a field
// in api.ts stops `tsc` until this is updated, and a fixture with a field the
// types don't know, or the wrong kind of value, fails here.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  CATEGORIES,
  KINDS,
  type Access,
  type CategoryTotals,
  type HeldConnection,
  type LiveEvent,
  type PathEntry,
  type ProcessInfo,
  type RuleHit,
  type RuleSnippet,
  type Rules,
  type SeenFile,
  type SeenNode,
  type SeenResponse,
  type SeenTouch,
  type SessionDetail,
  type SessionInfo,
  type SessionSummary,
  type Status,
} from "../src/lib/api.ts";

const fixture = (name: string): unknown => JSON.parse(readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), "utf8"));

/** Returns what is wrong with a value, or null. */
type Check = ((value: unknown) => string | null) & { optional?: boolean };

const kindOf = (v: unknown) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
const primitive =
  (type: "string" | "number" | "boolean"): Check =>
  (v) =>
    typeof v === type ? null : `expected ${type}, got ${kindOf(v)}`;
const str = primitive("string");
const num = primitive("number");
const bool = primitive("boolean");
const nullable =
  (inner: Check): Check =>
  (v) =>
    v === null ? null : inner(v);
const optional = (inner: Check): Check => Object.assign((v: unknown) => inner(v), { optional: true });
const oneOf =
  (allowed: readonly string[]): Check =>
  (v) =>
    typeof v === "string" && allowed.includes(v) ? null : `expected one of ${allowed.join("|")}, got ${JSON.stringify(v)}`;
const list =
  (inner: Check): Check =>
  (v) => {
    if (!Array.isArray(v)) return `expected array, got ${kindOf(v)}`;
    for (const [i, item] of v.entries()) {
      const bad = inner(item);
      if (bad) return `[${i}]: ${bad}`;
    }
    return null;
  };
/** An object whose keys may be any of `keys`, with numeric values (the server leaves out zero counts). */
const sparse =
  (keys: readonly string[]): Check =>
  (v) => {
    if (kindOf(v) !== "object") return `expected object, got ${kindOf(v)}`;
    for (const [k, n] of Object.entries(v as object)) {
      if (!keys.includes(k)) return `unexpected key ${k}`;
      if (typeof n !== "number") return `${k}: expected number`;
    }
    return null;
  };
type Fields<T> = { [K in keyof T]-?: Check };
/** Every field of T, and nothing else. */
const shape =
  <T>(fields: Fields<T>): Check =>
  (v) => {
    if (kindOf(v) !== "object") return `expected object, got ${kindOf(v)}`;
    const record = v as Record<string, unknown>;
    for (const [key, check] of Object.entries(fields) as [string, Check][]) {
      if (!(key in record)) {
        if (check.optional) continue;
        return `missing ${key}`;
      }
      const bad = check(record[key]);
      if (bad) return `${key}: ${bad}`;
    }
    for (const key of Object.keys(record)) if (!(key in fields)) return `unexpected field ${key} (not in api.ts)`;
    return null;
  };
const expectValid = (name: string, check: Check, value: unknown) => assert.equal(check(value), null, name);

const ruleHit = shape<RuleHit>({ rule: str, action: oneOf(["alert", "pause", "block"]) });
const accessFields: Fields<Access> = {
  session_id: str,
  ts: num,
  pid: num,
  process: str,
  kind: oneOf(KINDS),
  path: str,
  to_path: nullable(str),
  is_dir: bool,
  protected: nullable(ruleHit),
  refused: optional(bool),
  size: optional(num),
};
const access = shape<Access>(accessFields);
const sessionInfo: Fields<SessionInfo> = {
  id: str,
  agent: str,
  root_pid: num,
  executable: str,
  command: list(str),
  cwd: nullable(str),
  started_at: num,
  ended_at: nullable(num),
  joined_late: bool,
};
const sessionSummary = shape<SessionSummary>({
  ...sessionInfo,
  paths: num,
  totals: sparse(KINDS),
  alerts: num,
  processes: num,
  live_processes: num,
  paused: nullable(access),
});
const processInfo: Fields<ProcessInfo> = {
  session_id: str,
  pid: num,
  ppid: num,
  executable: str,
  command: list(str),
  started_at: num,
  exited_at: nullable(num),
};
const pathEntry = shape<PathEntry>({
  path: str,
  counts: sparse(KINDS),
  first_ts: num,
  last_ts: num,
  is_dir: bool,
  protected: nullable(str),
  refused: optional(bool),
  processes: list(str),
});

const seenTouch = shape<SeenTouch>({ agent: str, outside: bool, kinds: list(oneOf(KINDS)), first_ts: num, last_ts: num, count: num });
const seenFile = shape<SeenFile>({
  category: oneOf(CATEGORIES),
  kinds: list(oneOf(KINDS)),
  size: nullable(num),
  rule: nullable(str),
  refused: bool,
  gone: bool,
  session: str,
  touches: list(seenTouch),
});
const categoryTotals = shape<CategoryTotals>({ files: num, bytes: num });
/** An object whose keys are categories, each with its totals (the server leaves out categories with no files). */
const categories: Check = (v) => {
  if (kindOf(v) !== "object") return `expected object, got ${kindOf(v)}`;
  for (const [k, totals] of Object.entries(v as object)) {
    if (!CATEGORIES.includes(k as (typeof CATEGORIES)[number])) return `unexpected category ${k}`;
    const bad = categoryTotals(totals);
    if (bad) return `${k}: ${bad}`;
  }
  return null;
};
// A node holds nodes, so the check refers to itself.
const seenNode: Check = (v) => seenNodeShape(v);
const seenNodeShape: Check = shape<SeenNode>({
  name: str,
  path: str,
  is_dir: bool,
  files: num,
  bytes: num,
  unknown_size: num,
  listed: num,
  changed: num,
  hit: num,
  first_ts: num,
  last_ts: num,
  agents: list(str),
  categories,
  covered: nullable(ruleHit),
  file: nullable(seenFile),
  children: list(seenNode),
  more: nullable(shape<NonNullable<SeenNode["more"]>>({ count: num, files: num, bytes: num })),
});
const walk = (n: SeenNode, visit: (n: SeenNode) => void) => {
  visit(n);
  n.children.forEach((c) => walk(c, visit));
};

test("what AI has seen", () => {
  expectValid(
    "seen",
    shape<SeenResponse>({ path: str, since: nullable(num), trimmed: num, generation: num, agents: list(str), node: seenNode }),
    fixture("seen"),
  );
  const nodes: SeenNode[] = [];
  walk((fixture("seen") as SeenResponse).node, (n) => nodes.push(n));
  // The sample has one of each thing the page draws differently.
  assert.ok(nodes.some((n) => n.file === null && n.is_dir), "a folder with no record of its own");
  assert.ok(nodes.some((n) => n.file?.size !== null && n.file?.size !== undefined), "a file with a size");
  assert.ok(nodes.some((n) => n.file !== null && n.file.size === null), "a file without one");
  assert.ok(nodes.some((n) => n.covered !== null), "a path a rule covers");
  assert.ok(nodes.some((n) => n.hit > 0), "a protected hit");
  assert.ok(nodes.some((n) => n.file?.touches.some((t) => t.outside)), "something outside the project");
  assert.ok(new Set(nodes.map((n) => n.file?.category).filter(Boolean)).size >= 3, "several kinds of file");
});

test("what AI has seen: search and rule snippets", () => {
  expectValid("search", list(seenNode), fixture("seen-search"));
  assert.equal((fixture("seen-search") as SeenNode[]).length, 1);
  expectValid("rule", shape<RuleSnippet>({ toml: str, covered: nullable(ruleHit), is_dir: bool }), fixture("seen-rule"));
  assert.match((fixture("seen-rule") as RuleSnippet).toml, /^\[\[protect\]\]\nname = /);
});

test("status", () => {
  expectValid(
    "status",
    shape<Status>({
      mode: oneOf(["live", "replay", "demo", "journal", "run"]),
      watching: bool,
      message: nullable(str),
      freeze_enabled: bool,
      unparsed: num,
      version: str,
      platform: str,
    }),
    fixture("status"),
  );
});

test("sessions", () => {
  const sessions = fixture("sessions") as SessionSummary[];
  expectValid("sessions", list(sessionSummary), sessions);
  // The sample has one of each state the UI draws differently.
  assert.ok(sessions.some((s) => s.paused !== null), "a paused session");
  assert.ok(sessions.some((s) => s.ended_at !== null), "an ended session");
  assert.ok(sessions.some((s) => s.ended_at === null), "a running session");
});

test("session detail", () => {
  expectValid(
    "detail",
    shape<SessionDetail>({
      summary: sessionSummary,
      processes: list(shape<ProcessInfo>(processInfo)),
      paths: list(pathEntry),
      recent: list(access),
      alerts: list(access),
    }),
    fixture("session"),
  );
  const detail = fixture("session") as SessionDetail;
  assert.ok(detail.paths.some((p) => (p.counts.connect ?? 0) > 0), "a connection among the paths");
  assert.ok(detail.paths.some((p) => p.refused === true), "a refused path (the optional field)");
  assert.ok(detail.paths.some((p) => p.refused === undefined), "a path without the optional field");
});

test("alerts", () => {
  expectValid("alerts", list(access), fixture("alerts"));
  assert.ok((fixture("alerts") as Access[]).every((a) => a.protected !== null), "alerts are the accesses that hit a rule");
});

test("rules", () => {
  expectValid(
    "rules",
    shape<Rules>({
      home: str,
      replace_defaults: bool,
      preset: oneOf(["standard", "strict"]),
      agent: list(shape<Rules["agent"][number]>({ name: str, match: list(str) })),
      protect: list(
        shape<Rules["protect"][number]>({
          name: str,
          paths: list(str),
          except: list(str),
          action: oneOf(["alert", "pause", "block"]),
          kinds: optional(list(oneOf(["list", "read", "write", "create", "delete", "rename", "exec", "connect"]))),
        }),
      ),
      ignore: list(str),
      network: shape<Rules["network"]>({ allow: list(str) }),
    }),
    fixture("rules"),
  );
});

test("held connections", () => {
  expectValid("connections", list(shape<HeldConnection>({ id: num, target: str, session_id: str, since: num })), fixture("connections"));
  assert.equal((fixture("connections") as unknown[]).length, 1);
});

test("live events: every kind the UI handles, and no others", () => {
  type Of<T extends LiveEvent["type"]> = Extract<LiveEvent, { type: T }>;
  const type = (t: LiveEvent["type"]): Check => oneOf([t]);
  const variants: { [T in LiveEvent["type"]]: Check } = {
    session_started: shape<Of<"session_started">>({ type: type("session_started"), ...sessionInfo }),
    session_ended: shape<Of<"session_ended">>({ type: type("session_ended"), session_id: str, ts: num }),
    process_started: shape<Of<"process_started">>({ type: type("process_started"), ...processInfo }),
    process_exited: shape<Of<"process_exited">>({ type: type("process_exited"), session_id: str, pid: num, ts: num }),
    access: shape<Of<"access">>({ type: type("access"), ...accessFields }),
    session_paused: shape<Of<"session_paused">>({ type: type("session_paused"), session_id: str, ts: num, access }),
    session_resumed: shape<Of<"session_resumed">>({ type: type("session_resumed"), session_id: str, ts: num, how: str }),
    sensor_status: shape<Of<"sensor_status">>({ type: type("sensor_status"), running: bool, message: nullable(str) }),
  };
  const events = fixture("live") as { type: LiveEvent["type"] }[];
  assert.deepEqual(events.map((e) => e.type).sort(), Object.keys(variants).sort());
  for (const event of events) expectValid(event.type, variants[event.type], event);
});

test("enums list the same values on both sides", () => {
  const enums = fixture("enums") as { access_kinds: string[]; rule_actions: string[]; categories: string[] };
  assert.deepEqual([...KINDS], enums.access_kinds);
  assert.deepEqual([...CATEGORIES], enums.categories);
  assert.deepEqual(["alert", "pause", "block"], enums.rule_actions);
});
