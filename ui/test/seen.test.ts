import assert from "node:assert/strict";
import { test } from "node:test";
import type { SeenNode } from "../src/lib/api.ts";
import { chain, crumbName, DEFAULT_FILTERS, dominant, findNode, isWithin, parentOf, seenQuery, sinceFor, treeRoot, treeRows } from "../src/lib/seen.ts";

const NOW = new Date(2026, 9, 26, 15, 42, 17).getTime();

test("the default question is empty: the server's defaults are not repeated", () => {
  assert.equal(seenQuery(DEFAULT_FILTERS, { now: NOW }), "");
  assert.equal(seenQuery(DEFAULT_FILTERS, { path: "/Users/me", depth: "map", now: NOW }), "path=%2FUsers%2Fme");
  assert.equal(seenQuery(DEFAULT_FILTERS, { path: "/a b", depth: "tree", now: NOW }), "path=%2Fa+b&depth=tree");
});

test("every choice is in the question, in one fixed order", () => {
  const filters = { size: "bytes", agent: "Claude Code", window: "7d", only: "changed", outside: true, categories: ["video", "image"] } as const;
  const q = new URLSearchParams(seenQuery({ ...filters, categories: [...filters.categories] }, { path: "/x", depth: "tree", now: NOW }));
  assert.deepEqual([...q.keys()], ["path", "size", "agent", "since", "only", "outside", "category", "depth"]);
  assert.equal(q.get("size"), "bytes");
  assert.equal(q.get("agent"), "Claude Code");
  assert.equal(q.get("only"), "changed");
  assert.equal(q.get("outside"), "1");
  assert.equal(q.get("category"), "image,video", "sorted, so the order of clicking doesn't matter");
  const flipped = seenQuery({ ...filters, categories: ["image", "video"] }, { path: "/x", depth: "tree", now: NOW });
  assert.equal(flipped, seenQuery({ ...filters, categories: ["video", "image"] }, { path: "/x", depth: "tree", now: NOW }));
});

test("search carries the text and the limit", () => {
  assert.equal(seenQuery(DEFAULT_FILTERS, { q: "tax return", limit: 30, now: NOW }), "q=tax+return&limit=30");
});

test("time windows start where they say, and hold still within a minute", () => {
  assert.equal(sinceFor("all", NOW), undefined);
  assert.equal(sinceFor("today", NOW), new Date(2026, 9, 26).getTime());
  const week = sinceFor("7d", NOW)!;
  assert.equal(week % 60_000, 0);
  assert.ok(NOW - 7 * 86_400_000 - week < 60_000 && week <= NOW - 7 * 86_400_000);
  assert.equal(sinceFor("7d", NOW + 20_000), week, "the same question twenty seconds later");
  assert.equal(sinceFor("30d", NOW)! < week, true);
});

test("parents, chains and breadcrumbs, for unix paths and Windows drives", () => {
  assert.equal(parentOf("/Users/me"), "/Users");
  assert.equal(parentOf("/Users"), "/");
  assert.equal(parentOf("/"), null);
  assert.equal(parentOf("C:/Users"), "C:");
  assert.equal(parentOf("C:"), "/");
  assert.deepEqual(chain("/Users/me"), ["/", "/Users", "/Users/me"]);
  assert.deepEqual(chain("C:/Users"), ["/", "C:", "C:/Users"]);
  assert.deepEqual(chain("/"), ["/"]);
  assert.equal(crumbName("/"), "/");
  assert.equal(crumbName("/Users/me"), "me");
  assert.equal(crumbName("C:"), "C:");
});

test("within means inside, at a folder boundary", () => {
  assert.equal(isWithin("/Users/me/x", "/Users/me"), true);
  assert.equal(isWithin("/Users/me", "/Users/me"), true);
  assert.equal(isWithin("/Users/meow", "/Users/me"), false);
  assert.equal(isWithin("C:/x", "/"), true);
  assert.equal(treeRoot("/Users/me/Pictures", "/Users/me"), "/Users/me");
  assert.equal(treeRoot("/Volumes/Backup", "/Users/me"), "/");
  assert.equal(treeRoot("/Users/me", null), "/");
});

function node(name: string, path: string, over: Partial<SeenNode> = {}): SeenNode {
  return { name, path, is_dir: false, files: 1, bytes: 10, unknown_size: 0, listed: 0, changed: 0, hit: 0, first_ts: 0, last_ts: 0, agents: [], categories: {}, covered: null, file: null, children: [], more: null, ...over };
}
const dir = (name: string, path: string, children: SeenNode[], over: Partial<SeenNode> = {}) => node(name, path, { is_dir: true, children, files: children.length, ...over });

const pics = dir("Pictures", "/h/Pictures", [], { files: 3 });
const docs = dir("Docs", "/h/Docs", [node("a.pdf", "/h/Docs/a.pdf")]);
const home = dir("h", "/h", [pics, docs, node("n.txt", "/h/n.txt")]);

test("tree rows: only what the user opened is shown, with its children below it", () => {
  const rows = (open: string[], loaded: [string, SeenNode][]) =>
    treeRows(home, new Map(loaded), new Set(open)).map((r) => (r.kind === "node" ? `${"  ".repeat(r.depth)}${r.node.name}${r.loading ? "…" : ""}` : `${"  ".repeat(r.depth)}+${r.count} more`));
  assert.deepEqual(rows([], []), ["h"]);
  assert.deepEqual(rows(["/h"], []), ["h…"], "open but not loaded yet");
  assert.deepEqual(rows(["/h"], [["/h", home]]), ["h", "  Pictures", "  Docs", "  n.txt"]);
  assert.deepEqual(rows(["/h", "/h/Docs"], [["/h", home], ["/h/Docs", docs]]), ["h", "  Pictures", "  Docs", "    a.pdf", "  n.txt"]);
  // A file can't be opened, and neither can an empty folder.
  assert.deepEqual(rows(["/h", "/h/n.txt"], [["/h", home]]), ["h", "  Pictures", "  Docs", "  n.txt"]);
  const withMore = dir("h", "/h", [pics], { more: { count: 40, files: 80, bytes: 5 } });
  assert.deepEqual(rows(["/h"], [["/h", withMore]]), ["h", "  Pictures", "  +40 more"]);
});

test("find a node anywhere in an answer", () => {
  assert.equal(findNode(home, "/h/Docs/a.pdf")?.name, "a.pdf");
  assert.equal(findNode(home, "/h")?.name, "h");
  assert.equal(findNode(home, "/elsewhere/x"), null);
  assert.equal(findNode(home, "/h/Docs/missing"), null);
});

test("the kind of file that holds most of a folder", () => {
  assert.equal(dominant(node("d", "/d", { is_dir: true, categories: { image: { files: 5, bytes: 10 }, document: { files: 9, bytes: 1 } } })), "document");
  assert.equal(dominant(node("d", "/d", { is_dir: true, categories: { image: { files: 5, bytes: 10 }, document: { files: 9, bytes: 1 } } }), "bytes"), "image");
  assert.equal(dominant(node("d", "/d", { is_dir: true })), null);
  const file = node("a.jpg", "/a.jpg", { file: { category: "image", kinds: ["read"], size: 1, rule: null, refused: false, gone: false, session: "s", touches: [] } });
  assert.equal(dominant(file), "image");
});
