import assert from "node:assert/strict";
import { test } from "node:test";
import type { PathEntry } from "../src/lib/api.ts";
import { buildTree, isConnection, visibleRows, windowOf } from "../src/lib/tree.ts";

function entry(path: string, protectedBy: string | null = null): PathEntry {
  return { path, counts: { read: 1 }, first_ts: 1, last_ts: 1, is_dir: false, protected: protectedBy, processes: [] };
}

// /a has a, b and c/d/e/f.txt; /z has secret (protected).
const tree = buildTree([entry("/a/x.ts"), entry("/a/y.ts"), entry("/a/c/d/e/f.txt"), entry("/z/secret", "Keys")]);
const names = (rows: { node: { name: string } }[]) => rows.map((r) => r.node.name);

test("the top levels and protected folders start open", () => {
  assert.deepEqual(names(visibleRows(tree, false, new Map())), ["", "a", "c/d/e", "f.txt", "x.ts", "y.ts", "z", "secret"]);
});

test("a folder the user closes stays closed, even while filtering", () => {
  const closed = new Map([["/a", false]]);
  assert.deepEqual(names(visibleRows(tree, false, closed)), ["", "a", "z", "secret"]);
  assert.deepEqual(names(visibleRows(tree, true, closed)), ["", "a", "z", "secret"]);
});

test("filtering opens everything else", () => {
  // r (depth 0) > a > b > c (depth 3, closed by default) > 4.txt
  const deep = buildTree([entry("/r/1.txt"), entry("/r/a/2.txt"), entry("/r/a/b/3.txt"), entry("/r/a/b/c/4.txt"), entry("/r/a/b/c/5.txt")]);
  assert.equal(names(visibleRows(deep, false, new Map())).includes("4.txt"), false);
  assert.equal(names(visibleRows(deep, true, new Map())).includes("4.txt"), true);
});

test("only the rows in view are drawn, plus some either side", () => {
  assert.deepEqual(windowOf(50_000, 0, 600, 24, 10), [0, 35]);
  assert.deepEqual(windowOf(50_000, 24_000, 600, 24, 10), [990, 1035]);
  assert.deepEqual(windowOf(30, 0, 600, 24, 10), [0, 30]);
  assert.deepEqual(windowOf(0, 0, 600, 24, 10), [0, 0]);
});

test("a listing of / stays when everything else is under one folder", () => {
  const root = buildTree([entry("/"), entry("/Users/n/a.ts"), entry("/Users/n/b.ts")]);
  assert.equal(root.path, "");
  assert.equal(root.own?.path, "/");
  assert.deepEqual(names(visibleRows(root, false, new Map())), ["", "Users/n", "a.ts", "b.ts"]);
});

test("connections are told apart from files and folders", () => {
  const connection: PathEntry = { ...entry("example.com:443"), counts: { connect: 2 } };
  assert.equal(isConnection(connection), true);
  assert.equal(isConnection(entry("/a/x.ts")), false);
  assert.equal(isConnection({ ...entry("/a"), counts: { list: 1, exec: 1 } }), false);
});
