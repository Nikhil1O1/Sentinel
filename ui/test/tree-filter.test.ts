import assert from "node:assert/strict";
import { test } from "node:test";
import type { AccessKind, PathEntry } from "../src/lib/api.ts";
import { buildTree, keep, visibleRows, type TreeNode } from "../src/lib/tree.ts";

function entry(path: string, counts: Partial<Record<AccessKind, number>>, extra: Partial<PathEntry> = {}): PathEntry {
  return { path, counts, first_ts: 1, last_ts: 1, is_dir: false, protected: null, processes: [], ...extra };
}

const find = (node: TreeNode, path: string): TreeNode | undefined =>
  node.path === path ? node : node.children.map((c) => find(c, path)).find(Boolean);

test("the all filter keeps everything", () => {
  assert.equal(keep(entry("/a", { read: 1 }), "all", ""), true);
  assert.equal(keep(entry("/a", {}), "all", ""), true);
});

test("a search matches anywhere in the path, ignoring case", () => {
  const e = entry("/Users/me/Code/App.ts", { read: 1 });
  assert.equal(keep(e, "all", "code/app"), true);
  assert.equal(keep(e, "all", "APP.TS"), true);
  assert.equal(keep(e, "all", "nope"), false);
});

test("the changes filter keeps what was written, created, deleted or renamed", () => {
  for (const kind of ["write", "create", "delete", "rename"] as const) {
    assert.equal(keep(entry("/a", { [kind]: 1 }), "changes", ""), true, kind);
  }
  for (const kind of ["read", "list", "exec", "connect"] as const) {
    assert.equal(keep(entry("/a", { [kind]: 3 }), "changes", ""), false, kind);
  }
  assert.equal(keep(entry("/a", { write: 0 }), "changes", ""), false, "a zero count is not a change");
});

test("the protected filter keeps paths covered by a rule", () => {
  assert.equal(keep(entry("/a", { read: 1 }, { protected: "Keys" }), "protected", ""), true);
  assert.equal(keep(entry("/a", { read: 1 }), "protected", ""), false);
});

test("a filter and a search must both match", () => {
  const e = entry("/a/secret", { write: 1 });
  assert.equal(keep(e, "changes", "secret"), true);
  assert.equal(keep(e, "changes", "other"), false);
  assert.equal(keep(e, "protected", "secret"), false);
});

test("a folder adds up what is under it", () => {
  const root = buildTree([
    entry("/a/x.ts", { read: 2, write: 1 }, { last_ts: 5 }),
    entry("/a/y.ts", { read: 1 }, { last_ts: 9, protected: "Keys" }),
    entry("/a/sub/z.ts", { delete: 1 }, { last_ts: 7 }),
  ]);
  const a = find(root, "/a")!;
  assert.deepEqual(a.counts, { read: 3, write: 1, delete: 1 });
  assert.equal(a.files, 3);
  assert.equal(a.lastTs, 9);
  assert.deepEqual([...a.protected], ["Keys"]);
});

test("folders are listed before files, each by name", () => {
  const root = buildTree([
    entry("/a/z.ts", { read: 1 }),
    entry("/a/b.ts", { read: 1 }),
    entry("/a/sub/f.ts", { read: 1 }),
    entry("/a/another/g.ts", { read: 1 }),
  ]);
  assert.deepEqual(
    find(root, "/a")!.children.map((c) => c.name),
    ["another", "sub", "b.ts", "z.ts"],
  );
});

test("a chain of folders nobody touched is shown as one", () => {
  const root = buildTree([entry("/r/a/b/c/x.ts", { read: 1 }), entry("/r/a/b/c/y.ts", { read: 1 })]);
  assert.equal(root.name, "/r/a/b/c");
});

test("a folder that was itself accessed is not folded into its child", () => {
  const root = buildTree([entry("/r/a", { list: 1 }, { is_dir: true }), entry("/r/a/b/x.ts", { read: 1 }), entry("/r/a/b/y.ts", { read: 1 })]);
  const rows = visibleRows(root, false, new Map()).map((r) => r.node.name);
  assert.deepEqual(rows, ["/r/a", "b", "x.ts", "y.ts"]);
});

test("an empty tree has just the root", () => {
  const root = buildTree([]);
  assert.deepEqual(root.children, []);
  assert.equal(visibleRows(root, false, new Map()).length, 1);
});
