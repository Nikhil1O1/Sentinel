import assert from "node:assert/strict";
import { test } from "node:test";
import type { SeenNode } from "../src/lib/api.ts";
import { flatten, layout, squarify, type Rect } from "../src/lib/treemap.ts";

const area = (r: Rect) => r.w * r.h;
const close = (a: number, b: number, eps = 1e-6) => Math.abs(a - b) <= eps * Math.max(1, Math.abs(a), Math.abs(b));
const overlap = (a: Rect, b: Rect) => Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x) > 1e-6 && Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y) > 1e-6;

test("the blocks tile the rectangle, each with its share of the area", () => {
  const values = [60, 25, 10, 3, 2];
  const rect = { x: 10, y: 20, w: 400, h: 250 };
  const rects = squarify(values, rect);
  assert.equal(rects.length, values.length);
  const total = values.reduce((a, b) => a + b, 0);
  rects.forEach((r, i) => assert.ok(close(area(r), (area(rect) * values[i]) / total), `block ${i}`));
  assert.ok(close(rects.reduce((s, r) => s + area(r), 0), area(rect)));
  for (const r of rects) {
    assert.ok(r.x >= rect.x - 1e-6 && r.y >= rect.y - 1e-6 && r.x + r.w <= rect.x + rect.w + 1e-6 && r.y + r.h <= rect.y + rect.h + 1e-6, "inside");
  }
  for (let i = 0; i < rects.length; i++) for (let j = i + 1; j < rects.length; j++) assert.equal(overlap(rects[i], rects[j]), false, `${i} and ${j}`);
});

test("blocks stay near square: no sliver when there are many equal ones", () => {
  const rects = squarify(Array(50).fill(1), { x: 0, y: 0, w: 500, h: 500 });
  for (const r of rects) assert.ok(Math.max(r.w / r.h, r.h / r.w) < 2.5, `${r.w} x ${r.h}`);
});

test("nothing to place, or nowhere to place it, gives empty blocks", () => {
  assert.deepEqual(squarify([], { x: 0, y: 0, w: 10, h: 10 }), []);
  for (const r of squarify([1, 1], { x: 0, y: 0, w: 0, h: 10 })) assert.equal(area(r), 0);
  for (const r of squarify([0, 0], { x: 0, y: 0, w: 10, h: 10 })) assert.equal(area(r), 0);
});

function file(name: string, path: string, files: number, bytes: number): SeenNode {
  return { name, path, is_dir: false, files, bytes, unknown_size: 0, listed: 0, changed: 0, hit: 0, first_ts: 0, last_ts: 0, agents: [], categories: {}, covered: null, file: null, children: [], more: null };
}
function folder(name: string, path: string, children: SeenNode[], more: SeenNode["more"] = null): SeenNode {
  const files = children.reduce((s, c) => s + c.files, 0) + (more?.files ?? 0);
  const bytes = children.reduce((s, c) => s + c.bytes, 0) + (more?.bytes ?? 0);
  return { ...file(name, path, files, bytes), is_dir: true, children, more };
}

const photos = folder("Pictures", "/h/Pictures", [file("a.jpg", "/h/Pictures/a.jpg", 1, 9_000), file("b.jpg", "/h/Pictures/b.jpg", 1, 1_000)]);
const home = folder("h", "/h", [photos, folder("code", "/h/code", [file("x.rs", "/h/code/x.rs", 1, 10)]), file("notes.txt", "/h/notes.txt", 1, 100)]);

test("a folder's children are placed inside it, below its name strip", () => {
  const top = layout(home, { x: 0, y: 0, w: 800, h: 600 }, "files");
  assert.equal(top.header, 0, "the top has no strip: the page names it");
  assert.deepEqual(top.rect, { x: 0, y: 0, w: 800, h: 600 });
  assert.equal(top.children.length, 3);
  const pics = top.children.find((b) => b.node.name === "Pictures")!;
  assert.ok(pics.header > 0, "a big enough folder gets a strip");
  assert.equal(pics.children.length, 2);
  for (const c of pics.children) {
    assert.ok(c.rect.y >= pics.rect.y + pics.header, "below the strip");
    assert.ok(c.rect.x >= pics.rect.x && c.rect.x + c.rect.w <= pics.rect.x + pics.rect.w + 1e-6, "inside");
  }
});

test("the size choice decides the areas", () => {
  const byFiles = layout(photos, { x: 0, y: 0, w: 100, h: 100 }, "files");
  assert.ok(close(area(byFiles.children[0].rect), area(byFiles.children[1].rect)), "one file each");
  const byBytes = layout(photos, { x: 0, y: 0, w: 100, h: 100 }, "bytes");
  const [big, small] = byBytes.children;
  assert.equal(big.node.name, "a.jpg", "largest first");
  assert.ok(close(area(big.rect) / area(small.rect), 9));
});

test("things with no size are not drawn, and what a folder holds beyond its children is one block", () => {
  const none = file("empty.txt", "/h/empty.txt", 1, 0);
  const withRest = folder("h", "/h", [file("a", "/h/a", 1, 50), none], { count: 7, files: 7, bytes: 50 });
  const top = layout(withRest, { x: 0, y: 0, w: 100, h: 100 }, "bytes");
  assert.deepEqual(top.children.map((b) => b.node.name), ["a"], "the one with no bytes has no area");
  assert.equal(top.rest?.count, 7);
  assert.ok(close(area(top.rest!.rect), 5_000), "half of the area");
});

test("a folder too small to open is drawn whole, and slivers are dropped", () => {
  const tiny = layout(home, { x: 0, y: 0, w: 20, h: 20 }, "files");
  assert.equal(tiny.children.length, 3, "the top is always opened");
  assert.ok(tiny.children.every((b) => b.children.length === 0), "but what is inside is too small to open");
  const many = folder("m", "/m", Array.from({ length: 400 }, (_, i) => file(`f${i}`, `/m/f${i}`, 1, 1)));
  const l = layout(many, { x: 0, y: 0, w: 60, h: 50 }, "files");
  assert.ok(l.children.length < 400, "blocks under a few pixels are left out");
  assert.ok(l.children.every((b) => area(b.rect) >= 9));
});

test("flatten puts a folder before what is in it", () => {
  const names = flatten(layout(home, { x: 0, y: 0, w: 800, h: 600 }, "files")).map((b) => b.node.name);
  assert.ok(names.indexOf("Pictures") < names.indexOf("a.jpg"));
  assert.equal(names[0], "h");
});

test("a folder that holds only one folder is drawn as that folder, under both names", () => {
  const leaf = folder("Default", "/h/Library/Chrome/Default", [file("Login Data", "/h/Library/Chrome/Default/Login Data", 1, 60), file("Cookies", "/h/Library/Chrome/Default/Cookies", 1, 40)]);
  const chain = folder("Library", "/h/Library", [folder("Chrome", "/h/Library/Chrome", [leaf])]);
  const root = folder("h", "/h", [chain, file("n.txt", "/h/n.txt", 1, 10)]);
  const top = layout(root, { x: 0, y: 0, w: 800, h: 600 }, "files");
  const lib = top.children.find((b) => b.label === "Library/Chrome/Default")!;
  assert.ok(lib, "one block for the whole chain");
  assert.equal(lib.node.path, "/h/Library/Chrome/Default", "what is selected is where it ends");
  assert.equal(lib.children.length, 2);
  assert.equal(top.children.find((b) => b.node.name === "n.txt")?.label, "n.txt");
  // The top is never folded into what is inside it: the page already names it.
  const single = folder("only", "/only", [folder("inner", "/only/inner", [file("x", "/only/inner/x", 1, 1)])]);
  const t = layout(single, { x: 0, y: 0, w: 400, h: 300 }, "files");
  assert.equal(t.node.name, "only");
  assert.equal(t.label, "only");
});
