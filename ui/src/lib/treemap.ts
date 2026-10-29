// Squarified treemap layout (Bruls, Huizing and van Wijk): blocks are as close
// to square as it can make them, so they are easy to see and to click.

import type { SeenNode } from "./api";
import type { SizeBy } from "./seen";

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** What a block's area stands for: how many files, or how many bytes. */
export function weightOf(node: { files: number; bytes: number }, size: SizeBy): number {
  return size === "bytes" ? node.bytes : node.files;
}

/** The worst (largest) aspect ratio in a row of `areas` laid along a side of length `side`. */
function worst(sum: number, max: number, min: number, side: number): number {
  const s2 = side * side;
  return Math.max((s2 * max) / (sum * sum), (sum * sum) / (s2 * min));
}

/**
 * Split `rect` among `values` (largest first, all above zero), so each gets
 * an area in proportion to its value. Returns one rectangle per value, in
 * order; the rectangles tile `rect` exactly.
 */
export function squarify(values: number[], rect: Rect): Rect[] {
  const total = values.reduce((a, b) => a + b, 0);
  if (values.length === 0 || total <= 0 || rect.w <= 0 || rect.h <= 0) return values.map(() => ({ x: rect.x, y: rect.y, w: 0, h: 0 }));
  const scale = (rect.w * rect.h) / total;
  const areas = values.map((v) => v * scale);
  const out: Rect[] = new Array(values.length);
  let { x, y, w, h } = rect;
  let i = 0;
  while (i < areas.length) {
    const side = Math.min(w, h);
    // Add to the row while that doesn't make its worst block less square.
    let end = i + 1;
    let sum = areas[i];
    let max = areas[i];
    let min = areas[i];
    let ratio = worst(sum, max, min, side);
    while (end < areas.length) {
      const a = areas[end];
      const next = worst(sum + a, Math.max(max, a), Math.min(min, a), side);
      if (next > ratio) break;
      sum += a;
      max = Math.max(max, a);
      min = Math.min(min, a);
      ratio = next;
      end++;
    }
    const thickness = sum / side;
    if (w >= h) {
      // A column down the left edge.
      let cy = y;
      for (let k = i; k < end; k++) {
        const bh = areas[k] / thickness;
        out[k] = { x, y: cy, w: thickness, h: bh };
        cy += bh;
      }
      x += thickness;
      w -= thickness;
    } else {
      // A row along the top.
      let cx = x;
      for (let k = i; k < end; k++) {
        const bw = areas[k] / thickness;
        out[k] = { x: cx, y, w: bw, h: thickness };
        cx += bw;
      }
      y += thickness;
      h -= thickness;
    }
    i = end;
  }
  return out;
}

/** A node placed in the treemap. */
export interface Block {
  /** The folder or file. For a chain of folders that each hold only the next (`Library/Application Support/Google`), the innermost one: what is selected and opened is where the chain ends. */
  node: SeenNode;
  /** What the block is called: the node's name, or the chain's names joined with "/". */
  label: string;
  rect: Rect;
  /** Height of the folder's name strip along its top; 0 if it has none. */
  header: number;
  /** Folders that are opened: their children, placed inside. Empty for a file, or a folder too small (or too deep in the answer) to open. */
  children: Block[];
  /** What a folder holds beyond its children, drawn as one block. */
  rest: { rect: Rect; count: number } | null;
}

export interface LayoutOptions {
  /** Space between a folder's edge and what is inside it. */
  pad: number;
  /** Height of a folder's name strip. */
  header: number;
  /** A folder smaller than this (either way) is drawn whole, not opened. */
  minOpen: number;
  /** Blocks with less area than this aren't drawn at all. */
  minArea: number;
}

export const LAYOUT: LayoutOptions = { pad: 2, header: 18, minOpen: 28, minArea: 9 };

/** Lay `root` out in `rect`; blocks are sized by `size`. The root has no name strip or padding: the page already says where it is. */
export function layout(root: SeenNode, rect: Rect, size: SizeBy, o: LayoutOptions = LAYOUT): Block {
  return place(root, rect, size, o, true);
}

/** The folder a chain of single-folder parents ends in, with the names along the way. */
function through(node: SeenNode): { end: SeenNode; label: string } {
  let end = node;
  let label = node.name;
  while (end.children.length === 1 && end.more === null && end.children[0].is_dir && end.children[0].children.length > 0) {
    end = end.children[0];
    label += `/${end.name}`;
  }
  return { end, label };
}

function place(start: SeenNode, rect: Rect, size: SizeBy, o: LayoutOptions, top: boolean): Block {
  // A folder holding only one folder is drawn as that folder, under both names.
  const { end: node, label } = top ? { end: start, label: start.name } : through(start);
  const block: Block = { node, label, rect, header: 0, children: [], rest: null };
  const openable = node.is_dir && (node.children.length > 0 || node.more !== null);
  if (!openable || (!top && (rect.w < o.minOpen || rect.h < o.minOpen))) return block;

  const header = top || rect.h < 48 || rect.w < 60 ? 0 : o.header;
  const pad = top ? 0 : o.pad;
  const inner: Rect = { x: rect.x + pad, y: rect.y + pad + header, w: rect.w - 2 * pad, h: rect.h - 2 * pad - header };
  block.header = header;

  const items: { node: SeenNode | null; value: number }[] = node.children.map((c) => ({ node: c, value: weightOf(c, size) })).filter((i) => i.value > 0);
  items.sort((a, b) => b.value - a.value);
  const restValue = node.more ? weightOf(node.more, size) : 0;
  const restCount = node.more?.count ?? 0;
  if (restValue > 0) items.push({ node: null, value: restValue });

  const rects = squarify(
    items.map((i) => i.value),
    inner,
  );
  items.forEach((item, i) => {
    const r = rects[i];
    if (r.w * r.h < o.minArea) return;
    if (item.node) block.children.push(place(item.node, r, size, o, false));
    else block.rest = { rect: r, count: restCount };
  });
  return block;
}

/** Every block in the layout, folders before what is inside them, so drawing in order puts children on top. */
export function flatten(root: Block): Block[] {
  const out: Block[] = [];
  const visit = (b: Block) => {
    out.push(b);
    b.children.forEach(visit);
  };
  visit(root);
  return out;
}
