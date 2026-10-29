// What the "What AI has seen" page asks the server and how it reads the
// answer. Everything here is pure, so it can be tested without a browser.

import type { Category, SeenNode } from "./api";

/** What a block's area means. */
export type SizeBy = "files" | "bytes";
export type Only = "all" | "read" | "changed";
export type Window = "all" | "today" | "7d" | "30d";

export interface SeenFilters {
  size: SizeBy;
  /** An AI tool's name; null for all of them. */
  agent: string | null;
  window: Window;
  only: Only;
  /** Only what is outside the folder each session was started in. */
  outside: boolean;
  /** Only these kinds of file; empty for all. */
  categories: Category[];
}

export const DEFAULT_FILTERS: SeenFilters = { size: "files", agent: null, window: "all", only: "all", outside: false, categories: [] };

export const WINDOWS: { id: Window; label: string }[] = [
  { id: "today", label: "Today" },
  { id: "7d", label: "7 days" },
  { id: "30d", label: "30 days" },
  { id: "all", label: "All time" },
];

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

/** The start of the window, in ms; undefined for all time. Rounded to the minute so the question stays the same between refetches and the server can answer it from memory. */
export function sinceFor(window: Window, now: number): number | undefined {
  switch (window) {
    case "all":
      return undefined;
    case "today": {
      const start = new Date(now);
      start.setHours(0, 0, 0, 0);
      return start.getTime();
    }
    case "7d":
      return Math.floor((now - 7 * DAY) / MINUTE) * MINUTE;
    case "30d":
      return Math.floor((now - 30 * DAY) / MINUTE) * MINUTE;
  }
}

/** The query string for `/api/seen` and `/api/seen/search`. Defaults are left out, and the order is fixed, so the same question is always the same string. */
export function seenQuery(filters: SeenFilters, ask: { path?: string | null; depth?: "map" | "tree"; q?: string; limit?: number; now: number }): string {
  const p = new URLSearchParams();
  if (ask.path) p.set("path", ask.path);
  if (filters.size !== "files") p.set("size", filters.size);
  if (filters.agent) p.set("agent", filters.agent);
  const since = sinceFor(filters.window, ask.now);
  if (since !== undefined) p.set("since", String(since));
  if (filters.only !== "all") p.set("only", filters.only);
  if (filters.outside) p.set("outside", "1");
  // Sorted, so the same choice is the same string whatever order it was made in.
  if (filters.categories.length > 0) p.set("category", [...filters.categories].sort().join(","));
  if (ask.depth === "tree") p.set("depth", "tree");
  if (ask.q !== undefined) p.set("q", ask.q);
  if (ask.limit !== undefined) p.set("limit", String(ask.limit));
  return p.toString();
}

/** The folder above `path`; null for the top ("/"). */
export function parentOf(path: string): string | null {
  if (path === "/" || path === "") return null;
  const cut = path.lastIndexOf("/");
  if (cut < 0) return "/";
  if (cut === 0) return "/";
  return path.slice(0, cut);
}

/** `path` and every folder above it, from the top: "/a/b" is "/", "/a", "/a/b". */
export function chain(path: string): string[] {
  const out: string[] = [];
  for (let at: string | null = path; at !== null; at = parentOf(at)) out.unshift(at);
  return out;
}

/** The name to show for a folder in a breadcrumb. */
export function crumbName(path: string): string {
  if (path === "/") return "/";
  return path.slice(path.lastIndexOf("/") + 1) || path;
}

/** Whether `path` is `root` or inside it. The top ("/") holds everything, Windows drives too. */
export function isWithin(path: string, root: string): boolean {
  return root === "/" || path === root || path.startsWith(root + "/");
}

/** Where the folder tree starts: the home folder if the page is looking inside it, otherwise the top. */
export function treeRoot(focus: string, home: string | null): string {
  return home && isWithin(focus, home) ? home : "/";
}

/** The kind of file that holds most of a folder, or of a file itself. */
export function dominant(node: SeenNode, size: SizeBy = "files"): Category | null {
  if (node.file && !node.is_dir) return node.file.category;
  let best: Category | null = null;
  let most = 0;
  // The server lists categories in a fixed order, which breaks ties.
  for (const [c, totals] of Object.entries(node.categories) as [Category, { files: number; bytes: number }][]) {
    const w = size === "bytes" ? totals.bytes : totals.files;
    if (w > most) {
      best = c;
      most = w;
    }
  }
  return best;
}

/** True if there is anything to see inside `node`. */
export function hasContents(node: SeenNode): boolean {
  return node.is_dir && (node.files > 0 || node.listed > 0 || node.children.length > 0);
}

/** One line of the folder tree. */
export type TreeRow =
  | { kind: "node"; node: SeenNode; depth: number; open: boolean; loading: boolean }
  | { kind: "more"; count: number; files: number; bytes: number; depth: number };

/**
 * The rows on show, top to bottom: an open folder is followed by its
 * children. `loaded` has each opened folder's own answer, by path; a folder
 * that is open but not loaded yet is a row marked loading.
 */
export function treeRows(root: SeenNode, loaded: ReadonlyMap<string, SeenNode>, expanded: ReadonlySet<string>): TreeRow[] {
  const rows: TreeRow[] = [];
  const visit = (node: SeenNode, depth: number) => {
    const open = hasContents(node) && expanded.has(node.path);
    const own = open ? loaded.get(node.path) : undefined;
    rows.push({ kind: "node", node, depth, open, loading: open && !own });
    if (!own) return;
    for (const child of own.children) visit(child, depth + 1);
    if (own.more) rows.push({ kind: "more", ...own.more, depth: depth + 1 });
  };
  visit(root, 0);
  return rows;
}

/** The node at `path` in a tree of nodes, if it is there. */
export function findNode(root: SeenNode, path: string): SeenNode | null {
  if (root.path === path) return root;
  if (!isWithin(path, root.path)) return null;
  for (const child of root.children) {
    const found = findNode(child, path);
    if (found) return found;
  }
  return null;
}
