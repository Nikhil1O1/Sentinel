import type { AccessKind, PathEntry } from "./api";

export interface TreeNode {
  /** Display name; chains of single-child folders are joined ("code/shop-web"). */
  name: string;
  path: string;
  children: TreeNode[];
  /** This path's own accesses (absent for folders only seen as parents). */
  own: PathEntry | null;
  /** Own plus descendants. */
  counts: Partial<Record<AccessKind, number>>;
  /** Protected rule names in this subtree. */
  protected: Set<string>;
  lastTs: number;
  files: number;
}

export type TreeFilter = "all" | "changes" | "protected";

/** A network connection (`host:port`) rather than a file or folder. */
export function isConnection(entry: PathEntry): boolean {
  return (entry.counts.connect ?? 0) > 0;
}

const CHANGE_KINDS: AccessKind[] = ["write", "create", "delete", "rename"];

export function keep(entry: PathEntry, filter: TreeFilter, query: string): boolean {
  if (query && !entry.path.toLowerCase().includes(query.toLowerCase())) return false;
  if (filter === "protected") return entry.protected !== null;
  if (filter === "changes") return CHANGE_KINDS.some((k) => (entry.counts[k] ?? 0) > 0);
  return true;
}

export function buildTree(entries: PathEntry[]): TreeNode {
  const root: TreeNode = mk("", "");
  // Child lookup by name, so large folders don't make this quadratic.
  const index = new Map<TreeNode, Map<string, TreeNode>>();
  for (const entry of entries) {
    const parts = entry.path.split("/").filter(Boolean);
    let node = root;
    // Windows paths start with a drive ("C:/…"), not "/".
    let path = entry.path.startsWith("/") ? "" : null;
    for (const part of parts) {
      path = path === null ? part : path + "/" + part;
      let kids = index.get(node);
      if (!kids) index.set(node, (kids = new Map()));
      let child = kids.get(part);
      if (!child) {
        child = mk(part, path);
        kids.set(part, child);
        node.children.push(child);
      }
      node = child;
    }
    node.own = entry;
  }
  aggregate(root);
  return compress(root);
}

function mk(name: string, path: string): TreeNode {
  return { name, path, children: [], own: null, counts: {}, protected: new Set(), lastTs: 0, files: 0 };
}

function aggregate(node: TreeNode) {
  if (node.own) {
    for (const [k, v] of Object.entries(node.own.counts)) {
      node.counts[k as AccessKind] = (node.counts[k as AccessKind] ?? 0) + (v ?? 0);
    }
    if (node.own.protected) node.protected.add(node.own.protected);
    node.lastTs = node.own.last_ts;
    if (!node.own.is_dir && node.children.length === 0) node.files = 1;
  }
  for (const child of node.children) {
    aggregate(child);
    for (const [k, v] of Object.entries(child.counts)) {
      node.counts[k as AccessKind] = (node.counts[k as AccessKind] ?? 0) + (v ?? 0);
    }
    child.protected.forEach((p) => node.protected.add(p));
    node.lastTs = Math.max(node.lastTs, child.lastTs);
    node.files += child.files;
  }
  // Folders first, then by name.
  node.children.sort((a, b) => {
    const ad = a.children.length > 0 || a.own?.is_dir ? 0 : 1;
    const bd = b.children.length > 0 || b.own?.is_dir ? 0 : 1;
    return ad - bd || a.name.localeCompare(b.name);
  });
}

/** Join folders that only lead to one child and weren't touched themselves. */
function compress(node: TreeNode): TreeNode {
  node.children = node.children.map(compress);
  if (node.children.length === 1 && !node.own && node.name !== "") {
    const only = node.children[0];
    if (only.children.length > 0) {
      return { ...only, name: `${node.name}/${only.name}` };
    }
  }
  if (node.name === "" && node.children.length === 1 && !node.own && node.children[0].children.length > 0) {
    const only = node.children[0];
    // The chain from the root is the full path ("/Users/me", "C:/Users/me").
    return { ...only, name: only.path };
  }
  return node;
}

/** One line of the folder map. */
export interface Row {
  node: TreeNode;
  depth: number;
  expanded: boolean;
}

/**
 * The rows on show, top to bottom: an open folder is followed by its children.
 * Folders start open near the top, when they hold something protected, and
 * while filtering; `toggled` holds the ones the user opened or closed.
 */
export function visibleRows(root: TreeNode, filtering: boolean, toggled: Map<string, boolean>): Row[] {
  const rows: Row[] = [];
  const visit = (node: TreeNode, depth: number) => {
    const expanded = node.children.length > 0 && (toggled.get(node.path) ?? (filtering || depth < 3 || node.protected.size > 0));
    rows.push({ node, depth, expanded });
    if (expanded) for (const child of node.children) visit(child, depth + 1);
  };
  visit(root, 0);
  return rows;
}

/** The [start, end) slice of `count` rows that a viewport shows, with `overscan` more either side. */
export function windowOf(count: number, scrollTop: number, height: number, rowHeight: number, overscan: number): [number, number] {
  const start = Math.min(count, Math.max(0, Math.floor(scrollTop / rowHeight) - overscan));
  const end = Math.min(count, Math.ceil((scrollTop + height) / rowHeight) + overscan);
  return [start, Math.max(start, end)];
}
