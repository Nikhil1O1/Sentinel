import { ChevronRight, Folder, FolderOpen, Loader2, ShieldAlert } from "lucide-react";
import { memo, useEffect, useMemo, useRef, useState } from "react";
import type { SeenNode } from "../lib/api";
import { bytes, count, n, tildify } from "../lib/format";
import { dominant, hasContents, type SizeBy, type TreeRow } from "../lib/seen";
import { windowOf } from "../lib/tree";
import { weightOf } from "../lib/treemap";
import { CATEGORY_META } from "./categories";

const ROW_HEIGHT = 28;

/** How much of its parent's weight each row is, 0 to 1. The first row is the whole. */
function shares(rows: TreeRow[], size: SizeBy): number[] {
  const parents: SeenNode[] = [];
  return rows.map((row) => {
    if (row.kind === "more") return 0;
    parents.length = row.depth;
    const parent = parents[row.depth - 1];
    parents.push(row.node);
    if (!parent) return 1;
    const whole = weightOf(parent, size);
    return whole > 0 ? Math.min(1, weightOf(row.node, size) / whole) : 0;
  });
}

/**
 * The folders AI touched, like a file manager's tree, with how much of its
 * parent each one is. Moving through it with the arrow keys selects; Enter
 * opens a folder in the treemap.
 */
export function SeenTree({
  rows,
  size,
  selected,
  focus,
  home,
  onSelect,
  onOpen,
  onToggle,
}: {
  rows: TreeRow[];
  size: SizeBy;
  selected: string | null;
  /** The folder the treemap is showing. */
  focus: string;
  home: string | null;
  onSelect: (path: string) => void;
  onOpen: (path: string) => void;
  onToggle: (path: string, open: boolean) => void;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 600 });
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const update = () => setView({ top: el.scrollTop, height: el.clientHeight });
    update();
    el.addEventListener("scroll", update, { passive: true });
    const resize = new ResizeObserver(update);
    resize.observe(el);
    return () => {
      el.removeEventListener("scroll", update);
      resize.disconnect();
    };
  }, []);

  const share = useMemo(() => shares(rows, size), [rows, size]);
  const at = rows.findIndex((r) => r.kind === "node" && r.node.path === selected);
  const [start, end] = windowOf(rows.length, view.top, view.height, ROW_HEIGHT, 12);

  // Keep the selected row in view when it moved by key.
  const reveal = (index: number) => {
    const el = scroller.current;
    if (!el) return;
    if (index * ROW_HEIGHT < el.scrollTop) el.scrollTop = index * ROW_HEIGHT;
    else if ((index + 1) * ROW_HEIGHT > el.scrollTop + el.clientHeight) el.scrollTop = (index + 1) * ROW_HEIGHT - el.clientHeight;
  };
  const go = (index: number) => {
    // Skip rows that can't be selected ("more").
    const step = index >= at ? 1 : -1;
    let i = index;
    while (rows[i] && rows[i].kind !== "node") i += step;
    const row = rows[i];
    if (row?.kind === "node") {
      onSelect(row.node.path);
      reveal(i);
    }
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    const row = at >= 0 ? rows[at] : undefined;
    const node = row?.kind === "node" ? row : undefined;
    switch (e.key) {
      case "ArrowDown":
        go(at < 0 ? 0 : at + 1);
        break;
      case "ArrowUp":
        go(at < 0 ? 0 : at - 1);
        break;
      case "Home":
        go(0);
        break;
      case "End":
        go(rows.length - 1);
        break;
      case "ArrowRight":
        if (node && hasContents(node.node)) {
          if (!node.open) onToggle(node.node.path, true);
          else go(at + 1);
        }
        break;
      case "ArrowLeft":
        if (node?.open) onToggle(node.node.path, false);
        else if (node && at > 0) {
          // The nearest row above that is one level up.
          for (let i = at - 1; i >= 0; i--) {
            const r = rows[i];
            if (r.kind === "node" && r.depth < node.depth) {
              go(i);
              break;
            }
          }
        }
        break;
      case "Enter":
        if (node?.node.is_dir) onOpen(node.node.path);
        break;
      default:
        return;
    }
    e.preventDefault();
  };

  return (
    <div
      ref={scroller}
      role="tree"
      aria-label="Folders AI touched"
      tabIndex={0}
      aria-activedescendant={at >= 0 ? `seen-row-${at}` : undefined}
      onKeyDown={onKeyDown}
      className="min-h-0 flex-1 overflow-auto px-1 py-1 outline-none focus-visible:ring-2 focus-visible:ring-zinc-900 focus-visible:ring-inset dark:focus-visible:ring-white"
    >
      <div className="relative" style={{ height: rows.length * ROW_HEIGHT }}>
        {rows.slice(start, end).map((row, k) => {
          const i = start + k;
          return row.kind === "more" ? (
            <div key={`more-${i}`} className="absolute inset-x-0 flex items-center text-[12px] text-zinc-400" style={{ top: i * ROW_HEIGHT, height: ROW_HEIGHT, paddingLeft: row.depth * 14 + 26 }}>
              … and {n(row.count)} more ({count(row.files, "file")})
            </div>
          ) : (
            <TreeItem key={row.node.path} id={`seen-row-${i}`} row={row} top={i * ROW_HEIGHT} share={share[i]} size={size} selected={selected === row.node.path} shown={focus === row.node.path} home={home} onSelect={onSelect} onOpen={onOpen} onToggle={onToggle} />
          );
        })}
      </div>
    </div>
  );
}

const TreeItem = memo(function TreeItem({
  id,
  row,
  top,
  share,
  size,
  selected,
  shown,
  home,
  onSelect,
  onOpen,
  onToggle,
}: {
  id: string;
  row: Extract<TreeRow, { kind: "node" }>;
  top: number;
  share: number;
  size: SizeBy;
  selected: boolean;
  shown: boolean;
  home: string | null;
  onSelect: (path: string) => void;
  onOpen: (path: string) => void;
  onToggle: (path: string, open: boolean) => void;
}) {
  const { node, depth, open, loading } = row;
  const expandable = hasContents(node);
  const cat = dominant(node, size);
  const meta = cat ? CATEGORY_META[cat] : null;
  const hot = node.hit > 0 || node.covered !== null || node.file?.rule != null;
  const Icon = node.is_dir ? (open ? FolderOpen : Folder) : (meta?.icon ?? Folder);
  const label = depth === 0 ? tildify(node.path, home) : node.name;
  const listedOnly = node.is_dir && node.files === 0 && node.listed > 0;
  const amount = listedOnly ? "listed only" : node.is_dir ? (size === "bytes" ? bytes(node.bytes) : count(node.files, "file")) : node.file?.size != null ? bytes(node.file.size) : "—";

  return (
    <div
      id={id}
      role="treeitem"
      aria-level={depth + 1}
      aria-expanded={expandable ? open : undefined}
      aria-selected={selected}
      onClick={() => {
        onSelect(node.path);
        if (node.is_dir) onOpen(node.path);
      }}
      className={`absolute inset-x-0 flex cursor-default items-center gap-1.5 rounded-md pr-2 ${selected ? "bg-zinc-200/80 dark:bg-zinc-700/60" : shown ? "bg-zinc-100 dark:bg-zinc-800/60" : "hover:bg-zinc-100 dark:hover:bg-zinc-800/40"}`}
      style={{ top, height: ROW_HEIGHT, paddingLeft: depth * 14 + 4 }}
    >
      {expandable ? (
        <button
          type="button"
          tabIndex={-1}
          aria-label={open ? `Collapse ${node.name}` : `Expand ${node.name}`}
          onClick={(e) => {
            e.stopPropagation();
            onToggle(node.path, !open);
          }}
          className="grid size-5 shrink-0 place-items-center rounded text-zinc-400 hover:bg-zinc-300/60 dark:hover:bg-zinc-600/60"
        >
          {loading ? <Loader2 className="size-3.5 motion-safe:animate-spin" aria-hidden="true" /> : <ChevronRight className={`size-3.5 motion-safe:transition-transform ${open ? "rotate-90" : ""}`} aria-hidden="true" />}
        </button>
      ) : (
        <span className="size-5 shrink-0" />
      )}
      <Icon className={`size-4 shrink-0 ${node.is_dir ? "text-sky-500" : "text-zinc-500"}`} aria-hidden="true" />
      <span className={`min-w-0 truncate ${hot ? "font-semibold text-rose-700 dark:text-rose-300" : ""} ${node.file?.gone ? "line-through opacity-60" : ""}`} title={tildify(node.path, home)}>
        {label}
      </span>
      {hot && <ShieldAlert className="size-3.5 shrink-0 text-rose-500" aria-label="On the protected list" />}
      <span className="ml-auto flex shrink-0 items-center gap-2">
        <span className="h-1.5 w-12 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800" aria-hidden="true">
          <span className={`block h-full rounded-full ${meta ? meta.dot : "bg-zinc-400"}`} style={{ width: `${share > 0 ? Math.max(4, share * 100) : 0}%` }} />
        </span>
        <span className="w-[4.5rem] text-right text-[11px] text-zinc-500 tabular-nums">{amount}</span>
      </span>
    </div>
  );
});
