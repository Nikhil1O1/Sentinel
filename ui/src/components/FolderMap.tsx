import { ChevronRight, File, Folder, FolderOpen, Search, ShieldAlert } from "lucide-react";
import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { FILE_KINDS, KINDS, type PathEntry } from "../lib/api";
import { count, tildify, time } from "../lib/format";
import { buildTree, keep, visibleRows, windowOf, type Row, type TreeFilter } from "../lib/tree";
import { KIND_META, KindChip } from "./kinds";

/** Every row has this height, so only the rows in view need drawing. */
const ROW_HEIGHT = 24;

export function FolderMap({ paths, home }: { paths: PathEntry[]; home: string | null }) {
  const [filter, setFilter] = useState<TreeFilter>("all");
  const [query, setQuery] = useState("");
  // Typing stays responsive while a big map filters behind it.
  const deferredQuery = useDeferredValue(query);
  // Folders the user opened (true) or closed (false), by path.
  const [toggled, setToggled] = useState<Map<string, boolean>>(() => new Map());
  const tree = useMemo(() => buildTree(paths.filter((p) => keep(p, filter, deferredQuery))), [paths, filter, deferredQuery]);
  const filtering = filter !== "all" || deferredQuery !== "";
  const rows = useMemo(() => visibleRows(tree, filtering, toggled), [tree, filtering, toggled]);
  const toggle = useCallback((path: string, open: boolean) => setToggled((t) => new Map(t).set(path, open)), []);

  const scroller = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 800 });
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
  const [start, end] = windowOf(rows.length, view.top, view.height, ROW_HEIGHT, 20);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-zinc-200 px-4 py-2.5 dark:border-zinc-800">
        <div className="flex rounded-lg bg-zinc-100 p-0.5 text-[12px] dark:bg-zinc-800">
          {(
            [
              ["all", "Everything"],
              ["changes", "Changes"],
              ["protected", "Protected"],
            ] as const
          ).map(([value, label]) => (
            <button
              key={value}
              aria-pressed={filter === value}
              onClick={() => setFilter(value)}
              className={`rounded-md px-2.5 py-1 ${filter === value ? "bg-white font-medium shadow-sm dark:bg-zinc-700" : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"}`}
            >
              {label}
            </button>
          ))}
        </div>
        {/* The input draws no outline of its own; the label shows focus for the whole field. */}
        <label className="flex min-w-40 flex-1 items-center gap-1.5 rounded-lg border border-zinc-200 px-2 py-1 focus-within:ring-2 focus-within:ring-zinc-900 dark:border-zinc-700 dark:focus-within:ring-white">
          <Search className="size-3.5 text-zinc-400" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter paths"
            placeholder="Filter paths…"
            spellCheck={false}
            autoComplete="off"
            className="w-full bg-transparent text-[12px] outline-none placeholder:text-zinc-400"
          />
        </label>
        <Legend />
      </div>
      <div ref={scroller} className="min-h-0 flex-1 overflow-auto px-2 py-2 font-mono text-[12px]">
        {tree.children.length === 0 && !tree.own ? (
          <div className="px-3 py-10 text-center font-sans text-zinc-400">
            Nothing matches.
            {filtering && (
              <button
                onClick={() => {
                  setFilter("all");
                  setQuery("");
                }}
                className="mt-2 block w-full font-medium text-zinc-700 underline underline-offset-2 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white"
              >
                Clear filter
              </button>
            )}
          </div>
        ) : (
          <div style={{ height: rows.length * ROW_HEIGHT }}>
            <div style={{ transform: `translateY(${start * ROW_HEIGHT}px)` }}>
              {rows.slice(start, end).map((row, i) => (
                <TreeRow key={row.node.path} row={row} isRoot={start + i === 0} home={home} onToggle={toggle} />
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Legend() {
  return (
    <div className="hidden items-center gap-2.5 text-[11px] text-zinc-500 2xl:flex">
      {FILE_KINDS.map((k) => (
        <span key={k} className="flex items-center gap-1">
          <span className={`size-2 rounded-full ${KIND_META[k].dot}`} />
          {KIND_META[k].label}
        </span>
      ))}
    </div>
  );
}

/** A button when the row can open or close, otherwise plain text; either way it keeps the row's height. */
function Lead({ children, onClick, "aria-expanded": expanded }: { children: React.ReactNode; onClick?: () => void; "aria-expanded"?: boolean }) {
  const cls = "flex h-full min-w-0 items-center gap-1.5";
  return onClick ? (
    <button onClick={onClick} aria-expanded={expanded} className={`${cls} rounded-md text-left`}>
      {children}
    </button>
  ) : (
    <span className={cls}>{children}</span>
  );
}

const TreeRow = memo(function TreeRow({
  row: { node, depth, expanded },
  isRoot,
  home,
  onToggle,
}: {
  row: Row;
  isRoot: boolean;
  home: string | null;
  onToggle: (path: string, open: boolean) => void;
}) {
  const isFolder = node.children.length > 0 || node.own?.is_dir === true;
  const expandable = isFolder && node.children.length > 0;
  const hot = node.protected.size > 0;
  const name = isRoot ? tildify(node.name || "/", home) : node.name;

  return (
    <div
      className={`group flex h-6 items-center gap-1.5 rounded-md pr-2 ${hot ? "bg-rose-50/70 dark:bg-rose-950/30" : "hover:bg-zinc-100 dark:hover:bg-zinc-800/60"}`}
      style={{ paddingLeft: depth * 16 + 6 }}
      title={tildify(node.path, home) + (node.own ? ` · last ${time(node.own.last_ts)}` + (node.own.processes.length ? ` · by ${node.own.processes.join(", ")}` : "") : "")}
    >
      {/* The arrow, icon and name are one button, so the whole left side of a folder row opens it. */}
      <Lead {...(expandable ? { onClick: () => onToggle(node.path, !expanded), "aria-expanded": expanded } : {})}>
        {expandable ? <ChevronRight className={`size-3.5 shrink-0 text-zinc-400 motion-safe:transition-transform ${expanded ? "rotate-90" : ""}`} aria-hidden="true" /> : <span className="size-3.5 shrink-0" />}
        {isFolder ? (
          expanded && expandable ? (
            <FolderOpen className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-sky-500"}`} aria-hidden="true" />
          ) : (
            <Folder className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-sky-500"}`} aria-hidden="true" />
          )
        ) : (
          <File className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-zinc-400"}`} aria-hidden="true" />
        )}
        <span className={`truncate ${hot ? "font-semibold text-rose-700 dark:text-rose-300" : ""} ${isFolder ? "" : "text-zinc-700 dark:text-zinc-300"}`}>{name}</span>
      </Lead>
      {node.own?.protected && (
        <span className="inline-flex shrink-0 items-center gap-1 rounded-md bg-rose-600 px-1.5 py-px font-sans text-[10px] font-semibold text-white">
          <ShieldAlert className="size-3" />
          {node.own.protected}
        </span>
      )}
      {node.own?.refused && <span className="shrink-0 rounded-md bg-zinc-900 px-1.5 py-px font-sans text-[10px] font-semibold text-white dark:bg-white dark:text-zinc-900">refused</span>}
      {isFolder && node.files > 0 && <span className="shrink-0 font-sans text-[11px] text-zinc-400">{count(node.files, "file")}</span>}
      <span className="ml-auto flex shrink-0 gap-1 pl-3 font-sans">
        {KINDS.filter((k) => (isFolder && node.children.length > 0 ? node.counts[k] : node.own?.counts[k])).map((k) => (
          <KindChip key={k} kind={k} count={(isFolder && node.children.length > 0 ? node.counts[k] : node.own?.counts[k]) ?? 0} />
        ))}
      </span>
    </div>
  );
});
