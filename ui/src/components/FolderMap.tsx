import { ChevronRight, File, Folder, FolderOpen, Search, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { KINDS, type PathEntry } from "../lib/api";
import { tildify, time } from "../lib/format";
import { buildTree, keep, type TreeFilter, type TreeNode } from "../lib/tree";
import { KIND_META, KindChip } from "./kinds";

export function FolderMap({ paths, home }: { paths: PathEntry[]; home: string | null }) {
  const [filter, setFilter] = useState<TreeFilter>("all");
  const [query, setQuery] = useState("");
  const tree = useMemo(() => buildTree(paths.filter((p) => keep(p, filter, query))), [paths, filter, query]);
  const forceOpen = filter !== "all" || query !== "";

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
              onClick={() => setFilter(value)}
              className={`rounded-md px-2.5 py-1 ${filter === value ? "bg-white font-medium shadow-sm dark:bg-zinc-700" : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"}`}
            >
              {label}
            </button>
          ))}
        </div>
        <label className="flex min-w-40 flex-1 items-center gap-1.5 rounded-lg border border-zinc-200 px-2 py-1 dark:border-zinc-700">
          <Search className="size-3.5 text-zinc-400" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter paths"
            className="w-full bg-transparent text-[12px] outline-none placeholder:text-zinc-400"
          />
        </label>
        <Legend />
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-2 py-2 font-mono text-[12px]">
        {tree.children.length === 0 && !tree.own ? (
          <div className="px-3 py-10 text-center font-sans text-zinc-400">Nothing matches.</div>
        ) : (
          <Node node={tree} depth={0} home={home} forceOpen={forceOpen} isRoot />
        )}
      </div>
    </div>
  );
}

function Legend() {
  return (
    <div className="hidden items-center gap-2.5 text-[11px] text-zinc-500 2xl:flex">
      {KINDS.map((k) => (
        <span key={k} className="flex items-center gap-1">
          <span className={`size-2 rounded-full ${KIND_META[k].dot}`} />
          {KIND_META[k].label}
        </span>
      ))}
    </div>
  );
}

function Node({ node, depth, home, forceOpen, isRoot }: { node: TreeNode; depth: number; home: string | null; forceOpen: boolean; isRoot?: boolean }) {
  const isFolder = node.children.length > 0 || node.own?.is_dir === true;
  const [open, setOpen] = useState(depth < 3 || node.protected.size > 0);
  const expanded = open || forceOpen;
  const hot = node.protected.size > 0;
  const name = isRoot ? tildify(node.name || "/", home) : node.name;

  return (
    <div>
      <div
        className={`group flex items-center gap-1.5 rounded-md py-[3px] pr-2 ${hot ? "bg-rose-50/70 dark:bg-rose-950/30" : "hover:bg-zinc-100 dark:hover:bg-zinc-800/60"}`}
        style={{ paddingLeft: depth * 16 + 6 }}
        title={tildify(node.path, home) + (node.own ? ` · last ${time(node.own.last_ts)}` + (node.own.processes.length ? ` · by ${node.own.processes.join(", ")}` : "") : "")}
      >
        {isFolder && node.children.length > 0 ? (
          <button onClick={() => setOpen(!expanded)} className="grid size-4 place-items-center text-zinc-400">
            <ChevronRight className={`size-3.5 transition-transform ${expanded ? "rotate-90" : ""}`} />
          </button>
        ) : (
          <span className="size-4" />
        )}
        {isFolder ? (
          expanded && node.children.length > 0 ? (
            <FolderOpen className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-sky-500"}`} />
          ) : (
            <Folder className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-sky-500"}`} />
          )
        ) : (
          <File className={`size-4 shrink-0 ${hot ? "text-rose-500" : "text-zinc-400"}`} />
        )}
        <span className={`truncate ${hot ? "font-semibold text-rose-700 dark:text-rose-300" : ""} ${isFolder ? "" : "text-zinc-700 dark:text-zinc-300"}`}>{name}</span>
        {node.own?.protected && (
          <span className="inline-flex shrink-0 items-center gap-1 rounded-md bg-rose-600 px-1.5 py-px font-sans text-[10px] font-semibold text-white">
            <ShieldAlert className="size-3" />
            {node.own.protected}
          </span>
        )}
        {node.own?.refused && <span className="shrink-0 rounded-md bg-zinc-900 px-1.5 py-px font-sans text-[10px] font-semibold text-white dark:bg-white dark:text-zinc-900">refused</span>}
        {isFolder && node.files > 0 && <span className="shrink-0 font-sans text-[11px] text-zinc-400">{node.files} files</span>}
        <span className="ml-auto flex shrink-0 gap-1 pl-3 font-sans">
          {KINDS.filter((k) => (isFolder && node.children.length > 0 ? node.counts[k] : node.own?.counts[k])).map((k) => (
            <KindChip key={k} kind={k} count={(isFolder && node.children.length > 0 ? node.counts[k] : node.own?.counts[k]) ?? 0} />
          ))}
        </span>
      </div>
      {expanded && node.children.map((c) => <Node key={c.path} node={c} depth={depth + 1} home={home} forceOpen={forceOpen} />)}
    </div>
  );
}
