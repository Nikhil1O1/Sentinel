import { ArrowRightLeft, Eye, FilePlus2, FolderSearch, Globe, Pencil, Terminal, Trash2, type LucideIcon } from "lucide-react";
import type { AccessKind } from "../lib/api";

export const KIND_META: Record<AccessKind, { label: string; verb: string; icon: LucideIcon; text: string; bg: string; dot: string }> = {
  list: { label: "Listed", verb: "listed", icon: FolderSearch, text: "text-slate-600 dark:text-slate-300", bg: "bg-slate-100 dark:bg-slate-800/70", dot: "bg-slate-400" },
  read: { label: "Read", verb: "read", icon: Eye, text: "text-sky-700 dark:text-sky-300", bg: "bg-sky-50 dark:bg-sky-950/60", dot: "bg-sky-500" },
  write: { label: "Modified", verb: "modified", icon: Pencil, text: "text-amber-700 dark:text-amber-300", bg: "bg-amber-50 dark:bg-amber-950/50", dot: "bg-amber-500" },
  create: { label: "Created", verb: "created", icon: FilePlus2, text: "text-emerald-700 dark:text-emerald-300", bg: "bg-emerald-50 dark:bg-emerald-950/50", dot: "bg-emerald-500" },
  delete: { label: "Deleted", verb: "deleted", icon: Trash2, text: "text-rose-700 dark:text-rose-300", bg: "bg-rose-50 dark:bg-rose-950/50", dot: "bg-rose-500" },
  rename: { label: "Renamed", verb: "renamed", icon: ArrowRightLeft, text: "text-violet-700 dark:text-violet-300", bg: "bg-violet-50 dark:bg-violet-950/50", dot: "bg-violet-500" },
  exec: { label: "Ran", verb: "ran", icon: Terminal, text: "text-fuchsia-700 dark:text-fuchsia-300", bg: "bg-fuchsia-50 dark:bg-fuchsia-950/50", dot: "bg-fuchsia-500" },
  connect: { label: "Connected", verb: "connected to", icon: Globe, text: "text-teal-700 dark:text-teal-300", bg: "bg-teal-50 dark:bg-teal-950/50", dot: "bg-teal-500" },
};

export function KindChip({ kind, count }: { kind: AccessKind; count?: number }) {
  const m = KIND_META[kind];
  const Icon = m.icon;
  return (
    <span className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium ${m.text} ${m.bg}`} title={m.label} role="img" aria-label={count === undefined ? m.label : `${m.label}: ${count}`}>
      <Icon className="size-3" strokeWidth={2.2} />
      {count !== undefined && <span className="tabular-nums">{count}</span>}
    </span>
  );
}
