import { ShieldAlert } from "lucide-react";
import type { Access } from "../lib/api";
import { basename, tildify, time } from "../lib/format";
import { KIND_META } from "./kinds";

export function Feed({ items, home, showSession }: { items: Access[]; home: string | null; showSession?: (id: string) => string | null }) {
  if (items.length === 0) return <div className="px-4 py-8 text-center text-zinc-400">No activity yet.</div>;
  return (
    <ol className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
      {items.map((a, i) => {
        const m = KIND_META[a.kind];
        const Icon = m.icon;
        const dir = tildify(a.path.slice(0, a.path.length - basename(a.path).length), home);
        return (
          <li key={`${a.ts}-${a.pid}-${i}`} className={`flex gap-2.5 px-4 py-2 ${a.protected ? "bg-rose-50/70 dark:bg-rose-950/25" : ""}`}>
            <div className={`mt-0.5 grid size-6 shrink-0 place-items-center rounded-md ${m.bg} ${m.text}`}>
              <Icon className="size-3.5" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline gap-1.5">
                <span className="font-medium">{a.process}</span>
                <span className="text-zinc-500">{a.refused ? "was refused opening" : m.verb}</span>
                <span className="truncate font-mono text-[12px]">{basename(a.path)}</span>
                {a.to_path && <span className="truncate font-mono text-[12px] text-zinc-500">→ {basename(a.to_path)}</span>}
              </div>
              <div className="truncate font-mono text-[11px] text-zinc-400">{dir}</div>
              {a.protected && (
                <div className="mt-1 inline-flex items-center gap-1 rounded bg-rose-600 px-1.5 py-px text-[10px] font-semibold text-white">
                  <ShieldAlert className="size-3" /> {a.protected.rule} · {a.refused ? "refused before access" : a.protected.action}
                </div>
              )}
              {showSession && <div className="mt-0.5 text-[11px] text-zinc-400">{showSession(a.session_id)}</div>}
            </div>
            <div className="shrink-0 text-[11px] text-zinc-400 tabular-nums">{time(a.ts)}</div>
          </li>
        );
      })}
    </ol>
  );
}
