import { Bell, FolderTree, ScrollText, ShieldCheck } from "lucide-react";
import type { SessionSummary, Status } from "../lib/api";
import { ago, basename, count, n } from "../lib/format";
import { seenHash, sessionHash } from "../lib/route";
import { AgentBadge } from "./AgentBadge";

export type SessionTab = "map" | "network" | "processes";
export type Route = { view: "session"; id: string; tab: SessionTab } | { view: "seen"; path: string | null } | { view: "alerts" } | { view: "rules" } | { view: "home" };

export function Sidebar({
  status,
  offline,
  sessions,
  route,
  alertCount,
}: {
  status: Status | null;
  offline: boolean;
  sessions: SessionSummary[];
  route: Route;
  alertCount: number;
}) {
  const running = sessions.filter((s) => s.ended_at === null);
  const ended = sessions.filter((s) => s.ended_at !== null);
  return (
    <aside className="flex h-full w-72 shrink-0 flex-col border-r border-zinc-200 bg-zinc-50/80 dark:border-zinc-800 dark:bg-zinc-900/60">
      <div className="flex items-center gap-2.5 px-4 pt-4 pb-3">
        <div className="grid size-8 place-items-center rounded-lg bg-zinc-900 text-white dark:bg-white dark:text-zinc-900">
          <ShieldCheck className="size-4.5" />
        </div>
        <div className="min-w-0">
          <div className="text-[14px] font-semibold tracking-tight">Sentinel</div>
          <StatusLine status={status} offline={offline} />
        </div>
      </div>

      <nav className="space-y-0.5 px-2 pb-2">
        <NavLink href={seenHash()} active={route.view === "seen"} icon={<FolderTree className="size-4" />} label="What AI has seen" />
        <NavLink href="#/alerts" active={route.view === "alerts"} icon={<Bell className="size-4" />} label="Protected hits" badge={alertCount} />
        <NavLink href="#/rules" active={route.view === "rules"} icon={<ScrollText className="size-4" />} label="Rules" />
      </nav>

      <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-4">
        <Group title="Running" sessions={running} route={route} empty="No AI tools running" />
        <Group title="Earlier" sessions={ended} route={route} />
      </div>
    </aside>
  );
}

function StatusLine({ status, offline }: { status: Status | null; offline: boolean }) {
  if (offline)
    return (
      <div className="flex items-center gap-1.5 text-[11px] text-rose-600 dark:text-rose-400">
        <span className="inline-flex size-2 rounded-full bg-rose-500" />
        Can't reach Sentinel
      </div>
    );
  if (!status) return <div className="text-[11px] text-zinc-500">Connecting…</div>;
  const label =
    status.mode === "live"
      ? status.watching
        ? "Watching"
        : "Not watching"
      : status.mode === "demo"
        ? "Demo data"
        : status.mode === "replay"
          ? "Replay"
          : status.mode === "run"
            ? "Launched by sentinel run"
            : "History only";
  const tone = status.mode === "live" && !status.watching ? "bg-rose-500" : status.watching ? "bg-emerald-500" : "bg-zinc-400";
  return (
    <div className="flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400" title={status.message ?? undefined}>
      <span className="relative flex size-2">
        {status.watching && <span className={`absolute inline-flex size-full motion-safe:animate-ping rounded-full opacity-60 ${tone}`} />}
        <span className={`relative inline-flex size-2 rounded-full ${tone}`} />
      </span>
      {label}
      {status.unparsed > 0 && (
        <span
          className="text-amber-600 dark:text-amber-400"
          title="Some events from the OS couldn't be read, so accesses may be missing. After an OS update this can mean its event format changed."
        >
          · {n(status.unparsed)} unreadable
        </span>
      )}
    </div>
  );
}

function NavLink({ href, active, icon, label, badge }: { href: string; active: boolean; icon: React.ReactNode; label: string; badge?: number }) {
  return (
    <a
      href={href}
      aria-current={active ? "page" : undefined}
      className={`flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-[13px] ${
        active ? "bg-white font-medium shadow-sm ring-1 ring-zinc-200 dark:bg-zinc-800 dark:ring-zinc-700" : "text-zinc-600 hover:bg-zinc-100 dark:text-zinc-300 dark:hover:bg-zinc-800/60"
      }`}
    >
      {icon}
      <span className="flex-1">{label}</span>
      {badge ? <span className="rounded-full bg-rose-500 px-1.5 text-[10px] font-semibold text-white tabular-nums">{n(badge)}</span> : null}
    </a>
  );
}

function Group({ title, sessions, route, empty }: { title: string; sessions: SessionSummary[]; route: Route; empty?: string }) {
  if (sessions.length === 0 && !empty) return null;
  return (
    <div className="mt-3">
      <div className="px-2.5 pb-1 text-[11px] font-medium tracking-wide text-zinc-400 uppercase">{title}</div>
      {sessions.length === 0 && <div className="px-2.5 py-2 text-[12px] text-zinc-400">{empty}</div>}
      <div className="space-y-0.5">
        {sessions.map((s) => (
          <SessionItem key={s.id} s={s} active={route.view === "session" && route.id === s.id} />
        ))}
      </div>
    </div>
  );
}

function SessionItem({ s, active }: { s: SessionSummary; active: boolean }) {
  const changes = (s.totals.write ?? 0) + (s.totals.create ?? 0) + (s.totals.delete ?? 0) + (s.totals.rename ?? 0);
  return (
    <a
      href={sessionHash(s.id)}
      aria-current={active ? "page" : undefined}
      className={`flex gap-2.5 rounded-lg px-2.5 py-2 ${active ? "bg-white shadow-sm ring-1 ring-zinc-200 dark:bg-zinc-800 dark:ring-zinc-700" : "hover:bg-zinc-100 dark:hover:bg-zinc-800/60"}`}
    >
      <AgentBadge agent={s.agent} />
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5">
          <span className="truncate font-medium">{s.agent}</span>
          {s.paused && <span className="rounded bg-amber-500 px-1 text-[10px] font-semibold text-white">PAUSED</span>}
          {s.ended_at === null && !s.paused && (
            <>
              <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
              <span className="sr-only">running</span>
            </>
          )}
        </div>
        <div className="truncate text-[12px] text-zinc-500 dark:text-zinc-400">{s.cwd ? basename(s.cwd) : s.command.join(" ")}</div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11px] whitespace-nowrap text-zinc-400">
          <span>{ago(s.started_at)}</span>
          <span>{count(s.paths, "path")}</span>
          {changes > 0 && <span className="text-amber-600 dark:text-amber-400">{count(changes, "change")}</span>}
          {s.alerts > 0 && <span className="font-medium text-rose-600 dark:text-rose-400">{n(s.alerts)} protected</span>}
        </div>
      </div>
    </a>
  );
}
