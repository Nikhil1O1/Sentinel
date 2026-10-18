import { CirclePause, ListTree, Play, Skull, Terminal } from "lucide-react";
import { useState } from "react";
import { api, type SessionDetail, type Status } from "../lib/api";
import { duration, n, tildify, time } from "../lib/format";
import { AgentBadge } from "../components/AgentBadge";
import { Feed } from "../components/Feed";
import { FolderMap } from "../components/FolderMap";
import { KIND_META } from "../components/kinds";

/** `onChanged` runs after a resume or kill, so the page shows the outcome without waiting for the live stream. */
export function SessionView({ detail, home, status, offline, now, onChanged }: { detail: SessionDetail; home: string | null; status: Status | null; offline: boolean; now: number; onChanged: () => void }) {
  const s = detail.summary;
  const [tab, setTab] = useState<"map" | "processes">("map");
  const running = s.ended_at === null;
  const changes = (s.totals.write ?? 0) + (s.totals.create ?? 0) + (s.totals.delete ?? 0) + (s.totals.rename ?? 0);

  return (
    <div className="flex h-full min-w-0 flex-1 flex-col">
      <header className="border-b border-zinc-200 px-6 pt-5 pb-4 dark:border-zinc-800">
        <div className="flex items-start gap-3">
          <AgentBadge agent={s.agent} size="lg" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <h1 className="text-[17px] font-semibold tracking-tight">{s.agent}</h1>
              {s.paused ? (
                <Pill tone="amber">Paused</Pill>
              ) : running ? (
                <Pill tone="emerald">Running · {s.live_processes} {s.live_processes === 1 ? "process" : "processes"}</Pill>
              ) : (
                <Pill tone="zinc">Ended</Pill>
              )}
              {s.joined_late && <Pill tone="zinc">Joined late: earlier activity missing</Pill>}
            </div>
            <div className="mt-0.5 truncate font-mono text-[12px] text-zinc-500">{s.cwd ? tildify(s.cwd, home) : "no working directory"}</div>
            <div className="mt-0.5 truncate text-[12px] text-zinc-400">
              <span className="font-mono">{s.command.join(" ")}</span> · pid {s.root_pid} · started {time(s.started_at)} · {duration(s.started_at, s.ended_at ?? now)}
            </div>
          </div>
        </div>

        {s.paused && <PausedBanner detail={detail} home={home} freezes={status?.freeze_enabled ?? false} offline={offline} onChanged={onChanged} />}

        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
          <Stat label="Paths touched" value={n(s.paths)} />
          <Stat label="Folders listed" value={n(s.totals.list)} kind="list" />
          <Stat label="Files read" value={n(s.totals.read)} kind="read" />
          <Stat label="Changes" value={n(changes)} kind="write" />
          <Stat label="Protected hits" value={n(s.alerts)} alert={s.alerts > 0} />
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        <section className="flex min-w-0 flex-1 flex-col">
          <div className="flex gap-1 border-b border-zinc-200 px-4 pt-2 dark:border-zinc-800">
            <Tab active={tab === "map"} onClick={() => setTab("map")} icon={<ListTree className="size-4" />} label="Folder map" />
            <Tab active={tab === "processes"} onClick={() => setTab("processes")} icon={<Terminal className="size-4" />} label={`Processes (${n(s.processes)})`} />
          </div>
          {tab === "map" ? <FolderMap paths={detail.paths} home={home} /> : <Processes detail={detail} />}
        </section>
        <aside className="hidden w-[380px] shrink-0 flex-col border-l border-zinc-200 lg:flex dark:border-zinc-800">
          <div className="flex items-center justify-between border-b border-zinc-200 px-4 py-2.5 dark:border-zinc-800">
            <span className="font-medium">Activity</span>
            {running && (
              <span className="flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-emerald-400">
                <span className="size-1.5 animate-pulse rounded-full bg-emerald-500" /> live
              </span>
            )}
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            <Feed items={detail.recent} home={home} />
          </div>
        </aside>
      </div>
    </div>
  );
}

function PausedBanner({ detail, home, freezes, offline, onChanged }: { detail: SessionDetail; home: string | null; freezes: boolean; offline: boolean; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const access = detail.summary.paused!;
  const act = async (how: "resume" | "kill") => {
    setBusy(true);
    setError(null);
    try {
      await api.release(detail.summary.id, how, access.ts);
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
      // Show the result, or the pause that replaced the one shown here.
      onChanged();
    }
  };
  return (
    <div className="mt-4 flex flex-wrap items-center gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 dark:border-amber-700/60 dark:bg-amber-950/40">
      <CirclePause className="size-5 shrink-0 text-amber-600" />
      <div className="min-w-0 flex-1">
        <div className="font-medium text-amber-900 dark:text-amber-200">
          {freezes ? "Frozen" : "Would be frozen"}: {access.process} {KIND_META[access.kind].verb}{" "}
          <span className="font-mono">{tildify(access.path, home)}</span>
        </div>
        <div className="text-[12px] text-amber-800/80 dark:text-amber-300/80">
          Protected by “{access.protected?.rule}”. {freezes ? "All of this session's processes are stopped until you decide." : "Freezing is off in this mode."}
        </div>
        {error && <div className="mt-1 text-[12px] text-rose-600">{error}</div>}
      </div>
      <button disabled={busy || offline} onClick={() => act("resume")} className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-900 px-3 py-1.5 font-medium text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900">
        <Play className="size-3.5" /> Resume
      </button>
      <button disabled={busy || offline} onClick={() => act("kill")} className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 px-3 py-1.5 font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950">
        <Skull className="size-3.5" /> Stop it
      </button>
    </div>
  );
}

function Processes({ detail }: { detail: SessionDetail }) {
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <table className="w-full text-left">
        <thead className="sticky top-0 bg-white text-[11px] text-zinc-400 uppercase dark:bg-zinc-950">
          <tr>
            <th className="px-4 py-2 font-medium">pid</th>
            <th className="px-2 py-2 font-medium">parent</th>
            <th className="px-2 py-2 font-medium">command</th>
            <th className="px-2 py-2 font-medium">started</th>
            <th className="px-4 py-2 font-medium">ended</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-100 font-mono text-[12px] dark:divide-zinc-800">
          {detail.processes.map((p, i) => (
            <tr key={`${p.pid}-${i}`}>
              <td className="px-4 py-1.5 tabular-nums">{p.pid}</td>
              <td className="px-2 py-1.5 text-zinc-400 tabular-nums">{p.ppid}</td>
              <td className="max-w-0 truncate px-2 py-1.5" title={p.command.join(" ") || p.executable}>
                {p.command.join(" ") || p.executable}
              </td>
              <td className="px-2 py-1.5 text-zinc-500">{time(p.started_at)}</td>
              <td className="px-4 py-1.5 text-zinc-500">{p.exited_at ? time(p.exited_at) : <span className="text-emerald-600">running</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {detail.processes.length < detail.summary.processes && (
        <p className="px-4 py-3 text-[12px] text-zinc-400">
          Showing the newest {n(detail.processes.length)} of {n(detail.summary.processes)}; older finished processes aren't kept.
        </p>
      )}
    </div>
  );
}

function Stat({ label, value, kind, alert }: { label: string; value: string; kind?: keyof typeof KIND_META; alert?: boolean }) {
  return (
    <div className={`rounded-xl border px-3 py-2 ${alert ? "border-rose-200 bg-rose-50 dark:border-rose-900 dark:bg-rose-950/40" : "border-zinc-200 dark:border-zinc-800"}`}>
      <div className="flex items-center gap-1.5 text-[11px] text-zinc-500">
        {kind && <span className={`size-2 rounded-full ${KIND_META[kind].dot}`} />}
        {label}
      </div>
      <div className={`mt-0.5 text-[20px] font-semibold tracking-tight tabular-nums ${alert ? "text-rose-600 dark:text-rose-400" : ""}`}>{value}</div>
    </div>
  );
}

function Pill({ tone, children }: { tone: "amber" | "emerald" | "zinc"; children: React.ReactNode }) {
  const tones = {
    amber: "bg-amber-100 text-amber-800 dark:bg-amber-900/60 dark:text-amber-200",
    emerald: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200",
    zinc: "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300",
  };
  return <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${tones[tone]}`}>{children}</span>;
}

function Tab({ active, onClick, icon, label }: { active: boolean; onClick: () => void; icon: React.ReactNode; label: string }) {
  return (
    <button
      onClick={onClick}
      className={`-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 ${active ? "border-zinc-900 font-medium dark:border-white" : "border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"}`}
    >
      {icon}
      {label}
    </button>
  );
}
