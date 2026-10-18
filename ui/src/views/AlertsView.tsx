import type { Access, SessionSummary } from "../lib/api";
import { ago, basename, n } from "../lib/format";
import { Feed } from "../components/Feed";

export function AlertsView({ alerts, total, sessions, home }: { alerts: Access[]; total: number; sessions: SessionSummary[]; home: string | null }) {
  const byId = new Map(sessions.map((s) => [s.id, s]));
  return (
    <div className="flex h-full min-w-0 flex-1 flex-col">
      <header className="border-b border-zinc-200 px-6 py-5 dark:border-zinc-800">
        <h1 className="text-[17px] font-semibold tracking-tight">Protected hits</h1>
        <p className="text-zinc-500">
          Every time an AI tool touched something on your protected list, newest first.
          {total > alerts.length && ` Showing the newest ${n(alerts.length)} of ${n(total)}.`}
        </p>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-3xl">
          <Feed
            items={alerts}
            home={home}
            showSession={(id) => {
              const s = byId.get(id);
              return s ? `${s.agent}${s.cwd ? ` in ${basename(s.cwd)}` : ""} · started ${ago(s.started_at)}` : null;
            }}
          />
        </div>
      </div>
    </div>
  );
}
