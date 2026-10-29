import { Check, Globe, Loader2, X } from "lucide-react";
import { useState } from "react";
import { api, failureReason, type HeldConnection } from "../lib/api";
import { ago } from "../lib/format";

type Verdict = "allow" | "deny";

/** Connections `sentinel run` is holding: the agent waits until one is allowed or refused. */
export function HeldBanner({ held, agentOf, offline, onAnswered }: { held: HeldConnection[]; agentOf: (sessionId: string) => string; offline: boolean; onAnswered: () => void }) {
  // The request in flight, so the clicked button can show a spinner.
  const [busy, setBusy] = useState<{ id: number; verdict: Verdict } | null>(null);
  // What went wrong, and for which connection: the banner stays mounted when nothing is held.
  const [error, setError] = useState<{ id: number; text: string } | null>(null);
  if (held.length === 0) return null;
  const answer = async (id: number, verdict: Verdict) => {
    setBusy({ id, verdict });
    setError(null);
    try {
      await api.answerConnection(id, verdict);
    } catch (e) {
      setError({ id, text: `Couldn't ${verdict === "allow" ? "allow" : "refuse"} the connection: ${failureReason(e)}` });
    } finally {
      setBusy(null);
      // Show the outcome, or that it was no longer waiting.
      onAnswered();
    }
  };
  const icon = (h: HeldConnection, verdict: Verdict) =>
    busy?.id === h.id && busy.verdict === verdict ? <Loader2 className="size-3.5 motion-safe:animate-spin" aria-hidden="true" /> : verdict === "allow" ? <Check className="size-3.5" aria-hidden="true" /> : <X className="size-3.5" aria-hidden="true" />;
  return (
    <div className="space-y-2 border-b border-amber-300 bg-amber-50 px-6 py-3 dark:border-amber-700/60 dark:bg-amber-950/40">
      {held.map((h) => (
        <div key={h.id} className="flex flex-wrap items-center gap-3">
          <Globe className="size-5 shrink-0 text-amber-600" aria-hidden="true" />
          <div className="min-w-0 flex-1">
            {/* Only this line is announced: the "Asked …" line below changes every few seconds. */}
            <div role="alert" className="font-medium text-amber-900 dark:text-amber-200">
              {agentOf(h.session_id)} wants to connect to <span className="font-mono">{h.target}</span>
            </div>
            <div className="text-[12px] text-amber-800/80 dark:text-amber-300/80">Asked {ago(h.since)}. It has not been used in this run yet; the connection stays closed until you decide.</div>
          </div>
          <button disabled={busy?.id === h.id || offline} onClick={() => answer(h.id, "allow")} className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-900 px-3 py-1.5 font-medium text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900 dark:hover:bg-zinc-200">
            {icon(h, "allow")} Allow
          </button>
          <button disabled={busy?.id === h.id || offline} onClick={() => answer(h.id, "deny")} className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 px-3 py-1.5 font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950">
            {icon(h, "deny")} Refuse
          </button>
        </div>
      ))}
      {error && held.some((h) => h.id === error.id) && (
        <div role="alert" className="text-[12px] text-rose-600 dark:text-rose-400">
          {error.text}
        </div>
      )}
    </div>
  );
}
