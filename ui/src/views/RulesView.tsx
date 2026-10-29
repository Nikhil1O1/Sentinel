import { Bot, EyeOff, ShieldAlert } from "lucide-react";
import type { Rules } from "../lib/api";

const ACTION: Record<string, string> = {
  alert: "bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200",
  pause: "bg-amber-100 text-amber-800 dark:bg-amber-900/60 dark:text-amber-200",
  block: "bg-rose-100 text-rose-800 dark:bg-rose-900/60 dark:text-rose-200",
};

export function RulesView({ rules }: { rules: Rules | null }) {
  if (!rules) return <div className="p-6 text-zinc-400">Loading…</div>;
  return (
    <div className="h-full min-w-0 flex-1 overflow-y-auto">
      <div className="mx-auto max-w-4xl space-y-8 px-6 py-6">
        <div>
          <h1 className="text-[17px] font-semibold tracking-tight">Rules</h1>
          <p className="text-zinc-500">
            Edit <span className="font-mono">~/.config/sentinel/config.toml</span> to add your own, then restart Sentinel. <span className="font-mono">~</span> is{" "}
            <span className="font-mono">{rules.home}</span>.
          </p>
        </div>

        <Section icon={<ShieldAlert className="size-4 text-rose-500" />} title="Protected" note="Alert: record and flag. Pause: freeze the AI tool until you decide. Block: refuse where the OS allows it.">
          <div className="grid gap-2 md:grid-cols-2">
            {rules.protect.map((r) => (
              <div key={r.name} className="rounded-xl border border-zinc-200 p-3 dark:border-zinc-800">
                <div className="flex items-center justify-between">
                  <span className="font-medium">
                    {r.name}
                    {r.kinds?.length ? <span className="ml-1.5 text-[11px] font-normal text-zinc-500">only on {r.kinds.join(", ")}</span> : null}
                  </span>
                  <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${ACTION[r.action]}`}>{r.action}</span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {r.paths.map((p) => (
                    <code key={p} className="rounded bg-zinc-100 px-1.5 py-0.5 text-[11px] dark:bg-zinc-800">{p}</code>
                  ))}
                  {r.except.map((p) => (
                    <code key={p} className="rounded px-1.5 py-0.5 text-[11px] text-zinc-400 line-through">{p}</code>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </Section>

        <Section icon={<Bot className="size-4 text-sky-500" />} title="AI tools watched" note="A program matching one of these starts a session; everything it launches joins it.">
          <div className="flex flex-wrap gap-2">
            {rules.agent.map((a) => (
              <div key={a.name} className="rounded-lg border border-zinc-200 px-2.5 py-1.5 dark:border-zinc-800" title={a.match.join("\n")}>
                {a.name}
              </div>
            ))}
          </div>
        </Section>

        <Section icon={<EyeOff className="size-4 text-zinc-400" />} title="Ignored" note="System and cache paths not recorded, unless they are also protected.">
          <div className="flex flex-wrap gap-1">
            {rules.ignore.map((p) => (
              <code key={p} className="rounded bg-zinc-100 px-1.5 py-0.5 text-[11px] text-zinc-500 dark:bg-zinc-800">{p}</code>
            ))}
          </div>
        </Section>
      </div>
    </div>
  );
}

function Section({ icon, title, note, children }: { icon: React.ReactNode; title: string; note: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="mb-1 flex items-center gap-2 font-semibold">
        {icon}
        {title}
      </div>
      <p className="mb-3 text-[12px] text-zinc-500">{note}</p>
      {children}
    </section>
  );
}
