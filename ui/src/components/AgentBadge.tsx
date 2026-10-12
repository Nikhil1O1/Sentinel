const COLORS: Record<string, string> = {
  "Claude Code": "from-orange-400 to-amber-600",
  Claude: "from-orange-400 to-amber-600",
  Codex: "from-zinc-500 to-zinc-800",
  ChatGPT: "from-emerald-400 to-teal-700",
  Antigravity: "from-sky-400 to-indigo-600",
  "Gemini CLI": "from-blue-400 to-violet-600",
};

export function AgentBadge({ agent, size = "md" }: { agent: string; size?: "sm" | "md" | "lg" }) {
  const initials = agent
    .split(/\s+/)
    .map((w) => w[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  const dims = size === "lg" ? "size-10 text-sm rounded-xl" : size === "sm" ? "size-6 text-[10px] rounded-md" : "size-8 text-xs rounded-lg";
  return (
    <div className={`grid shrink-0 place-items-center bg-gradient-to-br font-semibold text-white shadow-sm ${dims} ${COLORS[agent] ?? "from-zinc-400 to-zinc-600"}`}>
      {initials}
    </div>
  );
}
