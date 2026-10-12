// UI-side view of the ledger. Mirrors the planned SQLite schema, flattened per
// session so views don't need joins.

export type Agent = "claude" | "agy";

export type Action = "blocked" | "redacted" | "allowed_once" | "allowed_session";

export type Severity = "critical" | "high" | "medium";

export interface SentFile {
  path: string;
  /** How we know it was sent: a tool call naming it, or its lines found in the payload. */
  source: "tool_use" | "content_match";
  /** The tool that pulled it in, e.g. "Read", "Edit", "Bash · cat". */
  via: string;
  /** Fraction of the file's lines present in the payload (0–1). */
  coverage: number;
  /** The request carrying it was blocked, so it never left the machine. */
  blocked?: boolean;
}

export interface OpenedFile {
  path: string;
  sensitive?: boolean;
}

export interface Turn {
  id: string;
  startedAt: number;
  endedAt?: number;
  prompt: string;
  model: string;
  requests: number;
  bytesOut: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  costUsd: number;
  sent: SentFile[];
  /** Opened by the agent's processes during this turn but never sent ("ghost reads"). */
  ghost: OpenedFile[];
  findingIds: string[];
}

export interface Finding {
  id: string;
  ts: number;
  turnId: string;
  requestId: string;
  rule: string;
  label: string;
  severity: Severity;
  masked: string;
  /** Where in the payload, in words. */
  location: string;
  host: string;
  action: Action;
}

export interface FileRecord {
  path: string;
  status: "sent" | "partial" | "ghost" | "blocked";
  opens: number;
  sensitive?: boolean;
  firstSentTurnId?: string;
  coverage?: number;
  bytes: number;
}

export interface NetRequest {
  id: string;
  ts: number;
  method: string;
  host: string;
  path: string;
  status?: number;
  bytesOut: number;
  bytesIn: number;
  durationMs: number;
  /** False when the host is outside the inspection allowlist: metadata only. */
  inspected: boolean;
  model?: string;
  tokens?: number;
  costUsd?: number;
  decision?: "forwarded" | "blocked" | "redacted";
  turnId?: string;
}

export interface Session {
  id: string;
  agent: Agent;
  command: string;
  cwd: string;
  pid: number;
  startedAt: number;
  endedAt?: number;
  live: boolean;
  /** Set when traffic couldn't be decrypted for this agent. */
  inspectionNote?: string;
  turns: Turn[];
  findings: Finding[];
  files: FileRecord[];
  requests: NetRequest[];
}

export interface SessionTotals {
  prompts: number;
  requests: number;
  bytesOut: number;
  tokens: number;
  cacheReadTokens: number;
  costUsd: number;
  findings: number;
  blocked: number;
  ghostReads: number;
  sensitiveReads: number;
}

export function totals(s: Session): SessionTotals {
  const sum = (f: (t: Turn) => number) => s.turns.reduce((n, t) => n + f(t), 0);
  return {
    prompts: s.turns.length,
    requests: s.requests.length,
    bytesOut: s.requests.reduce((n, r) => n + r.bytesOut, 0),
    tokens: sum((t) => t.inputTokens + t.outputTokens + t.cacheReadTokens + t.cacheWriteTokens),
    cacheReadTokens: sum((t) => t.cacheReadTokens),
    costUsd: sum((t) => t.costUsd),
    findings: s.findings.length,
    blocked: s.findings.filter((f) => f.action === "blocked").length,
    ghostReads: s.files.filter((f) => f.status === "ghost").length,
    sensitiveReads: s.files.filter((f) => f.sensitive).length,
  };
}
