// Types mirror the JSON from the `sentinel` web API (sentinel-model and
// sentinel-core); keep them in sync with the Rust side.

export type AccessKind = "list" | "read" | "write" | "create" | "delete" | "rename" | "exec";
export type RuleAction = "alert" | "pause" | "block";

export const KINDS: AccessKind[] = ["list", "read", "write", "create", "delete", "rename", "exec"];

export interface RuleHit {
  rule: string;
  action: RuleAction;
}

export interface SessionInfo {
  id: string;
  agent: string;
  root_pid: number;
  executable: string;
  command: string[];
  cwd: string | null;
  started_at: number;
  ended_at: number | null;
  joined_late: boolean;
}

export interface Access {
  session_id: string;
  ts: number;
  pid: number;
  process: string;
  kind: AccessKind;
  path: string;
  to_path: string | null;
  is_dir: boolean;
  protected: RuleHit | null;
  /** The OS refused it before it happened (Linux block rules). */
  refused?: boolean;
}

export interface SessionSummary extends SessionInfo {
  paths: number;
  totals: Partial<Record<AccessKind, number>>;
  alerts: number;
  processes: number;
  live_processes: number;
  paused: Access | null;
}

export interface ProcessInfo {
  session_id: string;
  pid: number;
  ppid: number;
  executable: string;
  command: string[];
  started_at: number;
  exited_at: number | null;
}

export interface PathEntry {
  path: string;
  counts: Partial<Record<AccessKind, number>>;
  first_ts: number;
  last_ts: number;
  is_dir: boolean;
  protected: string | null;
  refused?: boolean;
  processes: string[];
}

export interface SessionDetail {
  summary: SessionSummary;
  processes: ProcessInfo[];
  paths: PathEntry[];
  recent: Access[];
  alerts: Access[];
}

export interface Status {
  mode: "live" | "replay" | "demo" | "journal";
  watching: boolean;
  message: string | null;
  freeze_enabled: boolean;
  unparsed: number;
  version: string;
  platform: string;
}

export interface Rules {
  home: string;
  replace_defaults: boolean;
  agent: { name: string; match: string[] }[];
  protect: { name: string; paths: string[]; except: string[]; action: RuleAction }[];
  ignore: string[];
}

export type LiveEvent =
  | ({ type: "session_started" } & SessionInfo)
  | { type: "session_ended"; session_id: string; ts: number }
  | ({ type: "process_started" } & ProcessInfo)
  | { type: "process_exited"; session_id: string; pid: number; ts: number }
  | ({ type: "access" } & Access)
  | { type: "session_paused"; session_id: string; ts: number; access: Access }
  | { type: "session_resumed"; session_id: string; ts: number; how: string }
  | { type: "sensor_status"; running: boolean; message: string | null };

export class Unauthorized extends Error {}
export class NotFound extends Error {}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { credentials: "same-origin" });
  if (res.status === 401) throw new Unauthorized();
  if (res.status === 404) throw new NotFound();
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  return res.json() as Promise<T>;
}

export const api = {
  status: () => getJson<Status>("/api/status"),
  sessions: () => getJson<SessionSummary[]>("/api/sessions"),
  session: (id: string) => getJson<SessionDetail>(`/api/sessions/${id}`),
  alerts: () => getJson<Access[]>("/api/alerts"),
  rules: () => getJson<Rules>("/api/rules"),
  /** Resume or kill the pause on the access at `pausedAt`; refused if the session has since paused on another. */
  async release(id: string, how: "resume" | "kill", pausedAt: number) {
    const res = await fetch(`/api/sessions/${id}/${how}?paused_at=${pausedAt}`, { method: "POST", credentials: "same-origin" });
    if (!res.ok) throw new Error(await res.text());
  },
};
