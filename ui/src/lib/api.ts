// Types mirror the JSON from the `sentinel` web API (sentinel-model and
// sentinel-core); keep them in sync with the Rust side.

export type AccessKind = "list" | "read" | "write" | "create" | "delete" | "rename" | "exec" | "connect";
export type RuleAction = "alert" | "pause" | "block";

export const KINDS: AccessKind[] = ["list", "read", "write", "create", "delete", "rename", "exec", "connect"];

/** The kinds that act on files and folders, as opposed to `connect`, whose path is `host:port`. */
export const FILE_KINDS: AccessKind[] = KINDS.filter((k) => k !== "connect");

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
  /** The file's size in bytes, when it was read and the OS reports it. */
  size?: number;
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
  mode: "live" | "replay" | "demo" | "journal" | "run";
  watching: boolean;
  message: string | null;
  freeze_enabled: boolean;
  unparsed: number;
  version: string;
  platform: string;
}

/** A network connection `sentinel run` is holding until it is allowed or refused. */
export interface HeldConnection {
  id: number;
  /** `host:port`. */
  target: string;
  session_id: string;
  since: number;
}

export interface Rules {
  home: string;
  replace_defaults: boolean;
  preset: "relaxed" | "standard" | "strict";
  agent: { name: string; match: string[] }[];
  protect: { name: string; paths: string[]; except: string[]; action: RuleAction; kinds?: AccessKind[] }[];
  ignore: string[];
  /** What an agent started with `sentinel run` may reach. */
  network: { allow: string[] };
}

/** What a file is, from its path; the order matches the server's. */
export type Category = "secret" | "document" | "image" | "video" | "audio" | "message" | "browser" | "code" | "system" | "other";
export const CATEGORIES: Category[] = ["secret", "document", "image", "video", "audio", "message", "browser", "code", "system", "other"];

/** What one AI tool did to a path. */
export interface SeenTouch {
  agent: string;
  /** The path is outside the folder the session was started in. */
  outside: boolean;
  kinds: AccessKind[];
  first_ts: number;
  last_ts: number;
  count: number;
}

export interface SeenFile {
  category: Category;
  kinds: AccessKind[];
  size: number | null;
  /** The rule that matched when it was touched. */
  rule: string | null;
  refused: boolean;
  /** Deleted or renamed away. */
  gone: boolean;
  /** The last session to touch it, which may no longer be in the session list. */
  session: string;
  touches: SeenTouch[];
}

export interface CategoryTotals {
  files: number;
  bytes: number;
}

/** A file or folder some AI tool touched, with totals for what is under it. */
export interface SeenNode {
  name: string;
  path: string;
  is_dir: boolean;
  files: number;
  bytes: number;
  /** Files whose size isn't known: counted, but they take no area by bytes. */
  unknown_size: number;
  /** Folders that were looked into without their files being opened. */
  listed: number;
  changed: number;
  /** Files that matched a protected rule when they were touched. */
  hit: number;
  first_ts: number;
  last_ts: number;
  agents: string[];
  categories: Partial<Record<Category, CategoryTotals>>;
  /** The rule that covers this path now, which may be newer than the touch. */
  covered: RuleHit | null;
  file: SeenFile | null;
  children: SeenNode[];
  /** What the folder holds beyond `children`. */
  more: { count: number; files: number; bytes: number } | null;
}

export interface SeenResponse {
  path: string;
  /** When the history begins. */
  since: number | null;
  /** Paths not kept, to stay within memory. */
  trimmed: number;
  generation: number;
  agents: string[];
  node: SeenNode;
}

export interface RuleSnippet {
  /** A `[[protect]]` entry to paste into the config file. */
  toml: string;
  covered: RuleHit | null;
  is_dir: boolean;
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

/** Why a request failed, for the person looking at the page. A refusal carries the server's words; `fetch` rejects with a `TypeError` only when Sentinel can't be reached at all. */
export function failureReason(e: unknown): string {
  if (e instanceof TypeError) return "Sentinel can't be reached. Check that it is still running, then try again.";
  return e instanceof Error ? e.message : String(e);
}

export const api = {
  status: () => getJson<Status>("/api/status"),
  sessions: () => getJson<SessionSummary[]>("/api/sessions"),
  session: (id: string) => getJson<SessionDetail>(`/api/sessions/${id}`),
  alerts: () => getJson<Access[]>("/api/alerts"),
  rules: () => getJson<Rules>("/api/rules"),
  connections: () => getJson<HeldConnection[]>("/api/connections"),
  /** Everything AI tools touched; `query` comes from `seenQuery`. */
  seen: (query: string) => getJson<SeenResponse>(`/api/seen?${query}`),
  seenSearch: (query: string) => getJson<SeenNode[]>(`/api/seen/search?${query}`),
  /** A rule that would protect `path`, to paste into the config file. */
  seenRule: (path: string, action: RuleAction) => getJson<RuleSnippet>(`/api/seen/rule?path=${encodeURIComponent(path)}&action=${action}`),
  /** Let a held connection through, or refuse it (and the host for the rest of the run). */
  async answerConnection(id: number, verdict: "allow" | "deny") {
    const res = await fetch(`/api/connections/${id}/${verdict}`, { method: "POST", credentials: "same-origin" });
    if (!res.ok) throw new Error(await res.text());
  },
  /** Resume or kill the pause on the access at `pausedAt`; refused if the session has since paused on another. */
  async release(id: string, how: "resume" | "kill", pausedAt: number) {
    const res = await fetch(`/api/sessions/${id}/${how}?paused_at=${pausedAt}`, { method: "POST", credentials: "same-origin" });
    if (!res.ok) throw new Error(await res.text());
  },
};
