import { Check, Copy, FolderOpen, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useEffect, useRef, useState } from "react";
import { api, type AccessKind, type RuleAction, type RuleSnippet, type SeenNode, type SessionSummary } from "../lib/api";
import { bytes, count, tildify, when } from "../lib/format";
import { sessionHash } from "../lib/route";
import { dominant } from "../lib/seen";
import { AgentBadge } from "./AgentBadge";
import { CATEGORY_META } from "./categories";
import { KIND_META } from "./kinds";

const ACTIONS: { id: RuleAction; label: string; help: string }[] = [
  { id: "alert", label: "Alert", help: "Show it in Protected hits" },
  { id: "pause", label: "Pause", help: "Freeze the AI tool until you decide" },
  { id: "block", label: "Block", help: "Refuse the access where the system allows" },
];

const verbs = (kinds: AccessKind[]) => kinds.map((k) => KIND_META[k].verb).join(", ");

/**
 * What happened to the selected file or folder, and a rule to protect it.
 * The page never edits the config: it shows the entry to paste.
 */
export function SeenDetail({ node, home, sessions, now, onOpen, onError }: { node: SeenNode | null; home: string | null; sessions: SessionSummary[]; now: number; onOpen: (path: string) => void; onError: (e: unknown) => void }) {
  if (!node) {
    return <div className="grid flex-1 place-items-center px-6 text-center text-zinc-400">Select a block or a row to see which AI tools touched it, and when.</div>;
  }
  const file = node.file;
  const cat = dominant(node);
  const meta = cat ? CATEGORY_META[cat] : null;
  const Icon = node.is_dir ? FolderOpen : (meta?.icon ?? FolderOpen);
  const session = file ? sessions.find((s) => s.id === file.session) : undefined;
  const hot = node.is_dir ? node.hit > 0 : file?.rule != null;
  const categories = Object.entries(node.categories) as [keyof typeof CATEGORY_META, { files: number; bytes: number }][];

  return (
    <div className="grid min-h-0 flex-1 content-start gap-x-6 gap-y-4 overflow-y-auto px-5 py-4 md:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
      <section aria-label="What happened" className="min-w-0">
        <div className="flex items-start gap-2.5">
          <div className={`mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg ${node.is_dir ? "bg-sky-100 text-sky-700 dark:bg-sky-950 dark:text-sky-300" : (meta?.block ?? "bg-zinc-200")}`}>
            <Icon className="size-4" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <h2 className="truncate text-[15px] font-semibold tracking-tight">{node.name || "/"}</h2>
              {!node.is_dir && meta && <Badge variant="secondary">{meta.label}</Badge>}
              {file?.gone && <Badge variant="outline">deleted or moved</Badge>}
              {file?.refused && <Badge>refused</Badge>}
              {hot && (
                <Badge variant="destructive">
                  <ShieldAlert className="size-3" aria-hidden="true" /> {node.is_dir ? `${count(node.hit, "protected file")} inside` : file?.rule}
                </Badge>
              )}
            </div>
            <div className="mt-0.5 break-all font-mono text-[11px] text-zinc-500">{tildify(node.path, home)}</div>
          </div>
          {node.is_dir && (
            <Button type="button" variant="outline" size="sm" onClick={() => onOpen(node.path)}>
              <FolderOpen aria-hidden="true" /> Open
            </Button>
          )}
        </div>

        <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 xl:grid-cols-4">
          {node.is_dir ? (
            <>
              <Fact label="Files seen" value={count(node.files, "file")} />
              <Fact label="Size" value={node.bytes > 0 ? bytes(node.bytes) : "not known"} note={node.unknown_size > 0 ? `${count(node.unknown_size, "file")} without a size` : undefined} />
              <Fact label="Changed" value={count(node.changed, "file")} />
              <Fact label="Looked into" value={count(node.listed, "folder")} />
            </>
          ) : (
            <>
              <Fact label="Size" value={file?.size != null ? bytes(file.size) : "not known"} />
              <Fact label="Seen by" value={count(node.agents.length, "tool")} />
              <Fact label="First seen" value={node.first_ts ? when(node.first_ts, now) : "—"} />
              <Fact label="Last seen" value={node.last_ts ? when(node.last_ts, now) : "—"} />
            </>
          )}
        </dl>

        {node.is_dir && categories.length > 0 && (
          <ul className="mt-3 grid grid-cols-1 gap-x-4 gap-y-1 xl:grid-cols-2" aria-label="What kinds of file">
            {categories.map(([c, t]) => (
              <li key={c} className="flex items-center gap-2 text-[12px]">
                <span className={`size-2.5 shrink-0 rounded-sm ${CATEGORY_META[c].dot}`} aria-hidden="true" />
                <span className="truncate">{CATEGORY_META[c].label}</span>
                <span className="ml-auto text-zinc-500 tabular-nums">
                  {count(t.files, "file")}
                  {t.bytes > 0 ? ` · ${bytes(t.bytes)}` : ""}
                </span>
              </li>
            ))}
          </ul>
        )}

        {file && file.touches.length > 0 && (
          <div className="mt-4">
            <h3 className="text-[11px] font-medium text-zinc-400">Who touched it</h3>
            <ul className="mt-1.5 space-y-2">
              {file.touches.map((t, i) => (
                <li key={`${t.agent}-${t.outside}-${i}`} className="flex gap-2.5">
                  <AgentBadge agent={t.agent} size="sm" />
                  <div className="min-w-0 text-[12px]">
                    <div>
                      <span className="font-medium">{t.agent}</span> <span className="text-zinc-500">{verbs(t.kinds)}</span>
                      {t.count > 1 && <span className="text-zinc-400"> · {t.count} times</span>}
                    </div>
                    <div className="text-zinc-400">
                      {t.first_ts === t.last_ts ? when(t.first_ts, now) : `${when(t.first_ts, now)} → ${when(t.last_ts, now)}`}
                      {t.outside && " · outside the folder it was started in"}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-[12px] text-zinc-500">
              {session ? (
                <a href={sessionHash(session.id)} className="font-medium text-zinc-800 underline underline-offset-2 hover:text-zinc-950 dark:text-zinc-200 dark:hover:text-white">
                  Open the last session that touched it
                </a>
              ) : (
                "The last session that touched it is no longer in the list."
              )}
            </p>
          </div>
        )}
        {node.is_dir && node.agents.length > 0 && <p className="mt-3 text-[12px] text-zinc-500">Touched by {node.agents.join(", ")}.</p>}
      </section>

      <Protect key={node.path} node={node} onError={onError} />
    </div>
  );
}

function Fact({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] text-zinc-400">{label}</dt>
      <dd className="truncate text-[13px] font-medium tabular-nums" title={note}>
        {value}
      </dd>
    </div>
  );
}

/** A rule for the config file that protects `node`. Starts closed, and asks the server for the entry once opened. */
function Protect({ node, onError }: { node: SeenNode; onError: (e: unknown) => void }) {
  const [open, setOpen] = useState(false);
  const [action, setAction] = useState<RuleAction>("alert");
  const [snippet, setSnippet] = useState<RuleSnippet | null>(null);
  const [copied, setCopied] = useState<"yes" | "failed" | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);

  useEffect(() => {
    if (!open) return;
    let current = true;
    api
      .seenRule(node.path, action)
      .then((s) => current && setSnippet(s))
      .catch((e) => current && onError(e));
    return () => {
      current = false;
    };
  }, [open, action, node.path, onError]);

  const copy = async () => {
    if (!snippet) return;
    try {
      await navigator.clipboard.writeText(snippet.toml);
      setCopied("yes");
    } catch {
      setCopied("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(null), 2_500);
  };

  const covered = node.covered;
  return (
    <section aria-label="Protect this" className="min-w-0 md:border-l md:border-zinc-200 md:pl-6 dark:md:border-zinc-800">
      <h3 className="flex items-center gap-1.5 text-[11px] font-medium text-zinc-400">
        <Lock className="size-3" aria-hidden="true" /> Protect {node.is_dir ? "this folder" : "this file"}
      </h3>
      {covered ? (
        <p className="mt-1.5 flex items-start gap-1.5 text-[12px] text-emerald-700 dark:text-emerald-400">
          <ShieldCheck className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
          <span>
            Already covered by “{covered.rule}” ({covered.action}).
          </span>
        </p>
      ) : (
        <p className="mt-1.5 text-[12px] text-zinc-500">Not on your protected list, so touching it raises no alert.</p>
      )}
      {!open ? (
        <Button type="button" size="sm" onClick={() => setOpen(true)}>
          <ShieldAlert aria-hidden="true" /> {covered ? "Add another rule" : "Make a rule"}
        </Button>
      ) : (
        <div className="mt-2">
          <ToggleGroup type="single" variant="outline" size="sm" aria-label="What should happen" value={action} onValueChange={(v) => v && setAction(v as typeof action)} className="w-full">
            {ACTIONS.map((a) => (
              <ToggleGroupItem key={a.id} value={a.id} title={a.help} className="flex-1 text-[12px]">
                {a.label}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <p className="mt-1 text-[11px] text-zinc-400">{ACTIONS.find((a) => a.id === action)?.help}.</p>
          <pre tabIndex={0} aria-label="Rule to paste into the config file" className="mt-2 overflow-x-auto rounded-lg border border-zinc-200 bg-zinc-50 p-2.5 font-mono text-[11px] leading-relaxed select-all dark:border-zinc-700 dark:bg-zinc-900">
            {snippet ? snippet.toml : "…"}
          </pre>
          <div className="mt-2 flex items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={copy} disabled={!snippet}>
              {copied === "yes" ? <Check className="text-emerald-600" aria-hidden="true" /> : <Copy aria-hidden="true" />} {copied === "yes" ? "Copied" : "Copy"}
            </Button>
            <span role="status" className="text-[11px] text-rose-600">
              {copied === "failed" ? "Couldn't copy: select the text and copy it." : ""}
            </span>
          </div>
          <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
            Paste it into <span className="font-mono">~/.config/sentinel/config.toml</span>. Agent hooks use it straight away; the background watcher after it restarts. This page never changes your settings.
          </p>
        </div>
      )}
    </section>
  );
}
