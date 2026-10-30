import { ArrowUp, FolderTree, Loader2, ShieldCheck, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, NotFound, type Category, type SeenNode, type SeenResponse, type SessionSummary, type Status } from "../lib/api";
import { bytes, count, n, tildify, when } from "../lib/format";
import { seenHash } from "../lib/route";
import { chain, crumbName, DEFAULT_FILTERS, dominant, findNode, isWithin, parentOf, seenQuery, treeRoot, treeRows, WINDOWS, type Only, type SeenFilters } from "../lib/seen";
import { CATEGORY_META } from "../components/categories";
import { Button } from "@/components/ui/button";
import { Breadcrumb as Crumbs, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Toggle } from "@/components/ui/toggle";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { SeenDetail } from "../components/SeenDetail";
import { SeenTree } from "../components/SeenTree";
import { Treemap } from "../components/Treemap";

const ONLY: { id: Only; label: string; help: string }[] = [
  { id: "all", label: "Everything", help: "Anything an AI tool touched" },
  { id: "read", label: "Read", help: "Files an AI tool opened to read or run" },
  { id: "changed", label: "Changed", help: "Files an AI tool modified, created, deleted or renamed" },
];

/** A tree-pane answer, with the question it answered, so a stale one can be told from a fresh one. */
interface Loaded {
  key: string;
  node: SeenNode;
}

/**
 * Everything AI tools have touched on this machine, across all sessions: a
 * folder tree beside a treemap, with filters, and a way to protect what you
 * find. The filters live in the parent so they survive a visit to a session.
 */
export function SeenView({
  path,
  filters,
  onFilters,
  home,
  status,
  sessions,
  now,
  tick,
  onError,
}: {
  /** The folder in the address; null for the home folder. */
  path: string | null;
  filters: SeenFilters;
  onFilters: (f: SeenFilters) => void;
  home: string | null;
  status: Status | null;
  sessions: SessionSummary[];
  now: number;
  /** Counts up when something new was recorded, so the page asks again. */
  tick: number;
  /** Called with a failed request; must keep the same identity between renders. */
  onError: (e: unknown) => void;
}) {
  const [map, setMap] = useState<SeenResponse | "missing" | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set());
  const [loaded, setLoaded] = useState<ReadonlyMap<string, Loaded>>(() => new Map());

  // The treemap: what is under the folder in the address.
  const mapQuery = seenQuery(filters, { path, depth: "map", now });
  useEffect(() => {
    let current = true;
    api
      .seen(mapQuery)
      .then((r) => current && setMap(r))
      .catch((e) => {
        if (!current) return;
        if (e instanceof NotFound) setMap("missing");
        else onError(e);
      });
    return () => {
      current = false;
    };
  }, [mapQuery, tick, onError]);

  const response = map && map !== "missing" ? map : null;
  const focus = response ? response.path : (path ?? home ?? "/");
  const root = treeRoot(focus, home);

  // The tree opens down to the folder being shown.
  useEffect(() => {
    setExpanded((prev) => {
      const next = new Set(prev);
      for (const p of chain(focus)) if (isWithin(p, root)) next.add(p);
      return next.size === prev.size ? prev : next;
    });
  }, [focus, root]);

  // Each open folder is asked for its own children, and again when the question or the data changes.
  const treeKey = `${seenQuery(filters, { depth: "tree", now })}#${tick}`;
  const keyRef = useRef(treeKey);
  keyRef.current = treeKey;
  const asked = useRef(new Set<string>());
  const wanted = useMemo(() => [root, ...[...expanded].filter((p) => p !== root && isWithin(p, root))], [root, expanded]);
  useEffect(() => {
    for (const p of wanted) {
      const tag = `${treeKey}|${p}`;
      if (loaded.get(p)?.key === treeKey || asked.current.has(tag)) continue;
      asked.current.add(tag);
      api
        .seen(seenQuery(filters, { path: p, depth: "tree", now }))
        .then((r) => {
          if (keyRef.current === treeKey) setLoaded((m) => new Map(m).set(p, { key: treeKey, node: r.node }));
        })
        .catch((e) => {
          if (e instanceof NotFound) setLoaded((m) => (m.has(p) ? new Map([...m].filter(([k]) => k !== p)) : m));
          else onError(e);
        })
        .finally(() => asked.current.delete(tag));
    }
    // `filters` and `now` are in `treeKey`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [treeKey, wanted, loaded, onError]);

  const nodes = useMemo(() => new Map([...loaded].map(([p, l]) => [p, l.node])), [loaded]);
  const rootNode = nodes.get(root);
  const rows = useMemo(() => (rootNode ? treeRows(rootNode, nodes, expanded) : []), [rootNode, nodes, expanded]);

  const lookup = useCallback(
    (p: string): SeenNode | null => {
      if (response) {
        const found = findNode(response.node, p);
        if (found) return found;
      }
      const own = nodes.get(p);
      if (own) return own;
      const above = parentOf(p);
      return (above && nodes.get(above)?.children.find((c) => c.path === p)) || null;
    },
    [response, nodes],
  );

  const open = useCallback((p: string) => {
    setSelected(null);
    location.hash = seenHash(p);
  }, []);
  const toggle = useCallback((p: string, on: boolean) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (on) next.add(p);
      else next.delete(p);
      return next;
    });
  }, []);
  const up = useCallback(() => {
    const above = parentOf(focus);
    if (above) open(above);
  }, [focus, open]);

  const mapNode = response ? response.node : null;
  const shownPath = selected ?? focus;
  const shown = lookup(shownPath) ?? mapNode;

  // The legend counts every kind of file, even while some are filtered out.
  const unfiltered = filters.categories.length > 0;
  const legendQuery = unfiltered ? seenQuery({ ...filters, categories: [] }, { path: focus, depth: "tree", now }) : null;
  const [legendNode, setLegendNode] = useState<SeenNode | null>(null);
  useEffect(() => {
    if (!legendQuery) return;
    let current = true;
    api
      .seen(legendQuery)
      .then((r) => current && setLegendNode(r.node))
      .catch((e) => current && !(e instanceof NotFound) && onError(e));
    return () => {
      current = false;
    };
  }, [legendQuery, tick, onError]);
  const legend = unfiltered ? legendNode : mapNode;

  const hasSizes = (mapNode?.bytes ?? 0) > 0 || (mapNode?.files ?? 0) === 0;
  const canSize = status?.platform !== "windows";
  // Sizing by bytes makes no sense when no size was recorded.
  const size = filters.size === "bytes" && canSize ? "bytes" : "files";
  const set = (patch: Partial<SeenFilters>) => onFilters({ ...filters, ...patch });
  const filtered = JSON.stringify({ ...filters, size: "files" }) !== JSON.stringify({ ...DEFAULT_FILTERS, size: "files" });

  return (
    <div className="flex h-full min-w-0 flex-1 flex-col">
      <header className="border-b border-zinc-200 px-6 pt-5 pb-3 dark:border-zinc-800">
        <div className="flex flex-wrap items-baseline gap-x-3">
          <h1 className="text-xl font-semibold tracking-tight">What AI has seen</h1>
          <p className="text-zinc-500">Every file and folder an AI tool touched on this machine, across all sessions.</p>
        </div>
        <dl className="mt-4 grid grid-cols-2 overflow-hidden rounded-lg border border-zinc-200 sm:grid-cols-4 dark:border-zinc-800">
          <Figure label="Files seen" value={mapNode ? n(mapNode.files) : "–"} />
          <Figure label="Data read or written" value={mapNode ? (mapNode.bytes > 0 ? bytes(mapNode.bytes) : "–") : "–"} />
          <Figure label="Protected hits" value={mapNode ? n(mapNode.hit) : "–"} alert={(mapNode?.hit ?? 0) > 0} />
          <Figure label="AI tools" value={response ? n(response.agents.length) : "–"} />
        </dl>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Segmented label="Block size" value={size} onChange={(v) => set({ size: v })} options={[{ id: "files", label: "Files" }, { id: "bytes", label: "Bytes", disabled: !canSize || !hasSizes, help: canSize ? (hasSizes ? "Size blocks by how much data" : "No sizes were recorded for this") : "Sizes aren't recorded on Windows" }]} />
          <Select value={filters.agent ?? "all"} onValueChange={(v) => set({ agent: v === "all" ? null : v })}>
            <SelectTrigger size="sm" aria-label="AI tool" className="w-[150px] text-[12px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All AI tools</SelectItem>
              {response?.agents.map((a) => <SelectItem key={a} value={a}>{a}</SelectItem>)}
              {filters.agent && !response?.agents.includes(filters.agent) && <SelectItem value={filters.agent}>{filters.agent}</SelectItem>}
            </SelectContent>
          </Select>
          <Segmented label="When" value={filters.window} onChange={(v) => set({ window: v })} options={WINDOWS} />
          <Segmented label="What was done" value={filters.only} onChange={(v) => set({ only: v })} options={ONLY} />
          <Tooltip>
            <TooltipTrigger asChild>
              <Toggle variant="outline" size="sm" pressed={filters.outside} onPressedChange={(on) => set({ outside: on })} className="text-[12px]">
                Outside the project
              </Toggle>
            </TooltipTrigger>
            <TooltipContent>Only what is outside the folder each AI tool was started in</TooltipContent>
          </Tooltip>
          <PathSearch filters={filters} now={now} home={home} onError={onError} onPick={(hit) => {
            setSelected(hit.is_dir ? null : hit.path);
            location.hash = seenHash(hit.is_dir ? hit.path : (parentOf(hit.path) ?? "/"));
          }} />
          {filtered && (
            <Button type="button" variant="ghost" size="sm" onClick={() => onFilters({ ...DEFAULT_FILTERS, size: filters.size })} className="text-[12px] text-muted-foreground">
              <X aria-hidden="true" /> Clear filters
            </Button>
          )}
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        <aside className="hidden w-[340px] shrink-0 flex-col border-r border-zinc-200 lg:flex dark:border-zinc-800">
          <div className="flex items-center gap-1.5 border-b border-zinc-200 px-4 py-2 text-[12px] font-medium dark:border-zinc-800">
            <FolderTree className="size-3.5 text-zinc-400" aria-hidden="true" /> Folders
            <span className="ml-auto font-normal text-zinc-400">{size === "bytes" ? "by size" : "by files"}</span>
          </div>
          {rootNode ? <SeenTree rows={rows} size={size} selected={selected} focus={focus} home={home} onSelect={setSelected} onOpen={open} onToggle={toggle} /> : <Loading />}
        </aside>

        <section className="flex min-w-0 flex-1 flex-col" aria-busy={map === null}>
          <Breadcrumb focus={focus} home={home} onOpen={open} onUp={up} />
          {map === "missing" ? (
            <Missing onHome={() => (location.hash = seenHash())} />
          ) : !mapNode ? (
            <Loading />
          ) : mapNode.files === 0 ? (
            <Nothing filtered={filtered} listed={mapNode.listed} anything={response?.since != null} onClear={() => onFilters({ ...DEFAULT_FILTERS, size: filters.size })} />
          ) : (
            <Treemap root={mapNode} size={size} selected={selected} home={home} onSelect={setSelected} onOpen={open} onUp={up} />
          )}
          <Legend node={legend} size={size} active={filters.categories} onToggle={(c) => set({ categories: filters.categories.includes(c) ? filters.categories.filter((x) => x !== c) : [...filters.categories, c] })} onAll={() => set({ categories: [] })} />
          <StatusBar response={response} />
          <div className="flex max-h-[38%] min-h-[170px] shrink-0 flex-col overflow-hidden border-t border-zinc-200 dark:border-zinc-800">
            <SeenDetail node={shown} home={home} sessions={sessions} now={now} onOpen={open} onError={onError} />
          </div>
        </section>
      </div>
    </div>
  );
}

/** One cell of the numbers strip above the explorer. */
function Figure({ label, value, alert }: { label: string; value: string; alert?: boolean }) {
  return (
    <div className="border-zinc-200 px-4 py-2.5 max-sm:odd:border-r max-sm:nth-[n+3]:border-t sm:border-r sm:last:border-r-0 dark:border-zinc-800">
      <dd className={`text-2xl leading-8 font-semibold tracking-tight tabular-nums ${alert ? "text-rose-500" : ""}`}>{value}</dd>
      <dt className="text-[12px] text-zinc-500">{label}</dt>
    </div>
  );
}

function Loading() {
  return (
    <div className="grid flex-1 place-items-center p-10 text-zinc-400" role="status">
      <span className="flex items-center gap-2">
        <Loader2 className="size-4 motion-safe:animate-spin" aria-hidden="true" /> Loading…
      </span>
    </div>
  );
}

function Missing({ onHome }: { onHome: () => void }) {
  return (
    <div className="grid flex-1 place-items-center p-10 text-center text-zinc-400">
      <div>
        <ShieldCheck className="mx-auto mb-3 size-8 text-zinc-300 dark:text-zinc-700" aria-hidden="true" />
        Sentinel has no record of this folder. It may have been trimmed to save memory, or never touched.
        <button type="button" onClick={onHome} className="mt-2 block w-full font-medium text-zinc-700 underline underline-offset-2 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">
          Back to the home folder
        </button>
      </div>
    </div>
  );
}

function Nothing({ filtered, listed, anything, onClear }: { filtered: boolean; listed: number; anything: boolean; onClear: () => void }) {
  return (
    <div className="grid flex-1 place-items-center p-10 text-center text-zinc-400">
      <div className="max-w-md">
        <ShieldCheck className="mx-auto mb-3 size-8 text-zinc-300 dark:text-zinc-700" aria-hidden="true" />
        {filtered
          ? "Nothing here matches these filters."
          : listed > 0
            ? `AI tools looked inside ${count(listed, "folder")} here, to see what is in them, but opened none of their files. The folders are in the list on the left.`
            : anything
              ? "No AI tool has touched anything in this folder."
              : "No AI tool has touched anything yet. Start Claude Code, Codex, agy… and it will show up here."}
        {filtered && (
          <button type="button" onClick={onClear} className="mt-2 block w-full font-medium text-zinc-700 underline underline-offset-2 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">
            Clear filters
          </button>
        )}
      </div>
    </div>
  );
}

function Breadcrumb({ focus, home, onOpen, onUp }: { focus: string; home: string | null; onOpen: (p: string) => void; onUp: () => void }) {
  // Inside the home folder the trail starts there, as "~".
  const insideHome = home !== null && isWithin(focus, home);
  const crumbs = chain(focus).filter((p) => !insideHome || isWithin(p, home));
  return (
    <nav aria-label="Folder" className="flex items-center gap-1 border-b px-3 py-1.5 text-[12px]">
      <Tooltip>
        <TooltipTrigger asChild>
          <Button type="button" variant="ghost" size="icon-sm" onClick={onUp} disabled={parentOf(focus) === null} aria-label="Up one folder">
            <ArrowUp aria-hidden="true" />
          </Button>
        </TooltipTrigger>
        <TooltipContent>Up one folder</TooltipContent>
      </Tooltip>
      <Crumbs className="min-w-0 flex-1 overflow-x-auto">
        <BreadcrumbList className="flex-nowrap gap-0.5 text-[12px] whitespace-nowrap sm:gap-1">
          {crumbs.map((p, i) => (
            <BreadcrumbItem key={p} className="gap-0.5 sm:gap-1">
              {i > 0 && <BreadcrumbSeparator />}
              {p === focus ? (
                <BreadcrumbPage>{p === home ? tildify(p, home) : crumbName(p)}</BreadcrumbPage>
              ) : (
                <BreadcrumbLink asChild>
                  <button type="button" onClick={() => onOpen(p)}>
                    {p === home ? tildify(p, home) : crumbName(p)}
                  </button>
                </BreadcrumbLink>
              )}
            </BreadcrumbItem>
          ))}
        </BreadcrumbList>
      </Crumbs>
    </nav>
  );
}

function Legend({ node, size, active, onToggle, onAll }: { node: SeenNode | null; size: "files" | "bytes"; active: Category[]; onToggle: (c: Category) => void; onAll: () => void }) {
  const entries = (Object.entries(node?.categories ?? {}) as [Category, { files: number; bytes: number }][]).filter(([, t]) => t.files > 0 || active.length > 0);
  const shownKinds = new Set(entries.map(([c]) => c));
  return (
    <div role="group" aria-label="Kinds of file" className="flex flex-wrap items-center gap-1.5 border-t border-zinc-200 px-3 py-2 text-[12px] dark:border-zinc-800">
      {entries.length === 0 && active.length === 0 && <span className="text-zinc-400">No files here.</span>}
      {entries.map(([c, t]) => (
        <Chip key={c} category={c} on={active.includes(c)} dim={active.length > 0 && !active.includes(c)} label={`${count(t.files, "file")}${t.bytes > 0 ? `, ${bytes(t.bytes)}` : ""}`} text={size === "bytes" && t.bytes > 0 ? bytes(t.bytes) : n(t.files)} onClick={() => onToggle(c)} />
      ))}
      {active.filter((c) => !shownKinds.has(c)).map((c) => (
        <Chip key={c} category={c} on dim={false} label="none here" text="0" onClick={() => onToggle(c)} />
      ))}
      {active.length > 0 && (
        <button type="button" onClick={onAll} className="rounded-md px-2 py-0.5 text-zinc-500 hover:text-zinc-900 dark:hover:text-white">
          Show all kinds
        </button>
      )}
    </div>
  );
}

function Chip({ category, on, dim, label, text, onClick }: { category: Category; on: boolean; dim: boolean; label: string; text: string; onClick: () => void }) {
  const m = CATEGORY_META[category];
  return (
    <Toggle variant="outline" size="sm" pressed={on} onPressedChange={onClick} title={`${m.description}: ${label}`} className={`h-6 min-w-0 gap-1.5 px-2 text-[12px] ${dim ? "opacity-50" : ""}`}>
      <span className={`size-2 rounded-full ${m.dot}`} aria-hidden="true" />
      {m.label}
      <span className="text-muted-foreground tabular-nums">{text}</span>
    </Toggle>
  );
}

function StatusBar({ response }: { response: SeenResponse | null }) {
  if (!response) return <div className="h-7 border-t border-zinc-200 dark:border-zinc-800" />;
  const node = response.node;
  return (
    <div role="status" className="flex flex-wrap items-center gap-x-4 gap-y-0.5 border-t border-zinc-200 px-4 py-1.5 text-[11px] text-zinc-500 dark:border-zinc-800">
      <span>
        {count(node.files, "file")}
        {node.bytes > 0 && ` · ${bytes(node.bytes)}`}
      </span>
      {node.unknown_size > 0 && <span title="Sizes are recorded from now on, on macOS and Linux">{count(node.unknown_size, "file")} without a size</span>}
      {node.hit > 0 && <span className="font-medium text-rose-600 dark:text-rose-400">{count(node.hit, "protected hit")}</span>}
      {node.more && <span>{count(node.more.count, "smaller item")} not drawn</span>}
      <span className="ml-auto">{response.since ? `History since ${when(response.since)}` : "No history yet"}</span>
      {response.trimmed > 0 && <span title="The oldest ordinary paths are dropped first; protected paths and secrets are kept.">{n(response.trimmed)} older paths trimmed to save memory</span>}
    </div>
  );
}

/** A group of exclusive choices. */
function Segmented<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: { id: T; label: string; disabled?: boolean; help?: string }[] }) {
  return (
    <ToggleGroup type="single" variant="outline" size="sm" aria-label={label} value={value} onValueChange={(v) => v && onChange(v as T)}>
      {options.map((o) => (
        <ToggleGroupItem key={o.id} value={o.id} disabled={o.disabled} title={o.help} className="px-2.5 text-[12px]">
          {o.label}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}

/** A box that finds a file or folder by name among everything seen. */
function PathSearch({ filters, now, home, onError, onPick }: { filters: SeenFilters; now: number; home: string | null; onError: (e: unknown) => void; onPick: (hit: SeenNode) => void }) {
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SeenNode[] | null>(null);
  const [openList, setOpenList] = useState(false);
  const text = q.trim();
  const query = text.length >= 2 ? seenQuery(filters, { q: text, limit: 30, now }) : null;
  useEffect(() => {
    if (!query) {
      setHits(null);
      return;
    }
    let current = true;
    const timer = setTimeout(() => {
      api
        .seenSearch(query)
        .then((r) => current && setHits(r))
        .catch((e) => current && onError(e));
    }, 250);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [query, onError]);

  return (
    <div className="relative min-w-48 flex-1" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setOpenList(false)}>
      <Command shouldFilter={false} className="h-auto overflow-visible rounded-md border bg-transparent">
        <CommandInput value={q} onValueChange={(v) => { setQ(v); setOpenList(true); }} onFocus={() => setOpenList(true)} onKeyDown={(e) => e.key === "Escape" && setOpenList(false)} aria-label="Find a file or folder by name" placeholder="Find a file or folder…" spellCheck={false} autoComplete="off" wrapperClassName="h-7 border-b-0" className="h-7 text-[12px]" />
        {openList && query && (
          <div className="absolute top-full right-0 left-0 z-40 mt-1 rounded-md border bg-popover shadow-md">
            <CommandList className="max-h-72">
              {hits === null && <div className="px-2 py-3 text-center text-muted-foreground">Searching…</div>}
              {hits?.length === 0 && <CommandEmpty>Nothing by that name.</CommandEmpty>}
              {hits && hits.length > 0 && (
                <CommandGroup>
                  {hits.map((h) => {
                    const cat = dominant(h);
                    const Icon = cat ? CATEGORY_META[cat].icon : FolderTree;
                    return (
                      <CommandItem
                        key={h.path}
                        value={h.path}
                        onSelect={() => {
                          setOpenList(false);
                          onPick(h);
                        }}
                      >
                        <Icon aria-hidden="true" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-medium">{h.name}</span>
                          <span className="block truncate font-mono text-[11px] text-muted-foreground">{tildify(h.path, home)}</span>
                        </span>
                        {h.last_ts > 0 && <span className="shrink-0 text-[11px] text-muted-foreground">{when(h.last_ts)}</span>}
                      </CommandItem>
                    );
                  })}
                </CommandGroup>
              )}
            </CommandList>
          </div>
        )}
      </Command>
    </div>
  );
}
