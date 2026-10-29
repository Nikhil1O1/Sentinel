import { FolderClosed, ShieldAlert } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { SeenNode } from "../lib/api";
import { bytes, count, tildify, when } from "../lib/format";
import { dominant, type SizeBy } from "../lib/seen";
import { flatten, layout, type Block } from "../lib/treemap";
import { CATEGORY_META } from "./categories";

/** Whether a path or folder is on the protected list: it was when touched, or is now. */
function isProtected(n: SeenNode): boolean {
  return n.hit > 0 || n.covered !== null || n.file?.rule != null;
}

/** What a block says about itself, for screen readers and the tooltip. */
function describe(n: SeenNode, size: SizeBy, home: string | null): string {
  const what = n.is_dir ? count(n.files, "file") : n.file ? CATEGORY_META[n.file.category].label : "file";
  const amount = n.is_dir ? (size === "bytes" && n.bytes > 0 ? `, ${bytes(n.bytes)}` : "") : n.file?.size != null ? `, ${bytes(n.file.size)}` : "";
  return `${n.name || tildify(n.path, home)}: ${what}${amount}${isProtected(n) ? ", protected" : ""}`;
}

/**
 * Everything AI touched under one folder, as blocks: area is how many files
 * (or bytes), colour is what kind of file. Click selects; double-click or
 * Enter opens a folder. Arrow keys move between blocks, Backspace goes up.
 */
export function Treemap({
  root,
  size,
  selected,
  home,
  onSelect,
  onOpen,
  onUp,
}: {
  root: SeenNode;
  size: SizeBy;
  selected: string | null;
  home: string | null;
  onSelect: (path: string) => void;
  onOpen: (path: string) => void;
  onUp: () => void;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const [box, setBox] = useState({ w: 0, h: 0 });
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const update = () => setBox({ w: el.clientWidth, h: el.clientHeight });
    update();
    const resize = new ResizeObserver(update);
    resize.observe(el);
    return () => resize.disconnect();
  }, []);

  const top = useMemo(() => (box.w > 0 && box.h > 0 ? layout(root, { x: 0, y: 0, w: box.w, h: box.h }, size) : null), [root, box, size]);
  const blocks = useMemo(() => (top ? flatten(top) : []), [top]);
  // Each block's place in the layout, for moving around with the keys.
  const links = useMemo(() => {
    const parent = new Map<string, Block>();
    const byPath = new Map<string, Block>();
    for (const b of blocks) {
      byPath.set(b.node.path, b);
      for (const c of b.children) parent.set(c.node.path, b);
    }
    return { parent, byPath };
  }, [blocks]);

  const els = useRef(new Map<string, HTMLElement>());
  const [hover, setHover] = useState<{ node: SeenNode; x: number; y: number } | null>(null);

  const move = (path: string) => {
    onSelect(path);
    requestAnimationFrame(() => els.current.get(path)?.focus());
  };
  // After opening a folder by key, focus goes to the new layout's first block; the old one is gone.
  const refocus = useRef(false);
  const onKeyDown = (e: React.KeyboardEvent) => {
    // Keys act on the block that has focus; before any is chosen, on the first.
    const at = (e.target as HTMLElement).closest<HTMLElement>("button[data-path]")?.dataset.path;
    const block = at ? links.byPath.get(at) : undefined;
    const parent = at ? links.parent.get(at) : undefined;
    const siblings = parent?.children ?? [];
    switch (e.key) {
      case "ArrowRight":
      case "ArrowLeft": {
        if (!block) break;
        const next = siblings[siblings.indexOf(block) + (e.key === "ArrowRight" ? 1 : -1)];
        if (next) move(next.node.path);
        break;
      }
      case "ArrowUp":
        if (parent && parent !== top) move(parent.node.path);
        break;
      case "ArrowDown": {
        const first = (block ?? top)?.children[0];
        if (first) move(first.node.path);
        break;
      }
      case "Enter":
        if (block?.node.is_dir) {
          refocus.current = true;
          onOpen(block.node.path);
        }
        break;
      case "Backspace":
        refocus.current = true;
        onUp();
        break;
      default:
        return;
    }
    e.preventDefault();
  };

  const showTip = (node: SeenNode) => (e: React.MouseEvent) => {
    const r = wrap.current?.getBoundingClientRect();
    if (r) setHover({ node, x: e.clientX - r.left, y: e.clientY - r.top });
  };

  // The first block is the tab stop until one is chosen.
  const stop = selected && links.byPath.has(selected) ? selected : (top?.children[0]?.node.path ?? null);
  // Only once the new folder is on show: before that the old blocks are still there.
  useEffect(() => {
    if (!refocus.current || !stop) return;
    refocus.current = false;
    els.current.get(stop)?.focus();
    // `stop` is read as of the render that shows the new folder.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [root.path]);

  return (
    <div ref={wrap} className="relative min-h-0 flex-1 overflow-hidden bg-zinc-50 dark:bg-zinc-900/40" onMouseLeave={() => setHover(null)}>
      {top && (
        <div role="group" aria-label="Treemap of what AI has seen here" onKeyDown={onKeyDown} className="absolute inset-0">
          {blocks.slice(1).map((b) => (
            <BlockView key={b.node.path} block={b} size={size} home={home} selected={selected === b.node.path} tabStop={stop === b.node.path} els={els.current} onSelect={onSelect} onOpen={onOpen} showTip={showTip} />
          ))}
          {blocks.map((b) =>
            b.rest ? (
              <div
                key={`${b.node.path}#rest`}
                title={`${count(b.rest.count, "more path")} too small to draw`}
                className="absolute bg-[repeating-linear-gradient(45deg,transparent,transparent_3px,rgb(113_113_122/0.25)_3px,rgb(113_113_122/0.25)_4px)]"
                style={{ left: b.rest.rect.x, top: b.rest.rect.y, width: b.rest.rect.w, height: b.rest.rect.h }}
              />
            ) : null,
          )}
        </div>
      )}
      {top && top.children.length === 0 && <div className="absolute inset-0 grid place-items-center text-zinc-400">Nothing to draw here.</div>}
      {hover && (
        <div
          className="pointer-events-none absolute z-30 max-w-xs rounded-lg border border-zinc-200 bg-white px-2.5 py-1.5 text-[12px] shadow-lg dark:border-zinc-700 dark:bg-zinc-800"
          style={{ left: Math.min(hover.x + 14, Math.max(0, box.w - 260)), top: Math.min(hover.y + 14, Math.max(0, box.h - 90)) }}
        >
          <div className="truncate font-medium">{hover.node.name}</div>
          <div className="truncate font-mono text-[11px] text-zinc-500">{tildify(hover.node.path, home)}</div>
          <div className="mt-0.5 text-zinc-600 dark:text-zinc-300">
            {hover.node.is_dir ? `${count(hover.node.files, "file")}${hover.node.bytes > 0 ? ` · ${bytes(hover.node.bytes)}` : ""}` : amount(hover.node, "files")}
          </div>
          {hover.node.last_ts > 0 && <div className="text-zinc-400">last {when(hover.node.last_ts)}</div>}
          {isProtected(hover.node) && <div className="font-medium text-rose-600 dark:text-rose-400">On the protected list</div>}
        </div>
      )}
    </div>
  );
}

/** How much a block holds, in the unit the page is sized by: a file's own size, or a folder's files or bytes. */
function amount(n: SeenNode, size: SizeBy): string {
  if (n.is_dir) return size === "bytes" ? bytes(n.bytes) : count(n.files, "file");
  return n.file?.size != null ? bytes(n.file.size) : "size not known";
}

const PROTECTED_RING = "inset 0 0 0 2px #f43f5e";

function BlockView({
  block,
  size,
  home,
  selected,
  tabStop,
  els,
  onSelect,
  onOpen,
  showTip,
}: {
  block: Block;
  size: SizeBy;
  home: string | null;
  selected: boolean;
  tabStop: boolean;
  els: Map<string, HTMLElement>;
  onSelect: (path: string) => void;
  onOpen: (path: string) => void;
  showTip: (node: SeenNode) => (e: React.MouseEvent) => void;
}) {
  const { node, rect, header } = block;
  const open = block.children.length > 0 || header > 0;
  const hot = isProtected(node);
  const ringed = hot && !node.is_dir;
  const cat = dominant(node, size);
  const meta = cat ? CATEGORY_META[cat] : null;
  const gone = node.file?.gone === true;
  const roomForName = rect.w >= 46 && rect.h >= 16;
  const roomForDetail = rect.w >= 110 && rect.h >= 42;

  // A folder is only framed, not coloured: what is inside it is what stands out.
  const frame = open
    ? "border border-zinc-300 bg-zinc-100/50 dark:border-zinc-700 dark:bg-zinc-800/30"
    : node.is_dir
      ? `border border-dashed border-zinc-400/60 ${meta ? meta.block : "bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300"} opacity-90`
      : `ring-1 ring-white/40 ring-inset dark:ring-black/30 ${meta ? meta.block : "bg-stone-300 text-stone-700"} ${gone ? "opacity-60" : ""}`;

  return (
    <button
      ref={(el) => {
        if (el) els.set(node.path, el);
        else els.delete(node.path);
      }}
      type="button"
      data-path={node.path}
      aria-label={describe(node, size, home)}
      aria-pressed={selected}
      tabIndex={tabStop ? 0 : -1}
      onClick={() => onSelect(node.path)}
      onDoubleClick={() => node.is_dir && onOpen(node.path)}
      onMouseMove={showTip(node)}
      className={`absolute flex flex-col items-stretch justify-start overflow-hidden rounded-[3px] text-left ${frame} ${selected ? "z-20 outline-2 -outline-offset-2 outline-zinc-900 dark:outline-white" : ""}`}
      style={{ left: rect.x, top: rect.y, width: rect.w, height: rect.h, boxShadow: ringed ? PROTECTED_RING : undefined }}
    >
      {open ? (
        header > 0 && (
          <span className="flex items-center gap-1 px-1.5 text-[11px] font-medium text-zinc-600 dark:text-zinc-300" style={{ height: header }}>
            <FolderClosed className="size-3 shrink-0" aria-hidden="true" />
            <span className="truncate">{block.label}</span>
            {hot && <ShieldAlert className="size-3 shrink-0 text-rose-500" aria-label="Protected files inside" />}
            {rect.w > 140 && <span className="ml-auto shrink-0 pl-2 font-normal text-zinc-400 tabular-nums">{size === "bytes" ? bytes(node.bytes) : count(node.files, "file")}</span>}
          </span>
        )
      ) : (
        roomForName && (
          <span className="block px-1 pt-0.5 text-[11px] leading-4">
            <span className={`flex items-center gap-1 ${gone ? "line-through" : ""}`}>
              {hot && <ShieldAlert className="size-3 shrink-0" aria-hidden="true" />}
              <span className="truncate font-medium">{block.label}</span>
            </span>
            {roomForDetail && <span className="block truncate opacity-80">{amount(node, size)}</span>}
          </span>
        )
      )}
    </button>
  );
}
