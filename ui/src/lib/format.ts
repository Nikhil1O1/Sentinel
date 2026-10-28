export function basename(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

/** Replace the home directory with `~`. */
export function tildify(path: string, home: string | null): string {
  if (!home) return path;
  // Windows paths ("C:/Users/me") are case-insensitive.
  const fold = /^[A-Za-z]:/.test(home) ? (s: string) => s.toLowerCase() : (s: string) => s;
  const p = fold(path);
  const h = fold(home);
  if (p === h || p.startsWith(h + "/")) return "~" + path.slice(home.length);
  return path;
}

export function time(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function ago(ts: number, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 45) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return new Date(ts).toLocaleDateString();
}

export function duration(from: number, to: number): string {
  const s = Math.max(0, Math.round((to - from) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function n(value: number | undefined): string {
  return (value ?? 0).toLocaleString();
}
