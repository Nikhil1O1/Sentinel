import type { Route, SessionTab } from "../components/Sidebar";

const TABS: SessionTab[] = ["map", "network", "processes"];

export function parseRoute(hash: string): Route {
  const [, view, id, tab] = hash.replace(/^#/, "").split("/");
  if (view === "session" && id) return { view: "session", id, tab: TABS.find((t) => t === tab) ?? "map" };
  if (view === "seen") return { view: "seen", path: id ? decode(id) : null };
  if (view === "alerts") return { view: "alerts" };
  if (view === "rules") return { view: "rules" };
  return { view: "home" };
}

/** A path in the address is one encoded segment, so its slashes aren't taken for route separators. */
function decode(segment: string): string | null {
  try {
    return decodeURIComponent(segment) || null;
  } catch {
    return null;
  }
}

/** The address of "What AI has seen" at `path`; without one, the home folder. */
export function seenHash(path: string | null = null): string {
  return path ? `#/seen/${encodeURIComponent(path)}` : "#/seen";
}

export function sessionHash(id: string, tab: SessionTab = "map"): string {
  return tab === "map" ? `#/session/${id}` : `#/session/${id}/${tab}`;
}

/** The tab that is open: the one in the address, unless the session has nothing for it. */
export function shownTab(tab: SessionTab, hasFiles: boolean, hasConnections: boolean): SessionTab {
  if (tab === "network" && !hasConnections) return "map";
  // A session that only made connections has nothing to show in the folder map.
  if (tab === "map" && !hasFiles && hasConnections) return "network";
  return tab;
}
