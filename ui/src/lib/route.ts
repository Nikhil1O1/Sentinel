import type { Route, SessionTab } from "../components/Sidebar";

const TABS: SessionTab[] = ["map", "network", "processes"];

export function parseRoute(hash: string): Route {
  const [, view, id, tab] = hash.replace(/^#/, "").split("/");
  if (view === "session" && id) return { view: "session", id, tab: TABS.find((t) => t === tab) ?? "map" };
  if (view === "alerts") return { view: "alerts" };
  if (view === "rules") return { view: "rules" };
  return { view: "home" };
}

export function sessionHash(id: string, tab: SessionTab = "map"): string {
  return tab === "map" ? `#/session/${id}` : `#/session/${id}/${tab}`;
}
