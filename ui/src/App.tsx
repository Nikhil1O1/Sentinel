import { KeyRound, ShieldCheck, WifiOff } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { coalesce } from "./lib/coalesce";
import { api, NotFound, Unauthorized, type Access, type LiveEvent, type Rules, type SessionDetail, type SessionSummary, type Status } from "./lib/api";
import { Sidebar, type Route } from "./components/Sidebar";
import { SessionView } from "./views/SessionView";
import { AlertsView } from "./views/AlertsView";
import { RulesView } from "./views/RulesView";

function parseRoute(hash: string): Route {
  const [, view, id] = hash.replace(/^#/, "").split("/");
  if (view === "session" && id) return { view: "session", id };
  if (view === "alerts") return { view: "alerts" };
  if (view === "rules") return { view: "rules" };
  return { view: "home" };
}

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(location.hash));
  const [status, setStatus] = useState<Status | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  // "missing": the server doesn't have this session (dropped or rotated out).
  const [detail, setDetail] = useState<SessionDetail | "missing" | null>(null);
  const [alerts, setAlerts] = useState<Access[]>([]);
  const [rules, setRules] = useState<Rules | null>(null);
  const [locked, setLocked] = useState(false);
  // The last request couldn't reach Sentinel at all.
  const [offline, setOffline] = useState(false);
  const [now, setNow] = useState(Date.now());
  const routeRef = useRef(route);
  routeRef.current = route;

  useEffect(() => {
    const onHash = () => setRoute(parseRoute(location.hash));
    window.addEventListener("hashchange", onHash);
    const tick = setInterval(() => setNow(Date.now()), 15_000);
    return () => {
      window.removeEventListener("hashchange", onHash);
      clearInterval(tick);
    };
  }, []);

  const guard = useCallback(<T,>(p: Promise<T>, set: (v: T) => void) => {
    p.then((v) => {
      setOffline(false);
      set(v);
    }).catch((e) => {
      if (e instanceof Unauthorized) setLocked(true);
      // fetch rejects with a TypeError only when the server can't be reached.
      else if (e instanceof TypeError) setOffline(true);
      else console.error(e);
    });
  }, []);

  const refreshList = useCallback(() => {
    guard(api.sessions(), setSessions);
    guard(api.alerts(), setAlerts);
    guard(api.status(), setStatus);
  }, [guard]);

  const refreshDetail = useCallback(() => {
    const r = routeRef.current;
    if (r.view !== "session") return;
    const reply = api.session(r.id).catch((e) => {
      if (e instanceof NotFound) return "missing" as const;
      throw e;
    });
    // Drop replies that arrive after the user moved to another session.
    guard(reply, (d) => {
      const now = routeRef.current;
      if (now.view === "session" && now.id === r.id) setDetail(d);
    });
  }, [guard]);

  const refreshAll = useCallback(() => {
    refreshList();
    refreshDetail();
  }, [refreshList, refreshDetail]);

  useEffect(() => {
    refreshList();
    guard(api.rules(), setRules);
  }, [refreshList, guard]);

  useEffect(() => {
    setDetail(null);
    refreshDetail();
  }, [route, refreshDetail]);

  // Open the newest running session when nothing is selected.
  useEffect(() => {
    if (route.view === "home" && sessions.length > 0) {
      const pick = sessions.find((s) => s.paused) ?? sessions.find((s) => s.ended_at === null) ?? sessions[0];
      location.replace(`#/session/${pick.id}`);
    }
  }, [route, sessions]);

  // Live updates: coalesce bursts into one refetch, at least once a second or
  // so while an agent keeps busy.
  useEffect(() => {
    if (locked) return;
    const list = coalesce(refreshList, 400, 1500);
    const detail = coalesce(refreshDetail, 250, 1000);
    const source = new EventSource("/api/live");
    const schedule = (sessionId: string | null) => {
      list.schedule();
      const r = routeRef.current;
      if (r.view === "session" && (sessionId === null || sessionId === r.id)) detail.schedule();
    };
    source.onmessage = (m) => {
      const event = JSON.parse(m.data) as LiveEvent;
      if (event.type === "sensor_status") return schedule(null);
      schedule("session_id" in event ? event.session_id : "id" in event ? event.id : null);
    };
    source.addEventListener("resync", () => schedule(null));
    // After a reconnect, refetch what was missed; on errors, refetching also
    // surfaces a 401 (Sentinel restarted with a new secret) as the login screen.
    source.onopen = () => schedule(null);
    source.onerror = () => schedule(null);
    return () => {
      source.close();
      list.cancel();
      detail.cancel();
    };
  }, [locked, refreshList, refreshDetail]);

  if (locked) return <Locked />;
  const home = rules?.home ?? null;
  // Every session's own count: the alerts list itself is capped.
  const alertCount = sessions.reduce((sum, s) => sum + s.alerts, 0);

  return (
    <div className="flex h-full">
      <Sidebar status={status} offline={offline} sessions={sessions} route={route} alertCount={alertCount} />
      <main className="flex min-w-0 flex-1 flex-col">
        {offline && (
          <div className="flex items-center gap-2 border-b border-rose-200 bg-rose-50 px-6 py-2 text-[13px] text-rose-800 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-200">
            <WifiOff className="size-4 shrink-0" />
            Can't reach Sentinel. What's shown here may be out of date until it reconnects.
          </div>
        )}
        <div className="flex min-h-0 min-w-0 flex-1">
          {route.view === "alerts" && <AlertsView alerts={alerts} total={alertCount} sessions={sessions} home={home} />}
          {route.view === "rules" && <RulesView rules={rules} />}
          {route.view === "session" &&
            (detail === "missing" ? (
              <Empty text="Sentinel doesn't have this session. Finished sessions are dropped once there are more than 500, or when their history rotates out." />
            ) : detail ? (
              <SessionView detail={detail} home={home} status={status} offline={offline} now={now} onChanged={refreshAll} />
            ) : (
              <Empty text="Loading session…" />
            ))}
          {route.view === "home" && <Empty text={sessions.length === 0 ? "No AI sessions yet. Start Claude Code, Codex, agy… and it will show up here." : "Loading…"} />}
        </div>
      </main>
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return (
    <div className="grid flex-1 place-items-center p-10 text-center text-zinc-400">
      <div>
        <ShieldCheck className="mx-auto mb-3 size-8 text-zinc-300 dark:text-zinc-700" />
        {text}
      </div>
    </div>
  );
}

function Locked() {
  return (
    <div className="grid h-full place-items-center p-10">
      <div className="max-w-sm text-center">
        <KeyRound className="mx-auto mb-3 size-8 text-zinc-400" />
        <h1 className="text-[16px] font-semibold">Open the link from your terminal</h1>
        <p className="mt-1 text-zinc-500">
          Sentinel printed a one-time login link when it started (<span className="font-mono">…/auth?token=…</span>). Open it in this browser to continue.
        </p>
      </div>
    </div>
  );
}
