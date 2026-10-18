import { KeyRound, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, Unauthorized, type Access, type LiveEvent, type Rules, type SessionDetail, type SessionSummary, type Status } from "./lib/api";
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
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [alerts, setAlerts] = useState<Access[]>([]);
  const [rules, setRules] = useState<Rules | null>(null);
  const [locked, setLocked] = useState(false);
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
    p.then(set).catch((e) => {
      if (e instanceof Unauthorized) setLocked(true);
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
    // Drop replies that arrive after the user moved to another session.
    guard(api.session(r.id), (d) => {
      const now = routeRef.current;
      if (now.view === "session" && now.id === d.summary.id) setDetail(d);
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

  // Live updates: coalesce bursts into one refetch.
  useEffect(() => {
    if (locked) return;
    let listTimer: number | undefined;
    let detailTimer: number | undefined;
    const source = new EventSource("/api/live");
    const schedule = (sessionId: string | null) => {
      clearTimeout(listTimer);
      listTimer = window.setTimeout(refreshList, 400);
      const r = routeRef.current;
      if (r.view === "session" && (sessionId === null || sessionId === r.id)) {
        clearTimeout(detailTimer);
        detailTimer = window.setTimeout(refreshDetail, 250);
      }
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
      clearTimeout(listTimer);
      clearTimeout(detailTimer);
    };
  }, [locked, refreshList, refreshDetail]);

  if (locked) return <Locked />;
  const home = rules?.home ?? null;

  return (
    <div className="flex h-full">
      <Sidebar status={status} sessions={sessions} route={route} alertCount={alerts.length} />
      <main className="flex min-w-0 flex-1">
        {route.view === "alerts" && <AlertsView alerts={alerts} sessions={sessions} home={home} />}
        {route.view === "rules" && <RulesView rules={rules} />}
        {route.view === "session" && (detail ? <SessionView detail={detail} home={home} status={status} now={now} onChanged={refreshAll} /> : <Empty text="Loading session…" />)}
        {route.view === "home" && <Empty text={sessions.length === 0 ? "No AI sessions yet. Start Claude Code, Codex, agy… and it will show up here." : "Loading…"} />}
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
