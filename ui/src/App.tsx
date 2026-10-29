import { KeyRound, ShieldCheck, WifiOff } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { coalesce } from "./lib/coalesce";
import { parseRoute, sessionHash } from "./lib/route";
import { DEFAULT_FILTERS, type SeenFilters } from "./lib/seen";
import { api, NotFound, Unauthorized, type Access, type HeldConnection, type LiveEvent, type Rules, type SessionDetail, type SessionSummary, type Status } from "./lib/api";
import { Sidebar, type Route } from "./components/Sidebar";
import { HeldBanner } from "./components/HeldBanner";
import { SessionView } from "./views/SessionView";
import { AlertsView } from "./views/AlertsView";
import { RulesView } from "./views/RulesView";
import { SeenView } from "./views/SeenView";

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(location.hash));
  const [status, setStatus] = useState<Status | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  // "missing": the server doesn't have this session (dropped or rotated out).
  const [detail, setDetail] = useState<SessionDetail | "missing" | null>(null);
  const [alerts, setAlerts] = useState<Access[]>([]);
  // Connections `sentinel run` is holding for an answer.
  const [held, setHeld] = useState<HeldConnection[]>([]);
  const [rules, setRules] = useState<Rules | null>(null);
  const [locked, setLocked] = useState(false);
  // The last request couldn't reach Sentinel at all.
  const [offline, setOffline] = useState(false);
  const [now, setNow] = useState(Date.now());
  // "What AI has seen" keeps its filters when you visit a session and come back.
  const [seenFilters, setSeenFilters] = useState<SeenFilters>(DEFAULT_FILTERS);
  // Counts up when new accesses were recorded, so that page asks again.
  const [seenTick, setSeenTick] = useState(0);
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

  const onFetchError = useCallback((e: unknown) => {
    if (e instanceof Unauthorized) setLocked(true);
    // fetch rejects with a TypeError only when the server can't be reached.
    else if (e instanceof TypeError) setOffline(true);
    else console.error(e);
  }, []);

  const guard = useCallback(
    <T,>(p: Promise<T>, set: (v: T) => void) => {
      p.then((v) => {
        setOffline(false);
        set(v);
      }).catch(onFetchError);
    },
    [onFetchError],
  );

  const refreshList = useCallback(() => {
    guard(api.sessions(), setSessions);
    guard(api.alerts(), setAlerts);
    guard(api.status(), setStatus);
    guard(api.connections(), setHeld);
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

  // Keyed on the session, not the route: switching tabs within one session must not reload it.
  const routeKey = route.view === "session" ? route.id : route.view;
  useEffect(() => {
    setDetail(null);
    refreshDetail();
  }, [routeKey, refreshDetail]);

  // A held connection that times out, or is answered elsewhere, sends no event.
  const waiting = held.length > 0;
  useEffect(() => {
    if (!waiting || locked) return;
    const poll = setInterval(refreshList, 3_000);
    return () => clearInterval(poll);
  }, [waiting, locked, refreshList]);

  // Open the newest running session when nothing is selected.
  useEffect(() => {
    if (route.view === "home" && sessions.length > 0) {
      const pick = sessions.find((s) => s.paused) ?? sessions.find((s) => s.ended_at === null) ?? sessions[0];
      location.replace(sessionHash(pick.id));
    }
  }, [route.view, sessions]);

  // Live updates: coalesce bursts into one refetch, at least once a second or
  // so while an agent keeps busy.
  useEffect(() => {
    if (locked) return;
    const list = coalesce(refreshList, 400, 1500);
    const detail = coalesce(refreshDetail, 250, 1000);
    // New accesses only matter to "What AI has seen" while it is open and in view.
    const seen = coalesce(() => document.visibilityState === "visible" && setSeenTick((t) => t + 1), 3_000, 6_000);
    const onVisible = () => routeRef.current.view === "seen" && document.visibilityState === "visible" && setSeenTick((t) => t + 1);
    document.addEventListener("visibilitychange", onVisible);
    const source = new EventSource("/api/live");
    const schedule = (sessionId: string | null) => {
      list.schedule();
      const r = routeRef.current;
      if (r.view === "session" && (sessionId === null || sessionId === r.id)) detail.schedule();
    };
    source.onmessage = (m) => {
      const event = JSON.parse(m.data) as LiveEvent;
      if ((event.type === "access" || event.type === "session_started") && routeRef.current.view === "seen") seen.schedule();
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
      document.removeEventListener("visibilitychange", onVisible);
      list.cancel();
      detail.cancel();
      seen.cancel();
    };
  }, [locked, refreshList, refreshDetail]);

  // Every session's own count: the alerts list itself is capped.
  const alertCount = sessions.reduce((sum, s) => sum + s.alerts, 0);

  // The tab title says where you are, and shows protected hits when the page is in the background.
  useEffect(() => {
    const place =
      route.view === "session" && detail && detail !== "missing" ? detail.summary.agent : route.view === "alerts" ? "Protected hits" : route.view === "rules" ? "Rules" : route.view === "seen" ? "What AI has seen" : null;
    document.title = `${alertCount > 0 ? `(${alertCount.toLocaleString()}) ` : ""}${place ? `${place} · ` : ""}Sentinel`;
  }, [route, detail, alertCount]);

  if (locked) return <Locked />;
  const home = rules?.home ?? null;

  return (
    <div className="flex h-full">
      <a href="#main" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }} className="sr-only rounded-lg bg-white px-3 py-2 font-medium text-zinc-900 focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50">
        Skip to content
      </a>
      <Sidebar status={status} offline={offline} sessions={sessions} route={route} alertCount={alertCount} />
      <main id="main" tabIndex={-1} className="flex min-w-0 flex-1 flex-col outline-none">
        {offline && (
          <div role="status" className="flex items-center gap-2 border-b border-rose-200 bg-rose-50 px-6 py-2 text-[13px] text-rose-800 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-200">
            <WifiOff className="size-4 shrink-0" />
            Can't reach Sentinel. What's shown here may be out of date until it reconnects.
          </div>
        )}
        <HeldBanner held={held} agentOf={(id) => sessions.find((s) => s.id === id)?.agent ?? "An AI tool"} offline={offline} onAnswered={refreshList} />
        <div className="flex min-h-0 min-w-0 flex-1">
          {route.view === "seen" && <SeenView path={route.path} filters={seenFilters} onFilters={setSeenFilters} home={home} status={status} sessions={sessions} now={now} tick={seenTick} onError={onFetchError} />}
          {route.view === "alerts" && <AlertsView alerts={alerts} total={alertCount} sessions={sessions} home={home} />}
          {route.view === "rules" && <RulesView rules={rules} />}
          {route.view === "session" &&
            (detail === "missing" ? (
              <Empty text="Sentinel doesn't have this session. Finished sessions are dropped once there are more than 500, or when their history rotates out." />
            ) : detail ? (
              <SessionView detail={detail} tab={route.tab} home={home} status={status} offline={offline} now={now} onChanged={refreshAll} />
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
