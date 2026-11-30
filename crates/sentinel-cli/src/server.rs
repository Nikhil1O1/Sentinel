//! Local web server: the UI, a JSON API and a Server-Sent Events stream.
//!
//! Binds loopback only. Every request must carry a loopback `Host` header
//! (DNS rebinding) and, apart from the login link, the session cookie. Login
//! links are single-use nonces exchanged for a separate cookie secret, so a
//! link left in browser history is worthless. Resuming or killing a session
//! is refused when the request comes from a process inside a watched session,
//! or from a process Sentinel can't identify, so an agent can't approve
//! itself; so is allowing or refusing a connection `sentinel run` is holding.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, RawQuery, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use rust_embed::RustEmbed;
use sentinel_core::category::Category;
use sentinel_core::ledger::{Filter, Only, Shape};
use sentinel_core::{PathStats, SessionSummary};
use sentinel_model::{Access, ProcessInfo, RuleAction, RuleHit, SessionId};
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;

use crate::hub::{Hub, Released};
use crate::proxy::{Held, HeldInfo};

const COOKIE: &str = "sentinel_token";
/// Accesses returned with a session's detail; the full list is in `paths`.
const DETAIL_RECENT: usize = 500;
const ALERTS_CAP: usize = 500;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../ui/dist"]
#[allow_missing = true]
struct Assets;

#[derive(Clone)]
pub struct AppState {
    pub hub: Arc<Hub>,
    pub port: u16,
    /// The cookie value; never shown anywhere.
    secret: String,
    /// The current login-link nonce, cleared once used.
    login: Arc<Mutex<Option<String>>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    /// The connections `sentinel run` is holding, if it is the one serving.
    held: Option<Arc<Held>>,
    seen_cache: Arc<Mutex<SeenCache>>,
}

/// Answers to `/api/seen` for the ledger's current generation, so a page that
/// refetches while nothing has changed costs no walk of the tree.
#[derive(Default)]
struct SeenCache {
    generation: u64,
    answers: HashMap<String, Bytes>,
}

/// Distinct questions kept per generation.
const SEEN_CACHE_ENTRIES: usize = 16;
/// Matches a search returns at most.
const SEARCH_CAP: usize = 200;

impl AppState {
    pub fn new(hub: Arc<Hub>, port: u16, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        Self {
            hub,
            port,
            secret: new_token(),
            login: Arc::new(Mutex::new(None)),
            shutdown,
            held: None,
            seen_cache: Arc::new(Mutex::new(SeenCache::default())),
        }
    }

    /// Serve the connections a proxy is holding, to be allowed or refused.
    pub fn with_held(mut self, held: Arc<Held>) -> Self {
        self.held = Some(held);
        self
    }

    /// A fresh single-use login link; any earlier unused link stops working.
    pub fn login_link(&self) -> String {
        let nonce = new_token();
        *self.login.lock().unwrap_or_else(|e| e.into_inner()) = Some(nonce.clone());
        format!("http://127.0.0.1:{}/auth?token={nonce}", self.port)
    }
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/status", get(status))
        .route("/sessions", get(sessions))
        .route("/sessions/{id}", get(session))
        .route("/sessions/{id}/resume", post(resume))
        .route("/sessions/{id}/kill", post(kill))
        .route("/alerts", get(alerts))
        .route("/seen", get(seen))
        .route("/seen/search", get(seen_search))
        .route("/seen/rule", get(seen_rule))
        .route("/connections", get(connections))
        .route("/connections/{id}/{verdict}", post(answer_connection))
        .route("/rules", get(rules))
        .route("/live", get(live))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_cookie,
        ));
    Router::new()
        .route("/auth", get(auth))
        .nest("/api", api)
        .fallback(get(asset))
        .layer(middleware::from_fn_with_state(state.clone(), check_host))
        .with_state(state)
}

pub async fn bind(port: u16) -> anyhow::Result<tokio::net::TcpListener> {
    Ok(tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?)
}

pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    let mut shutdown = state.shutdown.clone();
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        })
        .await?;
    Ok(())
}

/// Resolves on Ctrl-C, on Unix also on SIGTERM and SIGHUP (terminal closed),
/// and on Windows on console close, Ctrl-Break and system shutdown, so the
/// usual ways of stopping Sentinel thaw frozen sessions.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let mut close = ctrl_close().expect("console close handler");
        let mut brk = ctrl_break().expect("Ctrl-Break handler");
        let mut shutdown = ctrl_shutdown().expect("shutdown handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = close.recv() => {}
            _ = brk.recv() => {}
            _ = shutdown.recv() => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = tokio::signal::ctrl_c().await;
}

pub fn new_token() -> String {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("OS random source");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn allowed_hosts(port: u16) -> [String; 3] {
    [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ]
}

async fn check_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if !allowed_hosts(state.port).iter().any(|h| h == host) {
        return (StatusCode::MISDIRECTED_REQUEST, "unexpected Host header").into_response();
    }
    next.run(req).await
}

fn has_cookie(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .any(|(name, value)| name == COOKIE && constant_eq(value.as_bytes(), token.as_bytes()))
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_cookie(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !has_cookie(req.headers(), &state.secret) {
        return (
            StatusCode::UNAUTHORIZED,
            "open the login link Sentinel printed",
        )
            .into_response();
    }
    if req.method() != axum::http::Method::GET {
        // SameSite=Strict already keeps the cookie off cross-site requests;
        // checking Origin as well costs nothing.
        let origin_ok = match req
            .headers()
            .get(header::ORIGIN)
            .and_then(|o| o.to_str().ok())
        {
            None => true,
            Some(origin) => allowed_hosts(state.port)
                .iter()
                .any(|h| origin == format!("http://{h}")),
        };
        if !origin_ok {
            return (StatusCode::FORBIDDEN, "cross-origin request").into_response();
        }
    }
    next.run(req).await
}

#[derive(Deserialize)]
struct AuthQuery {
    token: String,
}

async fn auth(State(state): State<AppState>, Query(q): Query<AuthQuery>) -> Response {
    let valid = {
        let mut login = state.login.lock().unwrap_or_else(|e| e.into_inner());
        let ok = login
            .as_deref()
            .is_some_and(|nonce| constant_eq(q.token.as_bytes(), nonce.as_bytes()));
        if ok {
            *login = None;
        }
        ok
    };
    if !valid {
        return (
            StatusCode::UNAUTHORIZED,
            "this login link was already used or has expired; press Enter in Sentinel's terminal for a new one",
        )
            .into_response();
    }
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        state.secret
    );
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("hex token is a valid header"),
    );
    res
}

async fn status(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.hub.status())
}

async fn sessions(State(state): State<AppState>) -> impl IntoResponse {
    let engine = state.hub.engine();
    let list: Vec<SessionSummary> = engine.sessions().rev().map(|s| s.summary()).collect();
    Json(list)
}

#[derive(Serialize)]
struct PathEntry {
    path: String,
    #[serde(flatten)]
    stats: PathStats,
}

#[derive(Serialize)]
struct SessionDetail {
    summary: SessionSummary,
    processes: Vec<ProcessInfo>,
    paths: Vec<PathEntry>,
    recent: Vec<Access>,
    alerts: VecDeque<Access>,
}

async fn session(State(state): State<AppState>, Path(id): Path<SessionId>) -> Response {
    // Copy out under the engine lock and serialize after releasing it: the
    // sensor thread (and on Linux, every gated open) waits on that lock.
    let detail = {
        let engine = state.hub.engine();
        let Some(s) = engine.session(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        SessionDetail {
            summary: s.summary(),
            processes: s.processes.clone(),
            paths: s
                .paths
                .iter()
                .map(|(path, stats)| PathEntry {
                    path: path.clone(),
                    stats: stats.clone(),
                })
                .collect(),
            recent: s.recent.iter().rev().take(DETAIL_RECENT).cloned().collect(),
            alerts: s.alerts.clone(),
        }
    };
    Json(detail).into_response()
}

/// The questions the "What AI has seen" page asks; which of them a request
/// uses depends on the endpoint.
#[derive(Deserialize, Default)]
struct SeenQuery {
    path: Option<String>,
    /// "files" (default) or "bytes": what a block's area means.
    size: Option<String>,
    agent: Option<String>,
    /// Only what was touched at or after this time (ms).
    since: Option<i64>,
    /// "all" (default), "read" or "changed".
    only: Option<String>,
    /// "1" for only what is outside the folder the session started in.
    outside: Option<String>,
    /// Comma-separated categories; empty means all.
    category: Option<String>,
    /// "map" (default): many levels. "tree": the folder's own children.
    depth: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    action: Option<String>,
}

impl SeenQuery {
    fn filter(&self) -> Result<Filter, String> {
        let only = match self.only.as_deref() {
            None | Some("") | Some("all") => Only::All,
            Some("read") => Only::Read,
            Some("changed") => Only::Changed,
            Some(other) => return Err(format!("only must be all, read or changed, not {other:?}")),
        };
        let by_bytes = match self.size.as_deref() {
            None | Some("") | Some("files") => false,
            Some("bytes") => true,
            Some(other) => return Err(format!("size must be files or bytes, not {other:?}")),
        };
        let categories = self
            .category
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter(|c| !c.is_empty())
            .map(|c| Category::parse(c).ok_or_else(|| format!("unknown category {c:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Filter {
            agent: self.agent.clone().filter(|a| !a.is_empty()),
            since: self.since,
            only,
            outside: self.outside.as_deref() == Some("1"),
            categories,
            by_bytes,
        })
    }

    fn shape(&self) -> Result<Shape, String> {
        match self.depth.as_deref() {
            None | Some("") | Some("map") => Ok(Shape::Map),
            Some("tree") => Ok(Shape::Tree),
            Some(other) => Err(format!("depth must be map or tree, not {other:?}")),
        }
    }
}

fn bad_request(message: String) -> Response {
    (StatusCode::BAD_REQUEST, message).into_response()
}

fn json_bytes(body: Bytes) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Everything AI tools touched under `path` (the home folder by default),
/// across all sessions.
async fn seen(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    Query(q): Query<SeenQuery>,
) -> Response {
    let (filter, shape) = match (q.filter(), q.shape()) {
        (Ok(f), Ok(s)) => (f, s),
        (Err(e), _) | (_, Err(e)) => return bad_request(e),
    };
    let key = raw.unwrap_or_default();
    // Walk under the ledger's lock, serialize after releasing it.
    let (generation, view) = {
        let ledger = state.hub.ledger();
        let generation = ledger.generation();
        {
            let cache = state.seen_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.generation == generation {
                if let Some(hit) = cache.answers.get(&key) {
                    return json_bytes(hit.clone());
                }
            }
        }
        let path = q.path.clone().unwrap_or_else(|| ledger.home().to_string());
        match ledger.view(&path, &filter, shape) {
            Some(view) => (generation, view),
            None => return StatusCode::NOT_FOUND.into_response(),
        }
    };
    let body = Bytes::from(serde_json::to_vec(&view).unwrap_or_default());
    {
        let mut cache = state.seen_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.generation != generation || cache.answers.len() >= SEEN_CACHE_ENTRIES {
            cache.answers.clear();
            cache.generation = generation;
        }
        cache.answers.insert(key, body.clone());
    }
    json_bytes(body)
}

async fn seen_search(State(state): State<AppState>, Query(q): Query<SeenQuery>) -> Response {
    let filter = match q.filter() {
        Ok(f) => f,
        Err(e) => return bad_request(e),
    };
    let limit = q.limit.unwrap_or(50).min(SEARCH_CAP);
    let hits = state
        .hub
        .ledger()
        .search(q.q.as_deref().unwrap_or(""), &filter, limit);
    Json(hits).into_response()
}

#[derive(Serialize)]
struct RuleSnippet {
    /// A `[[protect]]` entry to paste into the config file.
    toml: String,
    /// The rule that covers the path already, if any.
    covered: Option<RuleHit>,
    is_dir: bool,
}

/// A rule that would protect `path`. The page never changes the config itself.
async fn seen_rule(State(state): State<AppState>, Query(q): Query<SeenQuery>) -> Response {
    let Some(path) = q.path.as_deref().filter(|p| !p.is_empty()) else {
        return bad_request("path is required".into());
    };
    let action = match q.action.as_deref() {
        None | Some("") | Some("alert") => RuleAction::Alert,
        Some("pause") => RuleAction::Pause,
        Some("block") => RuleAction::Block,
        Some(other) => {
            return bad_request(format!(
                "action must be alert, pause or block, not {other:?}"
            ))
        }
    };
    let ledger = state.hub.ledger();
    let Some(is_dir) = ledger.is_dir(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(RuleSnippet {
        toml: sentinel_core::config::protect_snippet(path, is_dir, action, ledger.home()),
        covered: ledger.config().covered(path),
        is_dir,
    })
    .into_response()
}

async fn alerts(State(state): State<AppState>) -> impl IntoResponse {
    // A session's alerts are kept in the order they happened, so only its
    // newest ALERTS_CAP can make the cut, and only the ones that do are
    // copied while the engine (which every gated open waits on) is locked.
    let newest: Vec<Access> = {
        let engine = state.hub.engine();
        let mut candidates: Vec<&Access> = engine
            .sessions()
            .flat_map(|s| s.alerts.iter().rev().take(ALERTS_CAP))
            .collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.ts));
        candidates.into_iter().take(ALERTS_CAP).cloned().collect()
    };
    Json(newest)
}

#[derive(Serialize)]
struct Rules {
    home: String,
    #[serde(flatten)]
    effective: sentinel_core::ConfigFile,
}

async fn rules(State(state): State<AppState>) -> impl IntoResponse {
    let engine = state.hub.engine();
    let config = engine.config();
    Json(Rules {
        home: config.home().to_string(),
        effective: config.effective.clone(),
    })
}

/// Which pause a resume or kill answers: the paused access's `ts`, as the
/// page showed it. Without it, whatever pause is current is released.
#[derive(Deserialize)]
struct ReleaseQuery {
    paused_at: Option<i64>,
}

async fn resume(
    state: State<AppState>,
    peer: ConnectInfo<SocketAddr>,
    id: Path<SessionId>,
    query: Query<ReleaseQuery>,
) -> Response {
    release(state, peer, id, query, false).await
}

async fn kill(
    state: State<AppState>,
    peer: ConnectInfo<SocketAddr>,
    id: Path<SessionId>,
    query: Query<ReleaseQuery>,
) -> Response {
    release(state, peer, id, query, true).await
}

async fn release(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<SessionId>,
    Query(query): Query<ReleaseQuery>,
    kill: bool,
) -> Response {
    if state.hub.freeze_enabled() {
        if let Some(reason) = refusal(&state, peer, "resume or kill sessions").await {
            return (StatusCode::FORBIDDEN, reason).into_response();
        }
    }
    let hub = Arc::clone(&state.hub);
    match tokio::task::spawn_blocking(move || hub.release(&id, kill, query.paused_at)).await {
        Ok(Ok(Released::Yes)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(Released::NotPaused)) => {
            (StatusCode::CONFLICT, "session is not paused").into_response()
        }
        Ok(Ok(Released::PausedAgain)) => (
            StatusCode::CONFLICT,
            "the session was paused again on something else; check it before deciding",
        )
            .into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Why a request from `peer` mustn't decide `what` for the user: Sentinel
/// can't tell which program sent it, or it comes from inside a watched
/// session (an agent can't approve itself).
async fn refusal(state: &AppState, peer: SocketAddr, what: &str) -> Option<String> {
    let port = state.port;
    let lineage = tokio::task::spawn_blocking(move || {
        crate::peer::peer_pid(peer, port).map(crate::peer::lineage)
    })
    .await
    .ok()
    .flatten();
    match lineage {
        None => Some("Sentinel couldn't tell which program sent this request".to_string()),
        Some(pids) => {
            let engine = state.hub.engine();
            pids.iter()
                .any(|&pid| engine.session_of(pid).is_some())
                .then(|| format!("requests from a watched AI session can't {what}"))
        }
    }
}

/// Connections `sentinel run` is holding for an answer.
async fn connections(State(state): State<AppState>) -> Json<Vec<HeldInfo>> {
    Json(state.held.as_ref().map(|h| h.list()).unwrap_or_default())
}

async fn answer_connection(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((id, verdict)): Path<(u64, String)>,
) -> Response {
    let allow = match verdict.as_str() {
        "allow" => true,
        "deny" => false,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let Some(held) = &state.held else {
        return (StatusCode::NOT_FOUND, "no connections are held").into_response();
    };
    if let Some(reason) = refusal(&state, peer, "allow or refuse connections").await {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    if held.resolve(id, allow) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::CONFLICT,
            "that connection isn't waiting any more",
        )
            .into_response()
    }
}

async fn live(State(state): State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut shutdown = state.shutdown.clone();
    // Open streams would otherwise keep graceful shutdown waiting forever.
    let stopping = async move {
        let _ = shutdown.wait_for(|stop| *stop).await;
    };
    let stream = BroadcastStream::new(state.hub.subscribe())
        .take_until(stopping)
        .map(|item| {
            Ok(match item {
                Ok(event) => Event::default()
                    .json_data(&event)
                    .unwrap_or_else(|_| Event::default().event("resync").data("")),
                // The client fell behind; it should refetch instead.
                Err(BroadcastStreamRecvError::Lagged(_)) => {
                    Event::default().event("resync").data("")
                }
            })
        });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (file, path) = match Assets::get(path) {
        Some(f) if !path.is_empty() => (f, path),
        // Client-side routes fall back to the app shell.
        _ => match Assets::get("index.html") {
            Some(f) => (f, "index.html"),
            None => return Html(NO_UI).into_response(),
        },
    };
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut res = Response::new(Body::from(file.data.into_owned()));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref())
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
        ),
    );
    res
}

use axum::response::Html;

const NO_UI: &str = "<!doctype html><meta charset=utf-8><title>Sentinel</title>\
<p>The web UI isn't built into this binary. Run <code>npm run build</code> in <code>ui/</code> and rebuild, \
or use the JSON API under <code>/api</code>.</p>";

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use sentinel_core::{Config, Engine};
    use tower::ServiceExt;

    /// The app and its cookie secret.
    fn app() -> (Router, AppState) {
        // Alerts only, so that a read of a secret doesn't pause the session.
        let relaxed = sentinel_core::config::ConfigFile {
            preset: sentinel_core::config::Preset::Relaxed,
            ..Default::default()
        };
        let engine = Engine::new(Config::compile(relaxed, "/Users/me").unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = AppState::new(Hub::new(engine, "demo", false), 7878, rx);
        (router(state.clone()), state)
    }

    fn get(uri: &str, host: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::get(uri).header(header::HOST, host);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("{COOKIE}={c}"));
        }
        b.body(Body::empty()).unwrap()
    }

    async fn status_of(app: &Router, req: Request<Body>) -> StatusCode {
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn host_and_cookie_are_required() {
        let (app, state) = app();
        let secret = state.secret.as_str();
        assert_eq!(
            status_of(&app, get("/api/sessions", "evil.test:7878", Some(secret))).await,
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(
            status_of(&app, get("/api/sessions", "127.0.0.1:7878", None)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(&app, get("/api/sessions", "127.0.0.1:7878", Some("nope"))).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(&app, get("/api/sessions", "localhost:7878", Some(secret))).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn login_link_is_single_use_and_sets_the_secret_cookie() {
        let (app, state) = app();
        let link = state.login_link();
        let nonce = link.rsplit('=').next().unwrap();
        assert_ne!(nonce, state.secret);
        assert_eq!(
            status_of(&app, get("/auth?token=wrong", "127.0.0.1:7878", None)).await,
            StatusCode::UNAUTHORIZED
        );
        let res = app
            .clone()
            .oneshot(get(&format!("/auth?token={nonce}"), "127.0.0.1:7878", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cookie = res.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains(&state.secret));
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        // Used once: a second visit (say, from browser history) fails.
        assert_eq!(
            status_of(
                &app,
                get(&format!("/auth?token={nonce}"), "127.0.0.1:7878", None)
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn cross_origin_posts_are_refused() {
        let (app, state) = app();
        let req = Request::post(format!("/api/sessions/{}/resume", uuid::Uuid::now_v7()))
            .header(header::HOST, "127.0.0.1:7878")
            .header(header::ORIGIN, "http://evil.test")
            .header(header::COOKIE, format!("{COOKIE}={}", state.secret))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status_of(&app, req).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn resume_only_releases_the_pause_the_user_saw() {
        use sentinel_core::config::{ConfigFile, ProtectRule};
        use sentinel_model::{now_ms, AccessKind, RuleAction};
        use sentinel_sensor::SensorEvent;

        let file = ConfigFile {
            protect: vec![ProtectRule {
                name: "Clients".into(),
                paths: vec!["/clients/**".into()],
                except: vec![],
                kinds: vec![],
                action: RuleAction::Pause,
            }],
            ..Default::default()
        };
        let engine = Engine::new(Config::compile(file, "/Users/me").unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = AppState::new(Hub::new(engine, "demo", false), 7878, rx);
        let app = router(state.clone());
        let hub = &state.hub;
        let now = now_ms();
        hub.handle(&SensorEvent::Exec {
            ts: now,
            pid: 100,
            ppid: 1,
            executable: "/usr/local/bin/claude".into(),
            args: vec!["claude".into()],
            cwd: None,
        });
        let touch = |ts: i64, path: &str| SensorEvent::File {
            ts,
            pid: 100,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: path.into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        };
        hub.handle(&touch(now + 1, "/clients/a"));
        let id = hub.engine().sessions().next().unwrap().info.id;
        let paused_at = |hub: &Hub| {
            hub.engine()
                .session(&id)
                .unwrap()
                .paused
                .as_ref()
                .map(|a| a.ts)
        };
        let seen = paused_at(hub).unwrap();
        // Resumed elsewhere, then paused again on something this page hasn't shown.
        assert_eq!(hub.release(&id, false, None).unwrap(), Released::Yes);
        hub.handle(&touch(now + 5_000, "/clients/b"));
        let post = |paused_at: i64| {
            Request::post(format!("/api/sessions/{id}/resume?paused_at={paused_at}"))
                .header(header::HOST, "127.0.0.1:7878")
                .header(header::COOKIE, format!("{COOKIE}={}", state.secret))
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(status_of(&app, post(seen)).await, StatusCode::CONFLICT);
        assert_eq!(paused_at(hub), Some(now + 5_000), "the new pause stays");
        assert_eq!(
            status_of(&app, post(now + 5_000)).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(paused_at(hub), None);
    }

    #[tokio::test]
    async fn connections_need_the_cookie_and_list_what_is_held() {
        let held = Arc::new(Held::default());
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = AppState::new(Hub::new(engine, "run", false), 7878, rx).with_held(held.clone());
        let app = router(state.clone());
        assert_eq!(
            status_of(&app, get("/api/connections", "127.0.0.1:7878", None)).await,
            StatusCode::UNAUTHORIZED
        );
        let list = |app: Router| {
            let req = get("/api/connections", "127.0.0.1:7878", Some(&state.secret));
            async move {
                let res = app.oneshot(req).await.unwrap();
                let body = axum::body::to_bytes(res.into_body(), 1 << 20)
                    .await
                    .unwrap();
                serde_json::from_slice::<Vec<serde_json::Value>>(&body).unwrap()
            }
        };
        assert!(list(app.clone()).await.is_empty());
        let (id, _wait, _) = held.add("evil.example", "evil.example:443", uuid::Uuid::nil());
        let rows = list(app.clone()).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["target"], "evil.example:443");
        assert_eq!(rows[0]["id"], id);
        // Answers for something that isn't held, or the wrong verb, are not found.
        let post = |path: String| {
            Request::post(path)
                .header(header::HOST, "127.0.0.1:7878")
                .header(header::COOKIE, format!("{COOKIE}={}", state.secret))
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            status_of(&app, post(format!("/api/connections/{id}/maybe"))).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_server_that_is_not_running_a_proxy_has_nothing_to_answer() {
        let (app, state) = app();
        let req = Request::post("/api/connections/1/allow")
            .header(header::HOST, "127.0.0.1:7878")
            .header(header::COOKIE, format!("{COOKIE}={}", state.secret))
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status_of(&app, req).await, StatusCode::NOT_FOUND);
    }

    /// The agent can't allow its own connection, but the user's browser can.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn only_someone_outside_the_session_can_allow_a_held_connection() {
        use sentinel_model::now_ms;
        use sentinel_sensor::SensorEvent;

        let listener = bind(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = Arc::new(Held::default());
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        // Freezing is off, as in `sentinel run`: the check still applies.
        let state = AppState::new(Hub::new(engine, "run", false), port, rx).with_held(held.clone());
        tokio::spawn(serve(listener, state.clone()));
        let (id, mut wait, _) = held.add("evil.example", "evil.example:443", uuid::Uuid::nil());
        let url = format!("http://127.0.0.1:{port}/api/connections/{id}/allow");
        let curl = format!(
            "curl -s -o /dev/null -w '%{{http_code}}' -X POST -b '{COOKIE}={}' '{url}'",
            state.secret
        );
        // From inside the watched session (a child the sensor hasn't reported).
        let agent = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("sleep 1; {curl}; true")])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        state.hub.handle(&SensorEvent::Exec {
            ts: now_ms(),
            pid: agent.id() as i32,
            ppid: std::process::id() as i32,
            executable: "/usr/local/bin/claude".into(),
            args: vec!["claude".into()],
            cwd: None,
        });
        let out = tokio::task::spawn_blocking(move || agent.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "403");
        assert_eq!(held.list().len(), 1, "still waiting");
        assert!(wait.try_recv().is_err());

        // From a program that isn't in any session.
        let user = tokio::task::spawn_blocking(move || {
            std::process::Command::new("/bin/sh")
                .args(["-c", &format!("{curl}; true")])
                .output()
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&user.stdout), "204");
        assert_eq!(wait.try_recv(), Ok(true));
        assert!(held.list().is_empty());
    }

    /// A program started by a watched session is refused even before its own
    /// start has been seen: its parent is in the session.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn resume_from_a_child_of_a_watched_session_is_refused() {
        use sentinel_model::now_ms;
        use sentinel_sensor::SensorEvent;

        let listener = bind(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = AppState::new(Hub::new(engine, "test", true), port, rx);
        tokio::spawn(serve(listener, state.clone()));
        let url = format!(
            "http://127.0.0.1:{port}/api/sessions/{}/resume",
            uuid::Uuid::now_v7()
        );
        // The shell is the watched agent; curl is its child, which the sensor
        // hasn't reported yet. `; true` keeps the shell from exec'ing curl.
        let script = format!(
            "sleep 1; curl -s -o /dev/null -w '%{{http_code}}' -X POST \
             -b '{COOKIE}={}' '{url}'; true",
            state.secret
        );
        let agent = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        state.hub.handle(&SensorEvent::Exec {
            ts: now_ms(),
            pid: agent.id() as i32,
            ppid: std::process::id() as i32,
            executable: "/usr/local/bin/claude".into(),
            args: vec!["claude".into()],
            cwd: None,
        });
        let out = tokio::task::spawn_blocking(move || agent.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "403");
        // An unrelated program gets through (there's nothing to resume).
        let secret = state.secret.clone();
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new("curl")
                .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST"])
                .args(["-b", &format!("{COOKIE}={secret}"), &url])
                .output()
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "409");
    }

    #[tokio::test]
    async fn alerts_are_the_newest_across_sessions() {
        use sentinel_model::AccessKind;
        use sentinel_sensor::SensorEvent;

        let (app, state) = app();
        let mut ts = 1_000;
        for pid in [100, 200] {
            state.hub.handle(&SensorEvent::Exec {
                ts,
                pid,
                ppid: 1,
                executable: "/usr/local/bin/claude".into(),
                args: vec!["claude".into()],
                cwd: None,
            });
        }
        // Interleaved hits from both sessions, more than the cap in all.
        for i in 0..2 * ALERTS_CAP {
            ts += 3_000;
            state.hub.handle(&SensorEvent::File {
                ts,
                pid: if i % 2 == 0 { 100 } else { 200 },
                ppid: 1,
                executable: String::new(),
                kind: AccessKind::Read,
                path: format!("/Users/me/.aws/k{i}"),
                to_path: None,
                is_dir: false,
                refused: false,
                size: None,
            });
        }
        let res = app
            .oneshot(get("/api/alerts", "127.0.0.1:7878", Some(&state.secret)))
            .await
            .unwrap();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let alerts: Vec<Access> = serde_json::from_slice(&body).unwrap();
        let times: Vec<i64> = alerts.iter().map(|a| a.ts).collect();
        let expected: Vec<i64> = (0..ALERTS_CAP as i64).map(|i| ts - i * 3_000).collect();
        assert_eq!(times, expected);
    }

    /// GET `uri` with the cookie and parse the JSON body.
    async fn json(app: &Router, state: &AppState, uri: &str) -> (StatusCode, serde_json::Value) {
        let res = app
            .clone()
            .oneshot(get(uri, "127.0.0.1:7878", Some(&state.secret)))
            .await
            .unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    /// One agent session that has read an `.aws` file, so it has an alert.
    fn session_with_alert(state: &AppState) -> uuid::Uuid {
        use sentinel_model::AccessKind;
        use sentinel_sensor::SensorEvent;

        state.hub.handle(&SensorEvent::Exec {
            ts: 1_000,
            pid: 100,
            ppid: 1,
            executable: "/usr/local/bin/claude".into(),
            args: vec!["claude".into()],
            cwd: None,
        });
        state.hub.handle(&SensorEvent::File {
            ts: 2_000,
            pid: 100,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/Users/me/.aws/credentials".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: None,
        });
        let id = state.hub.engine().sessions().next().unwrap().info.id;
        id
    }

    #[tokio::test]
    async fn status_reports_the_mode_and_platform() {
        let (app, state) = app();
        let (code, body) = json(&app, &state, "/api/status").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["mode"], "demo");
        assert_eq!(body["freeze_enabled"], false);
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["platform"], std::env::consts::OS);
    }

    #[tokio::test]
    async fn session_detail_has_paths_alerts_and_processes() {
        let (app, state) = app();
        let id = session_with_alert(&state);
        let (code, body) = json(&app, &state, &format!("/api/sessions/{id}")).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["summary"]["id"], id.to_string());
        assert_eq!(body["processes"].as_array().unwrap().len(), 1);
        assert_eq!(body["paths"][0]["path"], "/Users/me/.aws/credentials");
        assert_eq!(body["alerts"].as_array().unwrap().len(), 1);
        assert_eq!(body["recent"].as_array().unwrap().len(), 1);

        let missing = uuid::Uuid::now_v7();
        let uri = format!("/api/sessions/{missing}");
        assert_eq!(json(&app, &state, &uri).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            json(&app, &state, "/api/sessions/not-an-id").await.0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn seen_lists_what_every_session_touched() {
        let (app, state) = app();
        session_with_alert(&state);
        state.hub.sync_ledger();

        // No path given: the home folder.
        let (code, body) = json(&app, &state, "/api/seen").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["path"], "/Users/me");
        assert_eq!(body["node"]["files"], 1);
        assert_eq!(body["node"]["hit"], 1);
        assert_eq!(body["node"]["children"][0]["name"], ".aws");
        assert_eq!(body["agents"][0], "Claude Code");

        let uri = "/api/seen?path=/Users/me/.aws&depth=tree&category=secret&only=read";
        let (_, body) = json(&app, &state, uri).await;
        assert_eq!(body["node"]["children"][0]["name"], "credentials");
        assert_eq!(body["node"]["categories"]["secret"]["files"], 1);
        // Filtered away: nothing is left.
        let (_, body) = json(&app, &state, "/api/seen?category=image").await;
        assert_eq!(body["node"]["files"], 0);

        assert_eq!(
            json(&app, &state, "/api/seen?path=/nowhere").await.0,
            StatusCode::NOT_FOUND
        );
        for bad in [
            "only=sometimes",
            "size=pounds",
            "depth=deep",
            "category=nonsense",
            "since=yesterday",
        ] {
            let (code, _) = json(&app, &state, &format!("/api/seen?{bad}")).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[tokio::test]
    async fn seen_answers_are_kept_until_something_new_is_recorded() {
        let (app, state) = app();
        session_with_alert(&state);
        state.hub.sync_ledger();
        let (_, first) = json(&app, &state, "/api/seen").await;
        let generation = first["generation"].as_u64().unwrap();
        // Same question, nothing new: the same answer, from the cache.
        let (_, again) = json(&app, &state, "/api/seen").await;
        assert_eq!(again, first);
        assert_eq!(state.seen_cache.lock().unwrap().answers.len(), 1);

        use sentinel_model::AccessKind;
        use sentinel_sensor::SensorEvent;
        state.hub.handle(&SensorEvent::File {
            ts: 3_000,
            pid: 100,
            ppid: 1,
            executable: String::new(),
            kind: AccessKind::Read,
            path: "/Users/me/Pictures/a.jpg".into(),
            to_path: None,
            is_dir: false,
            refused: false,
            size: Some(1_000),
        });
        state.hub.sync_ledger();
        let (_, fresh) = json(&app, &state, "/api/seen").await;
        assert!(fresh["generation"].as_u64().unwrap() > generation);
        assert_eq!(fresh["node"]["files"], 2);
        assert_eq!(fresh["node"]["bytes"], 1_000);
    }

    #[tokio::test]
    async fn seen_search_and_rule_snippets() {
        let (app, state) = app();
        session_with_alert(&state);
        state.hub.sync_ledger();

        let (code, hits) = json(&app, &state, "/api/seen/search?q=CRED").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(hits[0]["path"], "/Users/me/.aws/credentials");
        let (_, none) = json(&app, &state, "/api/seen/search?q=zzz").await;
        assert_eq!(none.as_array().unwrap().len(), 0);

        let (code, rule) = json(
            &app,
            &state,
            "/api/seen/rule?path=/Users/me/.aws&action=pause",
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(rule["is_dir"], true);
        assert_eq!(rule["covered"]["rule"], "Cloud credentials");
        let toml = rule["toml"].as_str().unwrap();
        assert!(toml.contains("paths = [\"~/.aws/**\"]"), "{toml}");
        assert!(toml.contains("action = \"pause\""), "{toml}");

        for (uri, want) in [
            ("/api/seen/rule", StatusCode::BAD_REQUEST),
            (
                "/api/seen/rule?path=/Users/me/.aws&action=maybe",
                StatusCode::BAD_REQUEST,
            ),
            ("/api/seen/rule?path=/nowhere", StatusCode::NOT_FOUND),
        ] {
            assert_eq!(json(&app, &state, uri).await.0, want, "{uri}");
        }
    }

    #[tokio::test]
    async fn seen_needs_the_cookie() {
        let (app, _) = app();
        for uri in [
            "/api/seen",
            "/api/seen/search?q=a",
            "/api/seen/rule?path=/a",
        ] {
            let res = app
                .clone()
                .oneshot(get(uri, "127.0.0.1:7878", None))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    #[tokio::test]
    async fn kill_only_applies_to_a_paused_session() {
        let (app, state) = app();
        let id = session_with_alert(&state);
        let post = |id: uuid::Uuid| {
            Request::post(format!("/api/sessions/{id}/kill"))
                .header(header::HOST, "127.0.0.1:7878")
                .header(header::COOKIE, format!("{COOKIE}={}", state.secret))
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))))
                .body(Body::empty())
                .unwrap()
        };
        // An alert-only rule never paused it, so there is nothing to kill.
        assert_eq!(status_of(&app, post(id)).await, StatusCode::CONFLICT);
        assert_eq!(
            status_of(&app, post(uuid::Uuid::now_v7())).await,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn rules_are_the_effective_config() {
        let (app, state) = app();
        let (code, body) = json(&app, &state, "/api/rules").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["home"], "/Users/me");
        assert!(body["agent"].as_array().is_some_and(|a| !a.is_empty()));
        assert!(body["protect"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "SSH keys"));
    }

    #[tokio::test]
    async fn unknown_paths_get_the_app_shell_with_a_strict_policy() {
        let (app, _) = app();
        let res = app
            .oneshot(get("/some/client/route", "127.0.0.1:7878", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let headers = res.headers().clone();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        if Assets::get("index.html").is_some() {
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
            assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"));
        } else {
            assert!(body.contains("isn't built into this binary"), "{body}");
        }
    }

    /// Samples of every JSON shape the UI reads, kept in `ui/test/fixtures`.
    /// `ui/test/contract.test.ts` checks the TypeScript types against them,
    /// and this checks the Rust side still produces them, so a renamed or
    /// dropped field fails one side or the other. Run with
    /// `UPDATE_FIXTURES=1` to rewrite them after a deliberate change.
    mod contract {
        use super::*;
        use sentinel_core::config::{ConfigFile, ProtectRule};
        use sentinel_model::{AccessKind, RuleAction};
        use sentinel_sensor::SensorEvent;
        use serde_json::{json, Value};
        use std::collections::HashMap;

        const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/test/fixtures");

        /// Times and ids differ every run; what the UI depends on is that
        /// they are there, and null where the type says so.
        fn normalize(value: &mut Value, ids: &mut HashMap<String, String>) {
            const TIMES: [&str; 7] = [
                "ts",
                "since",
                "first_ts",
                "last_ts",
                "started_at",
                "ended_at",
                "exited_at",
            ];
            match value {
                Value::Object(map) => {
                    for (key, v) in map.iter_mut() {
                        if TIMES.contains(&key.as_str()) && v.is_number() {
                            *v = json!(0);
                        } else {
                            normalize(v, ids);
                        }
                    }
                }
                Value::Array(items) => items.iter_mut().for_each(|v| normalize(v, ids)),
                Value::String(text) if is_uuid(text) => {
                    let next = format!("00000000-0000-7000-8000-{:012}", ids.len() + 1);
                    *text = ids.entry(text.clone()).or_insert(next).clone();
                }
                _ => {}
            }
        }

        fn is_uuid(text: &str) -> bool {
            text.len() == 36
                && text.char_indices().all(|(i, c)| match i {
                    8 | 13 | 18 | 23 => c == '-',
                    _ => c.is_ascii_hexdigit(),
                })
        }

        fn check(name: &str, mut value: Value, ids: &mut HashMap<String, String>) {
            normalize(&mut value, ids);
            let mut text = serde_json::to_string_pretty(&value).unwrap();
            text.push('\n');
            let path = std::path::Path::new(FIXTURES).join(format!("{name}.json"));
            if std::env::var_os("UPDATE_FIXTURES").is_some() {
                std::fs::create_dir_all(FIXTURES).unwrap();
                std::fs::write(&path, &text).unwrap();
                return;
            }
            // A Windows checkout may have turned the fixture's line ends into CRLF.
            let expected = std::fs::read_to_string(&path)
                .unwrap_or_default()
                .replace("\r\n", "\n");
            assert!(
                expected == text,
                "{name}.json is out of date with what the server sends; if the change is \
                 deliberate, run `UPDATE_FIXTURES=1 cargo test -p sentinel-cli contract` \
                 and update ui/src/lib/api.ts and ui/test/contract.test.ts to match.\n\
                 --- expected\n{expected}\n--- actual\n{text}"
            );
        }

        fn file(ts: i64, pid: i32, kind: AccessKind, path: &str, refused: bool) -> SensorEvent {
            SensorEvent::File {
                ts,
                pid,
                ppid: 1,
                executable: String::new(),
                kind,
                path: path.into(),
                to_path: None,
                is_dir: false,
                refused,
                size: None,
            }
        }

        fn exec(ts: i64, pid: i32, ppid: i32, exe: &str) -> SensorEvent {
            SensorEvent::Exec {
                ts,
                pid,
                ppid,
                executable: exe.into(),
                args: vec![exe.rsplit('/').next().unwrap().into()],
                cwd: Some("/Users/me/code".into()),
            }
        }

        #[tokio::test]
        async fn what_the_server_sends_is_what_the_ui_expects() {
            let rules = ConfigFile {
                protect: vec![ProtectRule {
                    name: "Clients".into(),
                    paths: vec!["/clients/**".into()],
                    except: vec![],
                    kinds: vec![],
                    action: RuleAction::Pause,
                }],
                ..Default::default()
            };
            let engine = Engine::new(Config::compile(rules, "/Users/me").unwrap());
            let (_tx, rx) = tokio::sync::watch::channel(false);
            let held = Arc::new(Held::default());
            let state =
                AppState::new(Hub::new(engine, "demo", false), 7878, rx).with_held(held.clone());
            let app = router(state.clone());
            let hub = &state.hub;
            let mut live = hub.subscribe();

            hub.set_watching(true, Some("fixtures".into()));
            for e in [
                exec(1_000, 100, 1, "/usr/local/bin/claude"),
                exec(1_100, 101, 100, "/bin/sh"),
                file(
                    1_200,
                    100,
                    AccessKind::Read,
                    "/Users/me/.aws/credentials",
                    false,
                ),
                file(
                    1_300,
                    101,
                    AccessKind::Write,
                    "/Users/me/code/app.ts",
                    false,
                ),
                file(1_400, 100, AccessKind::Read, "/Users/me/.ssh/id_rsa", true),
                file(2_000, 100, AccessKind::Read, "/clients/a", false),
            ] {
                hub.handle(&e);
            }
            let id = hub.engine().sessions().next().unwrap().info.id;
            hub.release(&id, false, None).unwrap();
            for e in [
                file(3_000, 100, AccessKind::Read, "/clients/b", false),
                exec(4_000, 200, 1, "/usr/local/bin/codex"),
                file(4_100, 200, AccessKind::Read, "/Users/me/code/b.ts", false),
                SensorEvent::Exit {
                    ts: 4_200,
                    pid: 101,
                },
                SensorEvent::Exit {
                    ts: 4_300,
                    pid: 200,
                },
            ] {
                hub.handle(&e);
            }
            hub.connection(100, "api.example.com:443", None);
            held.add("held.example.com", "held.example.com:443", id);

            let mut ids = HashMap::new();
            let cookie = state.secret.clone();
            let fetch = |uri: String| {
                let app = app.clone();
                let cookie = cookie.clone();
                async move {
                    let res = app
                        .oneshot(get(&uri, "127.0.0.1:7878", Some(&cookie)))
                        .await
                        .unwrap();
                    assert_eq!(res.status(), StatusCode::OK, "{uri}");
                    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
                        .await
                        .unwrap();
                    serde_json::from_slice::<Value>(&body).unwrap()
                }
            };
            let mut status = fetch("/api/status".into()).await;
            status["platform"] = json!("test-os");
            status["version"] = json!("0.0.0");
            check("status", status, &mut ids);
            check("sessions", fetch("/api/sessions".into()).await, &mut ids);
            check(
                "session",
                fetch(format!("/api/sessions/{id}")).await,
                &mut ids,
            );
            check("alerts", fetch("/api/alerts".into()).await, &mut ids);
            check("rules", fetch("/api/rules".into()).await, &mut ids);
            check(
                "connections",
                fetch("/api/connections".into()).await,
                &mut ids,
            );

            // What the explorer shows: a sized read outside the session's
            // project, and an editor's save (a temp file renamed over the target).
            let sized = |ts, kind, path: &str, to: Option<&str>, size| SensorEvent::File {
                ts,
                pid: 100,
                ppid: 1,
                executable: String::new(),
                kind,
                path: path.into(),
                to_path: to.map(String::from),
                is_dir: false,
                refused: false,
                size,
            };
            for e in [
                sized(
                    5_000,
                    AccessKind::Read,
                    "/Users/me/Pictures/a.jpg",
                    None,
                    Some(4_096),
                ),
                sized(
                    5_100,
                    AccessKind::Create,
                    "/Users/me/code/.app.tmp",
                    None,
                    None,
                ),
                sized(
                    5_200,
                    AccessKind::Rename,
                    "/Users/me/code/.app.tmp",
                    Some("/Users/me/code/app.ts"),
                    None,
                ),
            ] {
                hub.handle(&e);
            }
            hub.sync_ledger();
            check(
                "seen",
                fetch("/api/seen?path=/Users/me".into()).await,
                &mut ids,
            );
            check(
                "seen-search",
                fetch("/api/seen/search?q=a.jpg".into()).await,
                &mut ids,
            );
            check(
                "seen-rule",
                fetch("/api/seen/rule?path=/Users/me/.aws&action=block".into()).await,
                &mut ids,
            );

            // The first of each kind of live event.
            let mut seen: Vec<Value> = vec![];
            while let Ok(event) = live.try_recv() {
                let value = serde_json::to_value(&event).unwrap();
                if !seen.iter().any(|v| v["type"] == value["type"]) {
                    seen.push(value);
                }
            }
            let mut types: Vec<String> = seen
                .iter()
                .map(|v| v["type"].as_str().unwrap().to_string())
                .collect();
            types.sort();
            assert_eq!(
                types,
                [
                    "access",
                    "process_exited",
                    "process_started",
                    "sensor_status",
                    "session_ended",
                    "session_paused",
                    "session_resumed",
                    "session_started",
                ],
                "the scenario should produce one of each live event"
            );
            seen.sort_by_key(|v| v["type"].as_str().unwrap().to_string());
            check("live", Value::Array(seen), &mut ids);

            // Every value of the enums the UI lists out by hand.
            let kinds: Vec<_> = AccessKind::ALL.iter().map(|k| k.as_str()).collect();
            let actions: Vec<Value> = [RuleAction::Alert, RuleAction::Pause, RuleAction::Block]
                .iter()
                .map(|a| serde_json::to_value(a).unwrap())
                .collect();
            let categories: Vec<_> = sentinel_core::category::Category::ALL
                .iter()
                .map(|c| c.as_str())
                .collect();
            let enums = json!({
                "access_kinds": kinds,
                "rule_actions": actions,
                "categories": categories,
            });
            check("enums", enums, &mut ids);
        }
    }

    #[tokio::test]
    async fn live_stream_ends_on_shutdown() {
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let state = AppState::new(Hub::new(engine, "demo", false), 7878, rx);
        let res = router(state.clone())
            .oneshot(get("/api/live", "127.0.0.1:7878", Some(&state.secret)))
            .await
            .unwrap();
        tx.send(true).unwrap();
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            axum::body::to_bytes(res.into_body(), usize::MAX),
        )
        .await;
        assert!(body.is_ok(), "stream should end once shutdown starts");
    }
}
