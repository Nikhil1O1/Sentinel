//! Local web server: the UI, a JSON API and a Server-Sent Events stream.
//!
//! Binds loopback only. Every request must carry a loopback `Host` header
//! (DNS rebinding) and, apart from the login link, the session cookie. Login
//! links are single-use nonces exchanged for a separate cookie secret, so a
//! link left in browser history is worthless. Resuming or killing a session
//! is refused when the request comes from a process inside a watched session,
//! or from a process Sentinel can't identify, so an agent can't approve
//! itself.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use rust_embed::RustEmbed;
use sentinel_core::{PathStats, SessionSummary};
use sentinel_model::{Access, ProcessInfo, SessionId};
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;

use crate::hub::{Hub, Released};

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
}

impl AppState {
    pub fn new(hub: Arc<Hub>, port: u16, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        Self {
            hub,
            port,
            secret: new_token(),
            login: Arc::new(Mutex::new(None)),
            shutdown,
        }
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
    alerts: Vec<Access>,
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
        let port = state.port;
        let lineage = tokio::task::spawn_blocking(move || {
            crate::peer::peer_pid(peer, port).map(crate::peer::lineage)
        })
        .await
        .ok()
        .flatten();
        let refusal = match lineage {
            None => Some("Sentinel couldn't tell which program sent this request"),
            Some(pids) => {
                let engine = state.hub.engine();
                pids.iter()
                    .any(|&pid| engine.session_of(pid).is_some())
                    .then_some("requests from a watched AI session can't resume or kill sessions")
            }
        };
        if let Some(reason) = refusal {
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
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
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
