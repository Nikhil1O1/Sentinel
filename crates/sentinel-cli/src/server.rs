//! Local web server: the UI, a JSON API and a Server-Sent Events stream.
//!
//! Binds loopback only. Every request must carry a loopback `Host` header
//! (DNS rebinding) and, apart from the one-time login link, the session
//! cookie. Resuming or killing a session is refused when the request comes
//! from a process inside a watched session, so an agent can't approve itself.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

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

use crate::hub::Hub;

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
    pub token: String,
    pub port: u16,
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

pub async fn serve(state: AppState) -> anyhow::Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], state.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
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
    if !has_cookie(req.headers(), &state.token) {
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
    if !constant_eq(q.token.as_bytes(), state.token.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "invalid or expired link").into_response();
    }
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        state.token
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
struct PathEntry<'a> {
    path: &'a str,
    #[serde(flatten)]
    stats: &'a PathStats,
}

#[derive(Serialize)]
struct SessionDetail<'a> {
    summary: SessionSummary,
    processes: &'a [ProcessInfo],
    paths: Vec<PathEntry<'a>>,
    recent: Vec<&'a Access>,
    alerts: &'a [Access],
}

async fn session(State(state): State<AppState>, Path(id): Path<SessionId>) -> Response {
    let engine = state.hub.engine();
    let Some(s) = engine.session(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let detail = SessionDetail {
        summary: s.summary(),
        processes: &s.processes,
        paths: s
            .paths
            .iter()
            .map(|(path, stats)| PathEntry { path, stats })
            .collect(),
        recent: s.recent.iter().rev().take(DETAIL_RECENT).collect(),
        alerts: &s.alerts,
    };
    Json(detail).into_response()
}

async fn alerts(State(state): State<AppState>) -> impl IntoResponse {
    let engine = state.hub.engine();
    let mut all: Vec<Access> = engine
        .sessions()
        .flat_map(|s| s.alerts.iter().cloned())
        .collect();
    all.sort_by_key(|a| std::cmp::Reverse(a.ts));
    all.truncate(ALERTS_CAP);
    Json(all)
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

async fn resume(
    state: State<AppState>,
    peer: ConnectInfo<SocketAddr>,
    id: Path<SessionId>,
) -> Response {
    release(state, peer, id, false).await
}

async fn kill(
    state: State<AppState>,
    peer: ConnectInfo<SocketAddr>,
    id: Path<SessionId>,
) -> Response {
    release(state, peer, id, true).await
}

async fn release(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<SessionId>,
    kill: bool,
) -> Response {
    if state.hub.status().freeze_enabled {
        let pid = tokio::task::spawn_blocking(move || crate::peer::peer_pid(peer))
            .await
            .ok()
            .flatten();
        if let Some(pid) = pid {
            if state.hub.engine().session_of(pid).is_some() {
                return (
                    StatusCode::FORBIDDEN,
                    "requests from a watched AI session can't resume or kill sessions",
                )
                    .into_response();
            }
        }
    }
    let hub = Arc::clone(&state.hub);
    match tokio::task::spawn_blocking(move || hub.release(&id, kill)).await {
        Ok(Ok(true)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(false)) => (StatusCode::CONFLICT, "session is not paused").into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn live(State(state): State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(state.hub.subscribe()).map(|item| {
        Ok(match item {
            Ok(event) => Event::default()
                .json_data(&event)
                .unwrap_or_else(|_| Event::default().event("resync").data("")),
            // The client fell behind; it should refetch instead.
            Err(BroadcastStreamRecvError::Lagged(_)) => Event::default().event("resync").data(""),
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

    fn app() -> (Router, String) {
        let engine = Engine::new(Config::defaults("/Users/me").unwrap());
        let hub = Hub::new(engine, None, "demo", false);
        let token = new_token();
        (
            router(AppState {
                hub,
                token: token.clone(),
                port: 7878,
            }),
            token,
        )
    }

    fn get(uri: &str, host: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::get(uri).header(header::HOST, host);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("{COOKIE}={c}"));
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn host_and_cookie_are_required() {
        let (app, token) = app();
        let res = app
            .clone()
            .oneshot(get("/api/sessions", "evil.test:7878", Some(&token)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::MISDIRECTED_REQUEST);
        let res = app
            .clone()
            .oneshot(get("/api/sessions", "127.0.0.1:7878", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = app
            .clone()
            .oneshot(get("/api/sessions", "127.0.0.1:7878", Some("nope")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = app
            .oneshot(get("/api/sessions", "localhost:7878", Some(&token)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn login_link_sets_an_httponly_cookie() {
        let (app, token) = app();
        let res = app
            .clone()
            .oneshot(get("/auth?token=wrong", "127.0.0.1:7878", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = app
            .oneshot(get(&format!("/auth?token={token}"), "127.0.0.1:7878", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cookie = res.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    }

    #[tokio::test]
    async fn cross_origin_posts_are_refused() {
        let (app, token) = app();
        let req = Request::post(format!("/api/sessions/{}/resume", uuid::Uuid::now_v7()))
            .header(header::HOST, "127.0.0.1:7878")
            .header(header::ORIGIN, "http://evil.test")
            .header(header::COOKIE, format!("{COOKIE}={token}"))
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
}
