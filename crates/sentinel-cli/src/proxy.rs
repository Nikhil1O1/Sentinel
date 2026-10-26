//! The proxy an agent launched with `sentinel run` has to use: its sandbox
//! allows no other way out. It sees where each connection goes (`CONNECT
//! host:port` for HTTPS, the URL for plain HTTP), not what is inside a
//! tunnel. Connections to hosts the policy doesn't trust can be held until
//! the user allows or refuses them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sentinel_core::network::{Decision, HostPolicy};
use sentinel_model::{now_ms, SessionId};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// How long a held connection waits for an answer before it is refused.
pub const HOLD_TIMEOUT: Duration = Duration::from_secs(120);
/// Request heads larger than this are refused.
const MAX_HEAD: usize = 16 * 1024;
/// How long a client gets to send its request line and headers.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A connection waiting for the user.
#[derive(Debug, Clone, Serialize)]
pub struct HeldInfo {
    pub id: u64,
    /// `host:port`.
    pub target: String,
    pub session_id: SessionId,
    pub since: i64,
}

struct Pending {
    info: HeldInfo,
    answer: oneshot::Sender<bool>,
}

/// The connections currently held, and the way to answer them.
#[derive(Default)]
pub struct Held {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
}

impl Held {
    pub fn add(&self, target: &str, session_id: SessionId) -> (u64, oneshot::Receiver<bool>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (answer, wait) = oneshot::channel();
        let info = HeldInfo {
            id,
            target: target.to_string(),
            session_id,
            since: now_ms(),
        };
        self.lock().insert(id, Pending { info, answer });
        (id, wait)
    }

    pub fn forget(&self, id: u64) {
        self.lock().remove(&id);
    }

    /// Answer a held connection. False if it is no longer waiting.
    pub fn resolve(&self, id: u64, allow: bool) -> bool {
        match self.lock().remove(&id) {
            Some(pending) => pending.answer.send(allow).is_ok(),
            None => false,
        }
    }

    /// The connections waiting, oldest first.
    pub fn list(&self) -> Vec<HeldInfo> {
        let mut held: Vec<_> = self.lock().values().map(|p| p.info.clone()).collect();
        held.sort_by_key(|h| h.id);
        held
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Pending>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Called with `host:port` the first time a host is used, and for every
/// connection that is held (`true`).
pub type Report = Box<dyn Fn(&str, bool) + Send + Sync>;

pub struct Proxy {
    policy: Mutex<HostPolicy>,
    held: Arc<Held>,
    session_id: SessionId,
    report: Report,
    hold_timeout: Duration,
    /// Connect here whatever the target is; for tests.
    dial: Option<SocketAddr>,
}

impl Proxy {
    pub fn new(
        policy: HostPolicy,
        held: Arc<Held>,
        session_id: SessionId,
        report: Report,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy: Mutex::new(policy),
            held,
            session_id,
            report,
            hold_timeout: HOLD_TIMEOUT,
            dial: None,
        })
    }

    /// Accept connections until the task is dropped.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let proxy = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = proxy.handle(client).await;
            });
        }
    }

    fn policy(&self) -> std::sync::MutexGuard<'_, HostPolicy> {
        self.policy.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn handle(&self, mut client: TcpStream) -> std::io::Result<()> {
        let Some((head, rest)) = read_head(&mut client).await? else {
            return respond(
                &mut client,
                400,
                "Bad Request",
                "request too large or cut off",
            )
            .await;
        };
        let request = match parse_request(&head) {
            Ok(r) => r,
            Err(why) => return respond(&mut client, 400, "Bad Request", why).await,
        };
        let target = target_string(&request.host, request.port);

        let decision = self.policy().decide(&request.host);
        match decision {
            Decision::Refuse => {
                return respond(&mut client, 403, "Forbidden", "refused by Sentinel").await;
            }
            Decision::Hold => {
                let (id, wait) = self.held.add(&target, self.session_id);
                (self.report)(&target, true);
                let answer = tokio::time::timeout(self.hold_timeout, wait).await;
                self.held.forget(id);
                match answer {
                    Ok(Ok(true)) => {
                        self.policy().note_used(&request.host);
                    }
                    Ok(Ok(false)) => {
                        self.policy().note_refused(&request.host);
                        return respond(&mut client, 403, "Forbidden", "refused by Sentinel").await;
                    }
                    _ => {
                        return respond(
                            &mut client,
                            403,
                            "Forbidden",
                            "nobody allowed this connection in time",
                        )
                        .await;
                    }
                }
            }
            Decision::Pass => {
                if self.policy().note_used(&request.host) {
                    (self.report)(&target, false);
                }
            }
        }

        let dial = async {
            match self.dial {
                Some(addr) => TcpStream::connect(addr).await,
                None => TcpStream::connect((request.host.as_str(), request.port)).await,
            }
        };
        let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, dial).await {
            Ok(Ok(stream)) => stream,
            _ => return respond(&mut client, 502, "Bad Gateway", "couldn't connect").await,
        };
        match &request.kind {
            Kind::Tunnel => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
            Kind::Forward { forwarded } => upstream.write_all(forwarded.as_bytes()).await?,
        }
        upstream.write_all(&rest).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }
}

async fn respond(client: &mut TcpStream, code: u16, text: &str, body: &str) -> std::io::Result<()> {
    let message = format!(
        "HTTP/1.1 {code} {text}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(message.as_bytes()).await?;
    client.shutdown().await
}

/// Read up to the end of the request headers. Returns the head as text and
/// whatever came after it, or `None` if it was too big, cut off or not text.
async fn read_head(client: &mut TcpStream) -> std::io::Result<Option<(String, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let read = async {
        loop {
            if let Some(end) = find_head_end(&buf) {
                return Ok::<_, std::io::Error>(Some(end));
            }
            if buf.len() > MAX_HEAD {
                return Ok(None);
            }
            let n = client.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    let end = match tokio::time::timeout(HEAD_TIMEOUT, read).await {
        Ok(result) => result?,
        Err(_) => None,
    };
    Ok(end.and_then(|end| {
        let head = String::from_utf8(buf[..end].to_vec()).ok()?;
        Some((head, buf[end..].to_vec()))
    }))
}

/// Where the headers end (after the blank line).
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// `CONNECT`: after the answer, bytes pass through untouched.
    Tunnel,
    /// Plain HTTP: this request, rewritten for the server, goes first.
    Forward { forwarded: String },
}

#[derive(Debug, PartialEq, Eq)]
struct ProxyRequest {
    host: String,
    port: u16,
    kind: Kind,
}

/// Understand the first request a client sent the proxy.
fn parse_request(head: &str) -> Result<ProxyRequest, &'static str> {
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or_default();
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed request line");
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target, 443).ok_or("bad CONNECT target")?;
        return Ok(ProxyRequest {
            host,
            port,
            kind: Kind::Tunnel,
        });
    }
    let rest =
        strip_scheme(target, "http://").ok_or("only http:// URLs and CONNECT can be proxied")?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest[i..].starts_with('/') => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_authority(authority, 80).ok_or("bad URL host")?;
    // The server gets the request as for a direct connection, closing after
    // it so one connection never carries requests to two hosts.
    let mut forwarded = format!("{method} {path} {version}\r\n");
    for header in lines.filter(|l| !l.is_empty()) {
        let name = header.split(':').next().unwrap_or_default().trim();
        if [
            "proxy-connection",
            "proxy-authorization",
            "connection",
            "keep-alive",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        {
            continue;
        }
        forwarded.push_str(header);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    Ok(ProxyRequest {
        host,
        port,
        kind: Kind::Forward { forwarded },
    })
}

fn strip_scheme<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    let head = url.get(..scheme.len())?;
    head.eq_ignore_ascii_case(scheme)
        .then(|| &url[scheme.len()..])
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`, with `default` if no port.
fn parse_authority(authority: &str, default: u16) -> Option<(String, u16)> {
    // A user name and password in a URL are not part of the host.
    let authority = authority.rsplit('@').next()?;
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0)?,
        None => default,
    };
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// `host:port`, with brackets around an IPv6 address.
fn target_string(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::network::HostPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn session() -> SessionId {
        uuid::Uuid::nil()
    }

    #[test]
    fn authorities() {
        assert_eq!(
            parse_authority("example.com:8443", 443),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            parse_authority("example.com", 80),
            Some(("example.com".into(), 80))
        );
        assert_eq!(parse_authority("[::1]:443", 80), Some(("::1".into(), 443)));
        assert_eq!(parse_authority("[::1]", 80), Some(("::1".into(), 80)));
        assert_eq!(
            parse_authority("user:pw@example.com", 80),
            Some(("example.com".into(), 80))
        );
        for bad in [
            "",
            ":443",
            "example.com:0",
            "example.com:http",
            "::1",
            "[::1",
            "[::1]x",
        ] {
            assert_eq!(parse_authority(bad, 80), None, "{bad:?}");
        }
        assert_eq!(target_string("::1", 443), "[::1]:443");
        assert_eq!(target_string("example.com", 443), "example.com:443");
    }

    #[test]
    fn requests() {
        let r = parse_request("CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(
            (r.host.as_str(), r.port, &r.kind),
            ("api.example.com", 443, &Kind::Tunnel)
        );

        let r = parse_request(
            "GET http://example.com/a/b?q=1 HTTP/1.1\r\nHost: example.com\r\n\
             Proxy-Connection: keep-alive\r\nProxy-Authorization: x\r\nConnection: keep-alive\r\n\
             Accept: */*\r\n\r\n",
        )
        .unwrap();
        assert_eq!((r.host.as_str(), r.port), ("example.com", 80));
        assert_eq!(
            r.kind,
            Kind::Forward {
                forwarded: "GET /a/b?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\
                            Connection: close\r\n\r\n"
                    .into()
            }
        );
        let r = parse_request("GET http://example.com:8080?x=1 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(
            (
                r.port,
                matches!(&r.kind, Kind::Forward { forwarded } if forwarded.starts_with("GET /?x=1 "))
            ),
            (8080, true)
        );

        for bad in [
            "GET /relative HTTP/1.1\r\n\r\n",
            "GET https://example.com/ HTTP/1.1\r\n\r\n",
            "CONNECT nothing HTTP/1.1 extra\r\n\r\n",
            "CONNECT :443 HTTP/1.1\r\n\r\n",
            "GARBAGE\r\n\r\n",
        ] {
            assert!(parse_request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn held_connections_are_listed_and_answered_once() {
        let held = Held::default();
        let (a, mut wait_a) = held.add("a.example:443", session());
        let (b, _wait_b) = held.add("b.example:443", session());
        assert_eq!(held.list().iter().map(|h| h.id).collect::<Vec<_>>(), [a, b]);
        assert!(held.resolve(a, true));
        assert_eq!(wait_a.try_recv(), Ok(true));
        assert!(!held.resolve(a, true), "already answered");
        assert!(!held.resolve(999, true));
        held.forget(b);
        assert!(held.list().is_empty());
    }

    /// A server that answers every connection with what it was sent.
    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    type Seen = Arc<Mutex<Vec<(String, bool)>>>;

    /// A proxy in front of `upstream`; returns its address and what it reported.
    async fn start(
        policy: HostPolicy,
        upstream: SocketAddr,
        hold: Duration,
    ) -> (SocketAddr, Arc<Held>, Seen) {
        let held = Arc::new(Held::default());
        let seen: Seen = Arc::default();
        let log = Arc::clone(&seen);
        let report: Report = Box::new(move |target, held| {
            log.lock().unwrap().push((target.to_string(), held));
        });
        let mut proxy = Proxy::new(policy, Arc::clone(&held), session(), report);
        let inner = Arc::get_mut(&mut proxy).unwrap();
        inner.dial = Some(upstream);
        inner.hold_timeout = hold;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(proxy.serve(listener));
        (addr, held, seen)
    }

    /// Send `request`, return the first line of the answer.
    async fn ask(proxy: SocketAddr, request: &str) -> (TcpStream, String) {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            s.read_exact(&mut byte).await.unwrap();
            line.push(byte[0]);
        }
        (s, String::from_utf8(line).unwrap().trim().to_string())
    }

    async fn tunnel_works(mut s: TcpStream) {
        // The rest of the answer's headers, then the echo.
        let mut skip = [0u8; 2];
        s.read_exact(&mut skip).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
    }

    #[tokio::test]
    async fn a_known_host_passes_and_is_reported_once() {
        let upstream = echo_server().await;
        let policy = HostPolicy::new(&["known.example".to_string()], true);
        let (proxy, held, seen) = start(policy, upstream, HOLD_TIMEOUT).await;
        for _ in 0..2 {
            let (s, line) = ask(proxy, "CONNECT known.example:443 HTTP/1.1\r\n\r\n").await;
            assert_eq!(line, "HTTP/1.1 200 Connection Established");
            tunnel_works(s).await;
        }
        assert!(held.list().is_empty());
        assert_eq!(
            *seen.lock().unwrap(),
            [("known.example:443".to_string(), false)]
        );
    }

    #[tokio::test]
    async fn without_hold_unknown_hosts_pass_and_are_logged() {
        let upstream = echo_server().await;
        let (proxy, held, seen) = start(HostPolicy::new(&[], false), upstream, HOLD_TIMEOUT).await;
        let (s, line) = ask(proxy, "CONNECT other.example:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(line, "HTTP/1.1 200 Connection Established");
        tunnel_works(s).await;
        assert!(held.list().is_empty());
        assert_eq!(
            *seen.lock().unwrap(),
            [("other.example:443".to_string(), false)]
        );
    }

    /// Wait until `held` has an entry.
    async fn first_held(held: &Held) -> HeldInfo {
        for _ in 0..200 {
            if let Some(h) = held.list().into_iter().next() {
                return h;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("nothing was held");
    }

    #[tokio::test]
    async fn an_unknown_host_waits_and_goes_through_when_allowed() {
        let upstream = echo_server().await;
        let (proxy, held, seen) = start(HostPolicy::new(&[], true), upstream, HOLD_TIMEOUT).await;
        let client =
            tokio::spawn(
                async move { ask(proxy, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").await },
            );
        let waiting = first_held(&held).await;
        assert_eq!(waiting.target, "evil.example:443");
        assert!(!client.is_finished(), "the client is kept waiting");
        assert!(held.resolve(waiting.id, true));
        let (s, line) = client.await.unwrap();
        assert_eq!(line, "HTTP/1.1 200 Connection Established");
        tunnel_works(s).await;
        // Allowed once, it is not asked about again.
        let (_s, line) = ask(proxy, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(line, "HTTP/1.1 200 Connection Established");
        assert!(held.list().is_empty());
        assert_eq!(
            *seen.lock().unwrap(),
            [("evil.example:443".to_string(), true)]
        );
    }

    #[tokio::test]
    async fn a_refused_host_is_refused_again_without_asking() {
        let upstream = echo_server().await;
        let (proxy, held, seen) = start(HostPolicy::new(&[], true), upstream, HOLD_TIMEOUT).await;
        let client =
            tokio::spawn(
                async move { ask(proxy, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").await },
            );
        let waiting = first_held(&held).await;
        assert!(held.resolve(waiting.id, false));
        assert_eq!(client.await.unwrap().1, "HTTP/1.1 403 Forbidden");
        let (_s, line) = ask(proxy, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");
        assert!(held.list().is_empty(), "no second question");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_unanswered_hold_times_out_as_a_refusal() {
        let upstream = echo_server().await;
        let (proxy, held, _) = start(
            HostPolicy::new(&[], true),
            upstream,
            Duration::from_millis(100),
        )
        .await;
        let (_s, line) = ask(proxy, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");
        assert!(held.list().is_empty());
    }

    #[tokio::test]
    async fn plain_http_is_rewritten_for_the_server() {
        let upstream = echo_server().await;
        let policy = HostPolicy::new(&["known.example".to_string()], true);
        let (proxy, _, seen) = start(policy, upstream, HOLD_TIMEOUT).await;
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(
            b"GET http://known.example/p?q=1 HTTP/1.1\r\nHost: known.example\r\n\
              Proxy-Connection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        // The echo server sends back what the proxy forwarded.
        let mut got = Vec::new();
        let mut chunk = [0u8; 512];
        while !got.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed early: {:?}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "GET /p?q=1 HTTP/1.1\r\nHost: known.example\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [("known.example:80".to_string(), false)]
        );
    }

    #[tokio::test]
    async fn bad_requests_get_an_error() {
        let upstream = echo_server().await;
        let (proxy, held, seen) = start(HostPolicy::new(&[], true), upstream, HOLD_TIMEOUT).await;
        let (_s, line) = ask(proxy, "GET /relative HTTP/1.1\r\n\r\n").await;
        assert_eq!(line, "HTTP/1.1 400 Bad Request");
        assert!(held.list().is_empty() && seen.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    fn hostname() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,12}(\\.[a-z][a-z0-9]{1,6}){1,3}"
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn nothing_panics_on_any_input(
            text in any::<String>(),
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
            port in any::<u16>(),
            scheme in "[a-zA-Z:/]{0,10}",
        ) {
            let _ = parse_request(&text);
            let _ = parse_authority(&text, port);
            let _ = strip_scheme(&text, &scheme);
            let _ = find_head_end(&bytes);
        }

        #[test]
        fn a_host_and_port_come_back_as_given(
            host in hostname(),
            port in 1u16..,
            default in 1u16..,
            user in prop_oneof![Just(String::new()), "[a-z]{1,6}:[a-z0-9]{1,6}@".prop_map(String::from)],
        ) {
            prop_assert_eq!(
                parse_authority(&format!("{user}{host}:{port}"), default),
                Some((host.clone(), port))
            );
            prop_assert_eq!(
                parse_authority(&format!("{user}{host}"), default),
                Some((host, default))
            );
        }

        #[test]
        fn an_ipv6_address_needs_brackets_and_loses_them(port in 1u16.., default in 1u16..) {
            prop_assert_eq!(parse_authority(&format!("[::1]:{port}"), default), Some(("::1".to_string(), port)));
            prop_assert_eq!(parse_authority("[2001:db8::7]", default), Some(("2001:db8::7".to_string(), default)));
            prop_assert_eq!(parse_authority("::1", default), None, "a bare address is ambiguous");
            prop_assert_eq!(target_string("::1", port), format!("[::1]:{port}"));
        }

        #[test]
        fn a_port_of_zero_or_past_65535_is_refused(host in hostname(), big in 65_536u32..1_000_000) {
            let zero = format!("{host}:0");
            let past = format!("{host}:{big}");
            prop_assert_eq!(parse_authority(&zero, 80), None);
            prop_assert_eq!(parse_authority(&past, 80), None);
        }

        #[test]
        fn connect_opens_a_tunnel_to_the_named_host(host in hostname(), port in 1u16..) {
            let head = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
            let request = parse_request(&head).unwrap();
            prop_assert_eq!((request.host, request.port, request.kind), (host, port, Kind::Tunnel));
        }

        #[test]
        fn a_plain_request_is_rewritten_for_the_server_and_closes_after_one(
            host in hostname(),
            port in 1u16..,
            path in "(/[a-z0-9]{0,8}){0,3}(\\?[a-z]=[a-z0-9]{1,4})?",
            hidden in prop_oneof![Just("Proxy-Authorization"), Just("proxy-connection"), Just("Connection"), Just("Keep-Alive")],
        ) {
            let head = format!(
                "GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n{hidden}: secret\r\n\r\n"
            );
            let request = parse_request(&head).unwrap();
            prop_assert_eq!((&request.host, request.port), (&host, port));
            let Kind::Forward { forwarded } = request.kind else {
                return Err(TestCaseError::fail("not forwarded"));
            };
            // Origin form, headers the server shouldn't see removed, and a
            // single request per connection.
            let target = if path.is_empty() || path.starts_with('?') { format!("/{path}") } else { path.clone() };
            prop_assert!(forwarded.starts_with(&format!("GET {target} HTTP/1.1\r\n")), "{forwarded}");
            let host_header = format!("Host: {host}\r\n");
            prop_assert!(forwarded.contains(&host_header));
            prop_assert!(forwarded.contains("Accept: */*\r\n"));
            prop_assert!(!forwarded.contains("secret"), "{forwarded}");
            prop_assert!(forwarded.ends_with("Connection: close\r\n\r\n"));
            prop_assert_eq!(forwarded.matches("\r\n\r\n").count(), 1);
        }

        #[test]
        fn anything_but_http_and_connect_is_refused(
            scheme in prop_oneof![Just("https"), Just("ftp"), Just("file"), Just("gopher")],
            host in hostname(),
        ) {
            let absolute = format!("GET {scheme}://{host}/ HTTP/1.1\r\n\r\n");
            let origin = format!("GET /{host} HTTP/1.1\r\n\r\n");
            prop_assert!(parse_request(&absolute).is_err());
            prop_assert!(parse_request(&origin).is_err());
        }

        #[test]
        fn the_head_ends_after_the_first_blank_line(
            before in proptest::collection::vec(any::<u8>(), 0..40),
            after in proptest::collection::vec(any::<u8>(), 0..40),
        ) {
            let mut buf = before.clone();
            buf.extend_from_slice(b"\r\n\r\n");
            buf.extend(&after);
            let end = find_head_end(&buf).unwrap();
            prop_assert!(end >= 4 && end <= before.len() + 4);
            prop_assert_eq!(&buf[end - 4..end], b"\r\n\r\n");
            prop_assert!(find_head_end(&buf[..end - 1]).is_none() || end - 1 > 4);
        }

        #[test]
        fn schemes_match_without_regard_to_case(url in "[a-z0-9./]{0,20}", flip in any::<u8>()) {
            let scheme: String = "http://"
                .chars()
                .enumerate()
                .map(|(i, c)| if flip >> (i % 8) & 1 == 1 { c.to_ascii_uppercase() } else { c })
                .collect();
            let full = format!("{scheme}{url}");
            prop_assert_eq!(strip_scheme(&full, "http://"), Some(url.as_str()));
        }
    }
}
