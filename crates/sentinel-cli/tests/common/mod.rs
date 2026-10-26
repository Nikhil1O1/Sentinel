//! Shared harness for driving the real `sentinel` binary: a throwaway home,
//! one-shot commands, and a small HTTP client for the pages it serves.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const COOKIE: &str = "sentinel_token";

/// `sentinel` with `home` as the user's home, and nothing from the
/// environment that would change where it looks or what it does.
pub fn sentinel(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("SUDO_USER")
        .env_remove("SENTINEL_RUN")
        .stdin(Stdio::null());
    cmd
}

pub struct Done {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Run to completion with `stdin` fed in, killing it if it takes too long.
pub fn run_with_stdin(mut cmd: Command, stdin: &[u8]) -> Done {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sentinel");
    let mut pipe = child.stdin.take().unwrap();
    let input = stdin.to_vec();
    // The program may exit before reading everything; that's not our error.
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(&input);
    });
    let done = finish(child, Duration::from_secs(30));
    let _ = writer.join();
    done
}

pub fn run(mut cmd: Command) -> Done {
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sentinel");
    finish(child, Duration::from_secs(30))
}

fn finish(mut child: Child, limit: Duration) -> Done {
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let read_out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let read_err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("sentinel did not finish within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Done {
        code: status.code(),
        stdout: read_out.join().unwrap(),
        stderr: read_err.join().unwrap(),
    }
}

/// A `sentinel` that serves a page until it is stopped (and is killed if
/// the test panics first).
pub struct Server {
    child: Child,
    pub port: u16,
    nonce: String,
    pub cookie: Option<String>,
    /// Everything it has printed on stderr so far.
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Start `cmd`, which must print the login link on stderr.
    pub fn start(mut cmd: Command) -> Self {
        let mut child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sentinel");
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let log = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                kept.lock().unwrap().push(line.clone());
                if let Some(link) = line.split("open ").nth(1) {
                    let _ = tx.send(link.trim().to_string());
                }
            }
        });
        let link = match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(link) => link,
            Err(_) => {
                let _ = child.kill();
                panic!("sentinel never printed its login link");
            }
        };
        let rest = link
            .strip_prefix("http://127.0.0.1:")
            .expect("loopback link");
        let (port, query) = rest.split_once("/auth?token=").expect("login link");
        Self {
            child,
            port: port.parse().unwrap(),
            nonce: query.to_string(),
            cookie: None,
            log,
        }
    }

    /// What it has printed on stderr so far, one line per entry.
    pub fn stderr(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub fn login_path(&self) -> String {
        format!("/auth?token={}", self.nonce)
    }

    /// Visit the login link and keep the cookie it sets.
    pub fn log_in(&mut self) {
        let res = self.get_raw(&self.login_path(), None, None);
        assert_eq!(res.status, 303, "{}", res.body);
        let set = res.header("set-cookie").expect("cookie").to_string();
        let value = set.split(';').next().unwrap().split_once('=').unwrap().1;
        self.cookie = Some(value.to_string());
    }

    pub fn get(&self, path: &str) -> Response {
        self.get_raw(path, self.cookie.as_deref(), None)
    }

    pub fn get_raw(&self, path: &str, cookie: Option<&str>, host: Option<&str>) -> Response {
        self.request("GET", path, cookie, host)
    }

    pub fn post(&self, path: &str) -> Response {
        self.request("POST", path, self.cookie.as_deref(), None)
    }

    pub fn json(&self, path: &str) -> serde_json::Value {
        let res = self.get(path);
        assert_eq!(res.status, 200, "{path}: {}", res.body);
        serde_json::from_str(&res.body).unwrap_or_else(|e| panic!("{path}: {e}: {}", res.body))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        host: Option<&str>,
    ) -> Response {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let host = host
            .map(String::from)
            .unwrap_or(format!("127.0.0.1:{}", self.port));
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {COOKIE}={c}\r\n"));
        }
        if method == "POST" {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        Response::parse(&String::from_utf8_lossy(&raw))
    }

    /// Open the live stream and return its status line and headers only.
    pub fn open_stream(&self, path: &str) -> Response {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let cookie = self.cookie.as_deref().unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {COOKIE}={cookie}\r\n\r\n",
            self.port
        )
        .unwrap();
        let mut head = String::new();
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let end = line == "\r\n";
            head.push_str(&line);
            if end {
                break;
            }
        }
        Response::parse(&head)
    }

    /// Ask it to stop the way a terminal would, and wait for the exit code.
    #[cfg(unix)]
    pub fn terminate(mut self) -> Option<i32> {
        // SAFETY: plain syscall on our own child.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "did not stop on SIGTERM");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Response {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: String,
}

impl Response {
    fn parse(raw: &str) -> Self {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status line in {raw:?}"));
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        Self {
            status,
            headers,
            body: body.to_string(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// `path` as forward slashes, the way rules and verdicts print it.
pub fn slashed(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
