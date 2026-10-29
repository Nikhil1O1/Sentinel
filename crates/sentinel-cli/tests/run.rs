//! `sentinel run -- <command>`: the agent's own exit code, the proxy it is
//! pointed at, and (on macOS) the sandbox.

mod common;

use common::{run, sentinel};

#[cfg(unix)]
mod unix {
    use super::*;

    /// `sentinel run --no-sandbox --port 0 -- sh -c <script>`.
    fn run_sh(home: &std::path::Path, script: &str) -> common::Done {
        let mut cmd = sentinel(home);
        cmd.args([
            "run",
            "--no-sandbox",
            "--port",
            "0",
            "--",
            "sh",
            "-c",
            script,
        ]);
        run(cmd)
    }

    #[test]
    fn the_agents_exit_code_is_passed_on() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(run_sh(home.path(), "exit 0").code, Some(0));
        assert_eq!(run_sh(home.path(), "exit 3").code, Some(3));
    }

    #[test]
    fn an_agent_killed_by_a_signal_exits_128_plus_the_signal() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(run_sh(home.path(), "kill -TERM $$").code, Some(128 + 15));
        assert_eq!(run_sh(home.path(), "kill -KILL $$").code, Some(128 + 9));
    }

    #[test]
    fn the_agent_is_pointed_at_the_proxy_and_the_page_is_announced() {
        let home = tempfile::tempdir().unwrap();
        let done = run_sh(
            home.path(),
            "echo $HTTP_PROXY; echo $HTTPS_PROXY; echo $ALL_PROXY; echo run=$SENTINEL_RUN",
        );
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        let lines: Vec<&str> = done.stdout.lines().collect();
        assert!(lines[0].starts_with("http://127.0.0.1:"), "{lines:?}");
        assert_eq!(lines[0], lines[1]);
        assert_eq!(lines[3], "run=1");
        // The proxy line on stderr names the same port.
        let port = lines[0].rsplit(':').next().unwrap();
        assert!(
            done.stderr.contains(&format!("127.0.0.1:{port}")),
            "{}",
            done.stderr
        );
        assert!(done.stderr.contains("/auth?token="), "{}", done.stderr);
    }

    #[test]
    fn a_connection_through_the_proxy_is_listed_at_the_end() {
        if std::process::Command::new("curl")
            .arg("--version")
            .output()
            .is_err()
        {
            return; // nothing to make a connection with
        }
        let home = tempfile::tempdir().unwrap();
        // The name never resolves, so the proxy answers 502 without the
        // test needing a network, but it still saw the request.
        let done = run_sh(
            home.path(),
            "curl -s -o /dev/null -w '%{http_code}' http://sentinel-test.invalid/",
        );
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        assert_eq!(done.stdout, "502");
        assert!(
            done.stderr.contains("sentinel-test.invalid:80"),
            "{}",
            done.stderr
        );
    }

    #[test]
    fn an_allowed_host_that_could_never_match_is_refused_up_front() {
        let home = tempfile::tempdir().unwrap();
        for bad in ["https://example.com", "example.com:443", "example.com/x"] {
            let mut cmd = sentinel(home.path());
            cmd.args([
                "run",
                "--no-sandbox",
                "--port",
                "0",
                "--allow-host",
                bad,
                "--",
                "true",
            ]);
            let done = run(cmd);
            assert_eq!(done.code, Some(1), "{bad}: {}", done.stderr);
            assert!(
                done.stderr.contains("--allow-host"),
                "{bad}: {}",
                done.stderr
            );
        }
    }

    #[test]
    fn an_agent_with_no_connections_is_told_so() {
        let home = tempfile::tempdir().unwrap();
        let done = run_sh(home.path(), "true");
        assert!(
            done.stderr.contains("made no network connections"),
            "{}",
            done.stderr
        );
    }

    #[test]
    fn a_command_that_does_not_exist_is_an_error_not_a_hang() {
        let home = tempfile::tempdir().unwrap();
        let mut cmd = sentinel(home.path());
        cmd.args([
            "run",
            "--no-sandbox",
            "--port",
            "0",
            "--",
            "no-such-agent-here",
        ]);
        let done = run(cmd);
        assert_eq!(done.code, Some(1));
        assert!(
            done.stderr.contains("can't find \"no-such-agent-here\""),
            "{}",
            done.stderr
        );
    }

    /// Where there is no sandbox to check, the marker is taken at its word.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn inside_another_run_it_starts_the_program_directly() {
        let home = tempfile::tempdir().unwrap();
        let mut cmd = sentinel(home.path());
        cmd.env("SENTINEL_RUN", "1").args([
            "run",
            "--port",
            "0",
            "--",
            "sh",
            "-c",
            "echo direct:$HTTPS_PROXY",
        ]);
        let done = run(cmd);
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        assert_eq!(done.stdout.trim(), "direct:");
        assert!(!done.stderr.contains("/auth?token="), "no second page");
    }

    #[test]
    fn a_busy_page_port_falls_back_to_a_free_one() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap().port();
        let home = tempfile::tempdir().unwrap();
        let mut cmd = sentinel(home.path());
        cmd.args([
            "run",
            "--no-sandbox",
            "--port",
            &busy.to_string(),
            "--",
            "true",
        ]);
        let done = run(cmd);
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        assert!(done.stderr.contains("/auth?token="), "{}", done.stderr);
        assert!(
            !done.stderr.contains(&format!("127.0.0.1:{busy}/")),
            "{}",
            done.stderr
        );
    }
}

#[cfg(target_os = "macos")]
mod sandbox {
    use super::*;

    fn with_vault(home: &std::path::Path) -> std::path::PathBuf {
        // The sandbox matches real paths, and the temp dir is a symlink.
        let home = home.canonicalize().unwrap();
        let vault = home.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(vault.join("key"), "s3cret").unwrap();
        std::fs::write(home.join("open.txt"), "fine").unwrap();
        std::fs::write(
            home.join("rules.toml"),
            "[[protect]]\nname = \"Vault\"\npaths = [\"~/vault/**\"]\naction = \"block\"\n",
        )
        .unwrap();
        home
    }

    fn sandboxed(home: &std::path::Path, script: &str) -> common::Done {
        let mut cmd = sentinel(home);
        cmd.args(["run", "--port", "0", "--config"])
            .arg(home.join("rules.toml"))
            .args(["--", "sh", "-c", script]);
        run(cmd)
    }

    #[test]
    fn block_paths_are_unreadable_to_the_agent_but_other_files_are_fine() {
        let tmp = tempfile::tempdir().unwrap();
        let home = with_vault(tmp.path());
        let denied = sandboxed(&home, &format!("cat {}/vault/key", home.display()));
        assert_ne!(denied.code, Some(0));
        assert!(
            denied.stderr.contains("Operation not permitted"),
            "{}",
            denied.stderr
        );
        assert!(!denied.stdout.contains("s3cret"));

        let fine = sandboxed(&home, &format!("cat {}/open.txt", home.display()));
        assert_eq!(
            (fine.code, fine.stdout.as_str()),
            (Some(0), "fine"),
            "{}",
            fine.stderr
        );
    }

    #[test]
    fn the_sandboxed_agent_cannot_reach_the_internet_directly() {
        let tmp = tempfile::tempdir().unwrap();
        let home = with_vault(tmp.path());
        // Ignoring the proxy settings, as a program that doesn't honour them
        // would. curl exits 7 when the connection is refused at once.
        let done = sandboxed(&home, "/usr/bin/curl -s -m 5 --noproxy '*' http://1.1.1.1/");
        assert_eq!(done.code, Some(7), "{}", done.stderr);
    }

    /// A program in the sandbox that starts `sentinel run` (a shim) gets its
    /// program started as it is: a second sandbox can't be applied.
    #[test]
    fn inside_another_run_it_starts_the_program_directly() {
        let tmp = tempfile::tempdir().unwrap();
        let home = with_vault(tmp.path());
        let mut cmd = sentinel(&home);
        cmd.args(["run", "--port", "0", "--config"])
            .arg(home.join("rules.toml"))
            .args(["--", env!("CARGO_BIN_EXE_sentinel"), "run", "--port", "0"])
            .args(["--", "sh", "-c", "echo inner:$HTTPS_PROXY"]);
        let done = run(cmd);
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        let proxy = done
            .stdout
            .trim()
            .strip_prefix("inner:")
            .unwrap_or_default();
        assert!(proxy.starts_with("http://127.0.0.1:"), "{}", done.stdout);
        assert_eq!(
            done.stderr.matches("/auth?token=").count(),
            1,
            "no second page"
        );
        let port = proxy.rsplit(':').next().unwrap();
        assert!(
            done.stderr.contains(&format!("127.0.0.1:{port}")),
            "the outer proxy"
        );
    }

    /// The marker is only believed inside a sandbox: anything can set it.
    #[test]
    fn the_marker_outside_a_sandbox_does_not_skip_the_sandbox() {
        let tmp = tempfile::tempdir().unwrap();
        let home = with_vault(tmp.path());
        let mut cmd = sentinel(&home);
        cmd.env("SENTINEL_RUN", "1")
            .args(["run", "--port", "0", "--"])
            .args([
                "/usr/bin/curl",
                "-s",
                "-m",
                "5",
                "--noproxy",
                "*",
                "http://1.1.1.1/",
            ]);
        let done = run(cmd);
        assert_eq!(
            done.code,
            Some(7),
            "started without the sandbox: {}",
            done.stderr
        );
        assert!(done.stderr.contains("SENTINEL_RUN"), "{}", done.stderr);
    }

    #[test]
    fn the_sandboxed_agent_can_still_use_the_proxy() {
        let tmp = tempfile::tempdir().unwrap();
        let home = with_vault(tmp.path());
        let done = sandboxed(
            &home,
            "/usr/bin/curl -s -o /dev/null -w '%{http_code}' http://sentinel-test.invalid/",
        );
        assert_eq!(
            (done.code, done.stdout.as_str()),
            (Some(0), "502"),
            "{}",
            done.stderr
        );
        assert!(
            done.stderr.contains("sentinel-test.invalid:80"),
            "{}",
            done.stderr
        );
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn without_the_macos_sandbox_it_refuses_unless_told_not_to_sandbox() {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = sentinel(home.path());
    // Any program that exists on every OS, so the refusal is what's tested.
    cmd.args([
        "run",
        "--port",
        "0",
        "--",
        env!("CARGO_BIN_EXE_sentinel"),
        "--help",
    ]);
    let done = run(cmd);
    assert_ne!(done.code, Some(0));
    assert!(
        !done.stdout.contains("Usage"),
        "the agent must not have started"
    );
    assert!(
        done.stderr.to_lowercase().contains("macos"),
        "{}",
        done.stderr
    );
}
