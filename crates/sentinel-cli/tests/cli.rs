//! The small commands: `rules` and `shims`, in a throwaway home.

mod common;

use common::{run, sentinel};

#[test]
fn rules_prints_the_defaults_merged_with_the_config_file() {
    let home = tempfile::tempdir().unwrap();
    let plain = run({
        let mut c = sentinel(home.path());
        c.arg("rules");
        c
    });
    assert_eq!(plain.code, Some(0), "{}", plain.stderr);
    assert!(plain.stdout.contains("preset = \"standard\""));
    assert!(plain.stdout.contains("name = \"SSH keys\""));
    assert!(!plain.stdout.contains("Clients"));

    let config = home.path().join("mine.toml");
    std::fs::write(
        &config,
        "[[protect]]\nname = \"Clients\"\npaths = [\"~/clients/**\"]\naction = \"pause\"\n",
    )
    .unwrap();
    let mine = run({
        let mut c = sentinel(home.path());
        c.args(["rules", "--config"]).arg(&config);
        c
    });
    assert_eq!(mine.code, Some(0), "{}", mine.stderr);
    assert!(mine.stdout.contains("name = \"Clients\""));
    assert!(mine.stdout.contains("name = \"SSH keys\""), "defaults stay");
}

#[test]
fn rules_reads_the_config_from_the_home_folder_by_default() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/sentinel");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), "preset = \"strict\"\n").unwrap();
    let out = run({
        let mut c = sentinel(home.path());
        c.arg("rules");
        c
    });
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("preset = \"strict\""), "{}", out.stdout);
}

#[test]
fn rules_with_a_broken_file_fails_and_says_why() {
    let home = tempfile::tempdir().unwrap();
    let bad = home.path().join("bad.toml");
    std::fs::write(&bad, "protect = [[[").unwrap();
    let out = run({
        let mut c = sentinel(home.path());
        c.args(["rules", "--config"]).arg(&bad);
        c
    });
    assert_eq!(out.code, Some(1));
    assert!(out.stderr.contains("invalid config"), "{}", out.stderr);
    assert!(out.stdout.is_empty());
}

#[cfg(unix)]
mod shims {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn shims(home: &std::path::Path, args: &[&str]) -> common::Done {
        let mut c = sentinel(home);
        c.arg("shims").args(args);
        run(c)
    }

    fn installed(home: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(home.join(".sentinel/bin"))
            .map(|d| {
                d.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[test]
    fn install_writes_runnable_wrappers_and_uninstall_removes_them() {
        let home = tempfile::tempdir().unwrap();
        let out = shims(home.path(), &["install", "claude", "codex"]);
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        assert_eq!(installed(home.path()), ["claude", "codex"]);

        let shim = home.path().join(".sentinel/bin/claude");
        assert_ne!(
            std::fs::metadata(&shim).unwrap().permissions().mode() & 0o111,
            0
        );
        let text = std::fs::read_to_string(&shim).unwrap();
        assert!(text.starts_with("#!/bin/sh"));
        assert!(text.contains("run -- 'claude' \"$@\""), "{text}");

        let out = shims(home.path(), &["uninstall"]);
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        assert!(installed(home.path()).is_empty());
        assert!(!home.path().join(".sentinel/bin").exists());
    }

    #[test]
    fn install_without_names_wraps_the_agents_sentinel_knows() {
        let home = tempfile::tempdir().unwrap();
        let out = shims(home.path(), &["install"]);
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        let names = installed(home.path());
        for agent in ["claude", "codex", "gemini"] {
            assert!(names.iter().any(|n| n == agent), "{agent} in {names:?}");
        }
    }

    #[test]
    fn uninstall_leaves_other_programs_in_the_folder_alone() {
        let home = tempfile::tempdir().unwrap();
        shims(home.path(), &["install", "claude"]);
        let other = home.path().join(".sentinel/bin/mine");
        std::fs::write(&other, "#!/bin/sh\necho hi\n").unwrap();
        shims(home.path(), &["uninstall"]);
        assert!(other.exists(), "only Sentinel's own wrappers are removed");
        assert_eq!(installed(home.path()), ["mine"]);
    }
}
