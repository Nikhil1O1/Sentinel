//! Synthetic activity for trying the UI without root or a real agent.
//! Everything here is made up: fake pids, a fake home, no real files.

use sentinel_core::config::{ConfigFile, ProtectRule};
use sentinel_model::{now_ms, AccessKind, RuleAction};
use sentinel_sensor::SensorEvent;

pub const HOME: &str = "/Users/demo";

/// The demo adds one pause rule so the paused state can be seen.
pub fn config_file() -> ConfigFile {
    ConfigFile {
        protect: vec![ProtectRule {
            name: "Client contracts".into(),
            paths: vec!["~/clients/**".into()],
            except: vec![],
            action: RuleAction::Pause,
        }],
        ..Default::default()
    }
}

struct Script {
    ts: i64,
    events: Vec<SensorEvent>,
}

impl Script {
    fn tick(&mut self, ms: i64) -> i64 {
        self.ts += ms;
        self.ts
    }

    fn exec(&mut self, pid: i32, ppid: i32, exe: &str, args: &[&str], cwd: &str) {
        let ts = self.tick(1_200);
        if ppid > 1 {
            self.events.push(SensorEvent::Fork {
                ts,
                parent: ppid,
                child: pid,
            });
        }
        self.events.push(SensorEvent::Exec {
            ts,
            pid,
            ppid,
            executable: exe.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            cwd: Some(cwd.into()),
        });
    }

    fn file(&mut self, pid: i32, exe: &str, kind: AccessKind, path: &str) {
        let ts = self.tick(2_500);
        self.events.push(SensorEvent::File {
            ts,
            pid,
            ppid: 0,
            executable: exe.into(),
            kind,
            path: path.into(),
            to_path: None,
            is_dir: kind == AccessKind::List,
            refused: false,
        });
    }

    fn rename(&mut self, pid: i32, exe: &str, from: &str, to: &str) {
        let ts = self.tick(2_500);
        self.events.push(SensorEvent::File {
            ts,
            pid,
            ppid: 0,
            executable: exe.into(),
            kind: AccessKind::Rename,
            path: from.into(),
            to_path: Some(to.into()),
            is_dir: false,
            refused: false,
        });
    }

    fn exit(&mut self, pid: i32) {
        let ts = self.tick(30);
        self.events.push(SensorEvent::Exit { ts, pid });
    }
}

/// Three sessions: a finished Antigravity run, a Codex run, and a Claude Code
/// run that is still going.
pub fn events() -> Vec<SensorEvent> {
    use AccessKind::*;
    let mut s = Script {
        ts: now_ms() - 40 * 60 * 1000,
        events: Vec::new(),
    };

    // Antigravity, earlier, on the docs site; it lists a client folder and
    // is paused by the demo's pause rule.
    let docs = "/Users/demo/code/docs-site";
    let agy = "/Users/demo/.local/bin/agy";
    s.exec(9100, 1, agy, &["agy"], docs);
    for p in ["", "/content", "/content/guides"] {
        s.file(9100, agy, List, &format!("{docs}{p}"));
    }
    for f in [
        "/README.md",
        "/content/guides/install.md",
        "/content/guides/config.md",
        "/astro.config.mjs",
    ] {
        s.file(9100, agy, Read, &format!("{docs}{f}"));
    }
    s.file(
        9100,
        agy,
        Write,
        &format!("{docs}/content/guides/config.md"),
    );
    s.file(9100, agy, List, "/Users/demo/clients");
    s.file(9100, agy, List, "/Users/demo/clients/northwind");

    // Codex on a Python service, finished.
    s.tick(5 * 60 * 1000);
    let svc = "/Users/demo/code/billing-svc";
    let node = "/opt/homebrew/bin/node";
    s.exec(
        9200,
        1,
        node,
        &[
            "node",
            "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
        ],
        svc,
    );
    s.file(9200, node, List, svc);
    s.file(9200, node, List, &format!("{svc}/billing"));
    for f in [
        "/pyproject.toml",
        "/billing/invoice.py",
        "/billing/tax.py",
        "/tests/test_tax.py",
    ] {
        s.file(9200, node, Read, &format!("{svc}{f}"));
    }
    s.exec(
        9201,
        9200,
        "/opt/homebrew/bin/python3",
        &["python3", "-m", "pytest", "-q"],
        svc,
    );
    for f in [
        "/billing/tax.py",
        "/tests/test_tax.py",
        "/tests/conftest.py",
    ] {
        s.file(
            9201,
            "/opt/homebrew/bin/python3",
            Read,
            &format!("{svc}{f}"),
        );
    }
    s.file(
        9201,
        "/opt/homebrew/bin/python3",
        Create,
        &format!("{svc}/.pytest_cache/v/cache/lastfailed"),
    );
    s.exit(9201);
    s.file(9200, node, Write, &format!("{svc}/billing/tax.py"));
    s.file(9200, node, Write, &format!("{svc}/tests/test_tax.py"));
    s.exit(9200);

    // Claude Code on a web shop, still running.
    s.tick(12 * 60 * 1000);
    let shop = "/Users/demo/code/shop-web";
    let claude = "/Users/demo/.local/share/claude/versions/2.1.296";
    s.exec(9300, 1, claude, &["claude"], shop);
    s.file(9300, claude, List, shop);
    s.file(9300, claude, Read, &format!("{shop}/CLAUDE.md"));
    s.file(9300, claude, Read, &format!("{shop}/package.json"));
    s.exec(
        9301,
        9300,
        "/usr/bin/git",
        &["git", "status", "--short"],
        shop,
    );
    s.file(9301, "/usr/bin/git", Read, &format!("{shop}/.git/HEAD"));
    s.file(9301, "/usr/bin/git", Read, &format!("{shop}/.git/index"));
    s.exit(9301);
    for d in ["/src", "/src/cart", "/src/checkout", "/src/components"] {
        s.file(9300, claude, List, &format!("{shop}{d}"));
    }
    let rg = "/opt/homebrew/bin/rg";
    s.exec(9302, 9300, rg, &["rg", "-n", "applyDiscount", "src"], shop);
    for f in [
        "/src/cart/cart.ts",
        "/src/cart/discount.ts",
        "/src/checkout/summary.tsx",
        "/src/components/Price.tsx",
    ] {
        s.file(9302, rg, Read, &format!("{shop}{f}"));
    }
    s.exit(9302);
    for f in [
        "/src/cart/discount.ts",
        "/src/cart/cart.ts",
        "/src/cart/discount.test.ts",
    ] {
        s.file(9300, claude, Read, &format!("{shop}{f}"));
    }
    s.file(9300, claude, Read, &format!("{shop}/.env.local"));
    s.file(9300, claude, Write, &format!("{shop}/src/cart/discount.ts"));
    s.file(
        9300,
        claude,
        Create,
        &format!("{shop}/src/cart/discount.ts.tmp"),
    );
    s.rename(
        9300,
        claude,
        &format!("{shop}/src/cart/discount.ts.tmp"),
        &format!("{shop}/src/cart/discount.ts"),
    );
    s.file(
        9300,
        claude,
        Write,
        &format!("{shop}/src/cart/discount.test.ts"),
    );
    s.exec(
        9303,
        9300,
        node,
        &["node", "node_modules/.bin/vitest", "run", "src/cart"],
        shop,
    );
    for f in [
        "/vitest.config.ts",
        "/src/cart/discount.ts",
        "/src/cart/discount.test.ts",
        "/src/cart/cart.ts",
    ] {
        s.file(9303, node, Read, &format!("{shop}{f}"));
    }
    s.exit(9303);
    s.file(9300, claude, Read, "/Users/demo/.npmrc");
    s.file(
        9300,
        claude,
        Delete,
        &format!("{shop}/src/cart/legacy-discount.ts"),
    );
    s.events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::Hub;
    use sentinel_core::{Config, Engine};

    fn demo_hub() -> std::sync::Arc<Hub> {
        let config = Config::compile(config_file(), HOME).unwrap();
        let hub = Hub::new(Engine::new(config), "demo", false);
        events().iter().for_each(|e| hub.handle(e));
        hub
    }

    #[test]
    fn three_agents_two_still_running_one_of_them_paused() {
        let hub = demo_hub();
        let engine = hub.engine();
        let mut seen: Vec<(String, bool)> = engine
            .sessions()
            .map(|s| (s.info.agent.clone(), s.info.ended_at.is_some()))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                ("Antigravity".to_string(), false),
                ("Claude Code".to_string(), false),
                ("Codex".to_string(), true),
            ]
        );
        let paused = |agent: &str| {
            engine
                .sessions()
                .find(|s| s.info.agent == agent)
                .unwrap()
                .paused
                .is_some()
        };
        assert!(paused("Antigravity"), "it listed ~/clients and waits");
        assert!(!paused("Claude Code") && !paused("Codex"));
    }

    #[test]
    fn only_the_pause_rule_folder_pauses_and_it_is_alerted() {
        let hub = demo_hub();
        let engine = hub.engine();
        let alerts = |agent: &str| {
            engine
                .sessions()
                .find(|s| s.info.agent == agent)
                .map(|s| s.summary().alerts)
                .unwrap()
        };
        assert!(alerts("Antigravity") > 0, "it lists ~/clients");
        let anti = engine.sessions().find(|s| s.info.agent == "Antigravity");
        let hit = anti
            .unwrap()
            .paths
            .keys()
            .any(|p| p.starts_with("/Users/demo/clients"));
        assert!(hit);
        // The demo never touches the sensitive defaults outside that session.
        assert!(engine
            .sessions()
            .filter(|s| s.info.agent != "Antigravity")
            .all(|s| s.summary().paused.is_none()));
    }

    #[test]
    fn the_demo_has_the_same_shape_every_run() {
        // Two builds of the demo describe the same shape even though the
        // clock differs.
        let shape = |hub: std::sync::Arc<Hub>| {
            let engine = hub.engine();
            let mut v: Vec<_> = engine
                .sessions()
                .map(|s| {
                    let sum = s.summary();
                    (sum.info.agent, sum.paths, sum.alerts, sum.processes)
                })
                .collect();
            v.sort();
            v
        };
        assert_eq!(shape(demo_hub()), shape(demo_hub()));
    }
}
