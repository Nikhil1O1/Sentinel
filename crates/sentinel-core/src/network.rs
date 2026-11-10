//! Which network destinations an agent launched with `sentinel run` may reach
//! without asking. The proxy asks this for every connection it is given.

use std::collections::HashSet;
use std::net::IpAddr;

/// Hosts an agent normally needs: its own API and login, and the package
/// registries it installs from. `*.` matches subdomains only. Not here:
/// `raw.githubusercontent.com`, and Google's storage hosts
/// (`*.googleapis.com` would cover them), where anyone can put files or send
/// them. `github.com` itself takes anyone's files too (repositories,
/// releases), which a list of hosts can't tell apart: a known gap.
pub const KNOWN_HOSTS: &[&str] = &[
    "anthropic.com",
    "*.anthropic.com",
    "claude.ai",
    "*.claude.ai",
    "openai.com",
    "*.openai.com",
    "chatgpt.com",
    "*.chatgpt.com",
    "accounts.google.com",
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
];

/// A host as it is compared: lower case, no trailing dot, no IPv6 brackets.
pub fn normalize(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Is `pattern` something the policy can match: a host name, `*.` and a
/// domain, or an IP address? A URL, `host:port` or a path never would, and
/// quietly allowing nothing is worse than refusing it.
pub fn check_pattern(pattern: &str) -> Result<(), &'static str> {
    let bare = pattern.strip_prefix("*.").unwrap_or(pattern);
    if pattern == bare && normalize(bare).parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if bare.is_empty() {
        Err("it is empty")
    } else if bare.contains("://") {
        Err("write the host name alone, without a scheme")
    } else if bare.contains('/') {
        Err("a host name has no path")
    } else if bare.contains(':') {
        Err("a host name has no port: hosts are allowed whatever the port")
    } else if bare.contains(|c: char| c.is_whitespace() || "*@?#".contains(c)) {
        Err("only a leading `*.` is a wildcard, and a host name has no spaces or user name")
    } else {
        Ok(())
    }
}

/// Does `host` match `pattern`: the same name, or for `*.example.com` any
/// subdomain of it (not `example.com` itself)?
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (normalize(pattern), normalize(host));
    match pattern.strip_prefix("*.") {
        Some(base) => host
            .strip_suffix(base)
            .is_some_and(|label| label.len() > 1 && label.ends_with('.')),
        None => pattern == host,
    }
}

/// What the proxy does with a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Let it through.
    Pass,
    /// Wait for the user to allow or refuse it.
    Hold,
    /// The user already refused this host.
    Refuse,
}

/// The rules for one launched agent.
#[derive(Debug, Clone)]
pub struct HostPolicy {
    allow: Vec<String>,
    seen: HashSet<String>,
    refused: HashSet<String>,
    hold_unknown: bool,
}

impl HostPolicy {
    /// `allow` is added to [`KNOWN_HOSTS`]. With `hold_unknown`, a host that
    /// is neither known nor already used waits for the user; without it such
    /// hosts pass and are only recorded.
    pub fn new(allow: &[String], hold_unknown: bool) -> Self {
        Self {
            allow: KNOWN_HOSTS
                .iter()
                .map(|h| h.to_string())
                .chain(allow.iter().cloned())
                .collect(),
            seen: HashSet::new(),
            refused: HashSet::new(),
            hold_unknown,
        }
    }

    /// Always let through: the agent's own services, anything the config
    /// allows, and this machine.
    pub fn is_known(&self, host: &str) -> bool {
        let host = normalize(host);
        host == "localhost"
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            || self.allow.iter().any(|p| host_matches(p, &host))
    }

    pub fn decide(&self, host: &str) -> Decision {
        let host = normalize(host);
        if self.refused.contains(&host) {
            Decision::Refuse
        } else if self.is_known(&host) || self.seen.contains(&host) || !self.hold_unknown {
            Decision::Pass
        } else {
            Decision::Hold
        }
    }

    /// Record a connection to `host` that went ahead (or was allowed). True
    /// the first time, so a host is reported once.
    pub fn note_used(&mut self, host: &str) -> bool {
        let host = normalize(host);
        self.refused.remove(&host);
        self.seen.insert(host)
    }

    /// From now on hold every host that isn't known, the ones already used
    /// included: the session has touched something protected, so where it
    /// connects next matters. True if that changed anything.
    pub fn lock(&mut self) -> bool {
        let changed = !self.hold_unknown || !self.seen.is_empty();
        self.hold_unknown = true;
        self.seen.clear();
        changed
    }

    /// Record that the user refused `host`; it is refused without asking
    /// again for the rest of the run.
    pub fn note_refused(&mut self, host: &str) {
        self.refused.insert(normalize(host));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_subdomains_only() {
        assert!(host_matches("*.anthropic.com", "api.anthropic.com"));
        assert!(host_matches("*.anthropic.com", "A.B.Anthropic.com."));
        assert!(!host_matches("*.anthropic.com", "anthropic.com"));
        assert!(!host_matches("*.anthropic.com", "evilanthropic.com"));
        assert!(!host_matches("*.anthropic.com", ".anthropic.com"));
        assert!(host_matches("github.com", "GITHUB.com"));
        assert!(!host_matches("github.com", "gist.github.com"));
        assert!(host_matches("::1", "[::1]"));
    }

    #[test]
    fn known_hosts_pass_and_script_hosts_are_not_known() {
        let p = HostPolicy::new(&[], true);
        for host in [
            "api.anthropic.com",
            "registry.npmjs.org",
            "localhost",
            "127.0.0.1",
            "::1",
        ] {
            assert_eq!(p.decide(host), Decision::Pass, "{host}");
        }
        for host in ["raw.githubusercontent.com", "example.com", "1.2.3.4"] {
            assert_eq!(p.decide(host), Decision::Hold, "{host}");
        }
    }

    /// Where anyone can put files, or send them, isn't the agent's own service.
    #[test]
    fn storage_and_hosting_services_are_not_known() {
        let p = HostPolicy::new(&[], true);
        for host in [
            "storage.googleapis.com",
            "some-bucket.storage.googleapis.com",
            "drive.googleapis.com",
            "raw.githubusercontent.com",
            "gist.githubusercontent.com",
        ] {
            assert_eq!(p.decide(host), Decision::Hold, "{host}");
        }
        // What the agents' own tools talk to.
        for host in [
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
        ] {
            assert_eq!(p.decide(host), Decision::Pass, "{host}");
        }
    }

    #[test]
    fn only_host_patterns_that_can_match_are_accepted() {
        for ok in [
            "example.com",
            "*.example.com",
            "localhost",
            "10.0.0.5",
            "::1",
            "[::1]",
        ] {
            assert_eq!(check_pattern(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "*",
            "*.",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "*example.com",
            "ex*.com",
            "a b",
            "user@example.com",
        ] {
            assert!(check_pattern(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn without_hold_unknown_everything_passes() {
        let p = HostPolicy::new(&[], false);
        assert_eq!(p.decide("example.com"), Decision::Pass);
    }

    #[test]
    fn config_hosts_are_known() {
        let p = HostPolicy::new(&["*.corp.example".to_string()], true);
        assert_eq!(p.decide("git.corp.example"), Decision::Pass);
        assert_eq!(p.decide("corp.example"), Decision::Hold);
    }

    #[test]
    fn a_used_host_stops_asking_and_a_refused_one_stays_refused() {
        let mut p = HostPolicy::new(&[], true);
        assert_eq!(p.decide("example.com"), Decision::Hold);
        assert!(p.note_used("example.com"), "first use is reported");
        assert!(!p.note_used("Example.com."), "later uses are not");
        assert_eq!(p.decide("example.com"), Decision::Pass);

        p.note_refused("evil.example");
        assert_eq!(p.decide("EVIL.example"), Decision::Refuse);
        // Allowing it later (e.g. from the UI) lifts the refusal.
        p.note_used("evil.example");
        assert_eq!(p.decide("evil.example"), Decision::Pass);
    }

    #[test]
    fn a_lock_holds_unknown_hosts_even_ones_already_used() {
        let mut p = HostPolicy::new(&[], false);
        p.note_used("example.com");
        assert_eq!(p.decide("example.com"), Decision::Pass);
        assert!(p.lock());
        assert_eq!(p.decide("example.com"), Decision::Hold);
        assert_eq!(p.decide("new.example"), Decision::Hold);
        assert_eq!(p.decide("api.anthropic.com"), Decision::Pass);
        assert!(!p.lock(), "a second lock changes nothing");
        p.note_used("example.com");
        assert_eq!(
            p.decide("example.com"),
            Decision::Pass,
            "once allowed, it passes"
        );
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    fn label() -> impl Strategy<Value = String> {
        "[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?"
    }

    proptest! {
        #[test]
        fn nothing_panics_on_any_host_or_pattern(a in any::<String>(), b in any::<String>()) {
            let _ = normalize(&a);
            let _ = host_matches(&a, &b);
            let policy = HostPolicy::new(std::slice::from_ref(&a), true);
            let _ = policy.decide(&b);
            let _ = policy.is_known(&b);
        }

        #[test]
        fn a_wildcard_matches_subdomains_but_not_the_domain_or_lookalikes(
            sub in label(),
            base in (label(), "[a-z]{2,6}").prop_map(|(l, tld)| format!("{l}.{tld}")),
            glued in "[a-z0-9]{1,6}",
            other in "[a-z]{2,6}",
        ) {
            let pattern = format!("*.{base}");
            let sub_host = format!("{sub}.{base}");
            let deeper = format!("{sub}.{sub}.{base}");
            let glued_host = format!("{glued}{base}");
            let longer = format!("{base}.{other}");
            prop_assert!(host_matches(&pattern, &sub_host));
            prop_assert!(host_matches(&pattern, &deeper));
            prop_assert!(!host_matches(&pattern, &base), "not the bare domain");
            prop_assert!(!host_matches(&pattern, &glued_host), "no dot, no match");
            prop_assert!(!host_matches(&pattern, &longer), "it has to end there");
        }

        #[test]
        fn names_compare_without_regard_to_case_dots_or_brackets(host in "[a-zA-Z0-9.-]{1,30}") {
            let policy = HostPolicy::new(&[], true);
            let plain = policy.decide(&host);
            prop_assert_eq!(policy.decide(&host.to_ascii_uppercase()), plain);
            prop_assert_eq!(policy.decide(&format!("{host}.")), plain);
            prop_assert_eq!(policy.decide(&format!("[{host}]")), plain);
        }

        #[test]
        fn lookalikes_of_known_hosts_are_not_known(
            glued in "[a-z0-9]{1,6}",
            after in "[a-z]{2,6}",
            index in 0..KNOWN_HOSTS.len(),
        ) {
            let entry = KNOWN_HOSTS[index];
            let known = entry.trim_start_matches("*.");
            let policy = HostPolicy::new(&[], true);
            // A wildcard entry covers its subdomains, not the bare domain.
            let covered = if entry.starts_with("*.") { format!("www.{known}") } else { known.to_string() };
            prop_assert!(policy.is_known(&covered), "{covered}");
            prop_assert!(!policy.is_known(&format!("{glued}{known}")), "{glued}{known}");
            prop_assert!(!policy.is_known(&format!("{known}.{after}")), "{known}.{after}");
            prop_assert_eq!(policy.decide(&format!("{glued}{known}")), Decision::Hold);
        }

        #[test]
        fn a_refused_host_stays_refused_whatever_else_is_known(host in label()) {
            let mut policy = HostPolicy::new(&[], false);
            prop_assert_eq!(policy.decide(&host), Decision::Pass);
            policy.note_refused(&host);
            prop_assert_eq!(policy.decide(&host), Decision::Refuse);
            policy.note_used(&host);
            prop_assert_eq!(policy.decide(&host), Decision::Pass, "allowing it later lifts the refusal");
        }
    }
}
