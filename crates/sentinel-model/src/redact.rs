//! Masking for values that may carry credentials.
//!
//! Event fields that can hold a credential (headers, request targets, the
//! wrapped command line) are newtypes whose only constructor runs through
//! these functions, so a code path cannot forget to redact. `Deserialize`
//! trusts its input: it exists to read events this crate already produced.

use serde::{Deserialize, Serialize};

/// Name segments that mark a header, query parameter, flag or env var as
/// credential-bearing. Matched case-insensitively against each segment of the
/// name, split on `-`, `_`, `.` and camelCase boundaries, so `x-api-key`,
/// `AWS_SECRET_ACCESS_KEY` and `accessToken` all match while `max-tokens`
/// and `author` do not.
const SENSITIVE_SEGMENTS: &[&str] = &[
    "key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pass",
    "passphrase",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "cookie",
    "sig",
    "signature",
];

/// Authorization schemes whose name is kept readable in front of the masked
/// credential. Anything else is masked whole.
const AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "digest",
    "token",
    "negotiate",
    "dpop",
    "aws4-hmac-sha256",
];

const MASK: &str = "****";
/// Values shorter than this are masked entirely; longer ones keep a prefix so
/// the key type (`sk-a`, `AKIA`, `ghp_`) stays recognisable. At this length the
/// prefix is at most a fifth of the value.
const MIN_LEN_FOR_PREFIX: usize = 20;
const PREFIX_CHARS: usize = 4;

/// Mask a credential. The output never reveals the value's length, and at most
/// `PREFIX_CHARS` characters of values at least `MIN_LEN_FOR_PREFIX` long.
pub fn mask(value: &str) -> String {
    let value = value.trim();
    match value.char_indices().nth(PREFIX_CHARS) {
        Some((cut, _)) if value.chars().count() >= MIN_LEN_FOR_PREFIX => {
            format!("{}{MASK}", &value[..cut])
        }
        _ => MASK.to_string(),
    }
}

/// True when any segment of `name` is in `SENSITIVE_SEGMENTS`.
pub fn is_sensitive_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut start = 0;
    for i in 0..=bytes.len() {
        let at_end = i == bytes.len();
        let separator = !at_end && matches!(bytes[i], b'-' | b'_' | b'.' | b' ');
        let camel = !at_end
            && i > start
            && bytes[i].is_ascii_uppercase()
            && bytes[i - 1].is_ascii_lowercase();
        if at_end || separator || camel {
            // Boundaries are always at ASCII bytes, so these slices are on char
            // boundaries.
            let segment = &name[start..i];
            if !segment.is_empty()
                && SENSITIVE_SEGMENTS
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(segment))
            {
                return true;
            }
            start = if separator { i + 1 } else { i };
        }
    }
    false
}

fn is_sensitive_query_param(name: &str) -> bool {
    // OAuth authorization codes travel as `?code=`.
    is_sensitive_name(name) || name.eq_ignore_ascii_case("code")
}

/// Redact one header value. Cookies have each value masked but keep their
/// names; `Set-Cookie` keeps its attributes; authorization headers keep a
/// known scheme name.
pub fn redact_header(name: &str, value: &str) -> String {
    if name.eq_ignore_ascii_case("cookie") {
        return value
            .split(';')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
            .map(mask_pair)
            .collect::<Vec<_>>()
            .join("; ");
    }
    if name.eq_ignore_ascii_case("set-cookie") {
        return match value.split_once(';') {
            Some((pair, attributes)) => format!("{};{attributes}", mask_pair(pair.trim())),
            None => mask_pair(value.trim()),
        };
    }
    if !is_sensitive_name(name) {
        return value.to_string();
    }
    if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
    {
        if let Some((scheme, credential)) = value.trim().split_once(' ') {
            if AUTH_SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme))
                && !credential.trim().is_empty()
            {
                return format!("{scheme} {}", mask(credential));
            }
        }
    }
    mask(value)
}

fn mask_pair(pair: &str) -> String {
    match pair.split_once('=') {
        Some((name, value)) => format!("{name}={}", mask(value)),
        None => mask(pair),
    }
}

/// Redact credential-like query parameters (`?key=`, `?access_token=`, …) in a
/// request target or URL. The path itself is left alone.
pub fn redact_target(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_string();
    };
    let mut out = String::with_capacity(target.len());
    out.push_str(path);
    out.push('?');
    for (i, param) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match param.split_once('=') {
            Some((name, value)) if is_sensitive_query_param(name) => {
                out.push_str(name);
                out.push('=');
                out.push_str(&mask(value));
            }
            _ => out.push_str(param),
        }
    }
    out
}

/// Redact a URL's userinfo password and credential-like query parameters.
fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return redact_target(url);
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| authority_start + i);
    let authority = &url[authority_start..authority_end];
    let authority = match authority.rsplit_once('@') {
        Some((userinfo, host)) => match userinfo.split_once(':') {
            Some((user, _password)) => format!("{user}:{MASK}@{host}"),
            None => format!("{}@{host}", mask(userinfo)),
        },
        None => authority.to_string(),
    };
    format!(
        "{}{authority}{}",
        &url[..authority_start],
        redact_target(&url[authority_end..])
    )
}

/// Redact a free-standing value: a URL, a `Name: value` header, or a
/// `NAME=value` env assignment.
fn redact_value(value: &str) -> String {
    if has_url_scheme(value) {
        return redact_url(value);
    }
    if let Some((name, rest)) = value.split_once(':') {
        if is_header_name(name) && is_sensitive_name(name) {
            return format!("{name}: {}", redact_header(name, rest.trim_start()));
        }
    }
    if let Some((name, rest)) = value.split_once('=') {
        if is_env_name(name) && is_sensitive_env(name) {
            return format!("{name}={}", mask(rest));
        }
    }
    value.to_string()
}

/// `scheme://…` for any scheme (`postgres://user:pw@host`, `redis://…`).
fn has_url_scheme(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    })
}

/// Env vars that hold credentials, including ones named without a
/// sensitive segment (`PGPASSWORD`, `MYSQL_PWD`).
fn is_sensitive_env(name: &str) -> bool {
    is_sensitive_name(name)
        || name.eq_ignore_ascii_case("PGPASSWORD")
        || name.to_ascii_uppercase().ends_with("_PWD")
}

/// Flags whose value is `user:password` (curl's `-u`, `--proxy-user`).
fn is_userinfo_flag(flag: &str) -> bool {
    matches!(flag, "-u" | "--user" | "-U" | "--proxy-user")
}

/// Mask the password in a `user:password` value; a bare user is kept.
fn mask_userinfo(value: &str) -> String {
    match value.split_once(':') {
        Some((user, _)) => format!("{user}:{MASK}"),
        None => value.to_string(),
    }
}

/// Words of `s` split on runs of whitespace, each with the run that follows
/// it, so the text can be put back together with its newlines and tabs.
fn words_with_gaps(s: &str) -> Vec<(&str, &str)> {
    let mut parts = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        let (word, after) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        let (gap, next) = after.split_at(
            after
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(after.len()),
        );
        parts.push((word, gap));
        rest = next;
    }
    parts
}

/// Redact a whole shell command passed as one argument (`bash -c "…"`), word
/// by word: flags, `Authorization: Bearer …` headers, env assignments, URLs.
fn redact_shell(command: &str) -> String {
    let parts = words_with_gaps(command);
    let mut out = Vec::new();
    let mut mask_next = false;
    let mut userinfo_next = false;
    // Inside a quoted value being masked: mask every word until the quote
    // closes (`--password "two words"`).
    let mut masking_until: Option<char> = None;
    for &(word, _) in &parts {
        if let Some(q) = masking_until {
            if word.contains(q) {
                masking_until = None;
                out.push(format!("{MASK}{q}"));
            } else {
                out.push(MASK.to_string());
            }
            continue;
        }
        let core = word.trim_matches(|c| matches!(c, '\'' | '"'));
        let (open, close) = match word.find(core) {
            Some(i) if !core.is_empty() => (&word[..i], &word[i + core.len()..]),
            _ => {
                out.push(word.to_string());
                continue;
            }
        };
        let redacted = if std::mem::take(&mut userinfo_next) {
            mask_userinfo(core)
        } else if mask_next {
            // Keep a scheme name readable and mask what follows it.
            mask_next = AUTH_SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(core));
            // A quote opened here and not closed: the value goes on.
            if let Some(q) = open.chars().last().filter(|q| !close.contains(*q)) {
                if !mask_next {
                    masking_until = Some(q);
                }
            }
            if mask_next {
                core.to_string()
            } else {
                mask(core)
            }
        } else if let Some(name) = core.strip_suffix(':') {
            mask_next = is_header_name(name) && is_sensitive_name(name);
            core.to_string()
        } else if core.starts_with('-') {
            let (flag, value) = match core.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (core, None),
            };
            let sensitive = is_sensitive_name(flag.trim_start_matches('-'));
            match (sensitive, value) {
                (true, Some(value)) => format!("{flag}={}", mask(value)),
                (true, None) => {
                    mask_next = true;
                    core.to_string()
                }
                (false, Some(value)) if is_userinfo_flag(flag) => {
                    format!("{flag}={}", mask_userinfo(value))
                }
                (false, Some(value)) => format!("{flag}={}", redact_value(value)),
                (false, None) => {
                    userinfo_next = is_userinfo_flag(flag);
                    core.to_string()
                }
            }
        } else {
            redact_value(core)
        };
        out.push(format!("{open}{redacted}{close}"));
    }
    out.iter()
        .zip(&parts)
        .map(|(word, (_, gap))| format!("{word}{gap}"))
        .collect()
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_env_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Redact credentials in a command line: values of sensitive flags
/// (`--api-key sk-…`, `--token=…`), header arguments (`-H 'Authorization: …'`),
/// env assignments (`OPENAI_API_KEY=…`) and URLs. Secrets embedded in free
/// text (a prompt argument) are the scanner's job, not this function's.
pub fn redact_command<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    let mut userinfo_next = false;
    for arg in args {
        let arg = arg.as_ref();
        if mask_next {
            mask_next = false;
            out.push(mask(arg));
            continue;
        }
        if std::mem::take(&mut userinfo_next) {
            out.push(mask_userinfo(arg));
            continue;
        }
        if arg.starts_with('-') {
            let (flag, value) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (arg, None),
            };
            let sensitive = is_sensitive_name(flag.trim_start_matches('-'));
            out.push(match (sensitive, value) {
                (true, Some(value)) => format!("{flag}={}", mask(value)),
                (true, None) => {
                    mask_next = true;
                    arg.to_string()
                }
                (false, Some(value)) if is_userinfo_flag(flag) => {
                    format!("{flag}={}", mask_userinfo(value))
                }
                (false, Some(value)) => format!("{flag}={}", redact_value(value)),
                (false, None) => {
                    userinfo_next = is_userinfo_flag(flag);
                    arg.to_string()
                }
            });
        } else if arg.contains(' ') {
            out.push(redact_shell(arg));
        } else {
            out.push(redact_value(arg));
        }
    }
    out
}

/// Request or response headers, redacted on construction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn redacted<N, V>(pairs: impl IntoIterator<Item = (N, V)>) -> Self
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        Self(
            pairs
                .into_iter()
                .map(|(name, value)| {
                    let (name, value) = (name.as_ref(), value.as_ref());
                    (name.to_string(), redact_header(name, value))
                })
                .collect(),
        )
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// First value for `name`, compared case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }
}

/// A request target (path and query), with credential-like query parameters
/// redacted on construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Target(String);

impl Target {
    pub fn redacted(target: &str) -> Self {
        Self(redact_target(target))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A wrapped command line, redacted on construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Command(Vec<String>);

impl Command {
    pub fn redacted<S: AsRef<str>>(args: &[S]) -> Self {
        Self(redact_command(args))
    }

    pub fn args(&self) -> &[String] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_hides_length_and_short_values() {
        assert_eq!(mask("AKIAIOSFODNN7EXAMPLE"), "AKIA****");
        assert_eq!(mask("abcdefghijk"), "****");
        assert_eq!(mask("abc"), "****");
        assert_eq!(mask(""), "****");
        assert_eq!(mask("sk-ant-api03-abcdefghijklmnop"), "sk-a****");
    }

    #[test]
    fn mask_handles_multibyte_prefix() {
        assert_eq!(mask(&"é".repeat(21)), "éééé****");
    }

    #[test]
    fn sensitive_names() {
        for name in [
            "x-api-key",
            "X-Goog-Api-Key",
            "x-amz-security-token",
            "xi-api-key",
            "x-auth-token",
            "Ocp-Apim-Subscription-Key",
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "accessToken",
            "apiKey",
            "client_secret",
            "Authorization",
            "Cookie",
        ] {
            assert!(is_sensitive_name(name), "{name} should be sensitive");
        }
        for name in [
            "content-type",
            "max-tokens",
            "author",
            "keep-alive",
            "anthropic-version",
            "x-claude-code-session-id",
            "keyboard",
        ] {
            assert!(!is_sensitive_name(name), "{name} should not be sensitive");
        }
    }

    #[test]
    fn cookie_values_are_all_masked() {
        assert_eq!(
            redact_header("Cookie", "sessionid=SUPERSECRETSESSIONTOKEN123; theme=dark"),
            "sessionid=SUPE****; theme=****"
        );
    }

    #[test]
    fn set_cookie_keeps_attributes() {
        assert_eq!(
            redact_header("Set-Cookie", "sid=SECRETVALUEABCDEFGHIJ; Path=/; HttpOnly"),
            "sid=SECR****; Path=/; HttpOnly"
        );
    }

    #[test]
    fn authorization_keeps_known_scheme_only() {
        assert_eq!(
            redact_header("Authorization", "Bearer sk-ant-oat01-abcdefghijklmnop"),
            "Bearer sk-a****"
        );
        assert_eq!(
            redact_header("Authorization", "sk-ant-oat01-abcdefghijklmnop extra"),
            "sk-a****"
        );
    }

    #[test]
    fn other_sensitive_headers_are_masked_whole() {
        assert_eq!(redact_header("x-api-key", "KEY extra"), "****");
        assert_eq!(
            redact_header("x-amz-security-token", "FQoGZXIvYXdzEJr//////////wEaDM"),
            "FQoG****"
        );
        assert_eq!(
            redact_header("content-type", "application/json"),
            "application/json"
        );
    }

    #[test]
    fn target_query_credentials_are_masked() {
        assert_eq!(
            redact_target(
                "/v1beta/models/gemini:generateContent?key=AIzaSyA1234567890abcdefghij&alt=sse"
            ),
            "/v1beta/models/gemini:generateContent?key=AIza****&alt=sse"
        );
        assert_eq!(
            redact_target("/v1/messages?beta=true"),
            "/v1/messages?beta=true"
        );
        assert_eq!(redact_target("/cb?code=abc"), "/cb?code=****");
    }

    #[test]
    fn command_line_credentials_are_masked() {
        let args = [
            "curl",
            "-H",
            "Authorization: Bearer sk-ant-api03-abcdefghijklmnop",
            "--api-key",
            "sk-proj-abcdefghijklmnopqrstu",
            "--token=ghp_abcdefghijklmnopqrstuvwxyz",
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstu",
            "https://user:hunter2@example.com/path?access_token=abcdefghijklmnopqrstuvwxyz",
            "--max-tokens",
            "100",
            "-p",
            "hello",
        ];
        assert_eq!(
            redact_command(&args),
            [
                "curl",
                "-H",
                "Authorization: Bearer sk-a****",
                "--api-key",
                "sk-p****",
                "--token=ghp_****",
                "OPENAI_API_KEY=sk-p****",
                "https://user:****@example.com/path?access_token=abcd****",
                "--max-tokens",
                "100",
                "-p",
                "hello",
            ]
        );
    }

    #[test]
    fn passwords_by_other_names_are_masked() {
        for args in [
            &["sh", "-c", "DB_PASS=hunter2hunter2 ./run"][..],
            &["gpg", "--passphrase", "hunter2hunter2"],
            &["curl", "-u", "me:hunter2hunter2", "https://x.test"],
            &["curl", "--user=me:hunter2hunter2", "https://x.test"],
            &["sh", "-c", "curl -u me:hunter2hunter2 https://x.test"],
        ] {
            let out = redact_command(args).join(" ");
            assert!(!out.contains("hunter2"), "{out}");
        }
        assert_eq!(
            redact_command(&["curl", "-u", "me:hunter2hunter2"]),
            ["curl", "-u", "me:****"]
        );
        // `-u` without a password is left alone.
        assert_eq!(
            redact_command(&["git", "push", "-u", "origin", "main"]),
            ["git", "push", "-u", "origin", "main"]
        );
    }

    #[test]
    fn headers_newtype_redacts_on_construction() {
        let headers = Headers::redacted([
            ("x-api-key", "sk-ant-api03-abcdefghijklmnop"),
            ("accept", "*/*"),
        ]);
        assert_eq!(headers.get("X-API-KEY"), Some("sk-a****"));
        assert_eq!(headers.get("accept"), Some("*/*"));
    }

    #[test]
    fn shell_strings_are_redacted_word_by_word() {
        let args = [
            "bash",
            "-c",
            "cd app && OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz npm test && curl -H 'Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz0123' https://x.test",
        ];
        let out = redact_command(&args).join(" ");
        assert!(!out.contains("abcdefghijklmnopqrstuvwxyz"), "{out}");
        assert!(out.contains("cd app && OPENAI_API_KEY=sk-p****"), "{out}");
        assert!(out.contains("'Authorization: Bearer ghp_****'"), "{out}");

        let out = redact_command(&[
            "sh",
            "-c",
            "PGPASSWORD=hunter2 psql postgres://me:hunter2@db/x",
        ])
        .join(" ");
        assert!(!out.contains("hunter2"), "{out}");
        let out = redact_command(&["sh", "-c", "MYSQL_PWD=hunter2 mysql"]).join(" ");
        assert!(!out.contains("hunter2"), "{out}");
        let out =
            redact_command(&["sh", "-c", "mysql --password \"two secret words\" db"]).join(" ");
        assert!(!out.contains("secret") && !out.contains("words"), "{out}");
        assert!(out.ends_with(" db"), "{out}");
        // Any whitespace separates words, and the command keeps its layout.
        let out = redact_command(&[
            "bash",
            "-c",
            "cd app\nOPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz\tnpm test",
        ]);
        assert_eq!(out[2], "cd app\nOPENAI_API_KEY=sk-p****\tnpm test");
        // Odd input doesn't panic.
        for odd in [
            "",
            " ",
            "\"",
            "'' \"",
            "--token",
            "--token \"",
            "é ü 漢字 --key ü",
        ] {
            redact_command(&["sh", "-c", odd]);
        }
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    /// A credential that starts with a digit, so neither its start nor any
    /// five characters of it can turn up by chance in the text around it.
    fn secret() -> impl Strategy<Value = String> {
        "[0-9][A-Za-z0-9]{23,39}"
    }

    /// What must not appear once a secret has been redacted: more than the
    /// four characters `mask` keeps.
    fn leaked(out: &str, secret: &str) -> bool {
        out.contains(&secret[..5])
    }

    proptest! {
        #[test]
        fn nothing_panics_on_any_text(
            a in any::<String>(),
            b in any::<String>(),
            args in proptest::collection::vec(any::<String>(), 0..6),
        ) {
            let _ = mask(&a);
            let _ = is_sensitive_name(&a);
            let _ = redact_header(&a, &b);
            let _ = redact_target(&a);
            let _ = redact_command(&args);
        }

        #[test]
        fn a_mask_hides_the_length_and_all_but_four_characters(value in any::<String>()) {
            let out = mask(&value);
            let shown = out.strip_suffix("****").expect("always ends in the mask");
            prop_assert!(shown.chars().count() <= 4);
            prop_assert!(value.trim().starts_with(shown));
            if value.trim().chars().count() < 20 {
                prop_assert_eq!(shown, "", "short values are masked whole");
            }
        }

        #[test]
        fn an_authorization_header_never_shows_the_credential(
            secret in secret(),
            scheme in prop_oneof![Just("Bearer"), Just("Basic"), Just("token"), Just("Custom")],
            name in prop_oneof![Just("authorization"), Just("Authorization"), Just("AUTHORIZATION")],
        ) {
            let out = redact_header(name, &format!("{scheme} {secret}"));
            prop_assert!(!leaked(&out, &secret), "{out}");
        }

        #[test]
        fn cookies_keep_their_names_and_lose_their_values(
            secret in secret(),
            other in secret(),
        ) {
            let out = redact_header("cookie", &format!("session={secret}; theme={other}"));
            prop_assert!(out.contains("session=") && out.contains("theme="), "{out}");
            prop_assert!(!leaked(&out, &secret) && !leaked(&out, &other), "{out}");
            let out = redact_header("set-cookie", &format!("sid={secret}; Path=/; HttpOnly"));
            prop_assert!(!leaked(&out, &secret), "{out}");
            prop_assert!(out.contains("Path=/") && out.contains("HttpOnly"), "{out}");
        }

        #[test]
        fn credential_query_parameters_are_masked_and_the_rest_kept(
            secret in secret(),
            name in prop_oneof![Just("token"), Just("access_token"), Just("api_key"), Just("key"), Just("password")],
            path in "/[a-z]{1,8}(/[a-z]{1,8}){0,3}",
        ) {
            let out = redact_target(&format!("{path}?page=2&{name}={secret}&sort=asc"));
            prop_assert!(!leaked(&out, &secret), "{out}");
            prop_assert!(out.starts_with(&format!("{path}?page=2&{name}=")), "{out}");
            prop_assert!(out.ends_with("&sort=asc"), "{out}");
        }

        #[test]
        fn secrets_on_a_command_line_are_masked(
            secret in secret(),
            flag in prop_oneof![Just("--token"), Just("--api-key"), Just("--password")],
            var in prop_oneof![Just("OPENAI_API_KEY"), Just("GITHUB_TOKEN"), Just("DB_PASSWORD")],
        ) {
            // A flag with its value as the next argument, joined with `=`,
            // an environment assignment, a header, and URL credentials.
            let cases = [
                vec!["tool".to_string(), flag.to_string(), secret.clone()],
                vec!["tool".to_string(), format!("{flag}={secret}")],
                vec![format!("{var}={secret}"), "tool".to_string()],
                vec!["curl".to_string(), "-H".to_string(), format!("Authorization: Bearer {secret}")],
                vec!["curl".to_string(), format!("https://user:{secret}@example.com/x")],
            ];
            for args in cases {
                let out = redact_command(&args).join(" ");
                prop_assert!(!leaked(&out, &secret), "{args:?} -> {out}");
            }
        }

        #[test]
        fn redacting_a_command_keeps_the_argument_count(
            args in proptest::collection::vec(any::<String>(), 0..8),
        ) {
            prop_assert_eq!(redact_command(&args).len(), args.len());
        }
    }
}
