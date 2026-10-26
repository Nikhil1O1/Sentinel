//! What counts as fetching code from the network and running it. Shared by
//! the agent hooks (which read a command line) and the engine (which sees
//! the processes that ran), so both agree on the programs involved.

/// Programs that download from a URL (`irm` and `iwr` are PowerShell's).
const FETCHERS: &[&str] = &[
    "curl",
    "wget",
    "irm",
    "iwr",
    "invoke-restmethod",
    "invoke-webrequest",
];

/// Shells and interpreters, plus `eval`, which run what they are given.
const RUNNERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "python",
    "node",
    "bun",
    "deno",
    "ruby",
    "perl",
    "php",
    "pwsh",
    "powershell",
    "eval",
    "iex",
    "invoke-expression",
];

/// Programs that run another command given after their own options.
const WRAPPERS: &[&str] = &[
    "sudo", "doas", "env", "nohup", "exec", "command", "time", "nice",
];

/// Wrapper options that take a value (`sudo -u root`, `env -u NAME`).
const VALUE_OPTIONS: &[&str] = &["-u", "-g", "-p", "-C", "-D", "-R", "-T", "-U", "-n", "-S"];

/// A program's name for comparing: no folder, no `.exe`, no version
/// (`/usr/bin/python3.12` is `python`).
pub fn program(path: &str) -> String {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let name = [".exe", ".cmd", ".bat"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .unwrap_or(&name);
    name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
        .to_string()
}

pub fn is_fetcher(path: &str) -> bool {
    FETCHERS.contains(&program(path).as_str())
}

pub fn is_runner(path: &str) -> bool {
    RUNNERS.contains(&program(path).as_str())
}

/// The command a word list really runs, past `sudo`, `env` and the like.
pub fn unwrapped(words: &[String]) -> &[String] {
    let mut rest = words;
    while let Some(first) = rest.first() {
        if !WRAPPERS.contains(&program(first).as_str()) {
            break;
        }
        let mut skip = 1;
        while let Some(option) = rest.get(skip).filter(|w| w.starts_with('-')) {
            skip += 1 + usize::from(VALUE_OPTIONS.contains(&option.as_str()));
        }
        rest = &rest[skip.min(rest.len())..];
    }
    rest
}

/// Is `word` the option that gives a shell or interpreter the code to run
/// as text: `-c`, `-lc`, PowerShell's `-Command`?
pub fn is_command_flag(word: &str) -> bool {
    bundle_ends(word, 'c') || word.eq_ignore_ascii_case("-command")
}

/// Is `word` a bundle of single-letter options ending in `last`: `-o`,
/// `-fsSLo`?
fn bundle_ends(word: &str, last: char) -> bool {
    word.strip_prefix('-').is_some_and(|f| {
        !f.starts_with('-') && f.ends_with(last) && f.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// The files a `curl` or `wget` command line writes, as spelled there
/// (relative ones are relative to where it runs). `-` (stdout) is left out.
/// `words` starts with the program.
pub fn fetch_outputs(words: &[String]) -> Vec<String> {
    let Some(first) = words.first() else {
        return Vec::new();
    };
    let curl = program(first) == "curl";
    let mut out = Vec::new();
    let mut remote_name = false;
    let mut i = 1;
    while i < words.len() {
        let w = words[i].as_str();
        // curl -o FILE writes FILE and curl -O writes the URL's file name;
        // wget -O FILE writes FILE and wget -o FILE is only its log.
        let takes_file = if curl {
            bundle_ends(w, 'o') || w == "--output"
        } else {
            bundle_ends(w, 'O') || w == "--output-document"
        };
        if takes_file {
            if let Some(file) = words.get(i + 1) {
                out.push(file.clone());
                i += 1;
            }
        } else if curl && (bundle_ends(w, 'O') || w == "--remote-name") {
            remote_name = true;
        }
        i += 1;
    }
    if out.is_empty() && (!curl || remote_name) {
        out.extend(url_file(words, !curl));
    }
    out.retain(|f| f != "-");
    out
}

/// The file a download of the last URL on the line is saved as.
fn url_file(words: &[String], index_fallback: bool) -> Option<String> {
    let url = words.iter().rev().find(|w| w.contains("://"))?;
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = path.rsplit('/').next().unwrap_or_default();
    if !name.is_empty() && !name.contains("://") {
        Some(name.to_string())
    } else {
        index_fallback.then(|| "index.html".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn program_names_ignore_folder_extension_and_version() {
        assert_eq!(program("/usr/bin/python3.12"), "python");
        assert_eq!(
            program("C:\\Windows\\System32\\PowerShell.exe"),
            "powershell"
        );
        assert_eq!(program("bash"), "bash");
        assert!(is_fetcher("/usr/bin/curl") && is_fetcher("wget.exe"));
        assert!(is_runner("/bin/sh") && is_runner("python3") && is_runner("eval"));
        assert!(!is_runner("cat") && !is_fetcher("git"));
    }

    #[test]
    fn wrappers_are_skipped_with_their_options() {
        let w = words("sudo -u root env -i sh -s");
        assert_eq!(unwrapped(&w)[0], "sh");
        let w = words("nohup sh x");
        assert_eq!(unwrapped(&w), &w[1..]);
        let w = words("ls -l");
        assert_eq!(unwrapped(&w), &w[..]);
        assert!(unwrapped(&[]).is_empty());
    }

    #[test]
    fn command_flags() {
        for flag in ["-c", "-lc", "-ec", "-Command", "-command"] {
            assert!(is_command_flag(flag), "{flag}");
        }
        for flag in ["-s", "--c", "c", "-cx", "-"] {
            assert!(!is_command_flag(flag), "{flag}");
        }
    }

    #[test]
    fn curl_outputs() {
        assert_eq!(
            fetch_outputs(&words("curl -o /tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(
            fetch_outputs(&words("curl -fsSLo /tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(fetch_outputs(&words("curl --output x https://h/a")), ["x"]);
        assert_eq!(
            fetch_outputs(&words("curl -O https://h/dir/i.sh?v=1")),
            ["i.sh"]
        );
        assert_eq!(
            fetch_outputs(&words("curl -fsSLO https://h/i.sh")),
            ["i.sh"]
        );
        // Without -o or -O curl prints to the terminal.
        assert!(fetch_outputs(&words("curl https://h/i.sh")).is_empty());
        assert!(fetch_outputs(&words("curl -o - https://h/i.sh")).is_empty());
    }

    #[test]
    fn wget_outputs() {
        assert_eq!(
            fetch_outputs(&words("wget -O /tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(fetch_outputs(&words("wget https://h/dir/i.sh")), ["i.sh"]);
        assert_eq!(fetch_outputs(&words("wget https://h/")), ["index.html"]);
        // -o is wget's log file, not the download.
        assert_eq!(
            fetch_outputs(&words("wget -o log.txt https://h/i.sh")),
            ["i.sh"]
        );
        assert!(fetch_outputs(&words("wget -O - https://h/i.sh")).is_empty());
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    fn words() -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec(
            prop_oneof![
                any::<String>(),
                "-[a-zA-Z]{1,4}",
                "(curl|wget|sudo|env|sh|bash|-o|-O|-c|--output|https?://[a-z.]{1,12}/[a-z.]{0,8}|-)",
            ],
            0..8,
        )
    }

    proptest! {
        #[test]
        fn nothing_panics_on_any_words(ws in words(), one in any::<String>()) {
            let _ = program(&one);
            let _ = is_fetcher(&one);
            let _ = is_runner(&one);
            let _ = is_command_flag(&one);
            let _ = unwrapped(&ws);
            let _ = fetch_outputs(&ws);
        }

        #[test]
        fn unwrapping_only_ever_drops_words_from_the_front(ws in words()) {
            let rest = unwrapped(&ws);
            prop_assert!(rest.len() <= ws.len());
            prop_assert_eq!(rest, &ws[ws.len() - rest.len()..]);
        }

        #[test]
        fn a_program_name_has_no_folder_and_no_upper_case(path in "[ -~]{0,30}") {
            let name = program(&path);
            prop_assert!(!name.contains('/') && !name.contains('\\'));
            prop_assert_eq!(name.to_ascii_lowercase(), name);
        }

        #[test]
        fn curl_writes_the_file_it_is_told_to(
            file in "[a-z]{1,8}\\.[a-z]{2,3}",
            url in "https://[a-z]{1,8}\\.com/[a-z]{1,8}",
        ) {
            let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            prop_assert_eq!(fetch_outputs(&args(&["curl", "-o", &file, &url])), vec![file.clone()]);
            prop_assert_eq!(fetch_outputs(&args(&["curl", "--output", &file, &url])), vec![file.clone()]);
            prop_assert_eq!(fetch_outputs(&args(&["wget", "-O", &file, &url])), vec![file.clone()]);
            prop_assert_eq!(fetch_outputs(&args(&["curl", "-o", "-", &url])), Vec::<String>::new());
        }
    }
}
