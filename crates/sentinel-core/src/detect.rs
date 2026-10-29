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

/// Programs that run another command given after their own options, with
/// the short options that take a value (`sudo -u root`, `nice -n 10`) and
/// the long ones that do (written `--user root`; `--user=root` is one word).
const WRAPPERS: &[(&str, &str, &[&str])] = &[
    (
        "sudo",
        "ugpCDRTUh",
        &[
            "--user", "--group", "--prompt", "--chdir", "--host", "--role", "--type",
        ],
    ),
    ("doas", "uC", &[]),
    ("env", "uCSP", &["--unset", "--chdir", "--split-string"]),
    ("nohup", "", &[]),
    ("exec", "a", &[]),
    ("command", "", &[]),
    ("time", "fo", &["--format", "--output"]),
    ("nice", "n", &["--adjustment"]),
    ("timeout", "sk", &["--signal", "--kill-after"]),
    ("setsid", "", &[]),
    ("stdbuf", "ioe", &[]),
];

/// The shells, which also run text read from their input.
pub const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish"];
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

/// `NAME=value`, as written before a command to set its environment.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Does this option take the next word as its value? `letters` are the short
/// options that do, `long` the long ones.
fn takes_value(letters: &str, long: &[&str], option: &str) -> bool {
    if option.starts_with("--") {
        return long.contains(&option);
    }
    // In a bundle (`-iu root`) only the last option can take a value; one
    // with its value attached (`-uroot`) ends in a letter that doesn't.
    option.strip_prefix('-').is_some_and(|bundle| {
        bundle.chars().all(|c| c.is_ascii_alphanumeric())
            && bundle.chars().last().is_some_and(|c| letters.contains(c))
    })
}

/// The command a word list really runs, past `NAME=value` settings and
/// wrappers such as `sudo`, `env` and `timeout` with their options.
pub fn unwrapped(words: &[String]) -> &[String] {
    let mut rest = words;
    loop {
        let settings = rest.iter().take_while(|w| is_assignment(w)).count();
        rest = &rest[settings..];
        let Some(first) = rest.first() else {
            break;
        };
        let name = program(first);
        let Some((_, letters, long)) = WRAPPERS.iter().find(|(n, ..)| *n == name) else {
            break;
        };
        let mut skip = 1;
        while let Some(word) = rest.get(skip) {
            if word == "--" {
                skip += 1;
                break;
            }
            if word.len() > 1 && word.starts_with('-') {
                skip += 1 + usize::from(takes_value(letters, long, word));
            } else if is_assignment(word) {
                skip += 1;
            } else {
                break;
            }
        }
        // `timeout 60 cmd`: the duration comes before the command.
        if name == "timeout" && rest.get(skip).is_some() {
            skip += 1;
        }
        rest = &rest[skip.min(rest.len())..];
    }
    rest
}

/// What a shell or interpreter is going to run.
#[derive(Debug, PartialEq, Eq)]
pub enum Entry<'a> {
    /// A script file named on the command line (`sh install.sh`).
    Script(&'a str),
    /// Code given in an option (`sh -c text`, `node -e code`, `python -m mod`).
    Inline,
    /// No script: it reads its code from its input (`sh`, `python3 -`,
    /// `bash -s -- -y`).
    Stdin,
}

/// The options of an interpreter that give it code or a module to run
/// instead of a script, as the last letter of a bundle (`-c`, `-lc`).
fn inline_letters(program: &str) -> &'static str {
    match program {
        "python" => "cm",
        "node" | "bun" | "deno" => "ep",
        "ruby" => "e",
        "perl" => "eE",
        "php" => "r",
        _ => "c",
    }
}

/// The options of an interpreter that take the next word as a value, so
/// that word isn't taken for the script.
fn option_values(program: &str) -> &'static [&'static str] {
    match program {
        "python" => &["-W", "-X"],
        "node" | "bun" | "deno" => &["-r", "--require", "--import", "--loader"],
        "ruby" => &["-r", "-I", "-C"],
        "perl" => &["-I"],
        "php" => &["-d"],
        p if SHELLS.contains(&p) => &["-o", "+o", "-O", "+O", "--rcfile", "--init-file"],
        _ => &[],
    }
}

/// What the shell or interpreter `program`, given `args` (the words after
/// it), will run. Only the first operand is the script: `python3 a.py b.json`
/// runs `a.py` and reads `b.json`.
pub fn entry<'a>(program_path: &str, args: &'a [String]) -> Entry<'a> {
    let name = program(program_path);
    if name == "eval" {
        return Entry::Inline;
    }
    let shell = SHELLS.contains(&name.as_str());
    let values = option_values(&name);
    // `bash -s` reads its code from its input and keeps the operands as
    // parameters.
    let mut from_stdin = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "-" {
            return Entry::Stdin;
        }
        if arg == "--" {
            return match args.next() {
                Some(script) if !from_stdin => Entry::Script(script),
                _ => Entry::Stdin,
            };
        }
        if arg.starts_with('-') || (shell && arg.starts_with('+')) {
            if is_inline_option(&name, arg) {
                return Entry::Inline;
            }
            if shell && short_options(arg).is_some_and(|b| b.contains('s')) {
                from_stdin = true;
            }
            if values.contains(&arg.as_str()) {
                args.next();
            }
            continue;
        }
        return if from_stdin {
            Entry::Stdin
        } else {
            Entry::Script(arg)
        };
    }
    Entry::Stdin
}
/// `-lc` as its letters, `lc`; `None` for a long option or anything else.
fn short_options(arg: &str) -> Option<&str> {
    arg.strip_prefix('-')
        .filter(|b| !b.starts_with('-') && b.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Is `arg` the option that gives the interpreter `name` its code (or, for
/// `python -m`, its module) as text?
fn is_inline_option(name: &str, arg: &str) -> bool {
    let inline = inline_letters(name);
    arg.eq_ignore_ascii_case("-command")
        || ["--eval", "--print", "--command"].contains(&arg)
        || short_options(arg).is_some_and(|b| b.chars().last().is_some_and(|c| inline.contains(c)))
}

/// The code a shell or interpreter is given as text: what follows `-c`,
/// `-e` or `-Command`, or all of `eval`'s words.
pub fn code(program_path: &str, args: &[String]) -> Option<String> {
    let name = program(program_path);
    if ["eval", "iex", "invoke-expression"].contains(&name.as_str()) {
        return Some(args.join(" "));
    }
    if !is_runner(program_path) || entry(program_path, args) != Entry::Inline {
        return None;
    }
    let at = args.iter().position(|a| is_inline_option(&name, a))?;
    args.get(at + 1).cloned()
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
    // The short options that take a value, the one that names the output
    // file, and its long spelling.
    let (value_letters, file_letter, file_long) = if curl {
        ("AbcCdeEFHKmoPQrtTuUwxXyYz", 'o', "--output")
    } else {
        ("aABDeiIlOoPQRtTUwXY", 'O', "--output-document")
    };
    let mut out = Vec::new();
    let mut remote_name = false;
    let mut i = 1;
    while i < words.len() {
        let word = words[i].as_str();
        i += 1;
        if let Some(long) = word.strip_prefix("--") {
            match long.split_once('=') {
                Some((name, value)) if format!("--{name}") == file_long => {
                    out.push(value.to_string());
                }
                None if word == file_long => {
                    out.extend(words.get(i).cloned());
                    i += 1;
                }
                None if curl && long == "remote-name" => remote_name = true,
                _ => {}
            }
            continue;
        }
        let Some(bundle) = word.strip_prefix('-') else {
            continue;
        };
        // Options are read left to right, and one that takes a value ends
        // the word: `-fsSLo FILE`, `-o/tmp/x`, `-fsSLO`.
        for (at, c) in bundle.char_indices() {
            if curl && c == 'O' {
                remote_name = true;
            } else if value_letters.contains(c) {
                let attached = &bundle[at + c.len_utf8()..];
                let value = if attached.is_empty() {
                    i += 1;
                    words.get(i - 1).cloned()
                } else {
                    Some(attached.to_string())
                };
                if c == file_letter {
                    out.extend(value);
                }
                break;
            }
        }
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
    fn settings_and_wrapper_options_are_skipped_but_not_the_command() {
        for (line, runs) in [
            ("FOO=1 sh -s", "sh"),
            ("env FOO=1 BAR=2 bash", "bash"),
            ("sudo -n bash", "bash"),
            ("sudo -S bash", "bash"),
            ("sudo -u root -H bash", "bash"),
            ("sudo -iu root bash", "bash"),
            ("sudo -uroot bash", "bash"),
            ("sudo --user root bash", "bash"),
            ("sudo --user=root bash", "bash"),
            ("sudo -- bash", "bash"),
            ("timeout 60 bash", "bash"),
            ("timeout -s KILL 60 bash", "bash"),
            ("nice -n 10 bash", "bash"),
            ("nice -10 bash", "bash"),
            ("env -u HOME -i sh", "sh"),
            ("nohup nice timeout 5 sh", "sh"),
        ] {
            let w = words(line);
            assert_eq!(
                unwrapped(&w).first().map(String::as_str),
                Some(runs),
                "{line}"
            );
        }
        assert!(unwrapped(&words("FOO=1")).is_empty());
        assert!(unwrapped(&words("sudo -n")).is_empty());
    }

    #[test]
    fn only_the_first_operand_of_an_interpreter_is_its_script() {
        let entry = |line: &str| {
            let w = words(line);
            format!("{:?}", super::entry(&w[0], &w[1..]))
        };
        let script = |s: &str| format!("Script({s:?})");
        assert_eq!(entry("python3 analyze.py data.json"), script("analyze.py"));
        assert_eq!(entry("bash -e /tmp/x"), script("/tmp/x"));
        assert_eq!(entry("bash -o pipefail /tmp/x"), script("/tmp/x"));
        assert_eq!(entry("python3 -W ignore a.py"), script("a.py"));
        assert_eq!(
            entry("python3 -O a.py"),
            script("a.py"),
            "-O is a flag here"
        );
        assert_eq!(entry("node -r ts-node/register app.js"), script("app.js"));
        assert_eq!(entry("sh -- -x.sh"), script("-x.sh"));
        // Code or a module instead of a script.
        for line in [
            "sh -c echo",
            "bash -lc echo",
            "python3 -m json.tool data.json",
            "node -e x data.json",
            "perl -pe s/a/b/ f",
            "perl -lane x f",
            "ruby -e x",
            "php -r x",
            "eval x",
        ] {
            assert_eq!(entry(line), "Inline", "{line}");
        }
        // Nothing to run: the program reads its code from its input.
        for line in [
            "sh",
            "bash -s -- -y",
            "bash -s x",
            "bash -o pipefail",
            "python3 -",
            "python3 -u",
            "sh --",
        ] {
            assert_eq!(entry(line), "Stdin", "{line}");
        }
        // `-e` is errexit to a shell, not code.
        assert_eq!(entry("bash -e /tmp/x"), script("/tmp/x"));
    }

    #[test]
    fn code_given_as_text() {
        let code = |line: &str| {
            let w = words(line);
            super::code(&w[0], &w[1..])
        };
        assert_eq!(code("bash -lc x").as_deref(), Some("x"));
        assert_eq!(code("node -e x y").as_deref(), Some("x"));
        assert_eq!(code("python3 -u -c x").as_deref(), Some("x"));
        assert_eq!(code("pwsh -Command x").as_deref(), Some("x"));
        assert_eq!(code("eval a b").as_deref(), Some("a b"));
        assert_eq!(code("bash x.sh"), None);
        assert_eq!(code("bash -c"), None);
        assert_eq!(code("cat -c x"), None);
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
        // The file name may be attached, or `=` joined.
        assert_eq!(
            fetch_outputs(&words("curl -o/tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(
            fetch_outputs(&words("curl -fsSLo/tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(
            fetch_outputs(&words("curl --output=/tmp/x https://h/a")),
            ["/tmp/x"]
        );
        // An option's value is not a file: `-m 5`, `-H -o`.
        assert!(fetch_outputs(&words("curl -m 5 https://h/a")).is_empty());
        assert!(fetch_outputs(&words("curl -H -o https://h/a")).is_empty());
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
        assert_eq!(
            fetch_outputs(&words("wget -O/tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(
            fetch_outputs(&words("wget --output-document=/tmp/x https://h/a")),
            ["/tmp/x"]
        );
        assert_eq!(
            fetch_outputs(&words("wget --output-document /tmp/x https://h/a")),
            ["/tmp/x"]
        );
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
