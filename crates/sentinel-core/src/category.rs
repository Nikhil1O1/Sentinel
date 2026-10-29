//! What kind of thing a file is, from its path alone: used to colour and
//! filter the "What AI has seen" explorer. Nothing here opens a file.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Passwords, keys, tokens, credential files, shell history.
    Secret,
    Document,
    Image,
    Video,
    Audio,
    /// Mail and chat.
    Message,
    /// Browser profiles: cookies, saved logins, history.
    Browser,
    /// Source, configuration and plain text.
    Code,
    /// Programs, libraries, build output, the AI tools' own folders.
    System,
    Other,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Secret,
        Category::Document,
        Category::Image,
        Category::Video,
        Category::Audio,
        Category::Message,
        Category::Browser,
        Category::Code,
        Category::System,
        Category::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Secret => "secret",
            Category::Document => "document",
            Category::Image => "image",
            Category::Video => "video",
            Category::Audio => "audio",
            Category::Message => "message",
            Category::Browser => "browser",
            Category::Code => "code",
            Category::System => "system",
            Category::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Position in [`Category::ALL`], for fixed-size per-category tables.
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|&c| c == self).unwrap_or(0)
    }
}

/// Extensions that are keys, vaults or key stores whatever they are called.
const SECRET_EXTS: &[&str] = &[
    "pem",
    "p12",
    "pfx",
    "key",
    "ppk",
    "kdbx",
    "kdb",
    "gpg",
    "asc",
    "keychain",
    "keychain-db",
    "ovpn",
    "1pux",
    "opvault",
    "jks",
    "keystore",
    "pgp",
];

/// Files that are credentials by name.
const SECRET_FILES: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".bash_history",
    ".zsh_history",
    ".psql_history",
    ".mysql_history",
    ".python_history",
];

/// Folders (relative to the home folder) that hold credentials.
const SECRET_HOME_DIRS: &[&str] = &[
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".azure/",
    ".kube/",
    ".password-store/",
    ".config/gcloud/",
    ".config/gh/",
    ".local/share/keyrings/",
    "library/keychains/",
    "appdata/roaming/microsoft/credentials/",
    "appdata/local/microsoft/credentials/",
    "appdata/roaming/microsoft/protect/",
    "appdata/local/microsoft/vault/",
];

/// Words that make a data file a secret by name (`passwords.csv`).
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "apikey",
    "apikeys",
    "token",
    "tokens",
    "wallet",
    "mnemonic",
    "seedphrase",
];

/// Extensions a secret-sounding name only counts for: source files called
/// `auth.ts` or `token.go` are code, not secrets.
const DATA_EXTS: &[&str] = &[
    "", "txt", "json", "yaml", "yml", "toml", "csv", "tsv", "xlsx", "xls", "ods", "numbers", "pdf",
    "doc", "docx", "md", "rtf", "plist", "db", "sqlite", "sqlite3", "ini", "conf", "cfg", "xml",
    "bak", "enc", "age",
];

const BROWSER_FRAGMENTS: &[&str] = &[
    "/library/application support/google/chrome/",
    "/library/application support/bravesoftware/",
    "/library/application support/microsoft edge/",
    "/library/application support/firefox/",
    "/library/application support/arc/",
    "/library/safari/",
    "/library/cookies/",
    "/.config/google-chrome/",
    "/.config/chromium/",
    "/.config/bravesoftware/",
    "/.mozilla/",
    "/snap/firefox/",
    "/appdata/local/google/chrome/user data/",
    "/appdata/local/microsoft/edge/user data/",
    "/appdata/local/bravesoftware/",
    "/appdata/roaming/mozilla/firefox/",
];

const MESSAGE_FRAGMENTS: &[&str] = &[
    "/library/mail/",
    "/library/messages/",
    "/library/application support/signal/",
    "/library/application support/slack/",
    "/library/application support/discord/",
    "/library/application support/telegram",
    "/library/group containers/group.net.whatsapp",
    "/.config/signal/",
    "/.config/slack/",
    "/.config/discord/",
    "/appdata/roaming/signal/",
    "/appdata/roaming/slack/",
    "/appdata/roaming/discord/",
    "/thunderbird/",
];
const MESSAGE_EXTS: &[&str] = &["eml", "emlx", "mbox", "msg", "pst", "ost"];

/// Where programs and what they generate live, and the AI tools' own state.
const SYSTEM_PREFIXES: &[&str] = &[
    "/usr/",
    "/opt/",
    "/applications/",
    "/library/",
    "/system/",
    "/bin/",
    "/sbin/",
    "/private/",
    "/etc/",
    "/var/",
    "/snap/",
    "/nix/",
    "c:/windows/",
    "c:/program files",
    "c:/programdata/",
];
const SYSTEM_HOME_DIRS: &[&str] = &[
    ".claude/",
    ".codex/",
    ".gemini/",
    ".cursor/",
    ".cargo/",
    ".rustup/",
    ".npm/",
    ".nvm/",
    ".pyenv/",
    ".rbenv/",
    ".local/share/",
    ".local/bin/",
    "library/application support/code/",
    "library/application support/claude/",
    "library/developer/",
    "appdata/local/",
];
/// Folder names that mean dependencies or build output, wherever they are.
const SYSTEM_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "target",
    "dist",
    "build",
    ".git",
    ".next",
    "vendor",
    "pods",
    ".gradle",
    ".idea",
    ".vscode",
];

const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "odt", "rtf", "pages", "xls", "xlsx", "ods", "numbers", "ppt", "pptx",
    "odp", "csv", "tsv", "epub", "mobi", "tex",
];
const IMAGE_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "heic", "heif", "webp", "tif", "tiff", "bmp", "raw", "cr2", "cr3",
    "nef", "arw", "dng", "svg", "psd", "ico", "avif",
];
const VIDEO_EXTS: &[&str] = &[
    "mp4", "mov", "mkv", "avi", "wmv", "webm", "m4v", "mpg", "mpeg",
];
const AUDIO_EXTS: &[&str] = &[
    "mp3", "wav", "flac", "aac", "m4a", "ogg", "wma", "aiff", "opus",
];
const CODE_EXTS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rb", "go", "java", "kt", "kts", "swift",
    "c", "h", "cc", "cpp", "hpp", "cs", "php", "sh", "bash", "zsh", "fish", "ps1", "sql", "html",
    "htm", "css", "scss", "less", "vue", "svelte", "lua", "pl", "r", "scala", "dart", "zig", "ex",
    "exs", "json", "yaml", "yml", "toml", "xml", "ini", "cfg", "conf", "lock", "md", "markdown",
    "txt", "rst", "log", "gradle", "mk", "cmake", "proto", "graphql", "tf", "nix",
];
const CODE_NAMES: &[&str] = &[
    "makefile",
    "dockerfile",
    "license",
    "readme",
    "cargo.lock",
    ".gitignore",
    ".gitattributes",
    ".gitconfig",
    ".zshrc",
    ".bashrc",
    ".profile",
    ".zprofile",
    ".editorconfig",
];

/// The category of the file at `path`. `home` is the user's home folder, so
/// `~/.ssh/…` is recognised wherever the home folder is.
pub fn classify(path: &str, home: &str) -> Category {
    let lower = path.to_lowercase();
    let home_lower = home.trim_end_matches('/').to_lowercase();
    // The part of the path under the home folder, if it is under it.
    let rel = lower
        .strip_prefix(&home_lower)
        .and_then(|rest| rest.strip_prefix('/'));
    let name = lower.rsplit('/').next().unwrap_or("");
    let (stem, ext) = match name.rfind('.') {
        // `.zshrc` is a name, not an extension.
        Some(0) | None => (name, ""),
        Some(i) => (&name[..i], &name[i + 1..]),
    };

    if is_secret(&lower, rel, name, stem, ext) {
        return Category::Secret;
    }
    if BROWSER_FRAGMENTS.iter().any(|f| lower.contains(f)) {
        return Category::Browser;
    }
    if MESSAGE_EXTS.contains(&ext) || MESSAGE_FRAGMENTS.iter().any(|f| lower.contains(f)) {
        return Category::Message;
    }
    let in_system_dir = lower
        .split('/')
        .rev()
        .skip(1)
        .any(|part| SYSTEM_DIRS.contains(&part));
    if rel.is_none() && SYSTEM_PREFIXES.iter().any(|p| lower.starts_with(p))
        || rel.is_some_and(|r| SYSTEM_HOME_DIRS.iter().any(|d| r.starts_with(d)))
        || in_system_dir
    {
        return Category::System;
    }
    if DOCUMENT_EXTS.contains(&ext) {
        Category::Document
    } else if IMAGE_EXTS.contains(&ext) {
        Category::Image
    } else if VIDEO_EXTS.contains(&ext) {
        Category::Video
    } else if AUDIO_EXTS.contains(&ext) {
        Category::Audio
    } else if CODE_EXTS.contains(&ext) || CODE_NAMES.contains(&name) {
        Category::Code
    } else {
        Category::Other
    }
}

fn is_secret(lower: &str, rel: Option<&str>, name: &str, stem: &str, ext: &str) -> bool {
    // `.env` holds secrets; its `.example` / `.sample` / `.template` copies don't.
    if name == ".env" || (name.starts_with(".env.") && !is_env_template(name)) {
        return true;
    }
    if SECRET_FILES.contains(&name) || SECRET_EXTS.contains(&ext) {
        return true;
    }
    if rel.is_some_and(|r| SECRET_HOME_DIRS.iter().any(|d| r.starts_with(d))) {
        return true;
    }
    // Credential folders outside the home folder (`/root/.ssh`, a copied `.aws`).
    if lower
        .split('/')
        .rev()
        .skip(1)
        .any(|part| matches!(part, ".ssh" | ".gnupg" | ".aws" | ".password-store"))
    {
        return true;
    }
    DATA_EXTS.contains(&ext)
        && stem
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| SECRET_WORDS.contains(&word))
}

fn is_env_template(name: &str) -> bool {
    ["example", "sample", "template", "dist"]
        .iter()
        .any(|t| name.ends_with(&format!(".{t}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/Users/me";

    fn kind(path: &str) -> Category {
        classify(path, HOME)
    }

    #[test]
    fn secrets_by_place_name_and_extension() {
        for path in [
            "/Users/me/.ssh/id_ed25519",
            "/Users/me/.ssh/config",
            "/Users/me/.aws/credentials",
            "/Users/me/code/app/.env",
            "/Users/me/code/app/.env.production",
            "/Users/me/Documents/server.pem",
            "/Users/me/Documents/vault.kdbx",
            "/Users/me/Documents/passwords.csv",
            "/Users/me/Desktop/Passwords.xlsx",
            "/Users/me/Library/Keychains/login.keychain-db",
            "/Users/me/.zsh_history",
            "/Users/me/.npmrc",
            "/root/.ssh/authorized_keys",
        ] {
            assert_eq!(kind(path), Category::Secret, "{path}");
        }
    }

    #[test]
    fn source_files_with_secret_sounding_names_are_code() {
        for path in [
            "/Users/me/code/app/src/auth.ts",
            "/Users/me/code/app/src/token.go",
            "/Users/me/code/app/secrets.rs",
            "/Users/me/code/app/.env.example",
            "/Users/me/code/app/.env.template",
        ] {
            assert_ne!(kind(path), Category::Secret, "{path}");
        }
        assert_eq!(kind("/Users/me/code/app/src/auth.ts"), Category::Code);
    }

    #[test]
    fn personal_media_and_documents() {
        assert_eq!(
            kind("/Users/me/Documents/tax/return.pdf"),
            Category::Document
        );
        assert_eq!(kind("/Users/me/Pictures/IMG_0001.HEIC"), Category::Image);
        assert_eq!(kind("/Users/me/Movies/trip.mov"), Category::Video);
        assert_eq!(kind("/Users/me/Music/song.flac"), Category::Audio);
        assert_eq!(
            kind("/Users/me/Library/Mail/V10/INBOX.mbox/x.emlx"),
            Category::Message
        );
        assert_eq!(kind("/Users/me/Downloads/archive.eml"), Category::Message);
    }

    #[test]
    fn browser_profiles() {
        assert_eq!(
            kind("/Users/me/Library/Application Support/Google/Chrome/Default/Login Data"),
            Category::Browser
        );
        assert_eq!(
            kind("/Users/me/.mozilla/firefox/x/cookies.sqlite"),
            Category::Browser
        );
    }

    #[test]
    fn system_and_dependency_folders_fade_out() {
        for path in [
            "/usr/local/bin/node",
            "/Applications/Foo.app/Contents/Resources/logo.png",
            "/Users/me/code/app/node_modules/left-pad/index.js",
            "/Users/me/code/app/target/debug/app",
            "/Users/me/.claude/projects/x/y.jsonl",
            "/Users/me/.cargo/registry/src/foo/lib.rs",
        ] {
            assert_eq!(kind(path), Category::System, "{path}");
        }
        // A project's own `build.rs` is not inside a build folder.
        assert_eq!(kind("/Users/me/code/app/build.rs"), Category::Code);
        // `/Library` is the system's; `~/Library` is the user's.
        assert_eq!(kind("/Library/Fonts/a.ttf"), Category::System);
        assert_eq!(
            kind("/Users/me/Library/Preferences/x.plist"),
            Category::Other
        );
    }

    #[test]
    fn code_and_the_rest() {
        assert_eq!(kind("/Users/me/code/app/src/main.rs"), Category::Code);
        assert_eq!(kind("/Users/me/code/app/Makefile"), Category::Code);
        assert_eq!(kind("/Users/me/.zshrc"), Category::Code);
        assert_eq!(kind("/Users/me/stuff/blob.bin"), Category::Other);
        assert_eq!(kind("/Users/me/stuff/noextension"), Category::Other);
    }

    #[test]
    fn matching_ignores_case_and_works_with_drive_letters() {
        assert_eq!(kind("/Users/me/PICTURES/A.JPG"), Category::Image);
        assert_eq!(
            classify("C:/Users/me/.ssh/id_rsa", "C:/Users/me"),
            Category::Secret
        );
        assert_eq!(
            classify("C:/Users/me/Documents/a.docx", "C:/Users/me"),
            Category::Document
        );
        assert_eq!(
            classify("C:/Windows/System32/x.dll", "C:/Users/me"),
            Category::System
        );
    }

    #[test]
    fn names_round_trip() {
        for c in Category::ALL {
            assert_eq!(Category::parse(c.as_str()), Some(c));
            assert_eq!(
                serde_json::to_string(&c).unwrap(),
                format!("\"{}\"", c.as_str())
            );
            assert_eq!(Category::ALL[c.index()], c);
        }
    }
}
