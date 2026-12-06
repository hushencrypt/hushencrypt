//! The `encrypt.toml` file: who can decrypt, and which paths are protected.
//! Paths are stored with forward slashes so the file is the same on every OS.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto;
use crate::error::Error;
use crate::files;

/// Name of the config file at the repository root.
pub const FILE_NAME: &str = "encrypt.toml";

/// Suffix of the committed ciphertext copy of a protected file.
pub const CIPHER_SUFFIX: &str = ".encrypt";

/// Suffix of a spare copy written when a pull must not overwrite local edits.
pub const INCOMING_SUFFIX: &str = ".hush-incoming";
/// Part of the name of the temporary file hush writes before renaming it into place.
pub const TEMP_MARKER: &str = ".hush-tmp-";

/// One person who can decrypt protected files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    /// Name shown by `hush status` and in notices. Not a secret.
    pub name: String,
    /// Post-quantum [age](https://age-encryption.org/v1) public key (`age1pq...`).
    pub key: String,
}

/// A repository-relative path whose plaintext must stay off the git host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedFile {
    /// Forward-slash path relative to the repository root.
    pub path: String,
}

/// Parsed `encrypt.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Recipients, in the order they were added.
    #[serde(default, rename = "recipient", skip_serializing_if = "Vec::is_empty")]
    pub recipients: Vec<Recipient>,
    /// Protected paths, in the order they were added.
    #[serde(default, rename = "file", skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ProtectedFile>,
}

impl Config {
    /// Parses `text` and rejects paths that could escape the repository.
    ///
    /// encrypt.toml holds only names, public keys and paths, so toml's message,
    /// which quotes the offending line, is safe to show.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text
            .lines()
            .any(|line| line.starts_with("<<<<<<< ") || line == "<<<<<<<")
        {
            return Err(Error::msg(
                "encrypt.toml has a git merge conflict. Keep every [[recipient]] and [[file]] \
                 block from both sides, each with its own header line, delete the <<<<<<<, ======= \
                 and >>>>>>> lines, then run git add encrypt.toml and hush decrypt",
            ));
        }
        let mut config: Config = toml::from_str(text)
            .map_err(|err| Error::Message(format!("encrypt.toml: {}", err.to_string().trim())))?;
        for recipient in &mut config.recipients {
            let key = crypto::Recipient::parse(&recipient.key).map_err(|err| {
                Error::Message(format!("encrypt.toml: recipient {}: {err}", recipient.name))
            })?;
            recipient.key = key.to_public_string();
        }
        let mut seen = Vec::new();
        for file in &config.files {
            validate_stored_path(&file.path)?;
            if seen.contains(&file.path) {
                return Err(Error::Message(format!(
                    "encrypt.toml lists {} more than once",
                    file.path
                )));
            }
            seen.push(file.path.clone());
        }
        Ok(config)
    }

    /// Every recipient's public key, ready to seal to. `parse` has already checked them.
    pub fn recipient_keys(&self) -> Result<Vec<crypto::Recipient>, Error> {
        if self.recipients.is_empty() {
            return Err(Error::Message("encrypt.toml has no recipients".into()));
        }
        self.recipients
            .iter()
            .map(|recipient| crypto::Recipient::parse(&recipient.key))
            .collect()
    }

    /// The digest a `.encrypt` header must carry to be sealed to exactly these recipients.
    pub fn recipients_digest(&self) -> String {
        let keys: Vec<&str> = self.recipients.iter().map(|r| r.key.as_str()).collect();
        crypto::recipients_digest(&keys)
    }

    /// Whether `rel` is listed.
    pub fn protects(&self, rel: &str) -> bool {
        self.files.iter().any(|file| file.path == rel)
    }

    /// Reads `encrypt.toml` from `path`.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let bytes = files::read(path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Message("encrypt.toml is not UTF-8".into()))?;
        Self::parse(text)
    }

    /// Writes this config. Public keys are not secret, but the write is still atomic.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let mut text = toml::to_string(self)
            .map_err(|_| Error::Message("could not write encrypt.toml".into()))?;
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        files::atomic_write(path, text.as_bytes(), 0o644)
    }

    /// The ciphertext path stored next to a protected file.
    pub fn cipher_rel(rel: &str) -> String {
        format!("{rel}{CIPHER_SUFFIX}")
    }

    /// Where an incoming plaintext is parked when local edits must be kept.
    pub fn incoming_rel(rel: &str) -> String {
        format!("{rel}{INCOMING_SUFFIX}")
    }
}

/// Turns a user-supplied path into the forward-slash form stored in `encrypt.toml`.
pub fn normalize_repo_path(root: &Path, cwd: &Path, arg: &str) -> Result<String, Error> {
    if arg.is_empty() || arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
        return Err(Error::Message("path is empty or contains a newline".into()));
    }
    let input = Path::new(arg);
    let absolute = if input.is_absolute() {
        lexical(input)
    } else {
        lexical(&cwd.join(input))
    };
    // current_dir() on Windows is often a \\?\ path, and git may spell the same
    // directory with a different long or short name. Compare the real directories.
    let root = lexical(root);
    let rel = path_inside(&root, &absolute)
        .ok_or_else(|| Error::Message(format!("path is outside the repository: {arg}")))?;
    if rel.as_os_str().is_empty() {
        return Err(Error::Message(
            "path must name a file inside the repository".into(),
        ));
    }
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let part = part
                    .to_str()
                    .ok_or_else(|| Error::Message("path is not valid Unicode".into()))?;
                if part.contains('\\') {
                    return Err(Error::Message("path must use forward slashes".into()));
                }
                parts.push(part.to_string());
            }
            _ => {
                return Err(Error::Message(format!("refusing path: {arg}")));
            }
        }
    }
    let rel = parts.join("/");
    validate_stored_path(&rel)?;
    Ok(rel)
}

/// Joins a stored forward-slash path onto the repository root.
pub fn repo_join(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |path, part| path.join(part))
}

pub fn validate_stored_path(path: &str) -> Result<(), Error> {
    let inside_git = path
        .split('/')
        .next()
        .is_some_and(|part| part.eq_ignore_ascii_case(".git"));
    if inside_git {
        return Err(Error::Message(format!("path is inside .git: {path}")));
    }
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || path.contains('\\')
        || path.contains('\0')
    {
        return Err(Error::Message(format!(
            "encrypt.toml has an unsafe path: {path}"
        )));
    }
    Ok(())
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Relative path of `absolute` inside `root`.
///
/// A plain prefix check is enough when both paths are spelled the same way.
/// When they are not, resolve the directories that exist and compare those.
fn path_inside(root: &Path, absolute: &Path) -> Option<PathBuf> {
    if let Ok(rel) = absolute.strip_prefix(root) {
        return Some(rel.to_path_buf());
    }
    let root_real = canonical_lexical(root)?;
    let (base, tail) = existing_prefix(absolute);
    let base_real = canonical_lexical(&base)?;
    let mut rel = base_real.strip_prefix(&root_real).ok()?.to_path_buf();
    for part in tail {
        rel.push(part);
    }
    Some(rel)
}

fn canonical_lexical(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok().map(|canon| lexical(&canon))
}

fn existing_prefix(path: &Path) -> (PathBuf, Vec<std::ffi::OsString>) {
    let mut tail = Vec::new();
    let mut prefix = path.to_path_buf();
    while !prefix.exists() {
        let Some(parent) = prefix.parent() else {
            break;
        };
        if parent == prefix {
            break;
        }
        let Some(name) = prefix.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        prefix = parent.to_path_buf();
    }
    tail.reverse();
    (prefix, tail)
}

fn lexical(path: &Path) -> PathBuf {
    let path = strip_verbatim(path);
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// A gitignore line for `rel`. Leading `#` and `!` are syntax, and `* ? [` are patterns.
pub fn gitignore_pattern(rel: &str) -> String {
    let mut out = String::new();
    for (i, ch) in rel.chars().enumerate() {
        if matches!(ch, ' ' | '*' | '?' | '[') || (i == 0 && matches!(ch, '#' | '!' | '\\')) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn dir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("hush-config-{label}-{n}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_merge_conflict_is_named_with_the_way_out() {
        let text = "<<<<<<< HEAD\n[[recipient]]\n=======\n>>>>>>> other\n";
        let err = Config::parse(text).unwrap_err().to_string();
        assert!(err.contains("git merge conflict"), "{err}");
        assert!(err.contains("git add encrypt.toml"), "{err}");
    }

    #[test]
    fn round_trip_uses_recipient_and_file_tables() {
        let mut config = Config::default();
        config.recipients.push(Recipient {
            name: "Ada".into(),
            key: crate::crypto::Identity::generate().public_key(),
        });
        config.files.push(ProtectedFile {
            path: "config/application-prod.yml".into(),
        });
        let text = toml::to_string(&config).unwrap();
        assert!(text.contains("[[recipient]]"));
        assert!(text.contains("[[file]]"));
        assert!(text.contains("config/application-prod.yml"));
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed, config);
    }

    #[test]
    fn parse_names_a_recipient_with_a_bad_key_and_rejects_unknown_fields() {
        let err = Config::parse("[[recipient]]\nname = \"ci-bot\"\nkey = \"age1pq1notakey\"\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("recipient ci-bot"), "{err}");
        assert!(err.contains("post-quantum"), "{err}");
        let typo = Config::parse("[[files]]\npath = \".env\"\n")
            .unwrap_err()
            .to_string();
        assert!(typo.contains("unknown field"), "{typo}");
    }

    #[test]
    fn parse_rejects_parent_segments_without_echoing_other_lines() {
        let text = "[[file]]\npath = \"../secret\"\n";
        let err = Config::parse(text).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("unsafe path"));
        assert!(!message.contains("age1"));
        let git = Config::parse("[[file]]\npath = \".git/config\"\n").unwrap_err();
        assert!(git.to_string().contains(".git"));
        let upper = Config::parse("[[file]]\npath = \".GIT/hooks/x\"\n").unwrap_err();
        assert!(upper.to_string().contains(".GIT"));
    }

    #[test]
    fn normalize_makes_forward_slashes_and_stays_inside_the_root() {
        let root = dir("norm");
        let nested = root.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let rel = normalize_repo_path(&root, &nested, "../a/b.txt").unwrap();
        assert_eq!(rel, "a/b.txt");
        let outside = normalize_repo_path(&root, &root, "../outside");
        assert!(outside.is_err());
        fs::write(root.join("a.env"), b"x").unwrap();
        let cwd = root.canonicalize().unwrap();
        let rel = normalize_repo_path(&root, &cwd, "a.env").unwrap();
        assert_eq!(rel, "a.env");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_cwd_stays_inside_the_repository() {
        let root = dir("verb");
        let nested = root.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let shown = nested.to_string_lossy().into_owned();
        let plain = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
        let verbatim = PathBuf::from(format!(r"\\?\{plain}"));
        let root_text = root.to_string_lossy().into_owned();
        let root_plain = PathBuf::from(root_text.strip_prefix(r"\\?\").unwrap_or(&root_text));
        let rel = normalize_repo_path(&root_plain, &verbatim, "a.env").unwrap();
        assert_eq!(rel, "sub/a.env");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gitignore_escapes_a_leading_hash() {
        assert_eq!(gitignore_pattern("#keep"), "\\#keep");
        assert_eq!(gitignore_pattern("my file.env"), "my\\ file.env");
        assert_eq!(gitignore_pattern("secret[1].env"), "secret\\[1].env");
    }
}
