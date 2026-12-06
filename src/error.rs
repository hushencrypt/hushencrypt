//! Failures reported by hush. The text never includes file contents or private keys.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// A failure a command can show to the user.
#[derive(Debug)]
pub enum Error {
    /// Reading or writing a path failed.
    Io {
        /// The path involved, when there is one.
        path: Option<PathBuf>,
        /// The underlying operating-system error.
        source: io::Error,
    },
    /// A git command failed. `detail` is git's own message, which is about refs and paths.
    Git {
        /// The git arguments, joined with spaces.
        args: String,
        /// stderr from git, or a short explanation when git produced none.
        detail: String,
    },
    /// The current directory is not inside a git work tree.
    NotARepository,
    /// Ciphertext exists, but this identity is not one of its recipients.
    NotForThisKey,
    /// A `.encrypt` file that is not a readable hushencrypt file. Holds the reason, never file bytes.
    BadCiphertext(&'static str),
    /// The command already printed what is wrong; it only has to exit non-zero.
    AlreadyReported,
    /// Anything else, already worded for the user.
    Message(String),
}

impl Error {
    pub(crate) fn io_at(path: &Path, source: io::Error) -> Self {
        Error::Io {
            path: Some(path.to_path_buf()),
            source,
        }
    }

    pub(crate) fn msg(text: impl Into<String>) -> Self {
        Error::Message(text.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io {
                path: Some(path),
                source,
            } => write!(f, "{}: {source}", crate::output::shown(path)),
            Error::Io { path: None, source } => write!(f, "{source}"),
            Error::Git { args, detail } if detail.is_empty() => write!(f, "git {args} failed"),
            Error::Git { args, detail } => write!(f, "git {args} failed: {detail}"),
            Error::NotARepository => write!(f, "not a git repository (run git init first)"),
            Error::NotForThisKey => write!(f, "not encrypted to this key"),
            Error::BadCiphertext(reason) => write!(f, "{reason}"),
            Error::AlreadyReported => Ok(()),
            Error::Message(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Error::Io { path: None, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn io_error_names_the_path_and_not_a_secret() {
        let err = Error::io_at(
            Path::new("identity.txt"),
            io::Error::new(ErrorKind::PermissionDenied, "permission denied"),
        );
        let text = err.to_string();
        assert!(text.contains("identity.txt"));
        assert!(text.contains("permission denied"));
        assert!(!text.contains("AGE-SECRET-KEY"));
    }

    #[test]
    fn not_for_this_key_is_a_fixed_message() {
        assert_eq!(
            Error::NotForThisKey.to_string(),
            "not encrypted to this key"
        );
    }
}
