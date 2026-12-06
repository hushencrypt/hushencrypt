//! Writing to stdout and stderr.
//!
//! `println!` panics when the reader has gone away, as in `hush status | head -1`. hush has
//! nothing useful to do then, so a closed pipe is ignored. Any other failed write to stdout,
//! such as a full disk, is remembered so the command exits non-zero.

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static WRITE_FAILED: AtomicBool = AtomicBool::new(false);

fn note_failure(result: io::Result<()>) {
    if let Err(err) = result {
        if err.kind() != io::ErrorKind::BrokenPipe {
            WRITE_FAILED.store(true, Ordering::Relaxed);
        }
    }
}

/// Whether a write to stdout failed for a reason other than a closed pipe.
pub fn write_failed() -> bool {
    WRITE_FAILED.load(Ordering::Relaxed)
}

/// Writes one line to stdout. Use through `out!`.
pub fn stdout_line(args: fmt::Arguments<'_>) {
    let mut stdout = io::stdout().lock();
    note_failure(writeln!(stdout, "{args}").and_then(|()| stdout.flush()));
}

/// Writes one line to stderr. Use through `note!`.
pub fn stderr_line(args: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{args}");
}

/// Writes text to stdout without adding a newline.
pub fn stdout_text(text: &str) {
    let mut stdout = io::stdout().lock();
    note_failure(
        stdout
            .write_all(text.as_bytes())
            .and_then(|()| stdout.flush()),
    );
}

/// Writes a prompt to stderr and flushes it.
pub fn prompt(text: &str) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.flush();
}

/// A path as text for a message. On Windows it has forward slashes only, as git writes
/// paths and as `git config` takes them: `join` would otherwise leave a mix of both.
pub fn shown(path: &std::path::Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

/// `path` as one shell word, for advice meant to be pasted: as it is when nothing in it is
/// special to a shell, in single quotes otherwise, and dollar-quoted (`$'...'`, which bash,
/// zsh and ksh read) when it holds a control character, which single quotes cannot show.
pub fn shell_word(path: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_./+@%=:,-".contains(c);
    if !path.is_empty() && path.chars().all(plain) {
        return path.to_string();
    }
    if !path.chars().any(char::is_control) {
        return format!("'{}'", path.replace('\'', r"'\''"));
    }
    let mut word = String::from("$'");
    for c in path.chars() {
        match c {
            '\\' | '\'' => {
                word.push('\\');
                word.push(c);
            }
            '\t' => word.push_str(r"\t"),
            '\n' => word.push_str(r"\n"),
            c if c.is_control() => word.push_str(&format!(r"\u{:04x}", u32::from(c))),
            c => word.push(c),
        }
    }
    word.push('\'');
    word
}

#[cfg(test)]
mod tests {
    use super::shell_word;

    #[test]
    fn a_path_in_advice_is_one_shell_word() {
        assert_eq!(shell_word("config/.env"), "config/.env");
        assert_eq!(shell_word("my db.env"), "'my db.env'");
        assert_eq!(shell_word("it's.env"), r"'it'\''s.env'");
        assert_eq!(shell_word("ta\tb's.env"), r"$'ta\tb\'s.env'");
        assert_eq!(shell_word("bell\u{7}"), r"$'bell\u0007'");
    }
}
