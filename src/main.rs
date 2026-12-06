//! hush keeps selected files encrypted inside a git repository.
//! Plaintext is written only on the machine that runs a command.

#![forbid(unsafe_code)]

/// Prints a line to stdout, ignoring a closed pipe.
macro_rules! out {
    ($($arg:tt)*) => { $crate::output::stdout_line(format_args!($($arg)*)) };
}

/// Prints a line to stderr, ignoring a closed pipe.
macro_rules! note {
    ($($arg:tt)*) => { $crate::output::stderr_line(format_args!($($arg)*)) };
}

mod commands;
mod config;
mod crypto;
mod error;
mod files;
mod git;
mod guard;
mod hooks;
mod identity;
mod install;
mod output;
mod protected;
mod sync;

use std::process::ExitCode;

use commands::Force;

const HELP: &str = "\
Keep secret files in a git repository, encrypted to each teammate's post-quantum key.

Usage: hush <command>

Commands:
  init                        Set up this clone: your key, encrypt.toml, hooks, plaintext
  add <path>                  Protect a file: seal it, stage the ciphertext, gitignore it
  remove <path>               Stop protecting a file; your plaintext stays on disk
  encrypt [--force]           Seal edited files and stage them (--force: every file)
  decrypt                     Write every file your key can open, keeping local edits
  recipient add <name> <key>  Give someone access and re-encrypt every file
  recipient remove <name>     Remove someone and re-encrypt; old commits stay readable to them
                              (--force: also when <name> is your own key)
  recipient list              Print each recipient's full public key
  whoami                      Print your public key, to send to a teammate
  status                      Show recipients and the state of each file

Options:
  -h, --help                  Print this help
  -V, --version               Print the version

Docs: https://hushencrypt.com/docs/
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // `--help` anywhere asks for help, so `hush add --help` is never read as a path.
    // Hook arguments come from git, not a person, and are left alone.
    let wants_help = args.first() != Some(&"hook")
        && (args.first() == Some(&"help")
            || args.iter().any(|arg| matches!(*arg, "--help" | "-h")));
    if wants_help {
        output::stdout_text(&format!("hush {}: {HELP}", env!("CARGO_PKG_VERSION")));
        return if output::write_failed() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    let result = match args.as_slice() {
        ["--version" | "-V" | "version"] => {
            out!("hush {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["init"] => commands::init(),
        ["add", path] => commands::add(path),
        ["remove", path] => commands::remove(path),
        ["encrypt"] => commands::encrypt(Force::No),
        ["encrypt", "--force"] => commands::encrypt(Force::Yes),
        ["decrypt"] => commands::decrypt(),
        ["recipient", "add", name, key] => commands::recipient_add(name, key),
        ["recipient", "remove", name] => commands::recipient_remove(name, Force::No),
        ["recipient", "remove", name, "--force"] => commands::recipient_remove(name, Force::Yes),
        ["recipient", "list"] => commands::recipient_list(),
        ["whoami"] => commands::whoami(),
        ["status"] => commands::status(),
        ["hook", name, rest @ ..] => hooks::run(name, rest),
        _ => {
            note!("hush: {}", usage_error(&args));
            note!("Run `hush --help` for usage.");
            return ExitCode::from(2);
        }
    };
    match result {
        // A full disk or a closed terminal must not look like success to a script.
        Ok(()) if output::write_failed() => {
            note!("hush: could not write to standard output");
            ExitCode::FAILURE
        }
        Ok(()) => ExitCode::SUCCESS,
        Err(error::Error::AlreadyReported) => ExitCode::FAILURE,
        Err(error) => {
            note!("hush: {error}");
            ExitCode::FAILURE
        }
    }
}

/// One line saying what is wrong with arguments that matched no command.
fn usage_error(args: &[&str]) -> String {
    let expects = |command: &str, shape: &str| format!("{command} expects {shape}");
    match args {
        [] => "no command given".into(),
        ["add" | "remove", ..] => expects(args[0], "one <path>"),
        ["encrypt", extra, ..] => format!("unexpected argument for encrypt: {extra}"),
        ["recipient", "add", ..] => expects("recipient add", "<name> <key>"),
        ["recipient", "remove", ..] => {
            expects("recipient remove", "one <name>, then optionally --force")
        }
        ["recipient", "list", extra, ..] => {
            format!("unexpected argument for recipient list: {extra}")
        }
        ["recipient", ..] => "recipient expects add, remove or list".into(),
        [
            "init" | "decrypt" | "whoami" | "status" | "version",
            extra,
            ..,
        ] => {
            format!("unexpected argument for {}: {extra}", args[0])
        }
        [other, ..] => format!("unknown command: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::usage_error;

    #[test]
    fn usage_errors_name_the_problem() {
        assert_eq!(usage_error(&[]), "no command given");
        assert_eq!(usage_error(&["bogus"]), "unknown command: bogus");
        assert_eq!(usage_error(&["add"]), "add expects one <path>");
        assert_eq!(usage_error(&["add", "a", "b"]), "add expects one <path>");
        assert_eq!(
            usage_error(&["encrypt", "--forc"]),
            "unexpected argument for encrypt: --forc"
        );
        assert_eq!(
            usage_error(&["recipient", "add", "sam"]),
            "recipient add expects <name> <key>"
        );
        assert_eq!(
            usage_error(&["status", "extra"]),
            "unexpected argument for status: extra"
        );
    }
}
