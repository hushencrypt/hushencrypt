//! Getting git to run hush's hooks.
//!
//! In a repository without a hook manager, hush writes its own script for each hook into
//! the hooks folder. husky, lefthook, the pre-commit framework and a folder named by
//! `core.hooksPath` each own the scripts git runs, and rewrite them when they install, so
//! hush writes nothing they own. It prints the lines to commit into that tool's own tracked
//! configuration instead: every clone then gets them, and no reinstall can drop them.
//!
//! `reference-transaction`, the guard that refuses commits holding plaintext, is always a
//! script hush writes itself: no manager can run it (husky 9 never writes a file by that
//! name), and so no manager setting, such as `HUSKY=0`, can turn it off. husky 8 runs
//! `.husky/reference-transaction` directly, without its `HUSKY` check.
//!
//! Scripts that git runs directly cope with hush missing from PATH: a commit is refused, and
//! a ref update that adds no commit (switching branches, fetching, resetting) goes ahead.
//! The snippets for lefthook and the pre-commit framework, which also run in lint jobs and
//! in clones where hush is not set up, pass there instead (see [`crate::hooks::run`]).
//!
//! `hush init` claims the hooks are installed only after a test checkout shows git running
//! hush, and for lefthook and pre-commit, after their own command runs hush's commit hook.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::config;
use crate::error::Error;
use crate::files;
use crate::git::Repo;
use crate::output;
use crate::sync;

/// The hooks hush needs.
pub const HOOKS: [&str; 6] = [
    "pre-commit",
    "pre-merge-commit",
    "post-checkout",
    "post-merge",
    "post-rewrite",
    "reference-transaction",
];

/// First line after the shebang of every script hush writes, so `hush init` knows which
/// files it may rewrite.
const MARKER: &str = "# Written by hush init, which rewrites this file.";

/// Who owns the hook scripts git runs in this repository.
#[derive(Debug, PartialEq, Eq)]
pub enum Owner {
    /// Nobody else: hush writes its scripts into the hooks folder.
    Hush,
    /// husky, which runs `<dir>/<hook>`; `dir` is `.husky`, or in a monorepo say `app/.husky`.
    Husky { version: u8, dir: String },
    /// lefthook, configured in this file at the top of the work tree.
    Lefthook(String),
    /// The pre-commit framework, configured in `.pre-commit-config.yaml`.
    PreCommit,
    /// A folder `core.hooksPath` names, as configured.
    HooksPath(String),
}

const LEFTHOOK_FILES: [&str; 4] = [
    "lefthook.yml",
    ".lefthook.yml",
    "lefthook.yaml",
    ".lefthook.yaml",
];
const PRE_COMMIT_FILE: &str = ".pre-commit-config.yaml";

/// Finds which tool owns the hooks. A `core.hooksPath` from global config is refused by
/// [`Repo::hooks_dir`] before this runs.
pub fn owner(repo: &Repo) -> Result<Owner, Error> {
    let root = repo.root();
    if let Some(file) = LEFTHOOK_FILES.iter().find(|name| root.join(name).is_file()) {
        return Ok(Owner::Lefthook(file.to_string()));
    }
    if root.join(PRE_COMMIT_FILE).is_file() {
        return Ok(Owner::PreCommit);
    }
    let hooks_path = repo
        .config_get("core.hooksPath")?
        .map(|value| value.trim_end_matches('/').to_string());
    if let Some(path) = hooks_path.as_deref() {
        // husky 9 points git at `<dir>/_`, husky 8 at `<dir>` itself.
        if let Some(dir) = path.strip_suffix("/_").filter(|dir| is_husky_dir(dir)) {
            let dir = dir.to_string();
            return Ok(Owner::Husky { version: 9, dir });
        }
        if is_husky_dir(path) {
            let dir = path.to_string();
            return Ok(Owner::Husky { version: 8, dir });
        }
    }
    if root.join(".husky").is_dir() {
        return Ok(Owner::Husky {
            version: husky_version_before_install(&root.join(".husky")),
            dir: ".husky".to_string(),
        });
    }
    match hooks_path {
        // `.git/hooks` is where git looks anyway.
        Some(path) if repo.root().join(&path) != repo.common_path("hooks")? => {
            Ok(Owner::HooksPath(path))
        }
        _ => Ok(Owner::Hush),
    }
}

/// Whether a `core.hooksPath` value names a husky folder: `.husky`, or `<package>/.husky`.
fn is_husky_dir(path: &str) -> bool {
    path == ".husky" || path.ends_with("/.husky")
}

/// Before `npm install` runs husky, its version shows in the scripts husky 8 created.
fn husky_version_before_install(dir: &Path) -> u8 {
    let uses_husky_sh = HOOKS.iter().any(|name| {
        fs::read_to_string(dir.join(name)).is_ok_and(|text| text.contains("_/husky.sh"))
    });
    if uses_husky_sh { 8 } else { 9 }
}

/// Whether `config`, a lefthook file, has a `skip:` other than `false` on `hook` itself or on
/// its `hush` command. A list of conditions counts too: lefthook then skips hush sometimes.
fn lefthook_skips(config: &str, hook: &str) -> bool {
    let mut in_hook = false;
    let mut key_indent = None;
    let mut hush_indent = None;
    for line in config.lines() {
        let text = line.trim_start();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let indent = line.len() - text.len();
        if indent == 0 {
            in_hook = text.trim_end() == format!("{hook}:");
            (key_indent, hush_indent) = (None, None);
            continue;
        }
        if !in_hook {
            continue;
        }
        let key_indent = *key_indent.get_or_insert(indent);
        if hush_indent.is_some_and(|at| indent <= at) {
            hush_indent = None;
        }
        if text.trim_end() == "hush:" {
            hush_indent = Some(indent);
        } else if let Some(value) = text.strip_prefix("skip:") {
            if (indent == key_indent || hush_indent.is_some()) && value.trim() != "false" {
                return true;
            }
        }
    }
    false
}

/// [`missing`], plus asking the hook manager whether it can read its configuration: slower,
/// so for `hush init` and `hush status` rather than every checkout.
pub fn missing_checked(repo: &Repo) -> Result<Vec<String>, Error> {
    if owner(repo)? == Owner::PreCommit {
        if let Some(problem) = pre_commit_config_error(repo) {
            // Nothing else can work until pre-commit reads the file, and pre-commit install
            // would not fix it.
            return Ok(vec![problem]);
        }
    }
    missing(repo)
}

/// What `pre-commit validate-config` says is wrong, when pre-commit is installed here.
fn pre_commit_config_error(repo: &Repo) -> Option<String> {
    let output = tool_command("pre-commit")?
        .args(["validate-config", PRE_COMMIT_FILE])
        .current_dir(repo.root())
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if output.status.success() {
        return None;
    }
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let said: Vec<&str> = said.split_whitespace().collect();
    Some(format!(
        "pre-commit cannot read {PRE_COMMIT_FILE}, so it runs no hook ({}): check that hush's item \
         lines up with the other items under repos:",
        said.join(" ")
    ))
}

/// What stops git from running hush's hooks, one item each. Empty means every hook runs hush.
pub fn missing(repo: &Repo) -> Result<Vec<String>, Error> {
    let active = repo.active_hooks_dir()?;
    let mut missing = Vec::new();
    match owner(repo)? {
        Owner::Hush => {
            for name in HOOKS {
                check_script(repo, &active.join(name), &mut missing);
            }
        }
        Owner::Husky { version, dir } => {
            for name in husky_hooks(version) {
                check_script(repo, &repo.root().join(&dir).join(name), &mut missing);
            }
            let hooks_path = repo.config_get("core.hooksPath")?;
            let wanted = if version == 8 {
                dir.clone()
            } else {
                format!("{dir}/_")
            };
            if hooks_path.as_deref().map(|path| path.trim_end_matches('/')) != Some(&wanted) {
                missing.push(format!(
                    "husky has not installed its hooks in this clone (core.hooksPath is not {wanted}): run npm install, then hush init"
                ));
            } else if version == 9 && !active.join("h").is_file() {
                // `<dir>/_` is ignored, so each work tree needs husky to write it.
                missing.push(format!(
                    "husky has not written {wanted} in this work tree, so git runs no hooks here: {}, then hush init",
                    husky_install_step(&dir)
                ));
            } else if version == 9 {
                check_script(repo, &active.join("reference-transaction"), &mut missing);
            }
        }
        Owner::Lefthook(file) => {
            check_config(
                repo,
                &file,
                "lefthook",
                "lefthook install",
                &active,
                &mut missing,
            )?;
            check_script(repo, &active.join("reference-transaction"), &mut missing);
        }
        Owner::PreCommit => {
            check_config(
                repo,
                PRE_COMMIT_FILE,
                "File generated by pre-commit",
                "pre-commit install",
                &active,
                &mut missing,
            )?;
            check_script(repo, &active.join("reference-transaction"), &mut missing);
        }
        Owner::HooksPath(_) => {
            for name in HOOKS {
                check_script(repo, &active.join(name), &mut missing);
            }
        }
    }
    Ok(missing)
}

/// A script git runs directly has to exist, be executable and run hush.
fn check_script(repo: &Repo, path: &Path, missing: &mut Vec<String>) {
    let name = file_name(path);
    let text = fs::read_to_string(path).unwrap_or_default();
    let shown = path.strip_prefix(repo.root()).unwrap_or(path);
    if !runs_hush(&text, name) {
        missing.push(format!("{} does not run hush", output::shown(shown)));
    } else if files::mode_or(path, 0o755) & 0o111 == 0 {
        missing.push(format!("{} is not executable", output::shown(shown)));
    }
}

/// A manager's config has to name each hook, and the manager has to have installed it.
fn check_config(
    repo: &Repo,
    file: &str,
    generated_by: &str,
    install: &str,
    active: &Path,
    missing: &mut Vec<String>,
) -> Result<(), Error> {
    let config = files::read(&repo.root().join(file))?;
    let config = String::from_utf8_lossy(&config);
    // YAML keeps only the last of two equal keys, so hooks under the first would never run.
    let keys: Vec<&str> = config
        .lines()
        .filter(|line| !line.starts_with([' ', '\t', '#', '-']))
        .filter_map(|line| line.split_once(':').map(|(key, _)| key.trim()))
        .filter(|key| !key.is_empty())
        .collect();
    for (at, key) in keys.iter().enumerate() {
        // Said once, at the last of the repeats.
        if keys[..at].contains(key) && !keys[at + 1..].contains(key) {
            missing.push(format!(
                "{file} has the top-level key {key}: more than once, and only the last one counts: merge them"
            ));
        }
    }
    for name in managed_hooks() {
        if !runs_hush(&config, name) {
            missing.push(format!("{file} does not run hush's {name} hook"));
        } else if generated_by == "lefthook" && lefthook_skips(&config, name) {
            missing.push(format!(
                "{file} has a skip: on {name} or on its hush command, so lefthook can skip hush: remove it"
            ));
        } else if !fs::read_to_string(active.join(name)).is_ok_and(|s| s.contains(generated_by)) {
            missing.push(format!("{name} is not installed yet: run {install}"));
        }
    }
    Ok(())
}

fn file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
}

/// The hooks a manager runs. Neither lefthook (without printing a banner each time) nor
/// pre-commit can run `reference-transaction`, which git calls for every ref update, so
/// hush keeps its own script for that one; those tools never write a file by that name.
fn managed_hooks() -> impl Iterator<Item = &'static str> {
    HOOKS
        .into_iter()
        .filter(|name| *name != "reference-transaction")
}

/// The hooks husky runs from `.husky/<hook>`. husky 9 has no reference-transaction stub,
/// so hush writes that one into `.husky/_` itself.
/// The command that makes husky 9 write `<dir>/_`, which `npm install` also runs.
fn husky_install_step(dir: &str) -> String {
    match dir.strip_suffix("/.husky") {
        None => "run npx husky".to_string(),
        Some(package) => format!("run npm run prepare in {package}"),
    }
}

fn husky_hooks(version: u8) -> impl Iterator<Item = &'static str> {
    HOOKS
        .into_iter()
        .filter(move |name| version == 8 || *name != "reference-transaction")
}

/// Whether a script or config runs hush's hook `name` behind the PATH check.
fn runs_hush(text: &str, name: &str) -> bool {
    let call = format!("hush hook {name}");
    let calls = text.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#')
            && line.match_indices(&call).any(|(at, _)| {
                // `pre-commit` must not match inside a longer hook name.
                !matches!(
                    line.as_bytes().get(at + call.len()),
                    Some(b'-' | b'a'..=b'z')
                )
            })
    });
    calls && text.contains("command -v hush")
}

/// Whether git is pointed at husky 9's folder but husky has not written it in this work tree.
fn husky_9_unwritten(repo: &Repo, active: &Path) -> Result<bool, Error> {
    Ok(repo.config_get("core.hooksPath")?.is_some() && !active.join("h").is_file())
}

/// Whether git runs hush's plaintext guard, `reference-transaction`, in this work tree.
pub fn guard_runs(repo: &Repo) -> Result<bool, Error> {
    let mut missing = Vec::new();
    check_script(
        repo,
        &repo.active_hooks_dir()?.join("reference-transaction"),
        &mut missing,
    );
    Ok(missing.is_empty())
}

/// Writes the scripts hush owns and prints the lines to add everywhere else. Returns what
/// still stops git from running every hook, as [`missing`] does.
pub fn install(repo: &Repo) -> Result<Vec<String>, Error> {
    let active = repo.active_hooks_dir()?;
    let owner = owner(repo)?;
    let own: Vec<&str> = match owner {
        Owner::Hush => HOOKS.to_vec(),
        // Writing into a missing `<dir>/_` would leave the guard as an untracked file.
        Owner::Husky { version: 9, .. } if husky_9_unwritten(repo, &active)? => Vec::new(),
        Owner::Lefthook(_) | Owner::PreCommit | Owner::Husky { version: 9, .. } => {
            vec!["reference-transaction"]
        }
        Owner::Husky { .. } | Owner::HooksPath(_) => Vec::new(),
    };
    let mut foreign = Vec::new();
    for name in own {
        if !write_script(&active.join(name), name)? {
            foreign.push(active.join(name));
        }
    }
    if !foreign.is_empty() {
        note!(
            "hush: these hooks belong to you or another tool, so hush left them alone. Add the lines shown to each one:"
        );
        for path in &foreign {
            print_lines(&output::shown(path), file_name(path));
        }
    }
    print_instructions(repo, &owner)?;
    let mut missing = missing_checked(repo)?;
    if missing.is_empty() {
        missing = verify(repo, &owner)?;
    }
    if missing.is_empty() {
        out!("hush: hooks: {}", describe(&owner));
    }
    Ok(missing)
}

/// Checks that git, and the hook manager, really run hush's hooks, which reading their
/// configuration cannot prove. Returns what did not run.
fn verify(repo: &Repo, owner: &Owner) -> Result<Vec<String>, Error> {
    let state = sync::State::open(repo)?;
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_nanos())
    );
    let mut missing = Vec::new();
    // Switching to the commit already checked out changes nothing but runs post-checkout.
    if repo.rev("HEAD")?.is_some() {
        repo.probe(&["checkout", "-q", "HEAD"], &nonce)?;
        if !state.probed("post-checkout", &nonce)? {
            let hint = if *owner == Owner::PreCommit {
                format!(
                    "; pre-commit runs no hook while {PRE_COMMIT_FILE} has unstaged changes, so stage it first"
                )
            } else {
                String::new()
            };
            missing.push(format!(
                "git ran no hush hook for a test checkout (git checkout HEAD){hint}"
            ));
        }
    }
    let (tool, attempts): (&str, &[&[&str]]) = match owner {
        Owner::PreCommit => (
            "pre-commit",
            &[&[
                "run",
                "hush-pre-commit",
                "--hook-stage",
                "pre-commit",
                "--files",
                config::FILE_NAME,
            ]],
        ),
        // lefthook 2 renamed --commands to --command.
        Owner::Lefthook(_) => (
            "lefthook",
            &[
                &[
                    "run",
                    "pre-commit",
                    "--command",
                    "hush",
                    "--force",
                    "--no-auto-install",
                ],
                &[
                    "run",
                    "pre-commit",
                    "--commands",
                    "hush",
                    "--force",
                    "--no-auto-install",
                ],
            ],
        ),
        _ => return Ok(missing),
    };
    for args in attempts {
        match run_tool(repo, tool, args, &nonce) {
            Ran::NotOnPath => {
                note!(
                    "hush: {tool} is not on PATH here, so hush could not check that {tool} runs its commit hook"
                );
                return Ok(missing);
            }
            Ran::Usage => continue,
            Ran::Yes => {
                if !state.probed("pre-commit", &nonce)? {
                    missing.push(format!(
                        "{tool} run {} did not run hush's pre-commit hook",
                        args[1]
                    ));
                }
                return Ok(missing);
            }
        }
    }
    // A usage error says nothing about the hook, so it is no reason to refuse.
    note!(
        "hush: this version of {tool} does not take the options hush uses to run one hook, so hush could not check that {tool} runs its commit hook"
    );
    Ok(missing)
}

/// A command that runs `tool` from PATH.
///
/// On Windows, npm installs tools such as lefthook as `.cmd` files, which Windows only runs
/// when asked by full name, so each PATH folder is searched for `.exe`, `.cmd` and `.bat`.
/// Relative PATH entries are skipped, so a file in the repository is never run.
#[cfg(windows)]
fn tool_command(tool: &str) -> Option<Command> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| [".exe", ".cmd", ".bat"].map(|ext| dir.join(format!("{tool}{ext}"))))
        .find(|file| file.is_file())
        .map(Command::new)
}

#[cfg(not(windows))]
fn tool_command(tool: &str) -> Option<Command> {
    Some(Command::new(tool))
}

/// How running a hook manager went.
enum Ran {
    NotOnPath,
    /// The tool rejected its arguments, so the hook never had a chance to run.
    Usage,
    Yes,
}

fn run_tool(repo: &Repo, tool: &str, args: &[&str], nonce: &str) -> Ran {
    let Some(mut command) = tool_command(tool) else {
        return Ran::NotOnPath;
    };
    let Ok(output) = command
        .args(args)
        .current_dir(repo.root())
        .env("HUSH_PROBE", nonce)
        .stdin(Stdio::null())
        .output()
    else {
        return Ran::NotOnPath;
    };
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let usage = [
        "flag provided but not defined",
        "unknown flag",
        "unrecognized arguments",
        "invalid choice",
    ];
    if !output.status.success() && usage.iter().any(|text| said.contains(text)) {
        Ran::Usage
    } else {
        Ran::Yes
    }
}

fn describe(owner: &Owner) -> String {
    match owner {
        Owner::Hush => "installed".to_string(),
        Owner::Husky { version, .. } => format!("husky {version} runs hush"),
        Owner::Lefthook(file) => format!("lefthook runs hush ({file})"),
        Owner::PreCommit => format!("pre-commit runs hush ({PRE_COMMIT_FILE})"),
        Owner::HooksPath(path) => format!("{path} runs hush"),
    }
}

/// Writes hush's script at `path` unless someone else's is there. Returns false then.
fn write_script(path: &Path, name: &str) -> Result<bool, Error> {
    if let Ok(text) = fs::read_to_string(path) {
        if !text.contains(MARKER) {
            return Ok(runs_hush(&text, name));
        }
    } else if path.exists() {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        files::ensure_dir(dir, 0o755)?;
    }
    files::atomic_write(path, script(name).as_bytes(), 0o755)?;
    // umask can clear the execute bit, and git skips a hook that is not executable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|err| Error::io_at(path, err))?;
    }
    Ok(true)
}

/// The script hush writes for hook `name`. POSIX sh, which Git for Windows also runs.
pub fn script(name: &str) -> String {
    format!(
        "#!/bin/sh\n{MARKER}\n{}",
        lines(name, "\"$@\"", "$1", "", Runs::Always)
    )
}

/// Where a snippet runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// Only in commits and checkouts, by git directly or through husky: without hush, a
    /// commit is refused.
    Always,
    /// Also in lint jobs and clones without hush, as lefthook and pre-commit snippets do:
    /// without hush, a commit is refused only for protected plaintext.
    Optional,
}

/// The lines that run hush's hook `name`, for a shell script. `all` and `first` are how the
/// script reaches git's arguments, and `indent` goes before every line.
///
/// No single quotes, so the pre-commit framework can pass them to `sh -c '...'`.
pub fn lines(name: &str, all: &str, first: &str, indent: &str, runs: Runs) -> String {
    let call = if all.is_empty() {
        format!("hush hook {name}")
    } else {
        format!("hush hook {name} {all}")
    };
    let missing = "hush: hush is not on PATH";
    let install = "Install it, or add its folder to the PATH your git client uses.";
    // What the commit hooks still refuse where hush is not on PATH: a staged file that
    // encrypt.toml lists, or whose .encrypt is staged or in HEAD. POSIX sh cannot read
    // NUL-separated names, so names are compared as git prints them, which quotes the same
    // name the same way in every command. Only `path = "..."` lines without escapes are read.
    // One grep per commit matches every changed name against the list, written to a file.
    let plaintext = r#"  # A staged file that encrypt.toml lists (staged, committed or in the work tree, as on a
  # new orphan branch), or whose .encrypt is staged or committed.
  (
    # Left of ||, this subshell goes on past a failing command, even with sh -e as husky runs.
    list="$(git rev-parse --git-dir)/hush-listed-$$"
    trap "rm -f -- \"\$list\"" EXIT
    ci=
    if [ "$(git config --bool core.ignorecase)" = true ]; then ci=-i; fi
    (
      (git -c core.quotePath=false ls-files; git -c core.quotePath=false ls-tree -r --name-only HEAD) |
        sed -n -e "s/^\(..*\)\.encrypt\$/\1/p" -e "s/\.encrypt\"\$/\"/p"
      (git show :encrypt.toml; git show HEAD:encrypt.toml; top=$(git rev-parse --show-toplevel) && cat "$top/encrypt.toml") |
        sed -n "s/^ *path *= *\"\([^\"\\\\][^\"\\\\]*\)\" *\$/\1/p"
    ) 2>/dev/null >"$list" || exit 2
    found=$(git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR | grep -Fx $ci -f "$list")
    # grep exits 1 when nothing matches; anything else is an error, and nothing was checked.
    case $? in 0) ;; 1) exit 0 ;; *) exit 2 ;; esac
    printf "%s\n" "$found" | while IFS= read -r f; do
      # The name as one shell word to paste, dollar-quoted when git prints it quoted.
      q=$(printf "\047")
      case "$f" in
        \"*) w="\$$q$(printf "%s" "$f" | sed -e "s/^\"//" -e "s/\"\$//" -e "s/$q/\\\\$q/g")$q" ;;
        *[!A-Za-z0-9_./+@%=:,-]*) w="$q$(printf "%s" "$f" | sed "s/$q/$q\\\\$q$q/g")$q" ;;
        *) w=$f ;;
      esac
      printf "hush: %s is protected plaintext, so this commit is refused. Unstage it: git rm --cached -- %s\n" "$f" "$w" >&2
    done
    exit 1
  ) || case $? in
    2) echo "hush: could not check the staged files for protected plaintext, so this commit is refused." >&2; exit 1 ;;
    *) exit 1 ;;
  esac
"#;
    // The same for the guard, for each new commit.
    let committed = r#"      # Each new commit is checked against what it and its parents hold, and the work tree.
      for c in $commits; do
        (
          # Left of ||, this subshell goes on past a failing command, even with sh -e as husky runs.
          list="$(git rev-parse --git-dir)/hush-listed-$$"
          trap "rm -f -- \"\$list\"" EXIT
          ci=
          if [ "$(git config --bool core.ignorecase)" = true ]; then ci=-i; fi
          trees="$c $(git rev-parse "$c^@")"
          (
            for t in $trees; do git -c core.quotePath=false ls-tree -r --name-only "$t"; done |
              sed -n -e "s/^\(..*\)\.encrypt\$/\1/p" -e "s/\.encrypt\"\$/\"/p"
            (for t in $trees; do git show "$t:encrypt.toml"; done; top=$(git rev-parse --show-toplevel) && cat "$top/encrypt.toml") |
              sed -n "s/^ *path *= *\"\([^\"\\\\][^\"\\\\]*\)\" *\$/\1/p"
          ) 2>/dev/null >"$list" || exit 2
          found=$(git -c core.quotePath=false diff-tree -r -m --root --name-only --no-commit-id --diff-filter=ACMR "$c" | grep -Fx $ci -f "$list")
          # grep exits 1 when nothing matches; anything else is an error, and nothing was checked.
          case $? in 0) ;; 1) exit 0 ;; *) exit 2 ;; esac
          printf "%s\n" "$found" | while IFS= read -r f; do
            q=$(printf "\047")
            case "$f" in
              \"*) w="\$$q$(printf "%s" "$f" | sed -e "s/^\"//" -e "s/\"\$//" -e "s/$q/\\\\$q/g")$q" ;;
              *[!A-Za-z0-9_./+@%=:,-]*) w="$q$(printf "%s" "$f" | sed "s/$q/$q\\\\$q$q/g")$q" ;;
              *) w=$f ;;
            esac
            printf "hush: %s is protected plaintext, so new commits cannot go on %s. Unstage it with git rm --cached -- %s, then commit again.\n" "$f" "$ref" "$w" >&2
          done
          exit 1
        ) </dev/null || case $? in
          2) printf "hush: could not check %s for protected plaintext, so new commits cannot go on %s.\n" "$c" "$ref" >&2; exit 1 ;;
          *) exit 1 ;;
        esac
      done
"#;
    let text = match (name, runs) {
        ("reference-transaction", _) => format!(
            "\
# hush: refuse new commits that hold protected plaintext, even with --no-verify.
# Git runs this for every ref update; only the prepared stage can stop one.
if [ \"{first}\" = prepared ]; then
  if command -v hush >/dev/null 2>&1; then
    {call} || exit $?
  else
    # Without hush, allow updates that add no commit (switching, fetching, resetting), and
    # where hush init never ran, as in a CI job, commits without a protected plaintext.
    while read -r old new ref; do
      case \"$ref\" in HEAD|refs/heads/*) ;; *) continue ;; esac
      # HEAD is not a commit yet on a new orphan branch.
      # husky runs hooks with sh -e, so a git command that may fail ends in || true.
      head=$(git rev-parse -q --verify HEAD </dev/null || true)
      commits=$(git rev-list \"$new\" --not --branches --remotes $head 2>/dev/null </dev/null || true)
      [ -n \"$commits\" ] || continue
      if [ -f \"$(git rev-parse --git-common-dir </dev/null)/hush/initialized\" ]; then
        echo \"{missing}, so new commits cannot go on $ref. {install}\" >&2
        exit 1
      fi
{committed}    done
  fi
fi
"
        ),
        ("pre-commit" | "pre-merge-commit", Runs::Always) => format!(
            "\
# hush: seal edited protected files into the commit, and refuse plaintext.
if command -v hush >/dev/null 2>&1; then
  {call} || exit $?
else
  if [ -f \"$(git rev-parse --git-common-dir)/hush/initialized\" ]; then
    echo \"{missing}, so this commit is refused. {install}\" >&2
    exit 1
  fi
{plaintext}fi
"
        ),
        ("pre-commit" | "pre-merge-commit", Runs::Optional) => format!(
            "\
# hush: seal edited protected files into the commit, and refuse plaintext.
# Without hush, as in a CI job, only a protected plaintext is refused.
if command -v hush >/dev/null 2>&1; then
  {call} || exit $?
else
{plaintext}fi
"
        ),
        (_, Runs::Always) => format!(
            "\
# hush: write the plaintext of protected files that changed.
if command -v hush >/dev/null 2>&1; then
  {call} || exit $?
else
  echo \"{missing}, so the protected files here were not updated. Run hush decrypt once it is.\" >&2
fi
"
        ),
        (_, Runs::Optional) => format!(
            "\
# hush: write the plaintext of protected files that changed.
if command -v hush >/dev/null 2>&1; then
  {call} || exit $?
fi
"
        ),
    };
    text.lines()
        .map(|line| format!("{indent}{line}\n"))
        .collect()
}

fn print_lines(path: &str, name: &str) {
    note!("--- {path}");
    for line in lines(name, "\"$@\"", "$1", "", Runs::Always).lines() {
        note!("{line}");
    }
}

/// The column of the items in the top-level `repos:` list, so hush's item pastes in line
/// with them: YAML reads a differently indented item as part of the one above, or rejects it.
fn repos_indent(config: &str) -> usize {
    config
        .lines()
        .skip_while(|line| line.trim_end() != "repos:")
        .skip(1)
        .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .filter(|line| line.trim_start().starts_with("- "))
        .map_or(2, |line| line.len() - line.trim_start().len())
}

/// hush's `repo: local` item for `.pre-commit-config.yaml`, with its dash at column `indent`.
fn pre_commit_item(names: &[&str], indent: usize) -> String {
    let mut text = String::from("- repo: local\n  hooks:\n");
    for name in names {
        text.push_str(&format!(
            "    - id: hush-{name}\n      name: hush {name}\n      language: system\n      \
             pass_filenames: false\n      always_run: true\n"
        ));
        // The commit hooks say what they sealed; the others print only when there is news.
        if matches!(*name, "pre-commit" | "pre-merge-commit") {
            text.push_str("      verbose: true\n");
        }
        text.push_str(&format!(
            "      stages: [{name}]\n      entry: |\n        sh -c '\n"
        ));
        text.push_str(&lines(name, "", "", "        ", Runs::Optional));
        text.push_str("        '\n");
    }
    let pad = " ".repeat(indent);
    text.lines()
        .map(|line| format!("{pad}{line}\n"))
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// Tells the person what to commit into the owning tool's configuration, for the hooks
/// that do not run hush yet.
fn print_instructions(repo: &Repo, owner: &Owner) -> Result<(), Error> {
    let root = repo.root();
    match owner {
        Owner::Hush => {}
        Owner::Husky { version, dir } => {
            let todo: Vec<&str> = husky_hooks(*version)
                .filter(|name| {
                    !runs_hush(
                        &fs::read_to_string(root.join(dir).join(name)).unwrap_or_default(),
                        name,
                    )
                })
                .collect();
            if !todo.is_empty() {
                note!(
                    "hush: this repository uses husky, which owns its hook scripts, so hush wrote none there. \
                     Add these lines to each file below (start a new file with the line #!/usr/bin/env sh \
                     and make it executable), then commit them so every clone runs hush:"
                );
                for name in todo {
                    print_lines(&format!("{dir}/{name}"), name);
                }
            }
            if repo.config_get("core.hooksPath")?.is_none() {
                note!(
                    "hush: husky has not installed its hooks in this clone yet. Run npm install, then hush init."
                );
            }
        }
        Owner::Lefthook(file) => {
            let config = String::from_utf8_lossy(&files::read(&root.join(file))?).into_owned();
            let todo: Vec<&str> = managed_hooks()
                .filter(|name| !runs_hush(&config, name))
                .collect();
            if !todo.is_empty() {
                note!(
                    "hush: this repository uses lefthook, which owns its hook scripts, so hush wrote none there. \
                     Add this to {file} (merge each hook into one that is already there), commit it, \
                     and run lefthook install:"
                );
                for name in todo {
                    note!("{name}:\n  commands:\n    hush:\n      run: |");
                    for line in lines(name, "", "", "        ", Runs::Optional).lines() {
                        note!("{line}");
                    }
                }
            }
        }
        Owner::PreCommit => {
            let config =
                String::from_utf8_lossy(&files::read(&root.join(PRE_COMMIT_FILE))?).into_owned();
            let todo: Vec<&str> = managed_hooks()
                .filter(|name| !runs_hush(&config, name))
                .collect();
            if !todo.is_empty() {
                let types: Vec<&str> = managed_hooks().collect();
                note!(
                    "hush: this repository uses the pre-commit framework, which owns its hook scripts, so hush \
                     wrote none there. In {PRE_COMMIT_FILE}, add this item to your existing repos: list \
                     (do not add a second repos: line):"
                );
                note!("{}", pre_commit_item(&todo, repos_indent(&config)));
                note!(
                    "hush: so that pre-commit install sets up all of these, add the line below at the top level \
                     (or add these names to the line you have). Your own hooks that have no stages: would then \
                     also run on checkout, merge and rewrite, unless you add default_stages: [pre-commit] too:"
                );
                note!("default_install_hook_types: [{}]", types.join(", "));
                note!("default_stages: [pre-commit]");
                note!("hush: then commit {PRE_COMMIT_FILE} and run pre-commit install.");
            }
        }
        Owner::HooksPath(path) => {
            let dir = repo.active_hooks_dir()?;
            let todo: Vec<&str> = HOOKS
                .into_iter()
                .filter(|name| {
                    !runs_hush(
                        &fs::read_to_string(dir.join(name)).unwrap_or_default(),
                        name,
                    )
                })
                .collect();
            if !todo.is_empty() {
                note!(
                    "hush: core.hooksPath points at {path}, so hush wrote no hooks there. Add these lines to each \
                     file below (start a new file with the line #!/bin/sh and make it executable), and commit \
                     them if the folder is shared:"
                );
                // Relative to the work tree when the folder is inside it.
                let shown = dir
                    .strip_prefix(root)
                    .map(output::shown)
                    .unwrap_or_else(|_| output::shown(&dir));
                for name in todo {
                    print_lines(&format!("{shown}/{name}"), name);
                }
            }
        }
    }
    Ok(())
}

/// Warns when git would not run hush's hooks, and says what to do about it.
pub fn warn_if_missing(repo: &Repo) -> Result<(), Error> {
    if let Some(warning) = missing_warning(repo)? {
        note!("{warning}");
    }
    Ok(())
}

/// The warning [`warn_if_missing`] prints, if git would not run one of hush's hooks.
pub fn missing_warning(repo: &Repo) -> Result<Option<String>, Error> {
    let missing = missing(repo)?;
    if missing.is_empty() {
        return Ok(None);
    }
    let active = repo.active_hooks_dir()?;
    let mut guard = Vec::new();
    check_script(repo, &active.join("reference-transaction"), &mut guard);
    let fix = match owner(repo)? {
        Owner::Hush => " Run hush init to install them again.",
        // The item itself says what to run.
        Owner::Husky { version: 9, .. } if husky_9_unwritten(repo, &active)? => "",
        // Only husky 8 commits the guard; elsewhere it is hush's own, uncommitted file.
        Owner::Husky { version: 8, .. } => " Run hush init to see the lines to commit.",
        _ if missing == guard => " Run hush init to write it again; there is nothing to commit.",
        _ => " Run hush init to see the lines to commit.",
    };
    Ok(Some(format!(
        "hush: warning: git will not run all of hush's hooks here: {}.{fix}",
        missing.join("; ")
    )))
}

#[cfg(test)]
mod tests {
    use super::{
        HOOKS, Runs, lefthook_skips, lines, pre_commit_item, repos_indent, runs_hush, script,
    };

    #[test]
    fn every_snippet_is_guarded_and_fits_inside_single_quotes() {
        for name in HOOKS {
            for text in [
                lines(name, "\"$@\"", "$1", "", Runs::Always),
                lines(name, "", "{1}", "  ", Runs::Always),
                lines(name, "", "", "  ", Runs::Optional),
            ] {
                assert!(!text.contains('\''), "{name}: {text}");
                assert!(text.contains("command -v hush"), "{name}: {text}");
                assert!(runs_hush(&text, name), "{name}: {text}");
            }
            assert!(script(name).starts_with("#!/bin/sh\n"));
        }
        let guard = lines("reference-transaction", "\"$@\"", "$1", "", Runs::Always);
        assert!(
            guard.contains("--not --branches --remotes $head"),
            "{guard}"
        );
        assert!(lines("pre-commit", "", "", "", Runs::Always).contains("this commit is refused"));
        // Only the opening comments sit at the left edge; the rest is inside the if.
        for runs in [Runs::Always, Runs::Optional] {
            let block = lines("pre-commit", "", "", "", runs);
            let mut body = block.lines().skip_while(|line| line.starts_with('#'));
            assert!(body.all(|line| !line.starts_with('#')), "{block}");
        }
        // Without hush only plaintext is refused, so CI jobs can commit.
        let optional = lines("pre-commit", "", "", "", Runs::Optional);
        assert!(!optional.contains("hush is not on PATH"), "{optional}");
        assert!(optional.contains("is protected plaintext"), "{optional}");
        // lefthook replaces {files} and the like: the only braces are the ones passed in.
        for name in HOOKS {
            let text = lines(name, "", "", "", Runs::Optional);
            assert!(!text.contains(['{', '}']), "{name}: {text}");
        }
    }

    #[test]
    fn the_pre_commit_item_lines_up_with_the_existing_items() {
        assert_eq!(repos_indent("repos:\n- repo: x\n  hooks: []\n"), 0);
        assert_eq!(repos_indent("# c\nrepos:\n\n    # c\n    - repo: x\n"), 4);
        assert_eq!(repos_indent("repos: []\n"), 2);
        assert_eq!(repos_indent("default_stages: [pre-commit]\n"), 2);
        let item = pre_commit_item(&["pre-commit", "post-checkout"], 0);
        assert!(
            item.starts_with("- repo: local\n  hooks:\n    - id: hush-pre-commit\n"),
            "{item}"
        );
        assert!(
            item.contains("\n    - id: hush-post-checkout\n      name:"),
            "{item}"
        );
        assert!(
            item.contains("\n      entry: |\n        sh -c '\n"),
            "{item}"
        );
        // Only the commit hook shows its output; checkouts stay quiet.
        assert_eq!(item.matches("verbose: true").count(), 1, "{item}");
        let item = pre_commit_item(&["pre-commit"], 4);
        assert!(item.lines().all(|line| line.starts_with("    ")), "{item}");
        assert!(!item.contains('\t'));
    }

    #[test]
    fn a_lefthook_skip_on_the_hook_or_on_hush_is_found() {
        let hush = "    hush:\n      run: hush hook pre-commit\n";
        let lint = "    lint:\n      skip: true\n      run: lint\n";
        let with = |hook_keys: &str, commands: &str| {
            format!("pre-commit:\n{hook_keys}  commands:\n{commands}post-merge:\n  skip: true\n")
        };
        assert!(!lefthook_skips(
            &with("", &format!("{lint}{hush}")),
            "pre-commit"
        ));
        assert!(!lefthook_skips(
            &with("  skip: false\n", hush),
            "pre-commit"
        ));
        assert!(lefthook_skips(&with("  skip: true\n", hush), "pre-commit"));
        assert!(lefthook_skips(
            &with("  skip:\n    - merge\n", hush),
            "pre-commit"
        ));
        let skipped = format!("{hush}      skip: true\n{lint}");
        assert!(lefthook_skips(&with("", &skipped), "pre-commit"));
        assert!(lefthook_skips(&with("", ""), "post-merge"));
    }

    #[test]
    fn a_hook_counts_only_when_it_runs_that_hush_hook() {
        let guarded = |body: &str| format!("if command -v hush >/dev/null; then\n{body}\nfi\n");
        assert!(runs_hush(&guarded("  hush hook pre-commit"), "pre-commit"));
        assert!(!runs_hush(
            &guarded("  hush hook pre-commit-x"),
            "pre-commit"
        ));
        assert!(!runs_hush(
            &guarded("  # hush hook pre-commit"),
            "pre-commit"
        ));
        assert!(!runs_hush(&guarded("  hush hook post-merge"), "pre-commit"));
        assert!(!runs_hush("hush hook pre-commit\n", "pre-commit"));
    }
}
