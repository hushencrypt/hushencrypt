//! The checks that keep plaintext and stale seals out of commits.
//!
//! Two rules, checked on the index before a commit and on every new commit before a
//! branch or HEAD moves to it:
//!
//! - no file in the commit is at a path this clone protects, or that any `encrypt.toml`
//!   hush can see lists (G1);
//! - every `.encrypt` listed in the commit's `encrypt.toml` is sealed to exactly the
//!   recipients in that same file (G3).
//!
//! The second rule forgives a `.encrypt` that a parent already had byte for byte, under
//! the same recipients: that commit did not make it, so it should not be blocked by it.

use std::collections::HashMap;

use crate::config::{self, Config};
use crate::crypto;
use crate::error::Error;
use crate::git::Repo;
use crate::output::shell_word;
use crate::protected::Protected;

/// One reason a commit is refused. The kind decides which next step the message gives.
pub struct Problem {
    pub kind: Kind,
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A protected path, or hush's copy of one, holds plaintext.
    Plaintext,
    /// A path a teammate stopped protecting, which this clone still protects, was changed.
    Released,
    /// `encrypt.toml` cannot be read.
    Config,
    /// A `.encrypt` file is not sealed to the recipients in its commit's `encrypt.toml`.
    Seal,
}

impl Problem {
    fn new(kind: Kind, text: String) -> Self {
        Self { kind, text }
    }
}

/// Enough of a blob to hold the `.encrypt` header line and the age header: a post-quantum
/// recipient stanza is about 1,600 bytes.
fn header_bytes(recipients: usize) -> usize {
    1024 + recipients * 4096
}

/// Paths and blob ids of one commit or index, with its parsed `encrypt.toml`.
struct Snapshot {
    files: HashMap<String, String>,
    config: Option<Config>,
}

impl Snapshot {
    fn digest(&self) -> Option<String> {
        self.config.as_ref().map(Config::recipients_digest)
    }
}

/// What a clone where `hush init` never ran protects, worked out without writing anything:
/// the paths any `encrypt.toml` in the history listed, those listed in the work tree's and in
/// each of `trees` (commits; `None` is the index), and every path whose `.encrypt` is in one
/// of them.
/// The committed hook blocks refuse these too when hush is not installed.
pub fn protected_without_state(repo: &Repo, trees: &[Option<&str>]) -> Result<Vec<String>, Error> {
    let mut paths = Protected::from_history(repo)?;
    paths.extend(listed_in(repo, trees)?);
    // A new orphan branch has neither the index's nor HEAD's encrypt.toml.
    if let Ok(config) = Config::load(&repo.root().join(config::FILE_NAME)) {
        paths.extend(config.files.into_iter().map(|file| file.path));
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// The paths each of `trees` (commits; `None` is the index) lists in `encrypt.toml` or holds
/// a `.encrypt` for.
pub fn listed_in(repo: &Repo, trees: &[Option<&str>]) -> Result<Vec<String>, Error> {
    let mut paths = Vec::new();
    for tree in trees {
        let files = match tree {
            Some(commit) => repo.tree_files(commit).unwrap_or_default(),
            None => repo.index_files()?,
        };
        for (id, path) in files {
            if path == config::FILE_NAME {
                if let Ok(config) = parse_config(&repo.blob(&id)?) {
                    paths.extend(config.files.into_iter().map(|file| file.path));
                }
            } else if let Some(plain) = path.strip_suffix(config::CIPHER_SUFFIX) {
                paths.push(plain.to_string());
            }
        }
    }
    Ok(paths)
}

/// Paths no commit may contain: the clone's ever-protected list and the work tree's `encrypt.toml`.
pub fn always_protected(repo: &Repo) -> Result<Vec<String>, Error> {
    let mut paths = Protected::open(repo)?.paths()?;
    let config_path = repo.root().join(config::FILE_NAME);
    if config_path.is_file() {
        // A broken work tree config must not stop the guard: the other lists still apply.
        if let Ok(config) = Config::load(&config_path) {
            paths.extend(config.files.into_iter().map(|file| file.path));
        }
    }
    Ok(paths)
}

/// Problems with `commit`, one line each. Empty means it may be published.
///
/// Only what the commit changes is checked: a file it shares with a parent was checked when
/// that parent was made. A root commit, or one whose `encrypt.toml` differs from a parent's,
/// is checked in full, because a recipient change can make every `.encrypt` file stale.
pub fn check_commit(
    repo: &Repo,
    commit: &str,
    protected: &[String],
    ignore_case: bool,
) -> Result<Vec<Problem>, Error> {
    let parents = repo.parents(commit)?;
    let mut changes = Vec::new();
    for parent in &parents {
        let changed = repo.changed_files(parent, commit)?;
        if changed.iter().any(|(_, path)| path == config::FILE_NAME) {
            return check_whole_commit(repo, commit, protected, ignore_case);
        }
        changes.push(changed);
    }
    if parents.is_empty() {
        return check_whole_commit(repo, commit, protected, ignore_case);
    }
    let config = match repo.file_in(commit, config::FILE_NAME)? {
        // Unchanged from every parent, so a parse error is not this commit's doing.
        Some(id) => parse_config(&repo.blob(&id)?).ok(),
        None => None,
    };
    // Plaintext is refused wherever the commit differs from any parent, so a merge cannot
    // bring it in from the other side. A seal is only checked where it differs from every
    // parent: one a parent already had, under the same recipients, is not this commit's doing.
    let differs_from_any: HashMap<String, String> = changes
        .iter()
        .flatten()
        .filter_map(|(id, path)| id.clone().map(|id| (path.clone(), id)))
        .collect();
    let differs_from_all: HashMap<String, String> = differs_from_any
        .iter()
        .filter(|(path, _)| {
            changes.iter().all(|changed| {
                changed
                    .iter()
                    .any(|(_, changed_path)| changed_path == *path)
            })
        })
        .map(|(path, id)| (path.clone(), id.clone()))
        .collect();
    let refused = still_refused(
        repo,
        &differs_from_any,
        config.as_ref(),
        protected,
        &parents,
    )?;
    let mut problems = plaintext_problems(
        &Snapshot {
            files: differs_from_any,
            config: config.clone(),
        },
        &refused,
        ignore_case,
    );
    let stale = stale_seals(
        repo,
        &Snapshot {
            files: differs_from_all,
            config,
        },
    )?;
    problems.extend(stale.iter().map(|cipher_rel| stale_problem(cipher_rel)));
    Ok(problems)
}

/// [`check_commit`] for a commit whose whole tree needs checking.
fn check_whole_commit(
    repo: &Repo,
    commit: &str,
    protected: &[String],
    ignore_case: bool,
) -> Result<Vec<Problem>, Error> {
    let files: HashMap<String, String> = repo
        .tree_files(commit)?
        .into_iter()
        .map(|(id, path)| (path, id))
        .collect();
    let mut problems = Vec::new();
    let config = match files.get(config::FILE_NAME) {
        None => None,
        Some(id) => match parse_config(&repo.blob(id)?) {
            Ok(config) => Some(config),
            Err(err) => {
                let inherited = parent_snapshots(repo, commit)?
                    .iter()
                    .any(|parent| parent.files.get(config::FILE_NAME) == Some(id));
                if !inherited {
                    problems.push(Problem::new(Kind::Config, err.to_string()));
                }
                None
            }
        },
    };
    let parents = repo.parents(commit)?;
    let refused = still_refused(repo, &files, config.as_ref(), protected, &parents)?;
    let snapshot = Snapshot { files, config };
    problems.extend(plaintext_problems(&snapshot, &refused, ignore_case));
    let stale = stale_seals(repo, &snapshot)?;
    if !stale.is_empty() {
        let parents = parent_snapshots(repo, commit)?;
        problems.extend(unforgiven(&snapshot, &stale, &parents));
    }
    Ok(problems)
}

/// Problems with what the index would commit, one line each.
pub fn check_index(
    repo: &Repo,
    protected: &[String],
    ignore_case: bool,
) -> Result<Vec<Problem>, Error> {
    let files: HashMap<String, String> = repo
        .index_files()?
        .into_iter()
        .map(|(id, path)| (path, id))
        .collect();
    let config = match files.get(config::FILE_NAME) {
        Some(id) => Some(parse_config(&repo.blob(id)?)?),
        None => None,
    };
    let head: Vec<String> = repo.rev("HEAD")?.into_iter().collect();
    let refused = still_refused(repo, &files, config.as_ref(), protected, &head)?;
    let snapshot = Snapshot { files, config };
    let mut problems = plaintext_problems(&snapshot, &refused, ignore_case);
    let stale = stale_seals(repo, &snapshot)?;
    if !stale.is_empty() {
        // The commits that already hold these exact files. During a merge git has not
        // written MERGE_HEAD yet, so the parents are found by content instead.
        let mut earlier = Vec::new();
        for cipher_rel in &stale {
            if let Some(id) = snapshot.files.get(cipher_rel) {
                for commit in repo.commits_with(id, cipher_rel)? {
                    earlier.push(snapshot_of(repo, &commit)?);
                }
            }
        }
        problems.extend(unforgiven(&snapshot, &stale, &earlier));
    }
    Ok(problems)
}

/// The paths of `protected` whose plaintext a commit holding `files` may not contain.
struct Refused {
    paths: Vec<String>,
    /// Those of `paths` that `encrypt.toml` no longer lists and a parent already tracks:
    /// a teammate stopped protecting them, so unstaging one would delete it for everyone.
    released: Vec<String>,
}

/// Works out [`Refused`] for a commit with `parents` (`HEAD` for the index).
///
/// A path this clone protects that `config` does not list, held exactly as the tip of a
/// remote-tracking branch holds it while that tip's own `encrypt.toml` does not list it
/// either, is left out: a teammate ran `hush remove` and pushed the file. Committing that
/// content again exposes nothing new; changing it is still refused.
fn still_refused(
    repo: &Repo,
    files: &HashMap<String, String>,
    config: Option<&Config>,
    protected: &[String],
    parents: &[String],
) -> Result<Refused, Error> {
    let mut refused = Refused {
        paths: Vec::new(),
        released: Vec::new(),
    };
    for rel in protected {
        let listed = config.is_some_and(|config| config.protects(rel));
        let Some(id) = files.get(rel).filter(|_| !listed) else {
            refused.paths.push(rel.clone());
            continue;
        };
        if repo.released_upstream(id, rel)? {
            continue;
        }
        refused.paths.push(rel.clone());
        let mut tracked_before = false;
        for parent in parents {
            tracked_before |= repo.file_in(parent, rel)?.is_some();
        }
        if config.is_some() && tracked_before {
            refused.released.push(rel.clone());
        }
    }
    Ok(refused)
}

/// The error for a ref update that is not a commit being made, such as `git fetch origin
/// a:b`, `git branch x stash@{0}` or `git reset --hard <tag>`, which would put commits
/// holding these problems on `refs`.
pub fn update_refusal(problems: &[Problem], refs: &[&str]) -> Error {
    let named: Vec<&str> = refs
        .iter()
        .copied()
        .filter(|name| *name != "HEAD")
        .collect();
    let named = if named.is_empty() {
        vec!["HEAD"]
    } else {
        named
    };
    let mut text = format!(
        "refusing to put these commits on {}: they hold\n",
        named.join(", ")
    );
    for problem in problems {
        let first = problem.text.split(". ").next().unwrap_or(&problem.text);
        text.push_str(&format!("  {first}\n"));
    }
    text.push_str(
        "No branch was moved. If git had already changed your files (git checkout, git reset \
         --hard), run git reset -q, then git checkout -- . to put them back. Commits from a \
         fetch can be fetched into a remote-tracking branch instead (git fetch origin): hush \
         does not check again what a remote already has. Ask whoever made them to remove the \
         plaintext and rotate it.",
    );
    Error::Message(text)
}

/// Turns problems into the error a hook prints. `resume` is how to carry on afterwards, such
/// as "commit again" or "git cherry-pick --continue". `tried_to_seal` says hush already tried
/// to re-seal with this machine's key, so a seal problem left over needs someone else's.
pub fn refusal(problems: &[Problem], resume: &str, tried_to_seal: bool) -> Error {
    let mut text = String::from("refusing to commit:\n");
    for problem in problems {
        text.push_str(&format!("  {}\n", problem.text));
    }
    let has = |kind: Kind| problems.iter().any(|problem| problem.kind == kind);
    let mut steps = Vec::new();
    if has(Kind::Plaintext) {
        steps.push(
            "Nothing was committed, and the files stay on disk. Unstage each one as shown"
                .to_string(),
        );
    } else if has(Kind::Released) {
        steps.push("Nothing was committed. Do what is shown for each file".to_string());
    }
    if has(Kind::Config) {
        steps.push("Fix encrypt.toml".to_string());
    }
    if has(Kind::Seal) {
        steps.push(if tried_to_seal {
            "hush could not re-seal these with your key. Someone who can decrypt them has to run \
             hush encrypt and commit; a damaged file, or one changed by undoing hush recipient remove --force \
             by hand, has to be put back with git restore --staged --worktree <file>.encrypt or removed with hush remove"
                .to_string()
        } else {
            "Run hush encrypt (if your key cannot open a file, someone whose key can has to)"
                .to_string()
        });
    }
    text.push_str(&format!("{}, then {resume}.", steps.join(". ")));
    Error::Message(text)
}

fn plaintext_problems(snapshot: &Snapshot, refused: &Refused, ignore_case: bool) -> Vec<Problem> {
    let listed = snapshot.config.iter().flat_map(|config| &config.files);
    let all: Vec<&str> = refused
        .paths
        .iter()
        .map(String::as_str)
        .chain(listed.map(|file| file.path.as_str()))
        .collect();
    let same = |a: &str, b: &str| {
        if ignore_case {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    // hush's own plaintext copies: an incoming version waiting to be merged, and the
    // temporary file it writes before renaming one into place.
    let is_copy = |path: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        name.contains(config::TEMP_MARKER)
            || all
                .iter()
                .any(|rel| same(path, &format!("{rel}{}", config::INCOMING_SUFFIX)))
    };
    let released = |path: &str| refused.released.iter().any(|rel| same(rel, path));
    let mut found: Vec<Problem> = snapshot
        .files
        .keys()
        .filter_map(|path| {
            let word = || shell_word(path);
            if all.iter().any(|rel| same(path, rel)) && released(path) {
                let word = word();
                Some(Problem::new(Kind::Released, format!(
                    "{path} changed. encrypt.toml no longer lists it, but this clone still protects it. \
                     To commit changes to it, run hush remove {word}; to drop your change, run \
                     git checkout HEAD -- {word}"
                )))
            } else if all.iter().any(|rel| same(path, rel)) {
                let word = word();
                Some(Problem::new(Kind::Plaintext, format!(
                    "{path} is protected plaintext. Unstage it with git rm --cached -- {word} \
                     (or, if this clone should stop protecting it, run hush remove {word})"
                )))
            } else if is_copy(path) {
                let word = word();
                Some(Problem::new(Kind::Plaintext, format!(
                    "{path} is hush's copy of protected plaintext. Unstage it with git rm --cached -- {word}"
                )))
            } else {
                None
            }
        })
        .collect();
    found.sort_by(|a, b| a.text.cmp(&b.text));
    found
}

/// Listed `.encrypt` files whose header does not name the snapshot's recipients.
fn stale_seals(repo: &Repo, snapshot: &Snapshot) -> Result<Vec<String>, Error> {
    let Some(config) = &snapshot.config else {
        return Ok(Vec::new());
    };
    let digest = config.recipients_digest();
    let mut stale = Vec::new();
    for file in &config.files {
        let cipher_rel = Config::cipher_rel(&file.path);
        if let Some(id) = snapshot.files.get(&cipher_rel) {
            let start = repo.blob_start(id, header_bytes(config.recipients.len()))?;
            // The header line declares the recipients; the age header must carry one
            // stanza for each of them.
            if crypto::sealed_for(&start) != Some(digest.as_str())
                || crypto::recipient_stanzas(&start) != Some(config.recipients.len())
            {
                stale.push(cipher_rel);
            }
        }
    }
    Ok(stale)
}

/// The stale seals that no parent already had, worded for the user.
fn unforgiven(snapshot: &Snapshot, stale: &[String], parents: &[Snapshot]) -> Vec<Problem> {
    let digest = snapshot.digest();
    stale
        .iter()
        .filter(|cipher_rel| {
            !parents.iter().any(|parent| {
                parent.files.get(*cipher_rel) == snapshot.files.get(*cipher_rel)
                    && parent.digest() == digest
            })
        })
        .map(|cipher_rel| stale_problem(cipher_rel))
        .collect()
}

fn stale_problem(cipher_rel: &str) -> Problem {
    Problem::new(
        Kind::Seal,
        format!("{cipher_rel} is not sealed to exactly the recipients in encrypt.toml"),
    )
}

fn parent_snapshots(repo: &Repo, commit: &str) -> Result<Vec<Snapshot>, Error> {
    repo.parents(commit)?
        .iter()
        .map(|parent| snapshot_of(repo, parent))
        .collect()
}

fn snapshot_of(repo: &Repo, commit: &str) -> Result<Snapshot, Error> {
    let files: HashMap<String, String> = repo
        .tree_files(commit)?
        .into_iter()
        .map(|(id, path)| (path, id))
        .collect();
    let config = match files.get(config::FILE_NAME) {
        Some(id) => parse_config(&repo.blob(id)?).ok(),
        None => None,
    };
    Ok(Snapshot { files, config })
}

fn parse_config(bytes: &[u8]) -> Result<Config, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::msg("encrypt.toml is not UTF-8"))?;
    Config::parse(text)
}
