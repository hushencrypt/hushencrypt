//! What hush does when git runs one of its hooks (`hush hook <name>`). Getting git to run
//! them is in [`crate::install`].
//!
//! - `pre-commit` and `pre-merge-commit` seal edits into the commit and refuse plaintext.
//! - `reference-transaction` checks every new commit before a branch or HEAD moves to it,
//!   which covers routes that skip the commit hooks: `--no-verify`, cherry-pick, rebase,
//!   revert and merges.
//! - `post-checkout`, `post-merge` and `post-rewrite` write the plaintext of what arrived.

use std::fs;
use std::io::Read;

use sha2::{Digest, Sha256};

use crate::commands::Force;
use crate::config::{self, Config};
use crate::error::Error;
use crate::files;
use crate::git::Repo;
use crate::guard;
use crate::identity;
use crate::install;
use crate::protected::Protected;
use crate::sync;

/// Runs the hook git invoked, with git's arguments.
///
/// In a clone where `hush init` never ran, such as a CI job, the hooks write nothing and need
/// no key: the commit hooks and the guard only refuse protected plaintext, at least
/// everything the committed blocks refuse when hush is not installed.
pub fn run(name: &str, args: &[&str]) -> Result<(), Error> {
    if name == "reference-transaction" {
        // Git runs this several times for every ref update; most need no repository lookup.
        return reference_transaction(args);
    }
    let repo = Repo::discover()?;
    let state = sync::State::open(&repo)?;
    if let Some(nonce) = std::env::var_os("HUSH_PROBE") {
        // `hush init` checking that git runs this hook.
        return state.record_probe(name, &nonce.to_string_lossy());
    }
    let set_up = sync::is_set_up(&repo)?;
    match name {
        // Git sets GIT_INDEX_FILE for its commit hooks. Without it no commit is under way:
        // `pre-commit run --all-files` or `lefthook run` is checking files, and sealing would
        // change the index under it.
        "pre-commit" | "pre-merge-commit" if std::env::var_os("GIT_INDEX_FILE").is_none() => {
            check_only(&repo, set_up, "run the check again")
        }
        "pre-commit" | "pre-merge-commit" if !set_up => check_only(&repo, set_up, COMMIT_AGAIN),
        "pre-commit" => pre_commit(&repo, Merge::No),
        "pre-merge-commit" => pre_commit(&repo, Merge::Yes),
        "post-merge" | "post-checkout" | "post-rewrite" => {
            // A checkout must never fail because this clone or machine is not set up yet.
            if !set_up || identity::load().is_err() {
                note!(
                    "hush: protected files were not written here; run hush init to set up this clone or work tree"
                );
                return Ok(());
            }
            let warning = install::missing_warning(&repo)?;
            // Plaintext waits for the guard, which refuses committing it even past the hooks
            // (as in a husky 9 work tree before husky writes its folder there).
            if !install::guard_runs(&repo)? {
                let warning = warning.unwrap_or_else(|| {
                    "hush: warning: git will not run hush's reference-transaction hook here.".into()
                });
                note!(
                    "{warning} The protected files were not written here; hush init writes them once that is done."
                );
                return Ok(());
            }
            if let Some(warning) = warning {
                note!("{warning}");
            }
            sync::materialize(&repo).map(|_| ())
        }
        other => Err(Error::Message(format!("unknown hook {other}"))),
    }
}

/// Refuses staged protected plaintext, staging nothing and writing nothing.
fn check_only(repo: &Repo, set_up: bool, resume: &str) -> Result<(), Error> {
    let protected = if set_up {
        guard::always_protected(repo)?
    } else {
        guard::protected_without_state(repo, &[None, Some("HEAD")])?
    };
    refuse(
        guard::check_index(repo, &protected, repo.ignores_case()?)?,
        resume,
        false,
    )
}

/// Whether a commit hook is finishing a merge, which cannot take changes made by the hook.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Merge {
    No,
    Yes,
}

/// Refuses protected plaintext, then seals edited files into this commit, or for a merge,
/// re-seals what the merged recipient list needs.
///
/// A branch without encrypt.toml does not use hush, so only the plaintext check runs there.
fn pre_commit(repo: &Repo, merge: Merge) -> Result<(), Error> {
    // Captured before hush stages anything: git has already decided whether the commit is empty.
    let nothing_staged = repo.nothing_staged()?;
    let protected = guard::always_protected(repo)?;
    let ignore_case = repo.ignores_case()?;
    let config_path = repo.root().join(config::FILE_NAME);
    if !config_path.is_file() {
        return refuse(
            guard::check_index(repo, &protected, ignore_case)?,
            COMMIT_AGAIN,
            false,
        );
    }
    let config = Config::load(&config_path)?;
    let listed: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    let tracked = repo.tracked(&listed)?;
    let untracked: Vec<String> = listed
        .into_iter()
        .filter(|rel| !tracked.contains(rel))
        .collect();
    Protected::open(repo)?.add(&untracked)?;
    if let Some(staged) = repo.index_blob(config::FILE_NAME)? {
        if staged != files::read(&config_path)? {
            return Err(Error::msg(
                "encrypt.toml has changes that are not staged, so hush cannot tell which recipients this commit uses. \
                 Stage them (git add encrypt.toml) or undo them, then commit again.",
            ));
        }
    }
    if merge == Merge::Yes {
        return finish_merge(repo, &config, &protected, ignore_case);
    }

    if repo.uses_temporary_index()? {
        // What hush stages here would never reach the real index, so the next commit would
        // quietly undo it. Sealing has to happen in the real index first.
        // A commit that leaves every `.encrypt` file and encrypt.toml as HEAD has them
        // cannot record an old ciphertext, so an unsealed edit elsewhere can wait.
        let touches_seals = repo
            .staged_paths()?
            .iter()
            .any(|path| path == config::FILE_NAME || path.ends_with(config::CIPHER_SUFFIX));
        let pending = sync::pending_seals(repo, &config)?;
        if !pending.waiting.is_empty() {
            return Err(Error::Message(sync::waiting_message(&pending.waiting)));
        }
        if touches_seals && !pending.unsealable.is_empty() {
            return Err(Error::Message(sync::unsealable_message(
                &pending.unsealable,
            )));
        }
        if touches_seals && !pending.sealed.is_empty() {
            return Err(Error::Message(format!(
                "{} changed since it was last sealed, and this commit uses a temporary index \
                 (git commit -o/--only, git commit <paths>, or an IDE that commits selected files), \
                 which hush cannot seal into. Run hush encrypt, then commit again.",
                pending.sealed.join(", ")
            )));
        }
        refuse(
            guard::check_index(repo, &protected, ignore_case)?,
            COMMIT_AGAIN,
            false,
        )?;
        return record_hook_ran(repo);
    }

    let done = sync::seal_changed(repo, &config, Force::No)?;
    if !done.waiting.is_empty() {
        return Err(Error::Message(sync::waiting_message(&done.waiting)));
    }
    if !done.unsealable.is_empty() {
        return Err(Error::Message(sync::unsealable_message(&done.unsealable)));
    }
    let staged = sync::stage_current(repo, &config, &done.sealed)?;
    refuse(
        guard::check_index(repo, &protected, ignore_case)?,
        COMMIT_AGAIN,
        true,
    )?;
    if nothing_staged && !staged.is_empty() {
        // Git may already have judged the commit empty; an amend or --allow-empty goes ahead anyway.
        note!(
            "hush: staged {}. If git now says there is nothing to commit, run the same git commit again.",
            staged.join(", ")
        );
    } else if !staged.is_empty() {
        // A local edit to a protected file goes into the commit; say so every time.
        note!(
            "hush: sealed your edits to {} into this commit",
            staged
                .iter()
                .map(|cipher| cipher.trim_end_matches(config::CIPHER_SUFFIX))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    record_hook_ran(repo)
}

/// Lets the `reference-transaction` hook see that this hook ran for the commit being made.
fn record_hook_ran(repo: &Repo) -> Result<(), Error> {
    sync::State::open(repo)?.record_hook_stamp(&hook_stamp(repo, &repo.write_tree()?)?)
}

/// The tree the commit hook approved, and the size and modification time of each protected
/// file then: committing that tree after further edits, as `git commit --no-verify` can once
/// a hooked commit was abandoned, must not pass for the commit the hook saw. Only metadata
/// goes in, so nothing derived from a plaintext is stored.
fn hook_stamp(repo: &Repo, tree: &str) -> Result<String, Error> {
    let mut hasher = Sha256::new();
    for rel in guard::always_protected(repo)? {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        if let Ok(meta) = fs::metadata(repo.root().join(&rel)) {
            let modified = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |time| time.as_nanos());
            hasher.update(meta.len().to_le_bytes());
            hasher.update(modified.to_le_bytes());
            // Any write changes the inode change time, even one that puts the mtime back.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                hasher.update(meta.ino().to_le_bytes());
                hasher.update(meta.ctime().to_le_bytes());
                hasher.update(meta.ctime_nsec().to_le_bytes());
            }
        }
        hasher.update([0]);
    }
    let files: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!("{tree} {files}"))
}

/// A merge git is about to commit by itself. Local edits wait for the user's next commit;
/// only seals that no longer match the merged recipient list are fixed here.
fn finish_merge(
    repo: &Repo,
    config: &Config,
    protected: &[String],
    ignore_case: bool,
) -> Result<(), Error> {
    let resealed = sync::reseal_stale(repo, config)?;
    repo.stage(&resealed)?;
    refuse(
        guard::check_index(repo, protected, ignore_case)?,
        "run git commit to finish the merge",
        true,
    )?;
    if resealed.is_empty() {
        return record_hook_ran(repo);
    }
    // Git commits a merge from the index it had before this hook, so the re-sealed files
    // would be left out. They are staged now; a plain git commit includes them.
    Err(Error::Message(format!(
        "re-sealed {} to the recipients in the merged encrypt.toml and staged it. Run git commit to finish the merge.",
        resealed.join(", ")
    )))
}

const COMMIT_AGAIN: &str = "commit again";

fn refuse(problems: Vec<guard::Problem>, resume: &str, tried_to_seal: bool) -> Result<(), Error> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(guard::refusal(&problems, resume, tried_to_seal))
    }
}

/// Checks every commit a branch or HEAD is about to move to. Git passes the updates on
/// stdin as `<old> <new> <ref>` lines; only the "prepared" stage can refuse them.
fn reference_transaction(args: &[&str]) -> Result<(), Error> {
    if args.first() != Some(&"prepared") {
        return Ok(());
    }
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let mut updates: Vec<(&str, &str)> = Vec::new();
    for line in input.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_old), Some(new), Some(name)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let is_branch = name == "HEAD" || name.starts_with("refs/heads/");
        let is_commit = new.len() >= 40
            && new.bytes().all(|b| b.is_ascii_hexdigit())
            && new.bytes().any(|b| b != b'0');
        if is_branch && is_commit {
            updates.push((name, new));
        }
    }
    if updates.is_empty() {
        return Ok(());
    }
    let repo = Repo::discover()?;
    // A commit on a branch moves HEAD with it. Git 2.47 and older list HEAD here as well as
    // the branch; 2.48 and newer list only the branch HEAD points at.
    let head_branch = repo.head_branch()?;
    let mut tips: Vec<&str> = Vec::new();
    let mut refs: Vec<&str> = Vec::new();
    let mut head = None;
    for (name, new) in updates {
        if name == "HEAD" || head_branch.as_deref() == Some(name) {
            head = Some(new);
        }
        refs.push(name);
        if !tips.contains(&new) {
            tips.push(new);
        }
    }
    // A hook manager (husky's install, say) can replace hush's other hooks but not this
    // one, so this is where that shows. Once per command: a rebase lands here per commit.
    let rebasing = repo.git_path("rebase-merge")?.exists();
    if !rebasing {
        install::warn_if_missing(&repo)?;
    }
    let set_up = sync::is_set_up(&repo)?;
    let protected = if set_up {
        guard::always_protected(&repo)?
    } else {
        guard::protected_without_state(&repo, &[])?
    };
    let ignore_case = repo.ignores_case()?;
    let mut problems: Vec<guard::Problem> = Vec::new();
    let mut refused = None;
    let mut refused_tip = None;
    for tip in tips {
        // An id git cannot walk (not a commit, say) is git's business, not hush's.
        let Ok(commits) = repo.new_commits(tip) else {
            continue;
        };
        for commit in commits {
            let mut here = protected.clone();
            if !set_up {
                // A path whose .encrypt is in the commit or a parent is plaintext here.
                let parents = repo.parents(&commit)?;
                let trees: Vec<Option<&str>> = std::iter::once(commit.as_str())
                    .chain(parents.iter().map(String::as_str))
                    .map(Some)
                    .collect();
                here.extend(guard::listed_in(&repo, &trees)?);
            }
            for problem in guard::check_commit(&repo, &commit, &here, ignore_case)? {
                refused.get_or_insert_with(|| commit.clone());
                refused_tip.get_or_insert(tip);
                if !problems.iter().any(|known| known.text == problem.text) {
                    problems.push(problem);
                }
            }
        }
    }
    if problems.is_empty() {
        if let Some(head) = head.filter(|_| !rebasing) {
            // Only a warning: the commit holds no plaintext, so nothing here should stop it.
            if let Err(err) = warn_if_commit_hook_skipped(&repo, head) {
                note!("hush: could not check whether the commit hook ran: {err}");
            }
        }
        return Ok(());
    }
    // A commit is being made only when HEAD moves to a commit no ref has yet. Otherwise a
    // branch is being moved onto commits that exist already: a fetch, a branch made from a
    // tag or the stash, a reset.
    let tip = refused_tip.unwrap_or("HEAD");
    if head.is_none() || repo.already_referenced(tip)? {
        return Err(guard::update_refusal(&problems, &refs));
    }
    let resume = resume_step(&repo, refused.as_deref().unwrap_or("HEAD"))?;
    Err(guard::refusal(&problems, &resume, false))
}

/// Says so when HEAD moves to a new commit that hush's commit hook did not approve while a
/// protected file has edits that are not sealed: they are not in the commit. This is how a
/// hook that a hook manager, `--no-verify`, a cherry-pick or a revert skipped shows up.
fn warn_if_commit_hook_skipped(repo: &Repo, head: &str) -> Result<(), Error> {
    let state = sync::State::open(repo)?;
    let config_path = repo.root().join(config::FILE_NAME);
    if !state.exists()
        || !config_path.is_file()
        || identity::load().is_err()
        || repo.already_referenced(head)?
        || state.hook_stamp()? == Some(hook_stamp(repo, &repo.tree_of(head)?)?)
    {
        return Ok(());
    }
    let pending = sync::pending_seals(repo, &Config::load(&config_path)?)?;
    if !pending.sealed.is_empty() {
        note!(
            "hush: warning: hush's commit hook did not run for this commit, so your edits to {} are not in it. \
             git commit --no-verify, git cherry-pick and git revert skip that hook; if you used none of them, \
             git is not running it here and hush status says why. Run hush encrypt, then commit to include the edits.",
            pending.sealed.join(", ")
        );
    }
    Ok(())
}

/// How to carry on after fixing a refused commit, for whatever git was in the middle of.
fn resume_step(repo: &Repo, refused: &str) -> Result<String, Error> {
    let done = repo.git_path("rebase-merge/done")?;
    if let Ok(text) = fs::read_to_string(&done) {
        // A refused pick counts as done but was never committed, so git needs it re-created.
        let pick = text
            .lines()
            .rev()
            .find_map(|line| line.split_whitespace().nth(1))
            .unwrap_or("ORIG_HEAD");
        return Ok(format!(
            "run git commit -C {pick} to re-create the commit, then git rebase --continue"
        ));
    }
    Ok(if repo.git_path("CHERRY_PICK_HEAD")?.exists() {
        "run git cherry-pick --continue".to_string()
    } else if repo.git_path("REVERT_HEAD")?.exists() {
        "run git revert --continue".to_string()
    } else if repo.git_path("MERGE_HEAD")?.exists() {
        "run git commit to finish the merge".to_string()
    } else {
        // Git has written the refused commit, so its message can be reused, which matters
        // after a single git revert: that leaves no REVERT_HEAD behind.
        let short = &refused[..refused.len().min(12)];
        format!("commit again (git commit -c {short} reuses the refused commit's message)")
    })
}
