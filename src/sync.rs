//! Which side changed: the plaintext on this machine, or the committed ciphertext.
//!
//! For each protected file, hush keeps a copy of the last ciphertext this work tree has
//! shown the user, under `.git/hush/synced/`. Shown means it was decrypted into the
//! file, written to `<path>.hush-incoming`, or sealed from the file. That copy is
//! ciphertext, never plaintext. Comparing against it separates the cases:
//!
//! - only the plaintext changed: a local edit, safe to seal;
//! - only the ciphertext changed, to a version some commit holds: safe to decrypt over the file;
//! - anything else: hush writes the committed version beside the file and lets the user merge.
//!
//! A missing or damaged record only ever sends a file down the last, safe path.

use std::path::{Path, PathBuf};

use crate::commands::{self, Force};
use crate::config::{self, Config};
use crate::crypto::{self, Identity, Recipient};
use crate::error::Error;
use crate::files;
use crate::git::Repo;
use crate::identity;
use crate::protected::Protected;

/// The layout of `.git/hush/`, recorded in `.git/hush/version` so a later hush can migrate it.
const STATE_VERSION: &str = "1";

/// The file only `hush init` writes, in the clone's `.git/hush/`: hooks treat a clone without
/// it as one where hush is not set up, and the committed hook blocks check for it too.
const SET_UP_MARKER: &str = "initialized";

/// Whether `hush init` ran in this clone. Linked work trees share their clone's marker.
pub fn is_set_up(repo: &Repo) -> Result<bool, Error> {
    Ok(repo.common_path("hush")?.join(SET_UP_MARKER).is_file())
}

/// Marks the clone as set up. Only `hush init` calls this.
pub fn mark_set_up(repo: &Repo) -> Result<(), Error> {
    let dir = repo.common_path("hush")?;
    files::ensure_dir(&dir, 0o755)?;
    files::atomic_write(&dir.join(SET_UP_MARKER), b"", 0o644)
}

/// The last-synced ciphertext of each file, and the last-synced `encrypt.toml`.
pub struct State {
    dir: PathBuf,
}

impl State {
    /// State for `repo`'s work tree. Linked work trees each get their own.
    pub fn open(repo: &Repo) -> Result<Self, Error> {
        let dir = repo.git_path("hush")?;
        if let Some(bytes) = read_optional(&dir.join("version"))? {
            let found = String::from_utf8_lossy(&bytes).trim().to_string();
            if found != STATE_VERSION {
                return Err(Error::Message(format!(
                    "{} was written by a different version of hush (state version {found}). hush can rebuild it: delete that folder, then run hush init",
                    crate::output::shown(&dir)
                )));
            }
        }
        Ok(Self { dir })
    }

    /// Creates `.git/hush/` with its version file, before anything is recorded in it.
    fn ensure_dir(&self) -> Result<(), Error> {
        files::ensure_dir(&self.dir, 0o755)?;
        let version = self.dir.join("version");
        if !version.is_file() {
            files::atomic_write(&version, format!("{STATE_VERSION}\n").as_bytes(), 0o644)?;
        }
        Ok(())
    }

    /// The ciphertext of `rel` as last synced, if any.
    pub fn synced(&self, rel: &str) -> Result<Option<Vec<u8>>, Error> {
        read_optional(&self.synced_path(rel))
    }

    /// Records `cipher` as the version of `rel` the user has now seen.
    pub fn record(&self, rel: &str, cipher: &[u8]) -> Result<(), Error> {
        let path = self.synced_path(rel);
        if read_optional(&path)?.as_deref() == Some(cipher) {
            return Ok(());
        }
        self.ensure_dir()?;
        if let Some(parent) = path.parent() {
            files::ensure_dir(parent, 0o755)?;
        }
        files::atomic_write(&path, cipher, 0o644)
    }

    /// Drops the record for a file that is no longer protected.
    pub fn forget(&self, rel: &str) -> Result<(), Error> {
        files::remove_if_exists(&self.synced_path(rel))
    }

    /// `encrypt.toml` as last synced. A damaged copy counts as none: it only feeds announcements.
    pub fn config(&self) -> Result<Option<Config>, Error> {
        let Some(bytes) = read_optional(&self.dir.join(config::FILE_NAME))? else {
            return Ok(None);
        };
        Ok(String::from_utf8(bytes)
            .ok()
            .and_then(|text| Config::parse(&text).ok()))
    }

    /// Records the current `encrypt.toml` as seen.
    pub fn record_config(&self, repo: &Repo) -> Result<(), Error> {
        let bytes = files::read(&repo.root().join(config::FILE_NAME))?;
        self.ensure_dir()?;
        files::atomic_write(&self.dir.join(config::FILE_NAME), &bytes, 0o644)
    }

    /// Whether `hush init` (or any sync) has set this work tree up.
    pub fn exists(&self) -> bool {
        self.dir.join("version").is_file()
    }

    /// Records what hush's commit hook approved, so the `reference-transaction` hook can
    /// tell whether that hook ran for the commit it sees.
    pub fn record_hook_stamp(&self, stamp: &str) -> Result<(), Error> {
        self.ensure_dir()?;
        files::atomic_write(&self.dir.join("hook-stamp"), stamp.as_bytes(), 0o644)
    }

    /// Records that hook `name` ran for `hush init`'s probe `nonce`.
    pub fn record_probe(&self, name: &str, nonce: &str) -> Result<(), Error> {
        self.ensure_dir()?;
        files::atomic_write(
            &self.dir.join(format!("probe-{name}")),
            nonce.as_bytes(),
            0o644,
        )
    }

    /// Whether hook `name` recorded probe `nonce`.
    pub fn probed(&self, name: &str, nonce: &str) -> Result<bool, Error> {
        let path = self.dir.join(format!("probe-{name}"));
        let found = read_optional(&path)?;
        files::remove_if_exists(&path)?;
        Ok(found.as_deref() == Some(nonce.as_bytes()))
    }

    /// The stamp last recorded by [`State::record_hook_stamp`].
    pub fn hook_stamp(&self) -> Result<Option<String>, Error> {
        Ok(read_optional(&self.dir.join("hook-stamp"))?
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string()))
    }

    /// Records that the user was told about `rels`, and returns the ones they had not been.
    pub fn first_mention(&self, rels: &[String]) -> Result<Vec<String>, Error> {
        let path = self.dir.join("mentioned");
        let known = read_optional(&path)?.unwrap_or_default();
        let known = String::from_utf8_lossy(&known);
        let new: Vec<String> = rels
            .iter()
            .filter(|rel| !known.lines().any(|line| line == rel.as_str()))
            .cloned()
            .collect();
        if !new.is_empty() {
            let mut text = known.into_owned();
            for rel in &new {
                text.push_str(rel);
                text.push('\n');
            }
            self.ensure_dir()?;
            files::atomic_write(&path, text.as_bytes(), 0o644)?;
        }
        Ok(new)
    }

    fn synced_path(&self, rel: &str) -> PathBuf {
        config::repo_join(&self.dir.join("synced"), &Config::cipher_rel(rel))
    }
}

/// How a protected file's plaintext relates to its ciphertext.
pub enum Check {
    /// Neither the plaintext nor the ciphertext exists.
    Nothing,
    /// Only the plaintext exists; it has never been sealed.
    NotSealed(Vec<u8>),
    /// The ciphertext is not encrypted to this machine's key.
    NotOurKey,
    /// The ciphertext is not a readable hushencrypt file. Holds the reason.
    Unreadable(String),
    /// The ciphertext exists and this machine has no plaintext yet. Holds the committed plaintext.
    NotWritten(Vec<u8>),
    /// Plaintext and ciphertext match.
    InSync,
    /// The plaintext was edited since the last sync, and the committed plaintext was not
    /// (its ciphertext may have been re-encrypted for a recipient change). Holds the plaintext.
    Edited(Vec<u8>),
    /// The ciphertext changed since the last sync, to a committed version, and the plaintext
    /// did not change. Holds the new plaintext.
    Behind(Vec<u8>),
    /// Both changed since the last sync, or hush cannot tell. Holds the committed plaintext.
    Diverged(Vec<u8>),
}

/// Compares the plaintext and ciphertext of `rel` against the last sync.
pub fn check(repo: &Repo, state: &State, identity: &Identity, rel: &str) -> Result<Check, Error> {
    let plain = read_optional(&config::repo_join(repo.root(), rel))?;
    let cipher_rel = Config::cipher_rel(rel);
    let Some(cipher) = read_optional(&config::repo_join(repo.root(), &cipher_rel))? else {
        return Ok(plain.map_or(Check::Nothing, Check::NotSealed));
    };
    let committed = match crypto::open(&cipher, identity) {
        Ok(committed) => committed,
        Err(Error::NotForThisKey) => return Ok(Check::NotOurKey),
        Err(Error::BadCiphertext(reason)) => return Ok(Check::Unreadable(reason.to_string())),
        Err(err) => return Err(err),
    };
    let Some(plain) = plain else {
        return Ok(Check::NotWritten(committed));
    };
    if plain == committed {
        return Ok(Check::InSync);
    }
    let synced = state.synced(rel)?;
    if synced.as_deref() == Some(cipher.as_slice()) {
        return Ok(Check::Edited(plain));
    }
    // A record this key cannot open is treated as no record: hush cannot tell who changed what.
    let plain_at_sync = synced
        .as_deref()
        .and_then(|bytes| crypto::open(bytes, identity).ok());
    if plain_at_sync.as_deref() == Some(committed.as_slice()) {
        return Ok(Check::Edited(plain));
    }
    if plain_at_sync.as_deref() == Some(plain.as_slice()) {
        // The file holds what was last sealed or written. Overwriting it is safe only if that
        // version is in a commit; otherwise (a staged seal undone by `git reset --hard`, say)
        // the file is the only copy.
        let synced = synced.unwrap_or_default();
        if repo.is_committed(&cipher_rel, &synced)? {
            return Ok(Check::Behind(committed));
        }
    }
    Ok(Check::Diverged(committed))
}

/// Brings plaintext up to date after a pull, checkout, rebase or `hush decrypt`.
///
/// A file is overwritten only when it has no local edits. Otherwise the committed
/// version goes to `<path>.hush-incoming` and the user's file is left alone.
/// Returns whether anything is left for the user to finish.
pub fn materialize(repo: &Repo) -> Result<bool, Error> {
    let state = State::open(repo)?;
    let protected = Protected::open(repo)?;
    if !repo.root().join(config::FILE_NAME).is_file() {
        warn_unlisted(repo, &state, &protected, None)?;
        return Ok(false);
    }
    let config = commands::load_config(repo)?;
    let identity = identity::load()?;
    announce_config_changes(state.config()?.as_ref(), &config, &identity.public_key());
    state.record_config(repo)?;
    let paths: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    let tracked = repo.tracked(&paths)?;
    // A tracked path is one hush never writes, so it does not join the clone's list.
    let untracked: Vec<String> = paths
        .iter()
        .filter(|rel| !tracked.contains(rel))
        .cloned()
        .collect();
    protected.add(&untracked)?;
    warn_unlisted(repo, &state, &protected, Some(&config))?;
    let digest = config.recipients_digest();
    let conflicts = repo.unmerged_encrypt_files()?;
    let mut waiting = Vec::new();
    let mut merged = Vec::new();
    let mut not_ours = Vec::new();
    let mut stale = Vec::new();
    for rel in &paths {
        // Plaintext hush writes, a conflict's sides included, must never land on a path git
        // would commit.
        if tracked.contains(rel) {
            note!(
                "hush: not writing {rel}: git tracks a file at that path. If it is a secret, run git rm --cached -- {rel}"
            );
            continue;
        }
        if conflicts.contains(&Config::cipher_rel(rel)) {
            if incoming_path(repo, rel).is_file() || offer_other_side(repo, &state, &identity, rel)?
            {
                waiting.push(rel.clone());
            } else {
                merged.push(rel.clone());
            }
            continue;
        }
        let check = check(repo, &state, &identity, rel)?;
        if !matches!(
            check,
            Check::Nothing | Check::NotSealed(_) | Check::Unreadable(_)
        ) && !sealed_to(repo, rel, &digest)?
        {
            stale.push(rel.clone());
        }
        match check {
            Check::Nothing => note!("hush: {rel} has no ciphertext yet"),
            Check::NotOurKey => not_ours.push(rel.clone()),
            Check::Unreadable(reason) => {
                note!("hush: cannot read {rel}.encrypt: {reason}. {rel} was left as it is");
            }
            Check::NotSealed(_) | Check::Edited(_) => {}
            Check::InSync => state.record(rel, &cipher_of(repo, rel)?)?,
            Check::NotWritten(text) => {
                write_plaintext(repo, rel, &text)?;
                state.record(rel, &cipher_of(repo, rel)?)?;
                out!("hush: wrote {rel}");
            }
            Check::Behind(text) => {
                write_plaintext(repo, rel, &text)?;
                state.record(rel, &cipher_of(repo, rel)?)?;
                out!("hush: updated {rel}");
            }
            Check::Diverged(text) => {
                write_incoming(repo, rel, &text)?;
                state.record(rel, &cipher_of(repo, rel)?)?;
                out!(
                    "hush: kept your copy of {rel}; the committed version is in {rel}.hush-incoming"
                );
                waiting.push(rel.clone());
            }
        }
    }
    if !waiting.is_empty() {
        note!("hush: {}", waiting_message(&waiting));
    }
    if !merged.is_empty() {
        note!(
            "hush: {} still unmerged in git. Run hush encrypt to seal your merged version, then commit.",
            merged.join(", ")
        );
    }
    let my_key = identity.public_key();
    let listed = config
        .recipients
        .iter()
        .any(|recipient| recipient.key == my_key);
    let no_access = |rels: &[String]| -> Vec<String> {
        rels.iter().map(|rel| format!("no-access:{rel}")).collect()
    };
    let mut restore = Vec::new();
    for rel in &not_ours {
        if restorable(repo, &identity, &config, rel)? {
            restore.push(rel.clone());
        }
    }
    not_ours.retain(|rel| !restore.contains(rel));
    stale.retain(|rel| !restore.contains(rel));
    if !restore.is_empty() {
        note!(
            "hush: skipped {}: sealed without your key, although encrypt.toml lists you and the committed \
             version opens. If you undid hush recipient remove --force by hand, run {}.",
            restore.join(", "),
            restore_step(&restore)
        );
    }
    if !not_ours.is_empty() {
        if listed {
            note!(
                "hush: skipped {} (not encrypted to your key yet). Someone who can open them has to run hush encrypt --force and commit.",
                not_ours.join(", ")
            );
        } else {
            // Said once per file: it stays true on every checkout until someone adds you.
            let new: Vec<String> = state
                .first_mention(&no_access(&not_ours))?
                .iter()
                .filter_map(|mark| mark.strip_prefix("no-access:").map(str::to_string))
                .collect();
            if !new.is_empty() {
                note!(
                    "hush: skipped {} (your key is not in encrypt.toml). To get access, send the line hush whoami prints to someone who has it.",
                    new.join(", ")
                );
            }
        }
    }
    if !stale.is_empty() {
        note!(
            "hush: {} sealed to a different recipient list than encrypt.toml. Run hush encrypt to re-seal; the pre-commit hook also does it.",
            stale.join(", ")
        );
    }
    Ok(!waiting.is_empty() || !merged.is_empty())
}

/// What `seal_changed` did, or would do.
#[derive(Default)]
pub struct Sealed {
    /// Files whose ciphertext was (or needs to be) rewritten.
    pub sealed: Vec<String>,
    /// Files with a `.hush-incoming` version the user has to merge first.
    pub waiting: Vec<String>,
    /// Files edited on disk whose work tree `.encrypt` this key cannot open, while the
    /// committed one opens and holds something else: hush cannot seal the edit.
    pub unsealable: Vec<String>,
}

/// Whether `seal_changed` changes anything on disk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Apply,
    Plan,
}

/// Seals plaintext that was edited since the last sync, and re-seals ciphertext whose
/// recipients differ from `config`. Used by `hush encrypt` and the commit hooks.
///
/// Ciphertext that changed since the last sync is never sealed over: a file without local
/// edits is updated from it instead, and a file with local edits gets `.hush-incoming`.
pub fn seal_changed(repo: &Repo, config: &Config, force: Force) -> Result<Sealed, Error> {
    seal_or_plan(repo, config, force, Mode::Apply)
}

/// What `seal_changed` would seal, and which files are waiting, without writing anything.
pub fn pending_seals(repo: &Repo, config: &Config) -> Result<Sealed, Error> {
    seal_or_plan(repo, config, Force::No, Mode::Plan)
}

fn seal_or_plan(repo: &Repo, config: &Config, force: Force, mode: Mode) -> Result<Sealed, Error> {
    let state = State::open(repo)?;
    let identity = identity::load()?;
    let recipients = config.recipient_keys()?;
    let digest = config.recipients_digest();
    let conflicts = repo.unmerged_encrypt_files()?;
    let paths: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    let tracked = repo.tracked(&paths)?;
    let apply = mode == Mode::Apply;
    let mut done = Sealed {
        sealed: Vec::new(),
        waiting: Vec::new(),
        unsealable: Vec::new(),
    };
    for rel in &paths {
        // The guard refuses a commit that holds it, and materialize says why it is skipped.
        if tracked.contains(rel) {
            continue;
        }
        if incoming_path(repo, rel).is_file() {
            done.waiting.push(rel.clone());
            continue;
        }
        let plain = if conflicts.contains(&Config::cipher_rel(rel)) {
            // Seal only once the user has seen the other side and merged it into the file.
            if !apply || offer_other_side(repo, &state, &identity, rel)? {
                done.waiting.push(rel.clone());
                continue;
            }
            files::read(&config::repo_join(repo.root(), rel))?
        } else {
            let stale = || sealed_to(repo, rel, &digest).map(|ok| !ok);
            match check(repo, &state, &identity, rel)? {
                Check::Nothing => continue,
                Check::NotOurKey => {
                    if restorable(repo, &identity, config, rel)? {
                        done.unsealable.push(rel.clone());
                    } else if apply {
                        note!("hush: skipped {rel} (its ciphertext is not encrypted to your key)");
                    }
                    continue;
                }
                Check::Unreadable(reason) => {
                    if apply {
                        note!("hush: skipped {rel}: cannot read {rel}.encrypt: {reason}");
                    }
                    continue;
                }
                Check::NotWritten(text) => {
                    if !stale()? {
                        continue;
                    }
                    if apply {
                        write_plaintext(repo, rel, &text)?;
                        out!("hush: wrote {rel}");
                    }
                    text
                }
                Check::InSync => {
                    if force == Force::No && !stale()? {
                        if apply {
                            state.record(rel, &cipher_of(repo, rel)?)?;
                        }
                        continue;
                    }
                    files::read(&config::repo_join(repo.root(), rel))?
                }
                Check::NotSealed(plain) | Check::Edited(plain) => plain,
                Check::Behind(text) => {
                    if apply {
                        write_plaintext(repo, rel, &text)?;
                        state.record(rel, &cipher_of(repo, rel)?)?;
                        out!("hush: updated {rel} to match {rel}.encrypt");
                    }
                    if !stale()? {
                        continue;
                    }
                    text
                }
                Check::Diverged(text) => {
                    if apply {
                        write_incoming(repo, rel, &text)?;
                        state.record(rel, &cipher_of(repo, rel)?)?;
                    }
                    done.waiting.push(rel.clone());
                    continue;
                }
            }
        };
        if apply {
            seal(repo, &state, &recipients, rel, &plain)?;
        }
        done.sealed.push(rel.clone());
    }
    Ok(done)
}

/// Whether `rel`'s `.encrypt` in the work tree is sealed without this key although
/// encrypt.toml lists the key and the version HEAD commits opens with it. That is a
/// recipient change undone by hand, such as `hush recipient remove --force` on yourself
/// followed by `git checkout HEAD -- encrypt.toml`; putting back HEAD's version fixes it.
fn restorable(repo: &Repo, identity: &Identity, config: &Config, rel: &str) -> Result<bool, Error> {
    let my_key = identity.public_key();
    if !config
        .recipients
        .iter()
        .any(|recipient| recipient.key == my_key)
    {
        return Ok(false);
    }
    let Some(committed) = repo.blob_at("HEAD", &Config::cipher_rel(rel))? else {
        return Ok(false);
    };
    Ok(crypto::open(&committed, identity).is_ok())
}

/// The step that undoes [`restorable`] files.
fn restore_step(rels: &[String]) -> String {
    let ciphers: Vec<String> = rels.iter().map(|rel| Config::cipher_rel(rel)).collect();
    format!("git restore --staged --worktree {}", ciphers.join(" "))
}

/// The error for files [`Sealed::unsealable`] lists.
pub fn unsealable_message(rels: &[String]) -> String {
    let ciphers: Vec<String> = rels.iter().map(|rel| Config::cipher_rel(rel)).collect();
    format!(
        "hush cannot seal {}: {} here is sealed to recipients that do not include your key, although \
         encrypt.toml lists you, so hush cannot tell whether it holds something newer. If you did not mean \
         to change it (it happens after undoing hush recipient remove --force by hand), put back the committed \
         version with {} and try again; otherwise someone whose key can open it has to run \
         hush encrypt --force and commit.",
        rels.join(", "),
        ciphers.join(", "),
        restore_step(rels)
    )
}

/// Re-seals every listed `.encrypt` in the work tree whose header names other recipients
/// than `config`, keeping its content and leaving the plaintext alone. Returns the
/// ciphertext paths it rewrote. Files this key cannot open are left for the guard to report.
///
/// The sync record is not updated: the content did not change, and the old record is what
/// still tells a local edit from an incoming one.
pub fn reseal_stale(repo: &Repo, config: &Config) -> Result<Vec<String>, Error> {
    let identity = identity::load()?;
    let recipients = config.recipient_keys()?;
    let digest = config.recipients_digest();
    let mut resealed = Vec::new();
    for file in &config.files {
        let cipher_rel = Config::cipher_rel(&file.path);
        let path = config::repo_join(repo.root(), &cipher_rel);
        let Some(cipher) = read_optional(&path)? else {
            continue;
        };
        if crypto::sealed_for(&cipher) == Some(digest.as_str()) {
            continue;
        }
        if let Ok(text) = crypto::open(&cipher, &identity) {
            files::ensure_within(repo.root(), &path)?;
            files::atomic_write(&path, &crypto::seal(&text, &recipients)?, 0o644)?;
            resealed.push(cipher_rel);
        }
    }
    Ok(resealed)
}

/// Encrypts `plaintext` to `recipients` as the ciphertext of `rel`, and records it as synced.
pub fn seal(
    repo: &Repo,
    state: &State,
    recipients: &[Recipient],
    rel: &str,
    plaintext: &[u8],
) -> Result<(), Error> {
    let path = config::repo_join(repo.root(), &Config::cipher_rel(rel));
    files::ensure_within(repo.root(), &path)?;
    let ciphertext = crypto::seal(plaintext, recipients)?;
    files::atomic_write(&path, &ciphertext, 0o644)?;
    state.record(rel, &ciphertext)
}

/// Stages every protected ciphertext that matches its plaintext but not the index, plus
/// everything in `sealed`. Afterwards the index carries the current version of each file.
pub fn stage_current(
    repo: &Repo,
    config: &Config,
    sealed: &[String],
) -> Result<Vec<String>, Error> {
    let state = State::open(repo)?;
    let identity = identity::load()?;
    let paths: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    let tracked = repo.tracked(&paths)?;
    let mut stage = Vec::new();
    for rel in &paths {
        let cipher = Config::cipher_rel(rel);
        if tracked.contains(rel)
            || incoming_path(repo, rel).is_file()
            || !config::repo_join(repo.root(), &cipher).is_file()
            || !repo.needs_stage(&cipher)?
        {
            continue;
        }
        if sealed.contains(rel) || matches!(check(repo, &state, &identity, rel)?, Check::InSync) {
            stage.push(cipher);
        }
    }
    repo.stage(&stage)?;
    Ok(stage)
}

/// The steps for files that have a `.hush-incoming` version waiting.
pub fn waiting_message(rels: &[String]) -> String {
    let mut text = String::from(
        "another version is waiting beside each of these files (from the commit git just checked out, merged or replayed, or from a stash you applied):\n",
    );
    for rel in rels {
        text.push_str(&format!("  {rel}  ->  {rel}.hush-incoming\n"));
    }
    text.push_str(
        "Finish these steps before any other commit. For each file:\n  \
         1. copy what you need from <file>.hush-incoming into <file>\n  \
         2. delete <file>.hush-incoming\n  \
         3. run hush encrypt\n\
         Then commit (or run git rebase --continue if a rebase stopped here).",
    );
    text
}

/// The incoming copy of `rel`: the version git brought in, parked beside a file with local edits.
pub fn incoming_path(repo: &Repo, rel: &str) -> PathBuf {
    config::repo_join(repo.root(), &Config::incoming_rel(rel))
}

/// Whether the work tree's `rel.encrypt` header names exactly the recipients with `digest`.
/// A missing ciphertext counts as in step: there is nothing to re-seal.
pub fn sealed_to(repo: &Repo, rel: &str, digest: &str) -> Result<bool, Error> {
    match read_optional(&config::repo_join(repo.root(), &Config::cipher_rel(rel)))? {
        Some(cipher) => Ok(crypto::sealed_for(&cipher) == Some(digest)),
        None => Ok(true),
    }
}

/// For an unmerged `rel.encrypt`, writes the incoming side (stage 3) to `.hush-incoming`
/// unless the user has already seen it.
///
/// The checked-out side (stage 2) is what the file already holds, or what hush synced
/// before the merge. Returns false when there is nothing left to show, so sealing the
/// file resolves the conflict.
fn offer_other_side(
    repo: &Repo,
    state: &State,
    identity: &Identity,
    rel: &str,
) -> Result<bool, Error> {
    let cipher_rel = Config::cipher_rel(rel);
    let plain_path = config::repo_join(repo.root(), rel);
    let unreadable = |side: &str| {
        Error::Message(format!(
            "cannot open {side} of the conflict in {cipher_rel} with your key. \
             Keep one side with git checkout --ours -- {cipher_rel} (or --theirs), then git add -- {cipher_rel}"
        ))
    };
    if !plain_path.is_file() {
        if let Some(ours) = repo.unmerged_side(2, &cipher_rel)? {
            let text = crypto::open(&ours, identity).map_err(|_| unreadable("your side"))?;
            write_plaintext(repo, rel, &text)?;
        }
    }
    let Some(theirs) = repo.unmerged_side(3, &cipher_rel)? else {
        return Ok(false);
    };
    if state.synced(rel)?.as_deref() == Some(theirs.as_slice()) {
        return Ok(false);
    }
    let text = crypto::open(&theirs, identity).map_err(|_| unreadable("the other side"))?;
    if plain_path.is_file() && files::read(&plain_path)? == text {
        return Ok(false);
    }
    write_incoming(repo, rel, &text)?;
    state.record(rel, &theirs)?;
    Ok(true)
}

fn write_plaintext(repo: &Repo, rel: &str, bytes: &[u8]) -> Result<(), Error> {
    let path = config::repo_join(repo.root(), rel);
    files::ensure_within(repo.root(), &path)?;
    files::atomic_write(&path, bytes, files::mode_or(&path, 0o600))
}

fn write_incoming(repo: &Repo, rel: &str, bytes: &[u8]) -> Result<(), Error> {
    let path = incoming_path(repo, rel);
    files::ensure_within(repo.root(), &path)?;
    files::atomic_write(&path, bytes, 0o600)?;
    commands::ensure_line(repo, ".gitignore", "*.hush-incoming")
}

fn cipher_of(repo: &Repo, rel: &str) -> Result<Vec<u8>, Error> {
    files::read(&config::repo_join(repo.root(), &Config::cipher_rel(rel)))
}

/// Prints recipients and protected paths that changed since this work tree last synced.
/// Anyone who can push can edit encrypt.toml, so these are worth a look.
fn announce_config_changes(old: Option<&Config>, new: &Config, my_key: &str) {
    let Some(old) = old else {
        return;
    };
    let had = |config: &Config, key: &str| config.recipients.iter().any(|r| r.key == key);
    let mut lines = Vec::new();
    let mut unexpected = false;
    for recipient in &new.recipients {
        if !had(old, &recipient.key) {
            if recipient.key == my_key {
                lines.push(format!("  + recipient {} (you)", recipient.name));
            } else {
                lines.push(format!("  + recipient {}", recipient.name));
                unexpected = true;
            }
        }
    }
    for recipient in &old.recipients {
        if !had(new, &recipient.key) {
            lines.push(format!("  - recipient {}", recipient.name));
        }
    }
    for file in &new.files {
        if !old.files.contains(file) {
            lines.push(format!("  + protected file {}", file.path));
            unexpected = true;
        }
    }
    for file in &old.files {
        if !new.files.contains(file) {
            lines.push(format!(
                "  - protected file {} (this clone keeps protecting it until you run hush remove {})",
                file.path, file.path
            ));
        }
    }
    if lines.is_empty() {
        return;
    }
    note!("hush: encrypt.toml changed since this work tree last synced:");
    for line in &lines {
        note!("{line}");
    }
    if unexpected {
        note!(
            "hush: anyone who can push can edit encrypt.toml. If you did not expect these, check the commit that made them."
        );
    }
}

/// Warns about files this clone protects that the checked-out `encrypt.toml` does not list,
/// when their plaintext is on disk.
fn warn_unlisted(
    repo: &Repo,
    state: &State,
    protected: &Protected,
    config: Option<&Config>,
) -> Result<(), Error> {
    let unlisted: Vec<String> = protected
        .paths()?
        .into_iter()
        .filter(|rel| !config.is_some_and(|config| config.protects(rel)))
        .filter(|rel| config::repo_join(repo.root(), rel).is_file())
        .collect();
    // A teammate ran hush remove and committed the file: say what that means here.
    let tracked = repo.tracked(&unlisted)?;
    let unlisted: Vec<String> = unlisted
        .into_iter()
        .filter(|rel| !tracked.contains(rel))
        .collect();
    // Said once per file: it stays true until the user acts, and the guard repeats the steps.
    for rel in state.first_mention(&tracked)? {
        note!(
            "hush: {rel} is now committed as plaintext on this branch, but this clone still protects it, so hush refuses commits that change it. If it no longer needs protecting, run hush remove {rel} (each clone that protected it has to)."
        );
    }
    if !unlisted.is_empty() {
        note!(
            "hush: this branch does not list {} in encrypt.toml, but this clone still protects it: the plaintext stays on disk, git ignores it (.git/info/exclude) and the hooks refuse to commit it. To stop protecting a file in this clone, run hush remove <path>.",
            unlisted.join(", ")
        );
    }
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    if path.is_file() {
        files::read(path).map(Some)
    } else {
        Ok(None)
    }
}
