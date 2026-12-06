//! One function per `hush` command.

use std::io;
use std::path::Path;

use crate::config::{self, Config};
use crate::crypto;
use crate::error::Error;
use crate::files;
use crate::git::Repo;
use crate::identity;
use crate::install;
use crate::protected::Protected;
use crate::sync::{self, Check, State};

/// Whether `hush encrypt` rewrites ciphertext that already matches the plaintext.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Force {
    /// Seal only files edited since the last sync.
    No,
    /// Also re-seal files that are up to date, to the current recipient list.
    Yes,
}

/// Creates the identity, `encrypt.toml`, attributes and hooks, then writes plaintext. Safe to run again.
pub fn init() -> Result<(), Error> {
    let repo = Repo::discover()?;
    if !same_dir(repo.cwd(), repo.root()) {
        confirm(&repo)?;
    }
    // Checked before anything is written, so a refusal leaves the repository untouched.
    repo.require_supported_git()?;
    // Refuses a core.hooksPath from global config, which every repository would share.
    repo.hooks_dir()?;
    let identity = identity::load_or_create()?;
    let config_path = repo.root().join(config::FILE_NAME);
    if config_path.is_file() {
        Config::load(&config_path)?;
        out!("hush: encrypt.toml already present");
    } else {
        let mut config = Config::default();
        let name = display_name(&repo);
        config.recipients.push(config::Recipient {
            name: name.clone(),
            key: identity.public_key(),
        });
        config.save(&config_path)?;
        out!(
            "hush: added you to encrypt.toml as \"{name}\". Anyone who can read the repository will see this name; edit it there before you commit if you prefer another."
        );
    }
    ensure_line(&repo, ".gitattributes", "*.encrypt binary")?;
    ensure_line(&repo, ".gitignore", "*.hush-incoming")?;
    // An interrupted atomic write can leave a temporary copy of a plaintext beside it.
    ensure_line(&repo, ".gitignore", "*.hush-tmp-*")?;
    sync::mark_set_up(&repo)?;
    let hooks_missing = install::install(&repo)?;
    out!("hush: your public key (long by design: post-quantum). Send this line to a teammate:");
    out!("{}", identity.public_key());
    sync::materialize(&repo)?;
    if hooks_missing.is_empty() {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "git does not run all of hush's hooks yet ({}). Once that is fixed, run hush init again to check.",
            hooks_missing.join("; ")
        )))
    }
}

/// Protects `path`: seals it, lists it in encrypt.toml, gitignores it and stages the result.
///
/// Everything that can fail is checked before the first write, so a refusal changes nothing.
pub fn add(path: &str) -> Result<(), Error> {
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    guard_conflicts(&repo)?;
    let rel = config::normalize_repo_path(repo.root(), repo.cwd(), path)?;
    reject_reserved(&rel)?;
    let plain_path = config::repo_join(repo.root(), &rel);
    if !plain_path.is_file() {
        return Err(Error::Message(format!("{rel} is not a file")));
    }
    reject_nested_repository(&repo, &rel)?;
    let mut config = load_config(&repo)?;
    if config.protects(&rel) {
        return Err(Error::Message(format!(
            "{rel} is already protected; after editing it, run hush encrypt"
        )));
    }
    let identity = identity::load()?;
    let recipients = config.recipient_keys()?;
    let plaintext = files::read(&plain_path)?;
    let ciphertext = crypto::seal(&plaintext, &recipients)?;
    config
        .files
        .push(config::ProtectedFile { path: rel.clone() });
    let ignore_line = config::gitignore_pattern(&rel);
    let gitignore = with_line(&repo, ".gitignore", &ignore_line)?;
    let gitattributes = with_line(&repo, ".gitattributes", "*.encrypt binary")?;

    // Nothing has been written yet. From here on, each step only adds.
    if !config
        .recipients
        .iter()
        .any(|recipient| recipient.key == identity.public_key())
    {
        note!(
            "hush: warning: your key is not a recipient, so this machine will not be able to decrypt {rel}"
        );
    }
    Protected::open(&repo)?.add(std::slice::from_ref(&rel))?;
    let cipher_rel = Config::cipher_rel(&rel);
    let cipher_path = config::repo_join(repo.root(), &cipher_rel);
    files::ensure_within(repo.root(), &cipher_path)?;
    files::atomic_write(&cipher_path, &ciphertext, 0o644)?;
    let state = State::open(&repo)?;
    state.record(&rel, &ciphertext)?;
    config.save(&repo.root().join(config::FILE_NAME))?;
    state.record_config(&repo)?;
    // gitignore does not drop a path that is already in the index, so a later commit
    // would still record the plaintext unless it is removed here.
    if repo.is_tracked(&rel)? {
        repo.remove_from_index(&rel)?;
        if repo.path_in_history(&rel)? {
            note!(
                "hush: warning: removed {rel} from the index; old commits still contain it, so rotate the values"
            );
        } else {
            note!(
                "hush: warning: removed {rel} from the index so the next commit does not record it"
            );
        }
    } else if repo.path_in_history(&rel)? {
        note!(
            "hush: warning: {rel} is already in git history, so those values are exposed; rotate the values"
        );
    }
    repo.stage(&[cipher_rel, config::FILE_NAME.to_string()])?;
    // Only hush's line is staged, so unrelated edits to these files stay unstaged.
    for (name, line, updated) in [
        (".gitignore", ignore_line.as_str(), gitignore),
        (".gitattributes", "*.encrypt binary", gitattributes),
    ] {
        if let Some(text) = updated {
            files::atomic_write(
                &repo.root().join(name),
                text.as_bytes(),
                files::mode_or(&repo.root().join(name), 0o644),
            )?;
        }
        stage_line(&repo, name, line)?;
    }
    out!("hush: protected {rel}");
    Ok(())
}

/// Stops protecting `path` in encrypt.toml and in this clone. The plaintext stays on disk,
/// and the `.gitignore` line stays so it is not committed by accident.
pub fn remove(path: &str) -> Result<(), Error> {
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    guard_conflicts(&repo)?;
    let rel = config::normalize_repo_path(repo.root(), repo.cwd(), path)?;
    if sync::incoming_path(&repo, &rel).is_file() {
        return Err(Error::Message(format!(
            "{rel}.hush-incoming is waiting. Merge it into {rel} and delete it first, so no version is lost"
        )));
    }
    let protected = Protected::open(&repo)?;
    let config_path = repo.root().join(config::FILE_NAME);
    let mut config = if config_path.is_file() {
        Some(Config::load(&config_path)?)
    } else {
        None
    };
    let listed = config.as_ref().is_some_and(|config| config.protects(&rel));
    let was_protected = protected.remove(&rel)?;
    if !listed && !was_protected {
        return Err(Error::Message(format!("{rel} is not a protected file")));
    }
    let state = State::open(&repo)?;
    state.forget(&rel)?;
    if let (true, Some(config)) = (listed, config.as_mut()) {
        config.files.retain(|file| file.path != rel);
        let cipher_rel = Config::cipher_rel(&rel);
        files::remove_if_exists(&config::repo_join(repo.root(), &cipher_rel))?;
        config.save(&config_path)?;
        state.record_config(&repo)?;
        let mut stage = vec![config::FILE_NAME.to_string()];
        if repo.is_tracked(&cipher_rel)? {
            stage.push(cipher_rel);
        }
        repo.stage(&stage)?;
        out!("hush: stopped protecting {rel}; the local file is unchanged");
    } else {
        out!(
            "hush: this clone no longer protects {rel}; encrypt.toml here did not list it, and the local file is unchanged"
        );
    }
    Ok(())
}

/// Seals edited files and stages their ciphertext.
pub fn encrypt(force: Force) -> Result<(), Error> {
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    let config = load_config(&repo)?;
    let done = sync::seal_changed(&repo, &config, force)?;
    let staged = sync::stage_current(&repo, &config, &done.sealed)?;
    if !done.sealed.is_empty() {
        out!("hush: encrypted {}", done.sealed.join(", "));
    }
    if !staged.is_empty() {
        out!("hush: staged {}", staged.join(", "));
    }
    if !done.waiting.is_empty() {
        return Err(Error::Message(sync::waiting_message(&done.waiting)));
    }
    if !done.unsealable.is_empty() {
        return Err(Error::Message(sync::unsealable_message(&done.unsealable)));
    }
    let paths: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    for rel in repo.tracked(&paths)? {
        note!("hush: skipped {rel}: git tracks a file at that path, so hush does not seal it");
    }
    if done.sealed.is_empty() && staged.is_empty() {
        out!("hush: already up to date");
    }
    Ok(())
}

/// Writes plaintext for every protected file this key can open, keeping local edits.
///
/// Exits non-zero while a merge is waiting, so a script does not carry on as if it were done.
pub fn decrypt() -> Result<(), Error> {
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    load_config(&repo)?;
    if sync::materialize(&repo)? {
        return Err(Error::AlreadyReported);
    }
    Ok(())
}

/// Adds a recipient and re-encrypts every protected file to the new set.
pub fn recipient_add(name: &str, key: &str) -> Result<(), Error> {
    validate_name(name)?;
    let canonical = crypto::Recipient::parse(key)?.to_public_string();
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    let mut config = load_config(&repo)?;
    if config
        .recipients
        .iter()
        .any(|recipient| recipient.name == name)
    {
        return Err(Error::Message(format!("recipient {name} already exists")));
    }
    if config
        .recipients
        .iter()
        .any(|recipient| recipient.key == canonical)
    {
        return Err(Error::Message("that key is already a recipient".into()));
    }
    config.recipients.push(config::Recipient {
        name: name.to_string(),
        key: canonical,
    });
    let count = reencrypt_all(&repo, &config)?;
    out!("hush: added recipient {name} and re-encrypted {count} file(s)");
    Ok(())
}

/// Removes a recipient and re-encrypts. Old commits still contain the previous ciphertext.
pub fn recipient_remove(name: &str, force: Force) -> Result<(), Error> {
    let repo = Repo::discover()?;
    install::warn_if_missing(&repo)?;
    let mut config = load_config(&repo)?;
    let Some(removed) = config
        .recipients
        .iter()
        .find(|recipient| recipient.name == name)
    else {
        return Err(Error::Message(format!("no recipient named {name}")));
    };
    if config.recipients.len() == 1 {
        return Err(Error::Message("at least one recipient is required".into()));
    }
    let yours = identity::load().is_ok_and(|identity| identity.public_key() == removed.key);
    if yours && force == Force::No {
        return Err(Error::Message(format!(
            "{name} is your own key: after this you could no longer open these files, and only someone \
             still listed could give you access again. To remove it anyway, run hush recipient remove {name} --force"
        )));
    }
    config.recipients.retain(|recipient| recipient.name != name);
    let count = reencrypt_all(&repo, &config)?;
    note!(
        "hush: warning: {name} can still read these files in old commits, and in any commit a teammate seals before pulling this removal; rotate every value {name} could read"
    );
    out!("hush: removed recipient {name} and re-encrypted {count} file(s)");
    Ok(())
}

/// Prints each recipient's name and full public key, one per line, for copying.
pub fn recipient_list() -> Result<(), Error> {
    let repo = Repo::discover()?;
    for recipient in &load_config(&repo)?.recipients {
        out!("{}\t{}", recipient.name, recipient.key);
    }
    Ok(())
}

/// Prints this machine's public key. Send it to someone who already has access so they can add you.
pub fn whoami() -> Result<(), Error> {
    out!("{}", identity::load()?.public_key());
    Ok(())
}

/// Prints the hooks, the recipients and the state of each protected file. Writes nothing.
pub fn status() -> Result<(), Error> {
    let repo = Repo::discover()?;
    let config = load_config(&repo)?;
    // A damaged identity is reported as itself, not as a missing one.
    let identity = identity::load();
    let state = State::open(&repo)?;
    let conflicts = repo.unmerged_encrypt_files()?;
    let paths: Vec<String> = config.files.iter().map(|file| file.path.clone()).collect();
    let tracked = repo.tracked(&paths)?;
    let digest = config.recipients_digest();

    let missing = install::missing_checked(&repo)?;
    if missing.is_empty() {
        out!("hooks: installed");
    } else {
        out!("hooks: missing ({}); run hush init", missing.join("; "));
    }
    if let Err(err) = &identity {
        out!("identity: {err}");
    }

    out!("recipients:");
    let width = config
        .recipients
        .iter()
        .map(|recipient| recipient.name.chars().count())
        .max()
        .unwrap_or(0);
    for recipient in &config.recipients {
        out!("  {:width$}  {}", recipient.name, short_key(&recipient.key));
    }

    out!("files:");
    let width = paths
        .iter()
        .map(|rel| rel.chars().count())
        .max()
        .unwrap_or(0);
    for rel in &paths {
        let cipher_rel = Config::cipher_rel(rel);
        let text = if tracked.contains(rel) {
            format!("tracked by git as plaintext: run git rm --cached -- {rel}")
        } else if sync::incoming_path(&repo, rel).is_file() {
            format!("waiting: merge {rel}.hush-incoming into it, delete it, run hush encrypt")
        } else if conflicts.contains(&cipher_rel) {
            "merge conflict: run hush decrypt".to_string()
        } else if let Ok(identity) = &identity {
            let check = sync::check(&repo, &state, identity, rel)?;
            let staged = repo.index_blob(&cipher_rel)?;
            let on_disk = config::repo_join(repo.root(), &cipher_rel);
            let staged_differs = matches!(check, Check::InSync)
                && staged.is_some()
                && on_disk.is_file()
                && staged != Some(files::read(&on_disk)?);
            let head_opens = || -> Result<bool, Error> {
                Ok(repo
                    .blob_at("HEAD", &cipher_rel)?
                    .is_some_and(|committed| crypto::open(&committed, identity).is_ok()))
            };
            if let Check::Unreadable(reason) = &check {
                format!("cannot read {cipher_rel}: {reason}")
            } else if matches!(check, Check::NotOurKey) && head_opens()? {
                format!(
                    "not encrypted to your key, though the committed version is: \
                     git restore --staged --worktree {cipher_rel} puts that back"
                )
            } else if !matches!(check, Check::Nothing | Check::NotSealed(_))
                && !sync::sealed_to(&repo, rel, &digest)?
            {
                "sealed to other recipients than encrypt.toml: run hush encrypt".to_string()
            } else if staged_differs {
                format!("staged {cipher_rel} differs from the file on disk: run hush encrypt")
            } else {
                describe(&check).to_string()
            }
        } else {
            "unknown: see identity above".to_string()
        };
        out!("  {rel:width$}  {text}");
    }
    if config.files.is_empty() {
        out!("  (none; protect one with hush add <path>)");
    }
    Ok(())
}

/// Reads `encrypt.toml` from `repo`.
pub(crate) fn load_config(repo: &Repo) -> Result<Config, Error> {
    let path = repo.root().join(config::FILE_NAME);
    if !path.is_file() {
        return Err(Error::Message(
            "encrypt.toml is missing; run hush init".into(),
        ));
    }
    Config::load(&path)
}

/// Appends `line` to the repository file `rel` unless it is already there.
pub(crate) fn ensure_line(repo: &Repo, rel: &str, line: &str) -> Result<(), Error> {
    if let Some(text) = with_line(repo, rel, line)? {
        let path = repo.root().join(rel);
        files::ensure_within(repo.root(), &path)?;
        files::atomic_write(&path, text.as_bytes(), files::mode_or(&path, 0o644))?;
    }
    Ok(())
}

/// The text of the repository file `rel` with `line` appended, or `None` when it already has it.
fn with_line(repo: &Repo, rel: &str, line: &str) -> Result<Option<String>, Error> {
    let path = repo.root().join(rel);
    let text = if path.is_file() {
        let bytes = files::read(&path)?;
        String::from_utf8(bytes).map_err(|_| Error::Message(format!("{rel} is not UTF-8")))?
    } else {
        String::new()
    };
    Ok(appended(&text, line))
}

fn appended(text: &str, line: &str) -> Option<String> {
    if text.lines().any(|existing| existing.trim() == line) {
        return None;
    }
    let mut text = text.to_string();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    Some(text)
}

/// Stages `line` in the repository file `rel` without staging any other edit to it.
fn stage_line(repo: &Repo, rel: &str, line: &str) -> Result<(), Error> {
    if !repo.is_tracked(rel)? {
        // Nothing of this file is committed yet, so there is nothing else to keep out.
        return repo.stage(&[rel.to_string()]);
    }
    let staged = repo.index_blob(rel)?.unwrap_or_default();
    let staged =
        String::from_utf8(staged).map_err(|_| Error::Message(format!("{rel} is not UTF-8")))?;
    match appended(&staged, line) {
        Some(text) => repo.stage_bytes(rel, text.as_bytes()),
        None => Ok(()),
    }
}

/// Refuses a path inside a submodule or another nested repository: its commits are not this repository's.
fn reject_nested_repository(repo: &Repo, rel: &str) -> Result<(), Error> {
    let mut prefix = String::new();
    for part in rel.split('/').take(rel.split('/').count() - 1) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if config::repo_join(repo.root(), &prefix)
            .join(".git")
            .exists()
        {
            return Err(Error::Message(format!(
                "{rel} is inside {prefix}, which is a separate git repository (a submodule or nested clone). \
                 Run hush init and hush add from inside {prefix} instead"
            )));
        }
    }
    Ok(())
}

/// Re-seals every protected file to `config`'s recipients, then saves and stages it.
///
/// Every file must be readable here and in step with its ciphertext first, so a recipient
/// change never seals an old plaintext over a newer commit.
fn reencrypt_all(repo: &Repo, config: &Config) -> Result<usize, Error> {
    guard_conflicts(repo)?;
    // Pick up any newer committed version first, exactly as a pull would.
    if sync::materialize(repo)? {
        return Err(Error::msg(
            "finish the steps above first, then change recipients",
        ));
    }
    let identity = identity::load()?;
    let state = State::open(repo)?;
    let recipients = config.recipient_keys()?;
    let mut plains = Vec::new();
    let mut edited = Vec::new();
    for file in &config.files {
        let rel = &file.path;
        if repo.is_tracked(rel)? {
            return Err(Error::Message(format!(
                "cannot re-encrypt {rel}: git tracks a plaintext file at that path. Run git rm --cached -- {rel} first"
            )));
        }
        let plain = match sync::check(repo, &state, &identity, rel)? {
            Check::Nothing => continue,
            Check::InSync => files::read(&config::repo_join(repo.root(), rel))?,
            Check::NotSealed(plain) | Check::Edited(plain) => {
                edited.push(rel.clone());
                plain
            }
            Check::NotOurKey => {
                return Err(Error::Message(format!(
                    "cannot re-encrypt {rel}: it is not encrypted to your key"
                )));
            }
            Check::Unreadable(reason) => {
                return Err(Error::Message(format!(
                    "cannot re-encrypt {rel}: {rel}.encrypt is unreadable ({reason})"
                )));
            }
            Check::NotWritten(_) | Check::Behind(_) | Check::Diverged(_) => {
                return Err(Error::Message(format!(
                    "cannot re-encrypt {rel}: its plaintext here is not in step with {rel}.encrypt; run hush decrypt first"
                )));
            }
        };
        plains.push((rel.clone(), plain));
    }
    let mut stage = vec![config::FILE_NAME.to_string()];
    for (rel, plain) in &plains {
        sync::seal(repo, &state, &recipients, rel, plain)?;
        stage.push(Config::cipher_rel(rel));
    }
    config.save(&repo.root().join(config::FILE_NAME))?;
    state.record_config(repo)?;
    repo.stage(&stage)?;
    if !edited.is_empty() {
        out!(
            "hush: your unsealed edits to {} were sealed and staged too",
            edited.join(", ")
        );
    }
    Ok(plains.len())
}

/// Fails when a ciphertext path is unmerged.
fn guard_conflicts(repo: &Repo) -> Result<(), Error> {
    let files = repo.unmerged_encrypt_files()?;
    if files.is_empty() {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "finish the merge conflict in {} first: run hush decrypt for the steps",
            files.join(", ")
        )))
    }
}

fn describe(check: &Check) -> &'static str {
    match check {
        Check::Nothing => "missing: no plaintext and no ciphertext",
        Check::NotSealed(_) => "not encrypted yet: run hush encrypt",
        Check::NotOurKey => "not encrypted to your key",
        Check::Unreadable(_) => "unreadable ciphertext",
        Check::NotWritten(_) => "not written here yet: run hush decrypt",
        Check::InSync => "up to date",
        Check::Edited(_) => "edited, not encrypted yet: run hush encrypt",
        Check::Behind(_) => "out of date: run hush decrypt",
        Check::Diverged(_) => "changed here and in git: run hush decrypt",
    }
}

/// The start and end of a public key. `hush recipient list` prints it in full.
fn short_key(key: &str) -> String {
    match (key.get(..16), key.get(key.len().saturating_sub(8)..)) {
        (Some(head), Some(tail)) if key.len() > 30 => format!("{head}...{tail}"),
        _ => key.to_string(),
    }
}

fn reject_reserved(rel: &str) -> Result<(), Error> {
    let reason = if rel == config::FILE_NAME {
        "it is hush's own config, which must stay readable"
    } else if rel == ".gitignore" || rel == ".gitattributes" {
        "git has to read it"
    } else if rel.ends_with(config::CIPHER_SUFFIX) {
        "it is already ciphertext"
    } else if rel.ends_with(config::INCOMING_SUFFIX) {
        "it is hush's copy of an incoming version"
    } else {
        return Ok(());
    };
    Err(Error::Message(format!(
        "{rel} cannot be protected: {reason}"
    )))
}

fn validate_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(Error::Message(
            "recipient name must be a single non-empty line".into(),
        ));
    }
    Ok(())
}

fn display_name(repo: &Repo) -> String {
    if let Ok(Some(name)) = repo.config_get("user.name") {
        let name = name.lines().next().unwrap_or("").trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    for key in ["USER", "USERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() && !value.chars().any(char::is_control) {
                return value.to_string();
            }
        }
    }
    "user".into()
}

fn confirm(repo: &Repo) -> Result<(), Error> {
    note!(
        "hush: this will set up the repository at {}",
        crate::output::shown(repo.root())
    );
    crate::output::prompt("hush: continue? [y/N] ");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim();
    if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(Error::Message("setup cancelled".into()))
    }
}

fn same_dir(cwd: &Path, root: &Path) -> bool {
    match (cwd.canonicalize(), root.canonicalize()) {
        (Ok(cwd), Ok(root)) => cwd == root,
        _ => cwd == root,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_key_keeps_both_ends() {
        let key = format!("age1pq1{}xyz", "q".repeat(100));
        let short = short_key(&key);
        assert!(short.starts_with("age1pq1qqqqqqqqq"));
        assert!(short.ends_with("qqqqqxyz"));
        assert!(short.len() < 30);
        assert_eq!(short_key("short"), "short");
    }

    #[test]
    fn reserved_paths_say_why() {
        let err = reject_reserved(".env.encrypt").unwrap_err().to_string();
        assert!(err.contains("already ciphertext"), "{err}");
        assert!(reject_reserved(".env").is_ok());
    }
}
