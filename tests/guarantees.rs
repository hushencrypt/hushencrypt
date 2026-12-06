//! End-to-end tests of the guarantees in SECURITY.md and of how hush handles damaged input.
//! Each test drives real git and hush commands and asserts on repository state, not only
//! on messages.

mod common;

use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};

use common::{Person, Sandbox, add_printed_lines, pair};

/// Runs git with hooks switched off, the way a client that ignores hooks would.
fn without_hooks(sand: &Sandbox, person: &Person, args: &[&str]) {
    let empty = sand.root.join("no-hooks");
    fs::create_dir_all(&empty).unwrap();
    let setting = format!("core.hooksPath={}", empty.display());
    let mut full = vec!["-c", setting.as_str()];
    full.extend_from_slice(args);
    person.git_ok(&full);
}

/// The plaintext of `spec` (such as `HEAD:.env.encrypt`), decrypted with `person`'s key.
fn committed_value(person: &Person, spec: &str) -> String {
    decrypt_with_age(person, &person.blob(spec))
}

/// Decrypts a `.encrypt` file with `person`'s identity: skip the header line, read the age file.
fn decrypt_with_age(person: &Person, file: &[u8]) -> String {
    use std::str::FromStr;
    let text = fs::read_to_string(person.identity_file()).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY"))
        .unwrap();
    let identity = age::pq::Identity::from_str(line).unwrap();
    let start = file.iter().position(|&b| b == b'\n').unwrap() + 1;
    let decryptor = age::Decryptor::new(&file[start..]).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .expect("decrypts with this identity");
    let mut plain = String::new();
    reader.read_to_string(&mut plain).unwrap();
    plain
}

fn can_decrypt(person: &Person, file: &[u8]) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decrypt_with_age(person, file)
    }))
    .is_ok()
}

// ---- G1: a protected path is never committed as plaintext ----

#[test]
fn g1_switching_to_a_branch_that_never_protected_a_file_cannot_commit_it() {
    let sand = Sandbox::new("g1-branch");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write("README", "readme\n");
    ada.commit_all("init");
    ada.hush_ok(&["init"]);
    ada.git_ok(&["add", "-A"]);
    ada.git_ok(&["commit", "-m", "hush"]);
    ada.git_ok(&["checkout", "-b", "prod"]);
    ada.write("prod.env", "PROD=secret\n");
    ada.hush_ok(&["add", "prod.env"]);
    ada.git_ok(&["commit", "-m", "protect prod.env"]);

    let back = ada.git(&["checkout", "main"]);
    assert!(
        back.stderr.contains("does not list prod.env"),
        "{}",
        back.combined()
    );
    assert_eq!(ada.read("prod.env"), "PROD=secret\n");
    // git add -A skips it on this branch too.
    ada.write("README", "changed\n");
    ada.git_ok(&["add", "-A"]);
    ada.git_ok(&["commit", "-m", "everything"]);
    assert!(!ada.tree("HEAD").contains(&"prod.env".to_string()));
    // Forcing it in is refused on every route, including --no-verify and cherry-pick.
    ada.git_ok(&["add", "-f", "prod.env"]);
    for args in [
        &["commit", "-m", "leak"][..],
        &["commit", "--no-verify", "-m", "leak"],
    ] {
        let out = ada.git(args);
        assert!(!out.status.success(), "{}", out.combined());
        assert!(
            out.stderr.contains("prod.env is protected plaintext"),
            "{}",
            out.combined()
        );
        // The next step fits the problem, from either hook.
        assert!(
            out.stderr.contains("Nothing was committed"),
            "{}",
            out.combined()
        );
        assert!(!out.stderr.contains("hush encrypt"), "{}", out.combined());
    }
    assert!(!ada.tree("HEAD").contains(&"prod.env".to_string()));
    ada.git_ok(&["rm", "--cached", "-q", "prod.env"]);

    // hush's own plaintext copies are covered too, even where no .gitignore names them.
    ada.git_ok(&["checkout", "-q", "-b", "old", "main~2"]);
    assert!(!ada.tree("HEAD").contains(&".gitignore".to_string()));
    ada.write("prod.env.hush-incoming", "PROD=theirs\n");
    ada.write(".prod.env.hush-tmp-1-0", "PROD=half-written\n");
    ada.write("README", "older\n");
    ada.git_ok(&["add", "-A"]);
    ada.git_ok(&["commit", "-m", "everything again"]);
    let tree = ada.tree("HEAD");
    assert!(
        !tree.iter().any(|path| path.contains("prod.env")),
        "{tree:?}"
    );
    ada.git_ok(&[
        "add",
        "-f",
        "prod.env.hush-incoming",
        ".prod.env.hush-tmp-1-0",
    ]);
    let out = ada.git(&["commit", "--no-verify", "-m", "leak"]);
    assert!(!out.status.success(), "{}", out.combined());
    assert!(
        out.stderr
            .contains("prod.env.hush-incoming is hush's copy of protected plaintext"),
        "{}",
        out.combined()
    );
    assert!(
        out.stderr.contains(".prod.env.hush-tmp-1-0 is hush's copy"),
        "{}",
        out.combined()
    );
    assert!(
        !ada.tree("HEAD")
            .iter()
            .any(|path| path.contains("prod.env"))
    );
}

/// Git 2.47 and older tell the reference-transaction hook that a commit moves both HEAD and
/// its branch; 2.48 and newer name only the branch. A commit holding plaintext is refused
/// with the advice for a commit either way, whichever git runs these tests, and a branch
/// HEAD is not on is still refused as a branch being moved.
#[test]
fn g1_the_guard_tells_a_commit_from_a_branch_move_on_every_git() {
    let sand = Sandbox::new("g1-shapes");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["add", "-f", ".env"]);
    let tree = ada.git_ok(&["write-tree"]);
    let old = ada.git_ok(&["rev-parse", "HEAD"]);
    let (tree, old) = (tree.trim(), old.trim());
    let new = ada.git_ok(&["commit-tree", tree, "-p", old, "-m", "leak"]);
    let new = new.trim();
    let zero = "0".repeat(old.len());
    for (updates, is_commit) in [
        (
            format!("{old} {new} HEAD\n{old} {new} refs/heads/main\n"),
            true,
        ),
        (format!("{old} {new} refs/heads/main\n"), true),
        (format!("{zero} {new} refs/heads/other\n"), false),
    ] {
        let args = ["hook", "reference-transaction", "prepared"];
        let out = ada.hush_in(&ada.repo, &args, &updates);
        let label = format!("{updates}{}", out.combined());
        assert!(!out.status.success(), "{label}");
        assert!(
            out.stderr.contains(".env is protected plaintext"),
            "{label}"
        );
        assert_eq!(
            out.stderr.contains("Nothing was committed"),
            is_commit,
            "{label}"
        );
        assert_eq!(
            out.stderr.contains("No branch was moved"),
            !is_commit,
            "{label}"
        );
    }
}

#[test]
fn g1_cherry_pick_rebase_and_merge_cannot_bring_plaintext_in() {
    let sand = Sandbox::new("g1-routes");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write("README", "readme\n");
    ada.commit_all("init");
    // An old branch committed the file before anyone protected it.
    ada.git_ok(&["checkout", "-b", "old"]);
    ada.write("api.env", "KEY=old\n");
    ada.git_ok(&["add", "api.env"]);
    ada.git_ok(&["commit", "-m", "plaintext, before hush"]);
    let old_commit = ada.git_ok(&["rev-parse", "HEAD"]).trim().to_string();
    ada.git_ok(&["checkout", "main"]);
    ada.write("api.env", "KEY=new\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", "api.env"]);
    ada.git_ok(&["add", "-A"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    let head = ada.git_ok(&["rev-parse", "HEAD"]);

    let picked = ada.git(&["cherry-pick", &old_commit]);
    assert!(!picked.status.success(), "{}", picked.combined());
    assert!(
        picked.stderr.contains("api.env is protected plaintext"),
        "{}",
        picked.combined()
    );
    ada.git_ok(&["cherry-pick", "--abort"]);
    let merged = ada.git(&["merge", "--no-edit", "old"]);
    assert!(!merged.status.success(), "{}", merged.combined());
    let _ = ada.git(&["merge", "--abort"]);
    assert_eq!(ada.git_ok(&["rev-parse", "HEAD"]), head);
    assert!(!ada.tree("HEAD").contains(&"api.env".to_string()));
    // Git itself replaces an ignored file when it checks out a commit that tracks the same
    // path, and the abort then deletes it. The sealed version comes back from the ciphertext.
    ada.hush_ok(&["decrypt"]);
    assert_eq!(ada.read("api.env"), "KEY=new\n");
}

// ---- G2: no secret change is silently lost or reverted ----

#[test]
fn g2_a_partial_commit_never_leaves_an_old_ciphertext_staged() {
    // `git commit -o`, as an editor does when you commit selected files.
    let sand = Sandbox::new("g2-partial");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write("notes.txt", "a\n");
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.commit_all("base");

    ada.write(".env", "TOKEN=two\n");
    ada.write("notes.txt", "b\n");
    // A commit of other files goes ahead; the edit is neither committed nor lost.
    ada.git_ok(&["commit", "-o", "notes.txt", "-m", "notes only"]);
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=one\n");
    assert_eq!(ada.read(".env"), "TOKEN=two\n");

    // One that would record a ciphertext older than the file is refused.
    ada.hush_ok(&["encrypt"]);
    ada.write(".env", "TOKEN=three\n");
    let partial = ada.git(&["commit", "-o", ".env.encrypt", "-m", "old seal"]);
    assert!(!partial.status.success(), "{}", partial.combined());
    assert!(
        partial.stderr.contains("temporary index"),
        "{}",
        partial.combined()
    );
    assert!(
        partial
            .stderr
            .contains("Run hush encrypt, then commit again")
    );
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=one\n");

    ada.hush_ok(&["encrypt"]);
    ada.git_ok(&["commit", "-o", ".env.encrypt", "-m", "seal"]);
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=three\n");
    ada.write("notes.txt", "c\n");
    ada.git_ok(&["add", "notes.txt"]);
    ada.git_ok(&["commit", "-m", "more notes"]);
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=three\n");

    // A plain commit seals a local edit into the commit and says so.
    ada.write(".env", "TOKEN=four\n");
    ada.write("notes.txt", "d\n");
    ada.git_ok(&["add", "notes.txt"]);
    let out = ada.git(&["commit", "-m", "notes and token"]);
    assert!(out.status.success(), "{}", out.combined());
    assert!(
        out.stderr
            .contains("hush: sealed your edits to .env into this commit"),
        "{}",
        out.combined()
    );
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=four\n");
    assert!(ada.hush_ok(&["status"]).contains(".env  up to date"));
}

#[test]
fn g2_a_reset_after_sealing_keeps_the_edit_instead_of_overwriting_it() {
    let sand = Sandbox::new("g2-reset");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.commit_all("base");
    ada.write(".env", "TOKEN=two\n");
    ada.hush_ok(&["encrypt"]);
    // The sealed edit was only staged, so this reset throws away its only ciphertext.
    ada.git_ok(&["reset", "--hard"]);
    let decrypt = ada.hush(&["decrypt"]);
    assert_eq!(decrypt.status.code(), Some(1), "{}", decrypt.combined());
    assert_eq!(ada.read(".env"), "TOKEN=two\n");
    assert_eq!(ada.read(".env.hush-incoming"), "TOKEN=one\n");
}

#[test]
fn g2_status_reports_a_staged_ciphertext_that_differs_from_the_file() {
    let sand = Sandbox::new("g2-status");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.commit_all("base");
    let old = ada.blob("HEAD:.env.encrypt");
    ada.write(".env", "TOKEN=two\n");
    ada.hush_ok(&["encrypt"]);
    // Something outside hush stages the old ciphertext again.
    fs::write(sand.root.join("old.encrypt"), &old).unwrap();
    let id = ada.git_ok(&[
        "hash-object",
        "-w",
        &sand.root.join("old.encrypt").to_string_lossy(),
    ]);
    ada.git_ok(&[
        "update-index",
        "--cacheinfo",
        &format!("100644,{},.env.encrypt", id.trim()),
    ]);
    let status = ada.hush_ok(&["status"]);
    assert!(
        status.contains("staged .env.encrypt differs from the file on disk"),
        "{status}"
    );
    // The next commit stages the current version itself.
    ada.git_ok(&["commit", "--allow-empty", "-m", "next"]);
    assert_eq!(committed_value(&ada, "HEAD:.env.encrypt"), "TOKEN=two\n");
}

// ---- G3: every committed .encrypt is sealed to exactly its commit's recipients ----

fn offboarding_race(label: &str) -> (Sandbox, Person, Person) {
    let sand = Sandbox::new(label);
    let remote = sand.bare();
    let (ada, bob) = pair(&sand, &remote, "TOKEN=one\n");
    // A feature branch adds a file while bob is still a recipient.
    ada.git_ok(&["checkout", "-b", "feature"]);
    ada.write("prod.env", "PROD=new\n");
    ada.hush_ok(&["add", "prod.env"]);
    ada.git_ok(&["commit", "-m", "add prod.env"]);
    // Meanwhile main removes bob.
    ada.git_ok(&["checkout", "main"]);
    ada.hush_ok(&["recipient", "remove", "bob"]);
    ada.git_ok(&["commit", "-m", "remove bob"]);
    (sand, ada, bob)
}

fn assert_only_ada_can_read(ada: &Person, bob: &Person, spec: &str) {
    let file = ada.blob(spec);
    assert!(can_decrypt(ada, &file));
    assert!(
        !can_decrypt(bob, &file),
        "{spec} is still readable by a removed recipient"
    );
}

#[test]
fn g3_merging_across_a_recipient_removal_re_seals_the_new_file() {
    let (_sand, ada, bob) = offboarding_race("g3-merge");
    let merged = ada.git(&["merge", "--no-edit", "feature"]);
    assert!(!merged.status.success(), "{}", merged.combined());
    assert!(
        merged.stderr.contains("Run git commit to finish the merge"),
        "{}",
        merged.combined()
    );
    ada.git_ok(&["commit", "--no-edit"]);
    assert_only_ada_can_read(&ada, &bob, "HEAD:prod.env.encrypt");
    assert_only_ada_can_read(&ada, &bob, "HEAD:.env.encrypt");
}

#[test]
fn g3_rebasing_across_a_recipient_removal_stops_until_re_sealed() {
    let (_sand, ada, bob) = offboarding_race("g3-rebase");
    ada.git_ok(&["checkout", "feature"]);
    let rebase = ada.git(&["rebase", "main"]);
    assert!(!rebase.status.success(), "{}", rebase.combined());
    assert!(
        rebase
            .stderr
            .contains("prod.env.encrypt is not sealed to exactly the recipients"),
        "{}",
        rebase.combined()
    );
    // The refusal names the exact commands, including the commit to re-create.
    let step = rebase
        .stderr
        .lines()
        .find(|line| line.contains("git commit -C"))
        .expect("the refusal names the commit to re-create");
    let pick = step
        .split("git commit -C ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    ada.hush_ok(&["encrypt"]);
    ada.git_ok(&["commit", "-C", pick]);
    ada.git_ok(&["-c", "core.editor=true", "rebase", "--continue"]);
    assert_eq!(
        ada.git_ok(&["log", "-1", "--format=%s"]).trim(),
        "add prod.env"
    );
    assert_only_ada_can_read(&ada, &bob, "HEAD:prod.env.encrypt");
}

#[test]
fn g3_a_seal_from_a_clone_without_hooks_is_reported_and_re_sealed_by_the_next_commit() {
    let sand = Sandbox::new("g3-nohooks");
    let remote = sand.bare();
    let (ada, bob) = pair(&sand, &remote, "TOKEN=one\n");
    // Ada edits encrypt.toml by hand without hush and commits with hooks off.
    let config = ada.read("encrypt.toml");
    let start = config.find("[[recipient]]\nname = \"bob\"").unwrap();
    let end = config[start + 1..]
        .find("[[")
        .map_or(config.len(), |i| start + 1 + i);
    ada.write(
        "encrypt.toml",
        &format!("{}{}", &config[..start], &config[end..]),
    );
    ada.git_ok(&["add", "encrypt.toml"]);
    without_hooks(&sand, &ada, &["commit", "-m", "remove bob by hand"]);
    let status = ada.hush_ok(&["status"]);
    assert!(
        status.contains("sealed to other recipients than encrypt.toml"),
        "{status}"
    );
    ada.write("notes.txt", "n\n");
    ada.git_ok(&["add", "notes.txt"]);
    ada.git_ok(&["commit", "-m", "unrelated"]);
    assert_only_ada_can_read(&ada, &bob, "HEAD:.env.encrypt");
}

// ---- G4: pulls announce changes and never write over a tracked file ----

#[test]
fn g4_the_person_being_added_is_told_without_a_warning_about_themselves() {
    let sand = Sandbox::new("g4-self");
    let remote = sand.bare();
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-u", "origin", "main"]);
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    bob.hush_ok(&["init"]);
    let key = bob.hush_ok(&["whoami"]);
    ada.hush_ok(&["recipient", "add", "bob", key.trim()]);
    ada.git_ok(&["commit", "-m", "add bob"]);
    ada.git_ok(&["push"]);
    let pulled = bob.git(&["pull"]);
    assert!(
        pulled.stderr.contains("+ recipient bob (you)"),
        "{}",
        pulled.combined()
    );
    assert!(
        !pulled.stderr.contains("anyone who can push"),
        "{}",
        pulled.combined()
    );
    assert_eq!(bob.read(".env"), "TOKEN=one\n");
}

// ---- Robustness: damaged files and changed settings ----

#[test]
fn one_damaged_encrypt_file_is_named_and_blocks_nothing_else() {
    let sand = Sandbox::new("bad-file");
    let remote = sand.bare();
    let (ada, bob) = pair(&sand, &remote, "TOKEN=one\n");
    ada.write("db.env", "DB=one\n");
    ada.hush_ok(&["add", "db.env"]);
    ada.git_ok(&["commit", "-m", "db"]);
    ada.write(".env.encrypt", "not age\n");
    ada.git_ok(&["add", ".env.encrypt"]);
    let refused = ada.git(&["commit", "--no-verify", "-m", "break it"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    without_hooks(&sand, &ada, &["commit", "-m", "break it"]);
    without_hooks(&sand, &ada, &["push"]);

    let pulled = bob.git(&["pull", "--no-edit", "--no-rebase"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert!(
        pulled.stderr.contains("cannot read .env.encrypt"),
        "{}",
        pulled.combined()
    );
    assert_eq!(bob.read(".env"), "TOKEN=one\n");
    assert_eq!(bob.read("db.env"), "DB=one\n");
    let status = bob.hush_ok(&["status"]);
    assert!(status.contains("cannot read .env.encrypt"), "{status}");
    bob.write("db.env", "DB=two\n");
    bob.write("notes.txt", "n\n");
    bob.git_ok(&["add", "notes.txt"]);
    bob.git_ok(&["commit", "-m", "unrelated work"]);
    assert_eq!(committed_value(&bob, "HEAD:db.env.encrypt"), "DB=two\n");
}

#[test]
fn damaged_sync_records_fall_back_to_the_safe_path() {
    let sand = Sandbox::new("bad-state");
    let remote = sand.bare();
    let (ada, bob) = pair(&sand, &remote, "TOKEN=one\n");
    let hush_dir = bob.repo.join(".git").join("hush");
    fs::write(hush_dir.join("synced").join(".env.encrypt"), "garbage").unwrap();
    fs::write(hush_dir.join("encrypt.toml"), "[[[ not toml").unwrap();
    bob.write(".env", "TOKEN=bob\n");
    ada.write(".env", "TOKEN=ada\n");
    ada.hush_ok(&["encrypt"]);
    ada.git_ok(&["commit", "-m", "rotate"]);
    ada.git_ok(&["push"]);
    bob.git_ok(&["pull", "--no-edit", "--no-rebase"]);
    assert!(bob.hush_ok(&["status"]).contains("waiting"));
    assert_eq!(bob.read(".env"), "TOKEN=bob\n");
    assert_eq!(bob.read(".env.hush-incoming"), "TOKEN=ada\n");

    // State from a hush that lays it out differently is refused by name, not misread.
    assert_eq!(fs::read_to_string(hush_dir.join("version")).unwrap(), "1\n");
    fs::write(hush_dir.join("version"), "2\n").unwrap();
    let status = bob.hush(&["status"]);
    assert!(!status.status.success());
    assert!(
        status.stderr.contains("different version of hush"),
        "{}",
        status.combined()
    );
}

#[test]
fn a_hooks_path_set_after_init_is_reported() {
    let sand = Sandbox::new("hookspath");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["config", "core.hooksPath", ".githooks"]);
    let status = ada.hush_ok(&["status"]);
    assert!(status.contains("hooks: missing"), "{status}");
    assert!(status.contains("run hush init"), "{status}");
    let encrypt = ada.hush(&["encrypt"]);
    assert!(
        encrypt
            .stderr
            .contains("git will not run all of hush's hooks"),
        "{}",
        encrypt.combined()
    );
    // That folder is someone else's: hush prints the lines and writes nothing there.
    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(!ada.repo.join(".githooks").exists());
    assert_eq!(add_printed_lines(&ada, &init.stderr).len(), 6);
    ada.hush_ok(&["init"]);
    assert!(ada.hush_ok(&["status"]).contains("hooks: installed"));
}

#[test]
fn add_inside_a_submodule_is_refused_before_anything_changes() {
    let sand = Sandbox::new("submodule");
    let inner = sand.person("inner");
    inner.init_repo();
    inner.write("README", "inner\n");
    inner.commit_all("inner");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.hush_ok(&["init"]);
    ada.commit_all("hush");
    let source = inner.repo.to_string_lossy().into_owned();
    ada.git_ok(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        &source,
        "sub",
    ]);
    ada.commit_all("submodule");
    ada.write("sub/.env", "TOKEN=one\n");
    let before = ada.read("encrypt.toml");
    let added = ada.hush(&["add", "sub/.env"]);
    assert!(!added.status.success());
    assert!(
        added.stderr.contains("separate git repository"),
        "{}",
        added.combined()
    );
    assert_eq!(ada.read("encrypt.toml"), before);
    assert!(!ada.repo.join("sub/.env.encrypt").exists());
    assert!(
        ada.git_ok(&["status", "--porcelain", "--ignore-submodules"])
            .trim()
            .is_empty()
    );
}

#[test]
fn status_reports_plaintext_that_git_tracks() {
    let sand = Sandbox::new("tracked");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["add", "-f", ".env"]);
    let status = ada.hush_ok(&["status"]);
    assert!(
        status.contains("tracked by git as plaintext: run git rm --cached -- .env"),
        "{status}"
    );
}

#[test]
fn a_bad_recipient_key_and_a_typo_in_encrypt_toml_are_named() {
    let sand = Sandbox::new("config");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.hush_ok(&["init"]);
    let config = ada.read("encrypt.toml");
    ada.write(
        "encrypt.toml",
        &format!("{config}\n[[recipient]]\nname = \"ci\"\nkey = \"age1pq1nope\"\n"),
    );
    let out = ada.hush(&["status"]);
    assert!(out.stderr.contains("recipient ci"), "{}", out.combined());
    ada.write(
        "encrypt.toml",
        &format!("{config}\n[[files]]\npath = \".env\"\n"),
    );
    let out = ada.hush(&["status"]);
    assert!(out.stderr.contains("unknown field"), "{}", out.combined());
}

#[test]
fn a_damaged_identity_is_not_mistaken_for_a_missing_one() {
    let sand = Sandbox::new("identity");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    fs::write(ada.identity_file(), "# damaged\nAGE-SECRET-KEY-NOPE\n").unwrap();
    let status = ada.hush_ok(&["status"]);
    assert!(status.contains("restore it from your backup"), "{status}");
    assert!(!status.contains("no identity yet"), "{status}");
    let whoami = ada.hush(&["whoami"]);
    assert!(!whoami.status.success());
    assert!(
        fs::read_to_string(ada.identity_file())
            .unwrap()
            .contains("NOPE")
    );
}

#[test]
fn a_closed_output_pipe_is_not_a_crash() {
    let sand = Sandbox::new("pipe");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.hush_ok(&["init"]);
    let exe = env!("CARGO_BIN_EXE_hush");
    let mut child = Command::new(exe)
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(out.status.code(), Some(101));
}

#[test]
fn remove_also_clears_a_path_only_this_clone_remembers() {
    let sand = Sandbox::new("remove-list");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write("README", "r\n");
    ada.commit_all("init");
    ada.hush_ok(&["init"]);
    ada.commit_all("hush");
    ada.git_ok(&["checkout", "-b", "prod"]);
    ada.write("prod.env", "P=1\n");
    ada.hush_ok(&["add", "prod.env"]);
    ada.git_ok(&["commit", "-m", "prod"]);
    ada.git_ok(&["checkout", "main"]);
    let unknown = ada.hush(&["remove", "nothing.env"]);
    assert!(
        unknown
            .stderr
            .contains("nothing.env is not a protected file"),
        "{}",
        unknown.combined()
    );
    ada.hush_ok(&["remove", "prod.env"]);
    let exclude = fs::read_to_string(ada.repo.join(".git/info/exclude")).unwrap();
    assert!(!exclude.contains("prod.env"), "{exclude}");
    ada.git_ok(&["add", "prod.env"]);
    ada.git_ok(&["commit", "-m", "this clone no longer treats it as secret"]);
    assert!(ada.tree("HEAD").contains(&"prod.env".to_string()));
}

#[test]
fn without_hush_on_path_git_still_moves_between_existing_commits() {
    let sand = Sandbox::new("no-hush");
    let remote = sand.bare();
    let (ada, bob) = pair(&sand, &remote, "TOKEN=one\n");
    bob.git_ok(&["reset", "-q", "--hard", "origin/main"]);
    ada.write("notes.txt", "two\n");
    ada.git_ok(&["add", "notes.txt"]);
    ada.git_ok(&["commit", "-m", "notes"]);
    ada.git_ok(&["push"]);

    // None of these creates a commit, so none needs hush.
    for args in [
        &["pull", "--ff-only"][..],
        &["checkout", "-b", "x"],
        &["checkout", "main"],
        &["branch", "-D", "x"],
        &["reset", "--hard", "HEAD~1"],
        &["reset", "--hard", "origin/main"],
    ] {
        let out = bob.git_without_hush(args);
        assert!(out.status.success(), "git {args:?}\n{}", out.combined());
    }
    // A new commit does need hush, and the refusal says which hook and why.
    bob.write("notes.txt", "three\n");
    let out = bob.git_without_hush(&["commit", "--no-verify", "-am", "unchecked"]);
    assert!(!out.status.success(), "{}", out.combined());
    assert!(
        out.stderr
            .contains("hush is not on PATH, so new commits cannot go on"),
        "{}",
        out.combined()
    );
    assert_eq!(
        bob.git_ok(&["rev-parse", "HEAD"]),
        bob.git_ok(&["rev-parse", "origin/main"])
    );
}

#[test]
fn g3_a_file_declaring_every_recipient_but_sealed_to_fewer_is_refused() {
    let sand = Sandbox::new("g3stanza");
    let remote = sand.bare();
    let (alice, _bob) = pair(&sand, &remote, "TOKEN=one\n");
    // The header line of the current file (alice and bob) over the age body of the first
    // one, which only alice can open.
    let both = alice.blob("HEAD:.env.encrypt");
    let alone = alice.blob("HEAD~1:.env.encrypt");
    let header_end = both.iter().position(|&b| b == b'\n').unwrap() + 1;
    let body_start = alone.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut forged = both[..header_end].to_vec();
    forged.extend_from_slice(&alone[body_start..]);
    fs::write(alice.repo.join(".env.encrypt"), forged).unwrap();
    alice.git_ok(&["add", ".env.encrypt"]);
    let refused = alice.git(&["commit", "--no-verify", "-m", "forged"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused
            .stderr
            .contains("is not sealed to exactly the recipients in encrypt.toml"),
        "{}",
        refused.combined()
    );
}

#[test]
fn a_deleted_state_folder_is_rebuilt_with_every_path_the_history_protected() {
    let sand = Sandbox::new("rebuild");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.write("old.env", "OLD=1\n");
    alice.hush_ok(&["add", "old.env"]);
    alice.git_ok(&["commit", "-m", "protect old"]);
    // A later commit stops listing old.env, so only the history still names it.
    let mut config = alice.read("encrypt.toml");
    config = config.replace("[[file]]\npath = \"old.env\"\n", "");
    assert!(!config.contains("old.env"), "{config}");
    alice.write("encrypt.toml", &config);
    alice.git_ok(&["rm", "-q", "--cached", "old.env.encrypt"]);
    alice.git_ok(&["add", "encrypt.toml"]);
    alice.git_ok(&["commit", "--no-verify", "-m", "drop old.env from the list"]);

    fs::remove_dir_all(alice.repo.join(".git/hush")).unwrap();
    alice.hush_ok(&["decrypt"]);
    let list = fs::read_to_string(alice.repo.join(".git/hush/protected")).unwrap();
    assert!(list.lines().any(|line| line == ".env"), "{list}");
    assert!(list.lines().any(|line| line == "old.env"), "{list}");
}

#[test]
fn g1_a_commit_a_tag_or_the_stash_reached_first_is_still_checked() {
    let sand = Sandbox::new("tagstash");
    let remote = sand.bare();
    let (alice, _bob) = pair(&sand, &remote, "TOKEN=one\n");
    let head = alice.git_ok(&["rev-parse", "HEAD"]);

    // A commit made with plumbing and tagged: moving a branch onto it is checked.
    alice.git_ok(&["add", "-f", ".env"]);
    let tree = alice.git_ok(&["write-tree"]);
    let crafted = alice.git_ok(&["commit-tree", tree.trim(), "-p", "HEAD", "-m", "leak"]);
    alice.git_ok(&["reset", "-q"]);
    alice.git_ok(&["tag", "t1", crafted.trim()]);
    for args in [
        &["reset", "--hard", "t1"][..],
        &["merge", "--ff-only", "t1"],
    ] {
        let out = alice.git(args);
        assert!(!out.status.success(), "git {args:?}\n{}", out.combined());
        assert!(
            out.stderr.contains(".env is protected plaintext"),
            "{}",
            out.combined()
        );
        assert!(
            out.stderr.contains("No branch was moved"),
            "{}",
            out.combined()
        );
        assert_eq!(alice.git_ok(&["rev-parse", "HEAD"]), head);
    }
    // git changes the files before it moves the branch; the message says how to undo that.
    alice.git_ok(&["reset", "-q"]);
    alice.git_ok(&["checkout", "--", "."]);

    // `git stash --all` keeps the plaintext in a stash commit; a branch made from it is checked.
    alice.write(".env", "TOKEN=stashed\n");
    alice.git_ok(&["stash", "push", "--all", "-q"]);
    let checkout = alice.git(&["checkout", "-b", "leakbr", "stash@{0}^3"]);
    assert!(!checkout.status.success(), "{}", checkout.combined());
    // The refused checkout left the stash's files in place, as git does; put them back.
    alice.git_ok(&["reset", "-q"]);
    alice.git_ok(&["checkout", "--", "."]);
    fs::remove_file(alice.repo.join(".env")).unwrap();
    let branch = alice.git(&["branch", "rescue", "stash@{0}"]);
    assert!(!branch.status.success(), "{}", branch.combined());
    assert!(
        branch
            .stderr
            .contains("refusing to put these commits on refs/heads/rescue"),
        "{}",
        branch.combined()
    );
    assert!(
        !branch.stderr.contains("refusing to commit"),
        "{}",
        branch.combined()
    );
    let branches = alice.git_ok(&["branch", "--list"]);
    assert!(
        !branches.contains("leakbr") && !branches.contains("rescue"),
        "{branches}"
    );
    alice.git_ok(&["stash", "pop", "-q"]);
    assert_eq!(alice.read(".env"), "TOKEN=stashed\n");
}

#[test]
fn g1_plaintext_from_before_hush_is_refused_on_a_new_orphan_branch() {
    let sand = Sandbox::new("ghpages");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(".env", "TOKEN=old-unrotated\n");
    ada.commit_all("early");
    ada.git_ok(&["tag", "v0.1"]);
    ada.hush_ok(&["init"]);
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect .env"]);
    ada.git_ok(&["checkout", "--orphan", "gh-pages"]);
    ada.git_ok(&["rm", "-rfq", "--cached", "."]);
    ada.write("index.html", "site\n");
    ada.git_ok(&["add", "index.html"]);
    ada.git_ok(&["add", "-f", ".env"]);
    let site = ada.git(&["commit", "-m", "site"]);
    assert!(!site.status.success(), "{}", site.combined());
    assert!(
        site.stderr.contains(".env is protected plaintext"),
        "{}",
        site.combined()
    );
    let site = ada.git(&["commit", "--no-verify", "-m", "site"]);
    assert!(!site.status.success(), "{}", site.combined());
}

#[test]
fn g1_fetching_a_plaintext_commit_into_a_branch_says_what_happened() {
    let sand = Sandbox::new("fetchleak");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=one\n");
    // Someone pushes a branch whose commit tracks .env, from a clone without hush's hooks.
    alice.git_ok(&["checkout", "-b", "leak"]);
    alice.git_ok(&["add", "-f", ".env"]);
    alice.git_ok(&["-c", "core.hooksPath=/dev/null", "commit", "-m", "leak"]);
    alice.git_ok(&["-c", "core.hooksPath=/dev/null", "push", "origin", "leak"]);

    let fetched = bob.git(&["fetch", "origin", "leak:leak"]);
    assert!(!fetched.status.success(), "{}", fetched.combined());
    assert!(
        fetched
            .stderr
            .contains("refusing to put these commits on refs/heads/leak"),
        "{}",
        fetched.combined()
    );
    assert!(
        fetched
            .stderr
            .contains("fetched into a remote-tracking branch"),
        "{}",
        fetched.combined()
    );
    assert!(
        !fetched.stderr.contains("refusing to commit"),
        "{}",
        fetched.combined()
    );
    // What a remote-tracking branch already holds is the remote's history: not checked again.
    bob.git_ok(&["fetch", "origin"]);
    bob.git_ok(&["branch", "leak2", "origin/leak"]);
}

/// A team whose committed `.githooks` blocks run under `set -e`, as husky runs them, and who
/// protect `names`; returns a teammate's clone where hush init never ran.
fn committed_hooks_team(sand: &Sandbox, names: &[&str]) -> Person {
    let remote = sand.bare();
    let ada = sand.person("ada");
    ada.init_repo();
    ada.git_ok(&["config", "core.hooksPath", ".githooks"]);
    let init = ada.hush(&["init"]);
    for path in add_printed_lines(&ada, &init.stderr) {
        let text = fs::read_to_string(&path).unwrap();
        fs::write(
            &path,
            text.replacen("#!/bin/sh\n", "#!/bin/sh\nset -e\n", 1),
        )
        .unwrap();
    }
    ada.hush_ok(&["init"]);
    for name in names {
        if let Some((dir, _)) = name.rsplit_once('/') {
            fs::create_dir_all(ada.repo.join(dir)).unwrap();
        }
        ada.write(name, "TOKEN=one\n");
        ada.hush_ok(&["add", name]);
    }
    ada.git_ok(&["add", ".githooks"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-q", "-u", "origin", "main"]);
    let bob = sand.person("bob");
    bob.clone_from(sand, &remote);
    bob.git_ok(&["config", "core.hooksPath", ".githooks"]);
    bob
}

/// A clone where hush init never ran, as in a CI job, with committed hooks: with hush on
/// PATH, the hooks refuse at least what the committed blocks refuse without it, and a
/// commit writes no hush state.
#[test]
fn a_clone_without_hush_init_refuses_at_least_what_one_without_hush_does() {
    let sand = Sandbox::new("no-init");
    // git prints the last two quoted, so the blocks must compare git's quoted forms. Windows
    // file names cannot hold either character.
    let mut names = vec![".env", "cfg/sp ace.env"];
    if cfg!(unix) {
        names.extend(["q\"t.env", "ta\tb.env"]);
    }
    let bob = committed_hooks_team(&sand, &names);
    let no_hooks = sand.root.join("no-hooks");
    fs::create_dir_all(&no_hooks).unwrap();
    let hooks_off = format!("core.hooksPath={}", no_hooks.display());
    bob.write("notes.txt", "n\n");
    bob.git_ok(&["add", "notes.txt"]);
    bob.git_ok(&["commit", "-q", "-m", "notes"]);
    bob.git_ok(&["tag", "notes"]);
    // Updates that add no commit go through without hush.
    for args in [
        &["branch", "side"][..],
        &["branch", "-D", "side"],
        &["tag", "-d", "notes"],
        &["tag", "notes"],
    ] {
        let out = bob.git_without_hush(args);
        assert!(out.status.success(), "{args:?}\n{}", out.combined());
    }

    // encrypt.toml without .env, to stage in the commit that adds it.
    let unlisted = sand.root.join("unlisted.toml");
    fs::write(
        &unlisted,
        bob.read("encrypt.toml")
            .replace("[[file]]\npath = \".env\"\n", ""),
    )
    .unwrap();
    assert!(!fs::read_to_string(&unlisted).unwrap().contains("\".env\""));
    let unlisted_id = bob.git_ok(&["hash-object", "-w", &unlisted.to_string_lossy()]);
    let unlisted_entry = format!("100644,{},encrypt.toml", unlisted_id.trim());

    // Each case: git commands run with hooks off, then the plaintext file to stage.
    let mut cases: Vec<(&str, Vec<Vec<&str>>, &str)> = vec![
        ("plain", vec![], ".env"),
        ("space", vec![], "cfg/sp ace.env"),
        (
            ".encrypt unstaged in the same commit",
            vec![vec!["rm", "-q", "--cached", ".env.encrypt"]],
            ".env",
        ),
        (
            ".encrypt and the encrypt.toml line removed in the same commit",
            vec![
                vec!["rm", "-q", "--cached", ".env.encrypt"],
                vec!["update-index", "--cacheinfo", &unlisted_entry],
                vec!["checkout", "--", "encrypt.toml"],
            ],
            ".env",
        ),
        (
            ".encrypt deleted in an earlier commit",
            vec![
                vec!["rm", "-q", ".env.encrypt"],
                vec!["-c", &hooks_off, "commit", "-q", "-m", "rm"],
            ],
            ".env",
        ),
        (
            ".encrypt renamed in an earlier commit",
            vec![
                vec!["mv", ".env.encrypt", "old.encrypt"],
                vec!["-c", &hooks_off, "commit", "-q", "-m", "mv"],
            ],
            ".env",
        ),
        (
            "a new orphan branch, encrypt.toml only in the work tree",
            vec![
                vec!["checkout", "-q", "--orphan", "pages"],
                vec!["rm", "-r", "-q", "--cached", "."],
            ],
            ".env",
        ),
        (
            "other case where git ignores case",
            vec![vec!["config", "core.ignorecase", "true"]],
            ".ENV",
        ),
    ];
    if cfg!(unix) {
        cases.extend([("quote", vec![], "q\"t.env"), ("tab", vec![], "ta\tb.env")]);
    }
    for (case, setup, file) in &cases {
        for with_hush in [true, false] {
            for no_verify in [false, true] {
                for args in setup {
                    bob.git_ok(args);
                }
                bob.write(file, "TOKEN=leaked\n");
                bob.git_ok(&["add", "-f", "--", file]);
                let mut args = vec!["commit", "-q", "-m", "leak"];
                if no_verify {
                    args.push("--no-verify");
                }
                let out = if with_hush {
                    bob.git(&args)
                } else {
                    bob.git_without_hush(&args)
                };
                let label = format!("{case}, hush on PATH: {with_hush}, {args:?}");
                assert!(!out.status.success(), "{label}\n{}", out.combined());
                // The commit hook refuses, or with --no-verify the guard does.
                let by = match (with_hush, no_verify) {
                    (true, false) => "then commit again.",
                    (true, true) => "then commit again (git commit -c",
                    (false, false) => "so this commit is refused",
                    (false, true) => "so new commits cannot go on",
                };
                for said in ["protected plaintext", by] {
                    assert!(out.stderr.contains(said), "{label}\n{}", out.combined());
                }
                bob.git_ok(&["config", "core.ignorecase", "false"]);
                bob.git_ok(&["checkout", "-q", "-f", "main"]);
                bob.git(&["branch", "-q", "-D", "pages"]);
                bob.git_ok(&["reset", "-q", "--hard", "notes"]);
                bob.git_ok(&["clean", "-q", "-f", "-d", "-x"]);
            }
        }
    }
    // Its hooks wrote nothing, and only hush init sets a clone up: state another hush
    // command left does not make commits without hush fail.
    assert!(!bob.repo.join(".git/hush").exists());
    fs::create_dir_all(bob.repo.join(".git/hush")).unwrap();
    for with_hush in [false, true] {
        bob.write("notes.txt", &format!("{with_hush}\n"));
        let args = ["commit", "-q", "-am", "more notes"];
        let commit = if with_hush {
            bob.git(&args)
        } else {
            bob.git_without_hush(&args)
        };
        assert!(commit.status.success(), "{}", commit.combined());
        assert!(!bob.repo.join(".git/hush/protected").exists());
    }
}

/// The command a refusal says to run unstages the file when pasted into a shell, with hush
/// (its own wording) and without it (the committed blocks), from the commit hook and the guard:
/// for a name with a space and a tab, which git prints quoted, and one with a space and an
/// apostrophe, which it does not.
#[cfg(unix)]
#[test]
fn the_unstage_command_in_a_refusal_works_for_names_a_shell_would_split() {
    let sand = Sandbox::new("advice");
    let names = ["my db\tcopy.env", "it's my.env"];
    let bob = committed_hooks_team(&sand, &names);
    for (name, with_hush) in names
        .iter()
        .flat_map(|name| [(*name, true), (*name, false)])
    {
        for no_verify in [false, true] {
            bob.write(name, "TOKEN=leaked\n");
            bob.git_ok(&["add", "-f", "--", name]);
            let mut args = vec!["commit", "-q", "-m", "leak"];
            if no_verify {
                args.push("--no-verify");
            }
            let out = if with_hush {
                bob.git(&args)
            } else {
                bob.git_without_hush(&args)
            };
            let label = format!(
                "{name:?}, hush on PATH: {with_hush}, {args:?}\n{}",
                out.combined()
            );
            assert!(!out.status.success(), "{label}");
            let (_, rest) = out.stderr.split_once("git rm --cached -- ").expect(&label);
            let word = rest.lines().next().unwrap();
            let word = word.split(" (or,").next().unwrap();
            let word = word.split(", then commit again").next().unwrap();
            let pasted = Command::new("bash")
                .arg("-c")
                .arg(format!("git rm -q --cached -- {word}"))
                .current_dir(&bob.repo)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .output()
                .unwrap();
            assert!(pasted.status.success(), "{word}\n{label}\n{pasted:?}");
            assert_eq!(bob.git_ok(&["ls-files", "--", name]), "", "{word}\n{label}");
        }
    }
}

/// Without hush, a commit the committed blocks could not check is refused: the list of
/// protected names was not written (a failing sed), or grep failed (exit 2) rather than finding
/// no match. Both the commit hook and the guard (`--no-verify`).
#[cfg(unix)]
#[test]
fn a_commit_the_blocks_could_not_check_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let sand = Sandbox::new("unchecked");
    let bob = committed_hooks_team(&sand, &[".env"]);
    let fake = sand.root.join("fake-tools");
    fs::create_dir_all(&fake).unwrap();
    bob.add_tools(&fake);
    bob.write("notes.txt", "n\n");
    bob.git_ok(&["add", "notes.txt"]);
    let head = bob.git_ok(&["rev-parse", "HEAD"]);
    for (tool, status) in [("sed", 4), ("grep", 2)] {
        let script = fake.join(tool);
        fs::write(&script, format!("#!/bin/sh\nexit {status}\n")).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        for (args, said) in [
            (
                &["commit", "-q", "-m", "notes"][..],
                "could not check the staged files",
            ),
            (
                &["commit", "-q", "-m", "notes", "--no-verify"],
                "so new commits cannot go on",
            ),
        ] {
            let out = bob.git_without_hush(args);
            let label = format!("{tool} exits {status}, {args:?}\n{}", out.combined());
            assert!(!out.status.success(), "{label}");
            assert!(out.stderr.contains(said), "{label}");
            assert!(out.stderr.contains("hush: could not check "), "{label}");
            assert_eq!(bob.git_ok(&["rev-parse", "HEAD"]), head, "{label}");
        }
        fs::remove_file(&script).unwrap();
    }
    // With the tools working again, the same commit goes through.
    let out = bob.git_without_hush(&["commit", "-q", "-m", "notes"]);
    assert!(out.status.success(), "{}", out.combined());
}

/// Without hush, the committed blocks check a commit of thousands of new files with one
/// pass, not a process per file.
#[test]
fn a_large_commit_without_hush_stays_fast() {
    let sand = Sandbox::new("large");
    let bob = committed_hooks_team(&sand, &[".env"]);
    fs::create_dir_all(bob.repo.join("gen")).unwrap();
    for i in 0..5000 {
        fs::write(bob.repo.join(format!("gen/f{i}.txt")), format!("{i}\n")).unwrap();
    }
    bob.git_ok(&["add", "gen"]);
    let start = std::time::Instant::now();
    let commit = bob.git_without_hush(&["commit", "-q", "-m", "generated"]);
    let took = start.elapsed();
    assert!(commit.status.success(), "{}", commit.combined());
    // Generous: one process per file took 15 s here, one pass about 0.1 s.
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}
