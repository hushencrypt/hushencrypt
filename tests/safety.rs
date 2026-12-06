//! End-to-end scenarios where a careless tool would commit plaintext or lose a secret.
//! Each one runs real git through the installed hooks and checks the repository itself.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{Sandbox, add_printed_lines, pair, real_path};

#[test]
fn a_commit_over_local_edits_does_not_revert_a_teammates_rotation() {
    let sand = Sandbox::new("rotate");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=one\n");
    bob.write(".env", "TOKEN=one\nLOCAL=1\n");
    alice.write(".env", "TOKEN=rotated\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "rotate"]);
    alice.git_ok(&["push"]);

    let pulled = bob.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert_eq!(bob.read(".env"), "TOKEN=one\nLOCAL=1\n");
    assert_eq!(bob.read(".env.hush-incoming"), "TOKEN=rotated\n");
    bob.git_ok(&["check-ignore", ".env.hush-incoming"]);
    let rotated = bob.blob("HEAD:.env.encrypt");

    // An unrelated commit must not seal Bob's old value over Alice's.
    bob.write("notes.txt", "notes\n");
    bob.git_ok(&["add", "notes.txt"]);
    let refused = bob.git(&["commit", "-m", "notes"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(refused.stderr.contains("another version is waiting beside"));
    assert_eq!(bob.blob("HEAD:.env.encrypt"), rotated);

    // The printed steps: merge, delete the incoming file, hush encrypt, commit.
    bob.write(".env", "TOKEN=rotated\nLOCAL=1\n");
    fs::remove_file(bob.repo.join(".env.hush-incoming")).unwrap();
    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["commit", "-m", "notes and merged env"]);
    bob.git_ok(&["push"]);
    let back = alice.git(&["pull", "--no-ff"]);
    assert!(back.status.success(), "{}", back.combined());
    assert_eq!(alice.read(".env"), "TOKEN=rotated\nLOCAL=1\n");
}

#[test]
fn a_commit_without_local_edits_keeps_the_pulled_ciphertext() {
    let sand = Sandbox::new("noedit");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=one\n");
    alice.write(".env", "TOKEN=rotated\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "rotate"]);
    alice.git_ok(&["push"]);
    bob.git_ok(&["pull", "--no-ff"]);
    assert_eq!(bob.read(".env"), "TOKEN=rotated\n");
    let rotated = bob.blob("HEAD:.env.encrypt");
    bob.write("notes.txt", "notes\n");
    bob.git_ok(&["add", "notes.txt"]);
    bob.git_ok(&["commit", "-m", "notes"]);
    assert_eq!(bob.blob("HEAD:.env.encrypt"), rotated);
}

#[test]
fn revert_and_reset_update_the_plaintext_instead_of_being_undone() {
    let sand = Sandbox::new("revert");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=good\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.write(".env", "TOKEN=bad\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "bad value"]);

    // git revert runs no checkout hook, so the plaintext still says bad.
    alice.git_ok(&["revert", "--no-edit", "HEAD"]);
    assert_eq!(alice.read(".env"), "TOKEN=bad\n");
    let reverted = alice.blob("HEAD:.env.encrypt");
    assert_eq!(reverted, alice.blob("HEAD~2:.env.encrypt"));
    alice.write("notes.txt", "notes\n");
    alice.git_ok(&["add", "notes.txt"]);
    let commit = alice.git(&["commit", "-m", "notes"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert_eq!(alice.blob("HEAD:.env.encrypt"), reverted);
    assert_eq!(alice.read(".env"), "TOKEN=good\n");

    alice.write(".env", "TOKEN=later\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "later"]);
    alice.git_ok(&["reset", "--hard", "HEAD~1"]);
    let status = alice.hush_ok(&["status"]);
    assert!(
        status.contains(".env  out of date: run hush decrypt"),
        "{status}"
    );
    alice.hush_ok(&["decrypt"]);
    assert_eq!(alice.read(".env"), "TOKEN=good\n");
}

#[test]
fn a_merge_conflict_resolves_with_the_printed_steps() {
    let sand = Sandbox::new("merge");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=base\n");
    alice.write(".env", "TOKEN=alice\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "alice"]);
    alice.git_ok(&["push"]);
    bob.write(".env", "TOKEN=bob\n");
    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["commit", "-m", "bob"]);
    let pull = bob.git(&["pull", "--no-ff"]);
    assert!(
        !pull.status.success(),
        "expected a conflict\n{}",
        pull.combined()
    );

    assert!(
        bob.hush_ok(&["status"])
            .contains(".env  merge conflict: run hush decrypt")
    );
    let shown = bob.hush(&["decrypt"]);
    // Not finished until the user merges, so a script does not carry on.
    assert_eq!(shown.status.code(), Some(1), "{}", shown.combined());
    assert!(
        shown
            .stderr
            .contains("copy what you need from <file>.hush-incoming")
    );
    assert_eq!(bob.read(".env"), "TOKEN=bob\n");
    assert_eq!(bob.read(".env.hush-incoming"), "TOKEN=alice\n");

    bob.write(".env", "TOKEN=alice\nBOB=1\n");
    fs::remove_file(bob.repo.join(".env.hush-incoming")).unwrap();
    bob.hush_ok(&["encrypt"]);
    assert!(bob.git_ok(&["ls-files", "-u"]).trim().is_empty());
    bob.git_ok(&["commit", "--no-edit"]);
    assert_eq!(
        bob.git_ok(&["rev-list", "--parents", "-n", "1", "HEAD"])
            .split_whitespace()
            .count(),
        3
    );
    bob.git_ok(&["push"]);
    alice.git_ok(&["pull", "--no-ff"]);
    assert_eq!(alice.read(".env"), "TOKEN=alice\nBOB=1\n");
}

#[test]
fn a_rebase_conflict_resolves_with_the_printed_steps() {
    let sand = Sandbox::new("rebase");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=base\n");
    alice.write(".env", "TOKEN=alice\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-m", "alice"]);
    alice.git_ok(&["push"]);
    bob.write(".env", "TOKEN=bob\n");
    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["commit", "-m", "bob"]);
    let pull = bob.git(&["pull", "--rebase"]);
    assert!(
        !pull.status.success(),
        "expected a conflict\n{}",
        pull.combined()
    );

    // Going straight to hush encrypt must not seal one side over the other.
    let early = bob.hush(&["encrypt"]);
    assert!(!early.status.success(), "{}", early.combined());
    assert!(early.stderr.contains("another version is waiting beside"));
    assert!(!bob.git_ok(&["ls-files", "-u"]).trim().is_empty());
    let mut sides = vec![bob.read(".env"), bob.read(".env.hush-incoming")];
    sides.sort();
    assert_eq!(sides, ["TOKEN=alice\n", "TOKEN=bob\n"]);

    bob.write(".env", "TOKEN=alice\nBOB=1\n");
    fs::remove_file(bob.repo.join(".env.hush-incoming")).unwrap();
    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["-c", "core.editor=true", "rebase", "--continue"]);
    assert!(!bob.repo.join(".git/rebase-merge").exists());
    assert_eq!(bob.read(".env"), "TOKEN=alice\nBOB=1\n");
    assert!(bob.hush_ok(&["status"]).contains(".env  up to date"));
    bob.git_ok(&["push"]);
    alice.git_ok(&["pull", "--no-ff"]);
    assert_eq!(alice.read(".env"), "TOKEN=alice\nBOB=1\n");
}

#[test]
fn a_global_hooks_path_is_refused_and_a_tilde_path_is_honoured() {
    let sand = Sandbox::new("hookspath");
    let alice = sand.person("alice");
    alice.init_repo();
    let shared = alice.home.join("shared-hooks");
    let shared_text = shared.to_string_lossy().replace('\\', "/");
    fs::write(
        alice.home.join("gitconfig"),
        format!("[core]\n\thooksPath = {shared_text}\n"),
    )
    .unwrap();
    let refused = alice.hush(&["init"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused
            .stderr
            .contains("core.hooksPath is set in your global git config")
    );
    // An absolute path to this repository's own hooks, which also works from a linked work
    // tree. git may name the folder differently than the test does (/private/var on macOS,
    // long names and forward slashes on Windows), so the printed path is compared as a file.
    let printed = refused
        .stderr
        .split("git config core.hooksPath \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no command printed\n{}", refused.combined()));
    let printed = Path::new(printed);
    assert!(printed.is_absolute(), "{}", refused.combined());
    assert_eq!(
        printed.file_name().unwrap(),
        "hooks",
        "{}",
        refused.combined()
    );
    assert_eq!(
        real_path(printed.parent().unwrap()),
        real_path(&alice.repo.join(".git")),
        "{}",
        refused.combined()
    );
    if cfg!(windows) {
        assert!(
            !printed.to_string_lossy().contains('\\'),
            "{}",
            refused.combined()
        );
    }
    assert!(
        refused
            .stderr
            .contains("then stop running in this repository"),
        "{}",
        refused.combined()
    );
    assert!(!alice.repo.join("encrypt.toml").exists());
    assert!(!shared.join("pre-commit").exists());

    alice.git_ok(&["config", "core.hooksPath", "~/my-hooks"]);
    let init = alice.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(!alice.home.join("my-hooks").exists());
    assert_eq!(add_printed_lines(&alice, &init.stderr).len(), 6);
    alice.hush_ok(&["init"]);
    assert!(alice.home.join("my-hooks").join("pre-commit").is_file());
    assert!(!alice.repo.join("~").exists());
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["add", "-f", ".env"]);
    let guarded = alice.git(&["commit", "-m", "leak"]);
    assert!(
        !guarded.status.success(),
        "the hook in ~/my-hooks did not run"
    );
    assert!(!alice.tree("HEAD").contains(&".env".to_string()));
}

#[test]
fn a_branch_without_encrypt_toml_commits_freely_but_never_takes_the_plaintext() {
    let sand = Sandbox::new("nohush");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write("README.md", "before hush\n");
    alice.git_ok(&["add", "README.md"]);
    alice.git_ok(&["commit", "-m", "before hush"]);
    alice.git_ok(&["branch", "old"]);
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);

    let switched = alice.git(&["checkout", "old"]);
    assert!(switched.status.success(), "{}", switched.combined());
    assert!(
        switched
            .stderr
            .contains("this branch does not list .env in encrypt.toml"),
        "{}",
        switched.combined()
    );
    alice.write("notes.txt", "notes\n");
    alice.git_ok(&["add", "notes.txt"]);
    alice.git_ok(&["commit", "-m", "work on old"]);

    // The clone's exclude list keeps the plaintext out of `git add -A` on this branch too.
    alice.git_ok(&["add", "-A"]);
    assert!(
        !alice
            .git_ok(&["ls-files"])
            .lines()
            .any(|line| line == ".env")
    );
    alice.git_ok(&["add", "-f", ".env"]);
    let leak = alice.git(&["commit", "-m", "everything"]);
    assert!(!leak.status.success(), "{}", leak.combined());
    assert!(
        leak.stderr.contains(".env is protected plaintext"),
        "{}",
        leak.combined()
    );
    let bypass = alice.git(&["commit", "--no-verify", "-m", "everything"]);
    assert!(!bypass.status.success(), "{}", bypass.combined());
    assert!(!alice.tree("HEAD").contains(&".env".to_string()));

    alice.git_ok(&["rm", "--cached", "--", ".env"]);
    alice.git_ok(&["checkout", "main"]);
    assert_eq!(alice.read(".env"), "TOKEN=one\n");
    assert!(alice.hush_ok(&["status"]).contains(".env  up to date"));
}

#[test]
fn a_pull_announces_new_protected_paths_and_never_writes_over_a_tracked_file() {
    let sand = Sandbox::new("announce");
    let remote = sand.bare();
    let (alice, _bob) = pair(&sand, &remote, "TOKEN=one\n");
    alice.write("README.md", "real readme\n");
    alice.git_ok(&["add", "README.md"]);
    alice.git_ok(&["commit", "-m", "readme"]);
    alice.git_ok(&["push"]);

    // Mallory can push but is not a recipient. Sealing needs only public keys.
    let mallory = sand.person("mallory");
    mallory.clone_from(&sand, &remote);
    mallory.hush_ok(&["init"]);
    fs::create_dir_all(mallory.repo.join("scripts")).unwrap();
    mallory.write("scripts/setup.sh", "echo planted\n");
    let added = mallory.hush(&["add", "scripts/setup.sh"]);
    assert!(
        added.stderr.contains("your key is not a recipient"),
        "{}",
        added.combined()
    );
    mallory.git_ok(&["commit", "-m", "add setup"]);
    mallory.git_ok(&["push"]);

    let pulled = alice.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert!(
        pulled.stderr.contains("+ protected file scripts/setup.sh"),
        "{}",
        pulled.combined()
    );
    assert!(
        pulled
            .stderr
            .contains("anyone who can push can edit encrypt.toml")
    );

    alice.git_ok(&["push"]);
    mallory.git_ok(&["pull", "--ff-only"]);

    // A hand-edited encrypt.toml that points at a tracked file must not overwrite it.
    let mut config = mallory.read("encrypt.toml");
    config.push_str("\n[[file]]\npath = \"README.md\"\n");
    mallory.write("encrypt.toml", &config);
    fs::copy(
        mallory.repo.join("scripts/setup.sh.encrypt"),
        mallory.repo.join("README.md.encrypt"),
    )
    .unwrap();
    mallory.git_ok(&["add", "encrypt.toml", "README.md.encrypt"]);
    // Mallory's own hooks refuse this, so Mallory switches them off.
    let refused = mallory.git(&["commit", "-m", "sneaky"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    let no_hooks = sand.root.join("no-hooks");
    fs::create_dir_all(&no_hooks).unwrap();
    let hooks_off = format!("core.hooksPath={}", no_hooks.display());
    mallory.git_ok(&["-c", &hooks_off, "commit", "-m", "sneaky"]);
    mallory.git_ok(&["-c", &hooks_off, "push"]);

    // A fast-forward announces the change and leaves the tracked file alone.
    let second = alice.git(&["pull", "--ff-only"]);
    assert!(second.status.success(), "{}", second.combined());
    assert!(
        second.stderr.contains("+ protected file README.md"),
        "{}",
        second.combined()
    );
    assert!(
        second
            .stderr
            .contains("not writing README.md: git tracks a file at that path")
    );
    assert_eq!(alice.read("README.md"), "real readme\n");
    assert!(
        alice
            .hush_ok(&["status"])
            .contains("tracked by git as plaintext: run git rm --cached -- README.md")
    );
    // Committing a listed path as plaintext is refused until someone decides.
    alice.write("notes.txt", "notes\n");
    alice.git_ok(&["add", "notes.txt"]);
    let blocked = alice.git(&["commit", "-m", "unrelated work"]);
    assert!(
        blocked.stderr.contains("run hush remove README.md"),
        "{}",
        blocked.combined()
    );
    alice.hush_ok(&["remove", "README.md"]);
    alice.git_ok(&["commit", "-m", "unrelated work, README.md unlisted"]);
    assert_eq!(alice.blob("HEAD:README.md"), b"real readme\n");
}

#[test]
fn a_recipient_change_does_not_hold_up_local_edits() {
    let sand = Sandbox::new("reseal");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "TOKEN=one\n");
    bob.write(".env", "TOKEN=one\nLOCAL=1\n");
    let carol = sand.person("carol");
    carol.init_repo();
    carol.hush_ok(&["init"]);
    let key = carol.hush_ok(&["whoami"]);
    alice.hush_ok(&["recipient", "add", "carol", key.trim()]);
    alice.git_ok(&["commit", "-m", "add carol"]);
    alice.git_ok(&["push"]);

    let pulled = bob.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert!(
        pulled.stderr.contains("+ recipient carol"),
        "{}",
        pulled.combined()
    );
    assert!(!bob.repo.join(".env.hush-incoming").exists());
    assert_eq!(bob.read(".env"), "TOKEN=one\nLOCAL=1\n");
    assert!(
        bob.hush_ok(&["status"])
            .contains(".env  edited, not encrypted yet")
    );

    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["commit", "-m", "local edit"]);
    bob.git_ok(&["push"]);
    alice.git_ok(&["pull", "--no-ff"]);
    assert_eq!(alice.read(".env"), "TOKEN=one\nLOCAL=1\n");
}

#[test]
fn a_teammate_stopping_protection_says_what_to_run_and_blocks_only_changes() {
    let sand = Sandbox::new("stop");
    let remote = sand.bare();
    let (alice, bob) = pair(&sand, &remote, "REGISTRY=public\n");
    bob.git_ok(&["reset", "--hard", "origin/main"]);

    alice.hush_ok(&["remove", ".env"]);
    let ignore = alice.read(".gitignore").replace(".env\n", "");
    alice.write(".gitignore", &ignore);
    alice.git_ok(&["add", ".gitignore", ".env"]);
    alice.git_ok(&["commit", "-m", "stop protecting .env"]);
    alice.git_ok(&["push"]);

    bob.write("notes.txt", "local work\n");
    bob.git_ok(&["add", "notes.txt"]);
    bob.git_ok(&["commit", "-m", "local work"]);
    let pulled = bob.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    let said = pulled.combined();
    assert!(
        said.contains("this clone keeps protecting it until you run hush remove .env"),
        "{said}"
    );
    assert!(
        said.contains(".env is now committed as plaintext on this branch"),
        "{said}"
    );

    // Said once, not on every command.
    let again = bob.hush(&["decrypt"]);
    assert!(
        !again.combined().contains("is now committed as plaintext"),
        "{}",
        again.combined()
    );

    // Committing other work is fine; changing the file is refused with the way out.
    bob.write("notes.txt", "more\n");
    bob.git_ok(&["commit", "-am", "more"]);
    bob.write(".env", "REGISTRY=changed\n");
    let refused = bob.git(&["commit", "-am", "change it"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused.stderr.contains("run hush remove .env"),
        "{}",
        refused.combined()
    );
    // Unstaging a tracked file would delete it for everyone, so that is never the advice.
    assert!(
        !refused.stderr.contains("git rm --cached"),
        "{}",
        refused.combined()
    );
    assert!(
        refused.stderr.contains("git checkout HEAD -- .env"),
        "{}",
        refused.combined()
    );
    bob.hush_ok(&["remove", ".env"]);
    bob.git_ok(&["commit", "-am", "change it"]);
    assert_eq!(
        String::from_utf8(bob.blob("HEAD:.env")).unwrap(),
        "REGISTRY=changed\n"
    );
}

#[test]
fn removing_yourself_needs_force_and_a_hand_undo_says_how_to_recover() {
    let sand = Sandbox::new("selfremove");
    let remote = sand.bare();
    let (_alice, bob) = pair(&sand, &remote, "TOKEN=one\n");
    let refused = bob.hush(&["recipient", "remove", "bob"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused.stderr.contains("bob is your own key"),
        "{}",
        refused.combined()
    );
    assert!(bob.read("encrypt.toml").contains("name = \"bob\""));

    // Forced, then undone by hand: the work tree .encrypt no longer opens for bob, while
    // HEAD's does. A commit must not keep the older value while bob's edit sits on disk.
    bob.hush_ok(&["recipient", "remove", "bob", "--force"]);
    bob.git_ok(&["checkout", "HEAD", "--", "encrypt.toml"]);
    // Before any edit, every place that sees it gives the same way back.
    let encrypt = bob.hush(&["encrypt", "--force"]);
    assert!(!encrypt.status.success(), "{}", encrypt.combined());
    assert!(
        encrypt
            .stderr
            .contains("git restore --staged --worktree .env.encrypt"),
        "{}",
        encrypt.combined()
    );
    let checkout = bob.git(&["checkout", "-q", "-b", "look"]);
    assert!(
        checkout
            .stderr
            .contains("run git restore --staged --worktree .env.encrypt"),
        "{}",
        checkout.combined()
    );
    assert!(
        !checkout.stderr.contains("Run hush encrypt to re-seal"),
        "{}",
        checkout.combined()
    );
    bob.write(".env", "TOKEN=bob\n");
    let stuck = bob.git(&["commit", "-am", "edit"]);
    assert!(!stuck.status.success(), "{}", stuck.combined());
    assert!(
        stuck
            .stderr
            .contains("git restore --staged --worktree .env.encrypt"),
        "{}",
        stuck.combined()
    );
    let status = bob.hush_ok(&["status"]);
    assert!(
        status.contains("git restore --staged --worktree .env.encrypt puts that back"),
        "{status}"
    );
    let encrypt = bob.hush(&["encrypt", "--force"]);
    assert!(!encrypt.status.success(), "{}", encrypt.combined());
    assert!(
        encrypt.stderr.contains("git restore --staged --worktree"),
        "{}",
        encrypt.combined()
    );

    // Restored, hush cannot tell which version is newer (its record is sealed without bob),
    // so it keeps bob's file and puts the committed version beside it.
    bob.git_ok(&["restore", "--staged", "--worktree", ".env.encrypt"]);
    let commit = bob.git(&["commit", "-am", "edit"]);
    assert!(!commit.status.success(), "{}", commit.combined());
    assert_eq!(bob.read(".env.hush-incoming"), "TOKEN=one\n");
    assert_eq!(bob.read(".env"), "TOKEN=bob\n");
    fs::remove_file(bob.repo.join(".env.hush-incoming")).unwrap();
    bob.hush_ok(&["encrypt"]);
    bob.git_ok(&["commit", "-am", "edit"]);
    assert_eq!(bob.read(".env"), "TOKEN=bob\n");
    let status = bob.hush_ok(&["status"]);
    assert!(status.contains(".env  up to date"), "{status}");
}

#[test]
fn no_access_is_said_once_not_on_every_checkout() {
    let sand = Sandbox::new("noaccess");
    let remote = sand.bare();
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    alice.git_ok(&["push", "-q", "-u", "origin", "main"]);
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    let said = "your key is not in encrypt.toml";
    let init = bob.hush(&["init"]);
    assert!(init.stderr.contains(said), "{}", init.combined());

    // New values arrive and branches change; bob already knows.
    alice.write(".env", "TOKEN=two\n");
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-qm", "two"]);
    alice.git_ok(&["push", "-q"]);
    for args in [
        &["pull", "-q"][..],
        &["checkout", "-q", "-b", "old", "HEAD~1"],
        &["checkout", "-q", "main"],
    ] {
        let out = bob.git(args);
        assert!(out.status.success(), "{}", out.combined());
        assert!(!out.stderr.contains(said), "{}", out.combined());
    }
    assert!(
        bob.hush_ok(&["status"])
            .contains(".env  not encrypted to your key")
    );
}

#[test]
fn a_plaintext_refusal_is_said_once() {
    let sand = Sandbox::new("once");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["add", "-f", ".env"]);
    let refused = alice.git(&["commit", "-m", "leak"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        !refused.stderr.contains("skipped .env"),
        "{}",
        refused.combined()
    );
    assert_eq!(
        refused
            .stderr
            .matches(".env is protected plaintext")
            .count(),
        1
    );
}
