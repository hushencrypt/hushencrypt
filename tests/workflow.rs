//! Two people, two identities, one bare remote. Plaintext stays in their work trees.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    Sandbox, add_printed_lines, assert_staged, assert_work_tree_works, make_executable, real_path,
};

#[test]
fn onboarding_edit_pull_and_offboarding() {
    let sand = Sandbox::new("onboard");
    let remote = sand.bare();
    let alice = sand.person("alice");
    alice.init_repo();
    fs::write(alice.repo.join(".env"), "TOKEN=one\n").unwrap();

    let missing = alice.hush(&["whoami"]);
    assert!(!missing.status.success());
    assert!(missing.stderr.contains("no identity"));
    assert!(!missing.combined().contains("AGE-SECRET-KEY"));

    alice.hush_ok(&["init"]);
    alice.hush_ok(&["init"]);
    let listed = alice.hush_ok(&["recipient", "list"]);
    assert_eq!(listed.lines().filter(|line| !line.is_empty()).count(), 1);
    assert!(listed.starts_with("alice\t"));
    assert_private(&alice.identity_file());

    let warned = alice.hush(&["add", ".env"]);
    assert!(warned.status.success(), "{}", warned.combined());
    assert!(!warned.stderr.contains("already in git history"));
    alice.git_ok(&["commit", "-m", "protect env"]);
    alice.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    alice.git_ok(&["push", "-u", "origin", "main"]);

    let bob = sand.person("bob");
    let cloned = alice.git_from(
        &sand.root,
        &[
            "clone",
            &remote.to_string_lossy(),
            &bob.repo.to_string_lossy(),
        ],
    );
    assert!(cloned.status.success(), "{}", cloned.combined());
    bob.git_ok(&["config", "user.name", "bob"]);
    bob.git_ok(&["config", "user.email", "bob@example.invalid"]);
    bob.hush_ok(&["init"]);
    let bob_key = bob.hush_ok(&["whoami"]);
    let alice_key = alice.hush_ok(&["whoami"]);
    assert!(bob_key.trim().starts_with("age1pq"));
    assert_ne!(bob_key.trim(), alice_key.trim());
    assert!(
        bob.hush_ok(&["status"])
            .contains("not encrypted to your key")
    );

    fs::write(alice.repo.join("README.md"), "leave me unstaged\n").unwrap();
    alice.hush_ok(&["recipient", "add", "bob", bob_key.trim()]);
    assert_staged(&alice, &[".env.encrypt", "encrypt.toml"]);
    alice.git_ok(&["commit", "-m", "add bob"]);
    alice.git_ok(&["push"]);
    let pulled = bob.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert!(
        pulled.combined().contains("+ recipient bob"),
        "{}",
        pulled.combined()
    );
    assert_eq!(
        fs::read_to_string(bob.repo.join(".env")).unwrap(),
        "TOKEN=one\n"
    );
    let status = bob.hush_ok(&["status"]);
    assert!(status.contains(".env  up to date"), "{status}");
    assert!(!status.contains(&alice_key.trim()[40..]), "{status}");

    // The plaintext is gitignored, so a commit of other work is what gives pre-commit a chance to re-seal.
    fs::write(alice.repo.join(".env"), "TOKEN=two\n").unwrap();
    fs::write(alice.repo.join("README.md"), "note\n").unwrap();
    alice.git_ok(&["add", "README.md"]);
    alice.git_ok(&["commit", "-m", "update env"]);
    assert!(alice.git_ok(&["status", "--porcelain"]).trim().is_empty());
    assert!(alice.hush_ok(&["status"]).contains("up to date"));
    alice.git_ok(&["push"]);
    let updated = bob.git(&["pull", "--no-ff"]);
    assert!(updated.status.success(), "{}", updated.combined());
    assert_eq!(
        fs::read_to_string(bob.repo.join(".env")).unwrap(),
        "TOKEN=two\n"
    );

    let before = fs::read(alice.repo.join(".env.encrypt")).unwrap();
    let same = alice.hush(&["encrypt"]);
    assert!(same.status.success(), "{}", same.combined());
    assert!(same.stdout.contains("already up to date"));
    assert_eq!(fs::read(alice.repo.join(".env.encrypt")).unwrap(), before);
    alice.hush_ok(&["encrypt", "--force"]);
    assert_ne!(fs::read(alice.repo.join(".env.encrypt")).unwrap(), before);
    assert_staged(&alice, &[".env.encrypt"]);
    alice.git_ok(&["commit", "-m", "reseal"]);
    assert!(alice.hush_ok(&["status"]).contains("up to date"));

    let removed = alice.hush(&["recipient", "remove", "bob"]);
    assert!(removed.status.success(), "{}", removed.combined());
    assert!(
        removed
            .stderr
            .contains("can still read these files in old commits")
    );
    assert!(
        removed
            .stderr
            .contains("before pulling this removal; rotate every value")
    );
    assert_staged(&alice, &[".env.encrypt", "encrypt.toml"]);
    alice.git_ok(&["commit", "-m", "remove bob"]);
    alice.git_ok(&["push"]);
    let after = bob.git(&["pull", "--no-ff"]);
    assert!(after.status.success(), "{}", after.combined());
    assert!(
        bob.hush_ok(&["status"])
            .contains("not encrypted to your key")
    );
    assert!(
        after.stderr.contains("- recipient bob"),
        "{}",
        after.combined()
    );
    assert_eq!(
        fs::read_to_string(bob.repo.join(".env")).unwrap(),
        "TOKEN=two\n"
    );
}

#[test]
fn protecting_a_committed_file_keeps_its_plaintext_out_of_the_next_commit() {
    let sand = Sandbox::new("history");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write("secret.env", "TOKEN=exposed\n");
    alice.git_ok(&["add", "secret.env"]);
    alice.git_ok(&["commit", "-m", "accidentally commit the secret"]);
    alice.hush_ok(&["init"]);
    let added = alice.hush(&["add", "secret.env"]);
    assert!(added.status.success(), "{}", added.combined());
    assert!(added.stderr.contains("removed secret.env from the index"));
    assert!(added.stderr.contains("old commits still contain it"));

    // The staged deletion of the plaintext is what protecting it means; the hook must allow it.
    let commit = alice.git(&["commit", "-m", "protect the secret"]);
    assert!(commit.status.success(), "{}", commit.combined());
    let tree = alice.tree("HEAD");
    assert!(!tree.contains(&"secret.env".to_string()), "{tree:?}");
    assert!(tree.contains(&"secret.env.encrypt".to_string()), "{tree:?}");
    let sealed = alice.blob("HEAD:secret.env.encrypt");
    assert!(!String::from_utf8_lossy(&sealed).contains("TOKEN=exposed"));
    assert_eq!(alice.read("secret.env"), "TOKEN=exposed\n");
    assert!(alice.git_ok(&["status", "--porcelain"]).trim().is_empty());
}

#[test]
fn add_untracks_a_file_that_is_staged_but_not_committed() {
    let sand = Sandbox::new("staged");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.hush_ok(&["init"]);
    fs::write(alice.repo.join("secret.env"), "TOKEN=staged\n").unwrap();
    alice.git_ok(&["add", "secret.env"]);
    let added = alice.hush(&["add", "secret.env"]);
    assert!(added.status.success(), "{}", added.combined());
    assert!(added.stderr.contains("removed secret.env from the index"));
    assert!(!added.stderr.contains("old commits"));
    let tracked = alice.git_ok(&["ls-files"]);
    assert!(
        !tracked.lines().any(|line| line == "secret.env"),
        "{tracked}"
    );
    assert!(
        tracked.lines().any(|line| line == "secret.env.encrypt"),
        "{tracked}"
    );
}

#[test]
fn status_flags_a_plaintext_edit_until_encrypt_seals_and_stages_it() {
    let sand = Sandbox::new("status");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);

    alice.write(".env", "TOKEN=two\n");
    let status = alice.hush_ok(&["status"]);
    assert!(
        status.contains(".env  edited, not encrypted yet: run hush encrypt"),
        "{status}"
    );

    let encrypted = alice.hush_ok(&["encrypt"]);
    assert!(
        encrypted.contains("hush: staged .env.encrypt"),
        "{encrypted}"
    );
    assert_staged(&alice, &[".env.encrypt"]);
    alice.git_ok(&["commit", "-m", "rotate"]);
    let after = alice.hush_ok(&["status"]);
    assert!(after.contains(".env  up to date"), "{after}");
}

#[test]
fn only_a_protected_edit_needs_the_same_commit_run_again() {
    let sand = Sandbox::new("again");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.write("README.md", "a\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.commit_all("base");

    for (value, args) in [
        ("TOKEN=two\n", &["commit", "-m", "update secret"][..]),
        (
            "TOKEN=three\n",
            &["commit", "-a", "-m", "update secret again"][..],
        ),
    ] {
        alice.write(".env", value);
        let first = alice.git(args);
        assert!(!first.status.success(), "{}", first.combined());
        assert!(
            first.stderr.contains(
                "If git now says there is nothing to commit, run the same git commit again"
            ),
            "{}",
            first.combined()
        );
        let second = alice.git(args);
        assert!(second.status.success(), "{}", second.combined());
        assert!(alice.git_ok(&["status", "--porcelain"]).trim().is_empty());
        assert!(alice.hush_ok(&["status"]).contains(".env  up to date"));
        assert_eq!(
            alice.blob("HEAD:.env.encrypt"),
            fs::read(alice.repo.join(".env.encrypt")).unwrap()
        );
    }

    alice.write(".env", "TOKEN=four\n");
    alice.write("README.md", "b\n");
    alice.git_ok(&["add", "README.md"]);
    let once = alice.git(&["commit", "-m", "readme and secret"]);
    assert!(once.status.success(), "{}", once.combined());
    assert!(!once.combined().contains("run the same git commit again"));
    assert!(alice.tree("HEAD").contains(&".env.encrypt".to_string()));
    assert!(alice.hush_ok(&["status"]).contains(".env  up to date"));
}

#[test]
fn plaintext_guard_refuses_a_staged_secret() {
    let sand = Sandbox::new("guard");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["add", "-f", ".env"]);
    let commit = alice.git(&["commit", "-m", "should not happen"]);
    assert!(!commit.status.success());
    let text = commit.combined();
    assert!(text.contains(".env is protected plaintext"), "{text}");
    assert!(text.contains("git rm --cached -- .env"), "{text}");
    assert!(!alice.tree("HEAD").contains(&".env".to_string()));

    alice.git_ok(&["rm", "--cached", "--", ".env"]);
    assert!(alice.git_ok(&["status", "--porcelain"]).trim().is_empty());
    assert_eq!(alice.read(".env"), "TOKEN=one\n");
}

#[test]
fn a_commit_the_commit_hook_never_saw_is_reported_when_it_leaves_edits_out() {
    let sand = Sandbox::new("skipped-hook");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    let warning = "hush's commit hook did not run for this commit";

    // The hook ran: no warning, and the edit is sealed in.
    alice.write(".env", "TOKEN=two\n");
    alice.write("a.txt", "a\n");
    alice.git_ok(&["add", "a.txt"]);
    let commit = alice.git(&["commit", "-m", "a"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert!(!commit.stderr.contains(warning), "{}", commit.combined());

    // Skipped with nothing left out: nothing to say.
    alice.write("b.txt", "b\n");
    alice.git_ok(&["add", "b.txt"]);
    let commit = alice.git(&["commit", "--no-verify", "-m", "b"]);
    assert!(!commit.stderr.contains(warning), "{}", commit.combined());

    // Skipped while .env has an unsealed edit: said, with the way to include it.
    alice.write(".env", "TOKEN=three\n");
    alice.write("c.txt", "c\n");
    alice.git_ok(&["add", "c.txt"]);
    let commit = alice.git(&["commit", "--no-verify", "-m", "c"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert!(commit.stderr.contains(warning), "{}", commit.combined());
    assert!(
        commit.stderr.contains("edits to .env are not in it"),
        "{}",
        commit.combined()
    );
    assert!(
        commit.stderr.contains("Run hush encrypt"),
        "{}",
        commit.combined()
    );

    // The hook approved a commit git then abandoned (empty message); a later --no-verify
    // commit of the same tree after another edit is still reported.
    alice.git_ok(&["rm", "-q", "--cached", "c.txt"]);
    alice.hush_ok(&["encrypt"]);
    alice.git_ok(&["commit", "-qam", "sealed"]);
    alice.write(".env", "TOKEN=four\n");
    alice.write("d.txt", "d\n");
    alice.git_ok(&["add", "d.txt"]);
    let abandoned = alice.git(&["commit", "-m", ""]);
    assert!(!abandoned.status.success(), "{}", abandoned.combined());
    // Same size. On Unix the modification time is also put back, as `touch -r` would, and
    // only the inode change time tells the two edits apart.
    let path = alice.repo.join(".env");
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    alice.write(".env", "TOKEN=five\n");
    if cfg!(unix) {
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(modified).unwrap();
    }
    let commit = alice.git(&["commit", "--no-verify", "-m", "d"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert!(commit.stderr.contains(warning), "{}", commit.combined());
}

#[test]
fn branch_switch_and_rebase_refresh_plaintext() {
    let sand = Sandbox::new("branch");
    let alice = sand.person("alice");
    alice.init_repo();
    fs::write(alice.repo.join(".env"), "TOKEN=main\n").unwrap();
    fs::write(alice.repo.join("README.md"), "a\n").unwrap();
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.commit_all("base");

    alice.git_ok(&["checkout", "-b", "feature"]);
    fs::write(alice.repo.join(".env"), "TOKEN=feature\n").unwrap();
    alice.hush_ok(&["encrypt"]);
    alice.commit_all("feature value");

    alice.git_ok(&["checkout", "main"]);
    assert_eq!(
        fs::read_to_string(alice.repo.join(".env")).unwrap(),
        "TOKEN=main\n"
    );
    alice.git_ok(&["checkout", "feature"]);
    assert_eq!(
        fs::read_to_string(alice.repo.join(".env")).unwrap(),
        "TOKEN=feature\n"
    );

    alice.git_ok(&["checkout", "main"]);
    fs::write(alice.repo.join("README.md"), "b\n").unwrap();
    alice.commit_all("readme");
    alice.git_ok(&["checkout", "feature"]);
    let rebase = alice.git(&["rebase", "main"]);
    assert!(rebase.status.success(), "{}", rebase.combined());
    assert_eq!(
        fs::read_to_string(alice.repo.join(".env")).unwrap(),
        "TOKEN=feature\n"
    );
}

#[test]
fn subfolder_init_asks_and_an_existing_hook_is_left_alone() {
    let sand = Sandbox::new("hooks");
    let alice = sand.person("alice");
    alice.init_repo();
    let sub = alice.repo.join("sub");
    fs::create_dir_all(&sub).unwrap();

    let declined = alice.hush_in(&sub, &["init"], "n\n");
    assert!(!declined.status.success());
    let text = declined.combined();
    let line = text
        .lines()
        .find(|line| line.contains("will set up the repository at"))
        .expect("confirmation should name the repository");
    let printed = line.rsplit(" at ").next().unwrap().trim();
    assert_eq!(real_path(Path::new(printed)), real_path(&alice.repo));
    assert!(!alice.repo.join("encrypt.toml").exists());

    let accepted = alice.hush_in(&sub, &["init"], "y\n");
    assert!(accepted.status.success(), "{}", accepted.combined());
    assert!(alice.repo.join("encrypt.toml").is_file());
    alice.hush_ok(&["init"]);
    assert_eq!(
        alice
            .hush_ok(&["recipient", "list"])
            .lines()
            .filter(|line| !line.is_empty())
            .count(),
        1
    );

    // Someone's own hook is left exactly as it was; hush prints the lines to add to it.
    let other = sand.person("hookuser");
    other.init_repo();
    let log = other.repo.join("hook.log");
    let log_sh = log.to_string_lossy().replace('\\', "/");
    let hook = other.repo.join(".git/hooks/pre-commit");
    let own = format!("#!/bin/sh\necho \"own $(basename \"$0\")\" >> '{log_sh}'\n");
    fs::write(&hook, &own).unwrap();
    make_executable(&hook);
    let init = other.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert_eq!(fs::read_to_string(&hook).unwrap(), own);
    assert!(other.hush_ok(&["status"]).contains("does not run hush"));
    // The printed folder is git's own spelling of it (/private/var on macOS, long names and
    // forward slashes on Windows), so the files are compared as files, not as text.
    let written: Vec<_> = add_printed_lines(&other, &init.stderr)
        .iter()
        .map(|path| real_path(path))
        .collect();
    assert_eq!(written, vec![real_path(&hook)]);
    // On Windows hush prints forward slashes only, not a mix with backslashes.
    let printed = init
        .stderr
        .lines()
        .find_map(|line| line.strip_prefix("--- "))
        .expect("a printed file");
    if cfg!(windows) {
        assert!(!printed.contains('\\'), "{printed}");
    }
    other.hush_ok(&["init"]);
    assert!(other.hush_ok(&["status"]).contains("hooks: installed"));
    fs::write(other.repo.join(".env"), "TOKEN=one\n").unwrap();
    other.hush_ok(&["add", ".env"]);
    other.git_ok(&["commit", "-m", "with the old hook"]);
    assert_eq!(fs::read_to_string(&log).unwrap().trim(), "own pre-commit");
    assert!(other.git_ok(&["ls-files"]).contains(".env.encrypt"));
    // hush's lines refuse plaintext from inside that hook too.
    other.git_ok(&["add", "-f", ".env"]);
    assert!(!other.git(&["commit", "-m", "leak"]).status.success());
}

#[test]
fn remove_leaves_plaintext_and_stages_the_deletion() {
    let sand = Sandbox::new("remove");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=stays\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.hush_ok(&["remove", ".env"]);
    assert_eq!(alice.read(".env"), "TOKEN=stays\n");
    assert!(!alice.repo.join(".env.encrypt").exists());
    assert!(!alice.read("encrypt.toml").contains(".env"));
    assert_staged(&alice, &[".env.encrypt", "encrypt.toml"]);
    alice.git_ok(&["commit", "-m", "unprotect"]);
    alice.git_ok(&["check-ignore", ".env"]);
}

#[test]
fn clone_then_init_writes_plaintext_this_key_can_open() {
    let sand = Sandbox::new("unlock");
    let remote = sand.bare();
    let alice = sand.person("alice");
    alice.init_repo();
    fs::write(alice.repo.join(".env"), "TOKEN=clone\n").unwrap();
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    alice.git_ok(&["push", "-u", "origin", "main"]);

    let bob = sand.person("bob");
    bob.init_repo();
    bob.hush_ok(&["init"]);
    let key = bob.hush_ok(&["whoami"]);
    alice.hush_ok(&["recipient", "add", "bob", key.trim()]);
    alice.git_ok(&["commit", "-m", "add bob"]);
    alice.git_ok(&["push"]);

    let dest = sand.root.join("fresh");
    let cloned = bob.git_from(
        &sand.root,
        &["clone", &remote.to_string_lossy(), &dest.to_string_lossy()],
    );
    assert!(cloned.status.success(), "{}", cloned.combined());
    assert!(!dest.join(".env").exists());
    let init = bob.hush_in(&dest, &["init"], "");
    assert!(init.status.success(), "{}", init.combined());
    assert_eq!(
        fs::read_to_string(dest.join(".env")).unwrap(),
        "TOKEN=clone\n"
    );
}

#[test]
fn add_rejects_a_path_inside_git() {
    let sand = Sandbox::new("gitdir");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.hush_ok(&["init"]);
    let added = alice.hush(&["add", ".git/config"]);
    assert!(!added.status.success(), "{}", added.combined());
    assert!(added.stderr.contains("inside .git"), "{}", added.combined());
}

#[test]
fn init_ignores_incoming_and_temporary_files() {
    let sand = Sandbox::new("ignore");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.hush_ok(&["init"]);
    alice.git_ok(&["check-ignore", ".env.hush-incoming"]);
    alice.git_ok(&["check-ignore", "..env.hush-tmp-41-0"]);
}

#[test]
fn help_works_after_any_command_and_outside_a_repository() {
    let sand = Sandbox::new("help");
    let ada = sand.person("ada");
    let commands: [&[&str]; 12] = [
        &[],
        &["help"],
        &["init"],
        &["add"],
        &["add", ".env"],
        &["remove", ".env"],
        &["encrypt"],
        &["decrypt"],
        &["recipient", "add", "Sam"],
        &["recipient", "list"],
        &["whoami"],
        &["status"],
    ];
    for command in commands {
        for flag in ["--help", "-h"] {
            let mut args = command.to_vec();
            if command != ["help"] {
                args.push(flag);
            }
            let out = ada.hush_in(&sand.root, &args, "");
            assert!(
                out.status.success(),
                "hush {}: {}",
                args.join(" "),
                out.combined()
            );
            assert!(out.stdout.starts_with("hush "), "{}", out.stdout);
            assert!(
                out.stdout
                    .contains("recipient add <name> <key>  Give someone access")
            );
            assert!(out.stderr.is_empty(), "{}", out.stderr);
        }
    }
    let help = ada.hush_in(&sand.root, &["help", "add"], "");
    assert!(help.status.success());
}

#[test]
fn usage_errors_say_what_was_wrong_in_one_line() {
    let sand = Sandbox::new("usage");
    let ada = sand.person("ada");
    for (args, expected) in [
        (&[][..], "hush: no command given"),
        (&["bogus"][..], "hush: unknown command: bogus"),
        (&["add"][..], "hush: add expects one <path>"),
        (
            &["encrypt", "--forc"][..],
            "hush: unexpected argument for encrypt: --forc",
        ),
        (
            &["init", "extra"][..],
            "hush: unexpected argument for init: extra",
        ),
    ] {
        let out = ada.hush_in(&sand.root, args, "");
        assert_eq!(out.status.code(), Some(2), "{}", out.combined());
        assert!(out.stdout.is_empty());
        let lines: Vec<&str> = out.stderr.lines().collect();
        assert_eq!(lines, [expected, "Run `hush --help` for usage."]);
    }
}

fn assert_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", path.display());
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[test]
fn paths_are_literal_not_globs() {
    let sand = Sandbox::new("literal");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write("a1.env", "PUBLIC=1\n");
    alice.write("a[1].env", "SECRET=1\n");
    alice.git_ok(&["add", "a1.env", "a[1].env"]);
    alice.git_ok(&["commit", "-m", "both"]);
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", "a[1].env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    let tree = alice.tree("HEAD");
    assert!(tree.contains(&"a1.env".to_string()), "{tree:?}");
    assert!(!tree.contains(&"a[1].env".to_string()), "{tree:?}");
    assert!(tree.contains(&"a[1].env.encrypt".to_string()), "{tree:?}");
}

// /dev/full, a device that fails every write with "no space left", exists on Linux only.
#[cfg(target_os = "linux")]
#[test]
fn output_to_a_full_disk_is_a_failure() {
    let sand = Sandbox::new("devfull");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.hush_ok(&["init"]);
    let full = std::process::Command::new(env!("CARGO_BIN_EXE_hush"))
        .arg("whoami")
        .env("HOME", &alice.home)
        .env("XDG_CONFIG_HOME", alice.home.join(".config"))
        .stdout(fs::File::create("/dev/full").unwrap())
        .output()
        .unwrap();
    assert!(!full.status.success());
    assert!(String::from_utf8_lossy(&full.stderr).contains("could not write to standard output"));
}

#[test]
fn a_new_work_tree_gets_the_plaintext_and_seals_like_the_main_one() {
    let sand = Sandbox::new("work-tree");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.hush_ok(&["init"]);
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    let wt = ada.add_work_tree();
    assert_work_tree_works(&ada, &wt, "TOKEN=one\n");
}

#[test]
fn a_commit_hook_run_outside_a_commit_checks_but_stages_nothing() {
    let sand = Sandbox::new("hook-outside-commit");
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", "TOKEN=one\n");
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);

    // As pre-commit run --all-files or lefthook run would, with no commit under way.
    alice.write(".env", "TOKEN=two\n");
    let run = alice.hush(&["hook", "pre-commit"]);
    assert!(run.status.success(), "{}", run.combined());
    assert_staged(&alice, &[]);
    alice.git_ok(&["add", "-f", ".env"]);
    let run = alice.hush(&["hook", "pre-commit"]);
    assert!(!run.status.success(), "{}", run.combined());
    assert!(
        run.stderr.contains("run the check again"),
        "{}",
        run.combined()
    );
    assert_staged(&alice, &[".env"]);
}
