//! Repositories whose hooks belong to a hook manager. hush writes nothing the manager owns;
//! the team commits the lines `hush init` prints into the manager's own configuration.
//!
//! npm, husky and lefthook may not be installed where the tests run, so each manager's
//! install is reproduced here: the files it writes and how its scripts find the team's.

mod common;

use std::fs;

use common::{
    Person, Sandbox, add_printed_lines, assert_work_tree_works, make_executable, write_tool,
};

/// husky 9.1.7's dispatcher `.husky/_/h`, minus its optional user config: it runs
/// `.husky/<the stub's own name>` with `sh -e`.
const HUSKY_9_H: &str = "#!/usr/bin/env sh\nn=$(basename \"$0\")\ns=$(dirname \"$(dirname \"$0\")\")/$n\n[ ! -f \"$s\" ] && exit 0\n[ \"${HUSKY-}\" = \"0\" ] && exit 0\nsh -e \"$s\" \"$@\"\nc=$?\n[ $c != 0 ] && echo \"husky - $n script failed (code $c)\"\nexit $c\n";
const HUSKY_9_STUB: &str = "#!/usr/bin/env sh\n. \"$(dirname \"$0\")/h\"";
/// The hooks husky 9.1.7 writes a stub for. reference-transaction is not one of them.
const HUSKY_9_HOOKS: [&str; 14] = [
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-rebase",
    "post-rewrite",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-auto-gc",
];

/// `npm install` in a husky 9 repository: the `prepare` script runs husky, which writes
/// `.husky/_` and sets core.hooksPath. It rewrites its own files and leaves others there.
fn npm_install_husky_9(person: &Person) {
    husky_9_install_in(person, ".husky");
}

/// husky 9 run on `folder`, as a monorepo's `"prepare": "cd .. && husky frontend/.husky"` does.
fn husky_9_install_in(person: &Person, folder: &str) {
    let dir = person.repo.join(folder).join("_");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".gitignore"), "*").unwrap();
    fs::write(dir.join("h"), HUSKY_9_H).unwrap();
    for name in HUSKY_9_HOOKS {
        fs::write(dir.join(name), HUSKY_9_STUB).unwrap();
        make_executable(&dir.join(name));
    }
    person.git_ok(&["config", "core.hooksPath", &format!("{folder}/_")]);
}

fn husky_team_repo(ada: &Person, log: &str) {
    ada.init_repo();
    fs::create_dir_all(ada.repo.join(".husky")).unwrap();
    ada.write(".husky/pre-commit", &format!("echo team-lint >> '{log}'\n"));
    ada.write(
        ".husky/post-checkout",
        &format!("echo team-post-checkout >> '{log}'\n"),
    );
    ada.write(".gitignore", "husky.log\n");
    ada.write(
        "package.json",
        "{\n  \"scripts\": { \"prepare\": \"husky\" }\n}\n",
    );
    ada.commit_all("husky");
}

fn log_lines(person: &Person) -> Vec<String> {
    fs::read_to_string(person.repo.join("husky.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn husky_9_after_npm_install_takes_the_printed_lines_and_survives_reinstalls() {
    let sand = Sandbox::new("husky9");
    let remote = sand.bare();
    let ada = sand.person("ada");
    let log = ada
        .repo
        .join("husky.log")
        .to_string_lossy()
        .replace('\\', "/");
    husky_team_repo(&ada, &log);
    npm_install_husky_9(&ada);
    ada.write(".env", "TOKEN=one\n");

    // hush writes nothing husky owns, and says what to commit instead. Its only file in
    // `.husky/_` is the plaintext guard, which husky has no hook for.
    let listing = || {
        let mut names: Vec<String> = fs::read_dir(ada.repo.join(".husky/_"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let mut before = listing();
    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    before.push("reference-transaction".to_string());
    before.sort();
    assert_eq!(listing(), before);
    assert!(!init.stderr.contains("prepare"), "{}", init.combined());
    assert_eq!(
        ada.read(".husky/pre-commit"),
        format!("echo team-lint >> '{log}'\n")
    );
    assert!(ada.hush_ok(&["status"]).contains("hooks: missing"));

    let changed = add_printed_lines(&ada, &init.stderr);
    assert_eq!(changed.len(), 5, "{}", init.stderr);
    let init = ada.hush(&["init"]);
    assert!(init.status.success(), "{}", init.combined());
    assert!(
        init.stdout.contains("hooks: husky 9 runs hush"),
        "{}",
        init.combined()
    );

    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["add", ".husky"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    assert_eq!(log_lines(&ada).last().unwrap(), "team-lint");
    let tree = ada.tree("HEAD");
    assert!(tree.contains(&".env.encrypt".to_string()), "{tree:?}");
    assert!(!tree.contains(&".env".to_string()), "{tree:?}");

    // Plaintext is refused even past the commit hooks: reference-transaction runs too.
    ada.git_ok(&["add", "-f", ".env"]);
    let leak = ada.git(&["commit", "--no-verify", "-m", "leak"]);
    assert!(!leak.status.success(), "{}", leak.combined());
    assert!(
        leak.stderr.contains(".env is protected plaintext"),
        "{}",
        leak.combined()
    );
    // HUSKY=0 switches husky's hooks off, but not the guard, which husky does not run.
    for args in [
        &["commit", "-m", "leak"][..],
        &["commit", "--no-verify", "-m", "leak"],
    ] {
        let leak = ada.git_with_env(&[("HUSKY", "0")], args);
        assert!(!leak.status.success(), "{}", leak.combined());
        assert!(
            leak.stderr.contains(".env is protected plaintext"),
            "{}",
            leak.combined()
        );
    }
    ada.git_ok(&["rm", "-q", "--cached", ".env"]);

    // Another npm install rewrites `.husky/_`; the committed lines keep hush running.
    npm_install_husky_9(&ada);
    assert!(ada.hush_ok(&["status"]).contains("hooks: installed"));
    ada.git_ok(&["checkout", "-b", "feature"]);
    assert_eq!(log_lines(&ada).last().unwrap(), "team-post-checkout");
    ada.write(".env", "TOKEN=feature\n");
    ada.write("notes.txt", "n\n");
    ada.git_ok(&["add", "notes.txt"]);
    let sealed = ada.git(&["commit", "-m", "feature value"]);
    assert!(
        sealed.stderr.contains("sealed your edits to .env"),
        "{}",
        sealed.combined()
    );
    ada.git_ok(&["checkout", "main"]);
    assert_eq!(ada.read(".env"), "TOKEN=one\n");
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-u", "origin", "main"]);

    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    npm_install_husky_9(&bob);
    assert_a_clone_without_init_refuses_plaintext(&bob);
}

#[test]
fn husky_9_teammate_who_runs_hush_init_before_npm_install_is_told_and_then_covered() {
    let sand = Sandbox::new("husky9-order");
    let remote = sand.bare();
    let ada = sand.person("ada");
    let log = ada
        .repo
        .join("husky.log")
        .to_string_lossy()
        .replace('\\', "/");
    husky_team_repo(&ada, &log);
    npm_install_husky_9(&ada);
    let init = ada.hush(&["init"]);
    add_printed_lines(&ada, &init.stderr);
    ada.hush_ok(&["init"]);
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["add", ".husky"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-u", "origin", "main"]);

    // Bob clones and runs hush init first: nothing runs hush until npm install, and hush
    // init says so instead of claiming success.
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    let early = bob.hush(&["init"]);
    assert!(!early.status.success(), "{}", early.combined());
    assert!(
        early.stderr.contains("Run npm install, then hush init"),
        "{}",
        early.combined()
    );
    assert!(!early.stderr.contains("--- .husky"), "{}", early.combined());
    let status = bob.hush_ok(&["status"]);
    assert!(
        status.contains("husky has not installed its hooks"),
        "{status}"
    );
    let warned = bob.hush(&["decrypt"]);
    assert!(
        warned
            .stderr
            .contains("git will not run all of hush's hooks"),
        "{}",
        warned.combined()
    );

    npm_install_husky_9(&bob);
    bob.hush_ok(&["init"]);
    let key = bob.hush_ok(&["whoami"]);
    ada.hush_ok(&["recipient", "add", "bob", key.trim()]);
    ada.git_ok(&["commit", "-m", "add bob"]);
    ada.git_ok(&["push"]);
    bob.git_ok(&["pull"]);
    assert_eq!(bob.read(".env"), "TOKEN=one\n");
    bob.git_ok(&["add", "-f", ".env"]);
    assert!(!bob.git(&["commit", "-m", "leak"]).status.success());
}

/// In a clone where hush init never ran, as in a CI job, with hush on PATH: a commit goes
/// through and writes no hush state, and the commit hook still refuses protected plaintext,
/// as the committed lines do without hush.
fn assert_a_clone_without_init_refuses_plaintext(bob: &Person) {
    bob.write("notes.txt", "no init\n");
    bob.git_ok(&["add", "notes.txt"]);
    let commit = bob.git(&["commit", "-q", "-m", "notes"]);
    assert!(commit.status.success(), "{}", commit.combined());
    bob.write(".env", "TOKEN=leaked\n");
    bob.git_ok(&["add", "-f", ".env"]);
    let refused = bob.git(&["commit", "-q", "-m", "leak"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    // The commit hook's refusal, not the guard's, which adds how to reuse the message.
    for said in [".env is protected plaintext", "then commit again."] {
        assert!(refused.stderr.contains(said), "{}", refused.combined());
    }
    bob.git_ok(&["rm", "-q", "--cached", ".env"]);
    assert!(!bob.repo.join(".git/hush").exists());
}

/// husky 8's `.husky/_/husky.sh`, reduced: it re-runs the sourcing script with `sh -e`.
const HUSKY_8_SH: &str = "if [ -z \"$husky_skip_init\" ]; then\n  readonly husky_skip_init=1\n  export husky_skip_init\n  sh -e \"$0\" \"$@\"\n  exitCode=\"$?\"\n  exit $exitCode\nfi\n";

/// `npx husky install` with husky 8: the helper script, and core.hooksPath.
fn husky_8_install(person: &Person) {
    fs::create_dir_all(person.repo.join(".husky/_")).unwrap();
    person.write(".husky/_/husky.sh", HUSKY_8_SH);
    person.write(".husky/_/.gitignore", "*\n");
    person.git_ok(&["config", "core.hooksPath", ".husky"]);
}

#[test]
fn husky_8_lines_work_and_a_teammate_without_hush_can_still_use_git() {
    let sand = Sandbox::new("husky8");
    let remote = sand.bare();
    let ada = sand.person("ada");
    ada.init_repo();
    husky_8_install(&ada);
    let lint = "#!/usr/bin/env sh\n. \"$(dirname -- \"$0\")/_/husky.sh\"\n\necho team-lint\n";
    ada.write(".husky/pre-commit", lint);
    make_executable(&ada.repo.join(".husky/pre-commit"));
    ada.commit_all("husky 8");

    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert_eq!(ada.read(".husky/pre-commit"), lint);
    assert!(!init.stderr.contains("\"prepare\""), "{}", init.combined());
    assert_eq!(add_printed_lines(&ada, &init.stderr).len(), 6);
    ada.hush_ok(&["init"]);
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    let commit = ada.git(&["commit", "-m", "protect"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert!(commit.stdout.contains("team-lint") || commit.stderr.contains("team-lint"));
    ada.git_ok(&["add", ".husky"]);
    ada.git_ok(&["commit", "-m", "hush hooks"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-u", "origin", "main"]);

    // A clone without hush on PATH where hush init never ran, like CI: git works.
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    husky_8_install(&bob);
    for args in [
        &["checkout", "-b", "feat"][..],
        &["checkout", "main"],
        &["fetch"],
        &["pull", "--ff-only"],
        &["tag", "v1"],
        &["branch", "-D", "feat"],
    ] {
        let out = bob.git_without_hush(args);
        assert!(out.status.success(), "git {args:?}\n{}", out.combined());
        assert!(
            !out.stderr.contains("not found"),
            "git {args:?}\n{}",
            out.combined()
        );
    }
    // hush's hooks running there set nothing up: only hush init does.
    bob.git_ok(&["reset", "-q"]);
    assert!(!bob.repo.join(".git/hush").exists());
    // Where hush init never ran, as in CI, commits pass unless they hold protected plaintext.
    bob.write("notes.txt", "n\n");
    bob.git_ok(&["add", "notes.txt"]);
    let commit = bob.git_without_hush(&["commit", "-m", "ci"]);
    assert!(commit.status.success(), "{}", commit.combined());
    bob.write("notes.txt", "m\n");
    let commit = bob.git_without_hush(&["commit", "--no-verify", "-am", "ci again"]);
    assert!(commit.status.success(), "{}", commit.combined());
    bob.write(".env", "TOKEN=leaked\n");
    bob.git_ok(&["add", "-f", ".env"]);
    // The commit hook refuses it, and with --no-verify the guard does.
    for (args, by) in [
        (&["commit", "-m", "x"][..], "so this commit is refused"),
        (
            &["commit", "--no-verify", "-m", "x"],
            "so new commits cannot go on",
        ),
    ] {
        let refused = bob.git_without_hush(args);
        assert!(
            !refused.status.success(),
            "{args:?}\n{}",
            refused.combined()
        );
        let said = format!("hush: .env is protected plaintext, {by}");
        assert!(
            refused.stderr.contains(&said),
            "{args:?}\n{}",
            refused.combined()
        );
    }
    assert_eq!(bob.git_ok(&["log", "-1", "--format=%s"]).trim(), "ci again");

    // Where hush init ran, a commit without hush is refused, even with --no-verify.
    ada.write("notes.txt", "n\n");
    ada.git_ok(&["add", "notes.txt"]);
    let refused = ada.git_without_hush(&["commit", "-m", "x"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused
            .stderr
            .contains("hush is not on PATH, so this commit is refused"),
        "{}",
        refused.combined()
    );
    let refused = ada.git_without_hush(&["commit", "--no-verify", "-m", "x"]);
    assert!(!refused.status.success(), "{}", refused.combined());
    assert!(
        refused
            .stderr
            .contains("hush is not on PATH, so new commits cannot go on")
    );
}

/// What `lefthook install` writes for each hook in lefthook.yml: a script that runs that
/// hook's commands from the config, as lefthook does on every run. Like lefthook, it moves
/// a hook it does not recognise to `<name>.old`, and leaves hooks lefthook.yml lacks alone.
fn lefthook_install(person: &Person) {
    let config = person.read("lefthook.yml");
    let hooks = person.repo.join(".git/hooks");
    for hook in config
        .lines()
        .filter(|line| !line.starts_with(' ') && line.ends_with(':'))
        .map(|line| line.trim_end_matches(':'))
    {
        let path = hooks.join(hook);
        if let Ok(text) = fs::read_to_string(&path) {
            if !text.contains("lefthook") {
                fs::rename(&path, hooks.join(format!("{hook}.old"))).unwrap();
            }
        }
        fs::write(&path, LEFTHOOK_STAND_IN).unwrap();
        make_executable(&path);
    }
}

/// Runs each `run:` command of this hook from lefthook.yml, one at a time, as lefthook does.
const LEFTHOOK_STAND_IN: &str = r##"#!/bin/sh
# lefthook stand-in for tests
cd "$(git rev-parse --show-toplevel)" || exit 1
script=$(awk -v hook="$(basename "$0"):" '
  /^[^ ]/ { if (block) print ") || exit $?"; block = 0; inhook = ($0 == hook); next }
  inhook && /^      run: \|$/ { if (block) print ") || exit $?"; print "("; block = 1; next }
  inhook && /^      run: / { if (block) print ") || exit $?"; block = 0; sub(/^      run: /, ""); print "(" $0 ") || exit $?"; next }
  block && /^        / { sub(/^        /, ""); print; next }
  block && /^    [^ ]/ { print ") || exit $?"; block = 0 }
  END { if (block) print ") || exit $?" }
' lefthook.yml)
sh -c "$script"
"##;

/// Puts each hook block hush printed into lefthook.yml, under the hook's existing
/// `commands:` when the team already has one, as the printed text asks.
fn merge_lefthook(person: &Person, printed: &str) {
    let mut config = person.read("lefthook.yml");
    let mut blocks: Vec<(String, String)> = Vec::new();
    for line in printed.lines() {
        if line.starts_with("hush:") || line.starts_with("hush ") {
            continue;
        }
        if !line.starts_with(' ') && line.ends_with(':') {
            blocks.push((line.to_string(), String::new()));
        } else if let Some((_, body)) = blocks.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    for (header, body) in blocks {
        let existing = format!("{header}\n  commands:\n");
        if let Some(at) = config.find(&existing) {
            let commands = body.split_once("  commands:\n").unwrap().1;
            config.insert_str(at + existing.len(), commands);
        } else {
            config.push_str(&format!("{header}\n{body}"));
        }
    }
    person.write("lefthook.yml", &config);
}

#[test]
fn lefthook_runs_the_committed_commands_and_a_resync_keeps_them() {
    let sand = Sandbox::new("lefthook");
    let remote = sand.bare();
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(
        "lefthook.yml",
        "pre-commit:\n  commands:\n    lint:\n      run: echo team-lint >> lint.log\n",
    );
    ada.write(".gitignore", "lint.log\n");
    ada.commit_all("lefthook");
    lefthook_install(&ada);

    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    // lefthook's pre-commit is untouched; hush keeps only the hook lefthook cannot run quietly.
    assert!(
        fs::read_to_string(ada.repo.join(".git/hooks/pre-commit"))
            .unwrap()
            .contains("lefthook")
    );
    assert!(ada.repo.join(".git/hooks/reference-transaction").is_file());
    assert!(!ada.repo.join(".git/hooks/pre-commit.old").exists());
    merge_lefthook(&ada, &init.stderr);
    let pending = ada.hush(&["init"]);
    assert!(
        pending.stderr.contains("run lefthook install"),
        "{}",
        pending.combined()
    );
    lefthook_install(&ada);
    let init = ada.hush(&["init"]);
    assert!(init.status.success(), "{}", init.combined());

    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["add", "lefthook.yml"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    assert_eq!(ada.read("lint.log"), "team-lint\n");
    assert!(ada.tree("HEAD").contains(&".env.encrypt".to_string()));

    // Editing lefthook.yml makes lefthook re-sync its hooks; hush's commands are in the
    // file, so they come back with it.
    let config = ada.read("lefthook.yml");
    ada.write(
        "lefthook.yml",
        &format!("{config}commit-msg:\n  commands:\n    check:\n      run: \"true\"\n"),
    );
    ada.git_ok(&["add", "lefthook.yml"]);
    ada.git_ok(&["commit", "-m", "config"]);
    lefthook_install(&ada);
    assert!(ada.hush_ok(&["status"]).contains("hooks: installed"));
    ada.write(".env", "TOKEN=two\n");
    ada.write("c.txt", "c\n");
    ada.git_ok(&["add", "c.txt"]);
    let sealed = ada.git(&["commit", "-m", "c"]);
    assert!(
        sealed.stderr.contains("sealed your edits to .env"),
        "{}",
        sealed.combined()
    );
    ada.git_ok(&["add", "-f", ".env"]);
    assert!(!ada.git(&["commit", "-m", "leak"]).status.success());
    assert!(
        !ada.git(&["commit", "--no-verify", "-m", "leak"])
            .status
            .success()
    );
    // CI=true changes nothing in a clone where hush init ran.
    let leak = ada.git_with_env(&[("CI", "true")], &["commit", "-m", "leak"]);
    assert!(!leak.status.success(), "{}", leak.combined());
    assert!(
        leak.stderr.contains(".env is protected plaintext"),
        "{}",
        leak.combined()
    );
    ada.git_ok(&["rm", "-q", "--cached", ".env"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-q", "-u", "origin", "main"]);

    // A clone where hush init never ran, as in CI: hooks pass, with or without hush on PATH,
    // unless protected plaintext is staged.
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    lefthook_install(&bob);
    for without_hush in [false, true] {
        let run = |args: &[&str]| {
            if without_hush {
                bob.git_without_hush(args)
            } else {
                bob.git(args)
            }
        };
        let out = run(&["checkout", "-q", "-B", "side"]);
        assert!(out.status.success(), "{}", out.combined());
        assert!(out.stderr.lines().count() <= 1, "{}", out.combined());
        let out = run(&["checkout", "-q", "main"]);
        assert!(out.status.success(), "{}", out.combined());
        bob.write("notes.txt", &format!("{without_hush}\n"));
        bob.git_ok(&["add", "notes.txt"]);
        let out = run(&["commit", "-q", "-m", "notes"]);
        assert!(out.status.success(), "{}", out.combined());
    }
    assert_a_clone_without_init_refuses_plaintext(&bob);
}

/// What `pre-commit install` writes for each type in default_install_hook_types: a script
/// that runs each local hook's entry for that stage. Like pre-commit 4, it moves a hook
/// that is not its own to `<name>.legacy` and runs that first ("migration mode").
fn pre_commit_install(person: &Person) {
    let config = person.read(".pre-commit-config.yaml");
    let types = config
        .lines()
        .find_map(|line| line.strip_prefix("default_install_hook_types: ["))
        .map(|list| {
            list.trim_end_matches(']')
                .split(", ")
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| vec!["pre-commit".to_string()]);
    let hooks = person.repo.join(".git/hooks");
    for hook in types {
        let path = hooks.join(&hook);
        if let Ok(text) = fs::read_to_string(&path) {
            if !text.contains("File generated by pre-commit") {
                fs::rename(&path, hooks.join(format!("{hook}.legacy"))).unwrap();
            }
        }
        fs::write(&path, PRE_COMMIT_STAND_IN).unwrap();
        make_executable(&path);
    }
}

/// Runs the legacy hook if any, then each entry whose stages name this hook.
const PRE_COMMIT_STAND_IN: &str = r##"#!/bin/sh
# File generated by pre-commit: https://pre-commit.com (stand-in for tests)
cd "$(git rev-parse --show-toplevel)" || exit 1
hook=$(basename "$0")
if [ -x "$0.legacy" ]; then "$0.legacy" "$@" || exit $?; fi
tmp="$(git rev-parse --git-dir)/pc-entry-"
rm -f "$tmp"*
awk -v stage="stages: [$hook]" -v tmp="$tmp" '
  function flush() { if (body != "" && wanted) { n++; printf "%s", body > (tmp n) } body = ""; wanted = 0; inentry = 0 }
  /^ *- id: / { flush(); next }
  index($0, stage) { wanted = 1 }
  /^ *entry: \|$/ { match($0, /^ */); cut = RLENGTH + 2; inentry = 1; next }
  inentry && length($0) > cut && substr($0, 1, cut) ~ /^ +$/ { body = body substr($0, cut + 1) "\n"; next }
  inentry { inentry = 0 }
  END { flush() }
' .pre-commit-config.yaml
for entry in "$tmp"*; do
  [ -f "$entry" ] || continue
  sh "$entry" || exit $?
done
"##;

#[test]
fn pre_commit_framework_runs_the_committed_hooks_and_reinstalling_cannot_chain() {
    let sand = Sandbox::new("precommit");
    let remote = sand.bare();
    let ada = sand.person("ada");
    ada.init_repo();
    let team = "repos:\n  - repo: local\n    hooks:\n      - id: lint\n        name: lint\n        language: system\n        pass_filenames: false\n        always_run: true\n        stages: [pre-commit]\n        entry: |\n          sh -c 'echo team-lint >> lint.log'\n";
    ada.write(".pre-commit-config.yaml", team);
    ada.write(".gitignore", "lint.log\n");
    ada.commit_all("pre-commit");
    pre_commit_install(&ada);

    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(
        fs::read_to_string(ada.repo.join(".git/hooks/pre-commit"))
            .unwrap()
            .contains("File generated by pre-commit")
    );
    assert!(!ada.repo.join(".git/hooks/pre-commit.legacy").exists());
    // Take the printed config: its hooks go into the existing repos: list, and the two
    // top-level lines go at the top.
    let printed: Vec<&str> = init.stderr.lines().collect();
    let top: Vec<&str> = printed
        .iter()
        .copied()
        .filter(|line| line.starts_with("default_"))
        .collect();
    assert_eq!(top.len(), 2, "{}", init.stderr);
    assert!(!printed.contains(&"repos:"), "{}", init.stderr);
    let hooks_at = printed
        .iter()
        .position(|line| *line == "    hooks:")
        .unwrap();
    let entries: Vec<&str> = printed[hooks_at + 1..]
        .iter()
        .copied()
        .take_while(|line| line.starts_with("      "))
        .collect();
    assert!(
        entries.contains(&"        verbose: true"),
        "{}",
        init.stderr
    );
    let mut config = format!("{}\n{team}", top.join("\n"));
    for line in &entries {
        config.push_str(line);
        config.push('\n');
    }
    // A second repos: key would hide the first from pre-commit; hush init says so.
    ada.write(
        ".pre-commit-config.yaml",
        &format!("{config}repos:\n  - repo: local\n    hooks: []\n"),
    );
    let doubled = ada.hush(&["init"]);
    assert!(!doubled.status.success(), "{}", doubled.combined());
    assert!(
        doubled
            .stderr
            .contains("top-level key repos: more than once"),
        "{}",
        doubled.combined()
    );
    ada.write(".pre-commit-config.yaml", &config);
    // Installing again, as setup scripts do, never builds a chain: hush owns none of these.
    pre_commit_install(&ada);
    pre_commit_install(&ada);
    assert!(!ada.repo.join(".git/hooks/pre-commit.legacy").exists());
    let init = ada.hush(&["init"]);
    assert!(init.status.success(), "{}", init.combined());
    // A hook pre-commit would not run on checkout passes a reading of the file, but hush
    // init tries a checkout and sees that git ran no hush hook.
    ada.write(
        ".pre-commit-config.yaml",
        &config.replace("stages: [post-checkout]", "stages: [manual]"),
    );
    let unproven = ada.hush(&["init"]);
    assert!(!unproven.status.success(), "{}", unproven.combined());
    assert!(
        unproven
            .stderr
            .contains("git ran no hush hook for a test checkout"),
        "{}",
        unproven.combined()
    );
    ada.write(".pre-commit-config.yaml", &config);

    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["add", ".pre-commit-config.yaml"]);
    let commit = ada.git(&["commit", "-m", "protect"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert_eq!(ada.read("lint.log"), "team-lint\n");
    assert!(ada.tree("HEAD").contains(&".env.encrypt".to_string()));
    ada.git_ok(&["checkout", "-b", "feature"]);
    ada.write(".env", "TOKEN=feature\n");
    ada.write("f.txt", "f\n");
    ada.git_ok(&["add", "f.txt"]);
    let sealed = ada.git(&["commit", "-m", "feature"]);
    assert!(
        sealed.stderr.contains("sealed your edits to .env"),
        "{}",
        sealed.combined()
    );
    ada.git_ok(&["checkout", "main"]);
    assert_eq!(ada.read(".env"), "TOKEN=one\n");
    ada.git_ok(&["add", "-f", ".env"]);
    assert!(!ada.git(&["commit", "-m", "leak"]).status.success());
    assert!(
        !ada.git(&["commit", "--no-verify", "-m", "leak"])
            .status
            .success()
    );
    // CI=true changes nothing in a clone where hush init ran.
    let leak = ada.git_with_env(&[("CI", "true")], &["commit", "-m", "leak"]);
    assert!(!leak.status.success(), "{}", leak.combined());
    assert!(
        leak.stderr.contains(".env is protected plaintext"),
        "{}",
        leak.combined()
    );
    ada.git_ok(&["rm", "-q", "--cached", ".env"]);
    ada.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    ada.git_ok(&["push", "-q", "-u", "origin", "main", "feature"]);

    // A clone where hush init never ran, as in CI: hooks pass, with or without hush on PATH,
    // unless protected plaintext is staged.
    let bob = sand.person("bob");
    bob.clone_from(&sand, &remote);
    pre_commit_install(&bob);
    for without_hush in [false, true] {
        let run = |args: &[&str]| {
            if without_hush {
                bob.git_without_hush(args)
            } else {
                bob.git(args)
            }
        };
        let out = run(&["checkout", "-q", "feature"]);
        assert!(out.status.success(), "{}", out.combined());
        assert!(out.stderr.lines().count() <= 1, "{}", out.combined());
        let out = run(&["checkout", "-q", "main"]);
        assert!(out.status.success(), "{}", out.combined());
        bob.write("notes.txt", &format!("{without_hush}\n"));
        bob.git_ok(&["add", "notes.txt"]);
        let out = run(&["commit", "-q", "-m", "notes"]);
        assert!(out.status.success(), "{}", out.combined());
    }
    assert_a_clone_without_init_refuses_plaintext(&bob);
}

/// A lefthook stand-in for `lefthook run pre-commit --command(s) hush`, the command `hush init`
/// runs to see that lefthook runs hush. `rejects` is the flag this version does not know.
fn lefthook_cli(person: &Person, rejects: &[&str], runs_hush: bool) {
    let dir = person.home.join("lefthook-cli");
    fs::create_dir_all(&dir).unwrap();
    let mut script = String::from("#!/bin/sh\n");
    for flag in rejects {
        script.push_str(&format!(
            "case \" $* \" in *\" {flag} \"*) echo \"Error: flag provided but not defined: -{}\" >&2; exit 1 ;; esac\n",
            flag.trim_start_matches('-')
        ));
    }
    if runs_hush {
        script.push_str("exec hush hook pre-commit\n");
    }
    write_tool(&dir, "lefthook", &script);
    person.add_tools(&dir);
}

#[test]
fn the_lefthook_check_works_with_lefthook_1_and_2_and_a_usage_error_is_not_a_failure() {
    let sand = Sandbox::new("lefthook-cli");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(
        "lefthook.yml",
        "pre-commit:\n  commands:\n    lint:\n      run: \"true\"\n",
    );
    ada.commit_all("lefthook");
    lefthook_install(&ada);
    let init = ada.hush(&["init"]);
    merge_lefthook(&ada, &init.stderr);
    lefthook_install(&ada);
    ada.git_ok(&["add", "lefthook.yml"]);

    // lefthook 2 knows only --command; lefthook 1 only --commands.
    for rejects in [&["--commands"][..], &["--command"]] {
        lefthook_cli(&ada, rejects, true);
        let init = ada.hush(&["init"]);
        assert!(init.status.success(), "{rejects:?}\n{}", init.combined());
        assert!(
            init.stdout.contains("hooks: lefthook runs hush"),
            "{}",
            init.combined()
        );
    }
    // A version that takes neither cannot be asked, which is no reason to refuse.
    lefthook_cli(&ada, &["--command", "--commands"], true);
    let init = ada.hush(&["init"]);
    assert!(init.status.success(), "{}", init.combined());
    assert!(
        init.stderr.contains("does not take the options hush uses"),
        "{}",
        init.combined()
    );
    // One that runs but does not run hush is reported.
    lefthook_cli(&ada, &["--commands"], false);
    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(
        init.stderr.contains("did not run hush's pre-commit hook"),
        "{}",
        init.combined()
    );
    // A skip: lefthook would honour is found without running anything.
    let config = ada.read("lefthook.yml");
    ada.write(
        "lefthook.yml",
        &config.replacen("pre-commit:\n", "pre-commit:\n  skip: true\n", 1),
    );
    let status = ada.hush_ok(&["status"]);
    assert!(status.contains("has a skip: on pre-commit"), "{status}");
}

#[test]
fn work_trees_get_the_plaintext_with_each_manager() {
    let sand = Sandbox::new("work-trees");

    // lefthook and pre-commit install into the hooks folder every work tree shares.
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(
        "lefthook.yml",
        "pre-commit:\n  commands:\n    lint:\n      run: \"true\"\n",
    );
    ada.commit_all("lefthook");
    let init = ada.hush(&["init"]);
    merge_lefthook(&ada, &init.stderr);
    lefthook_install(&ada);
    protect(&ada, "lefthook.yml");
    let wt = ada.add_work_tree();
    assert_work_tree_works(&ada, &wt, "TOKEN=one\n");

    // Items at column 0, as pre-commit sample-config writes them: hush's item lines up.
    let cleo = sand.person("cleo");
    cleo.init_repo();
    let team = "repos:\n- repo: local\n  hooks:\n  - id: lint\n    name: lint\n    language: system\n    pass_filenames: false\n    always_run: true\n    stages: [pre-commit]\n    entry: |\n      sh -c 'true'\n";
    cleo.write(".pre-commit-config.yaml", team);
    cleo.commit_all("pre-commit");
    let init = cleo.hush(&["init"]);
    let (top, item): (Vec<&str>, Vec<&str>) = init
        .stderr
        .lines()
        .skip_while(|line| *line != "- repo: local")
        .take_while(|line| !line.starts_with("hush: then"))
        .filter(|line| !line.starts_with("hush: "))
        .partition(|line| line.starts_with("default_"));
    assert!(
        item.contains(&"    - id: hush-pre-commit"),
        "{}",
        init.stderr
    );
    cleo.write(
        ".pre-commit-config.yaml",
        &format!("{}\n{team}{}\n", top.join("\n"), item.join("\n")),
    );
    pre_commit_install(&cleo);
    protect(&cleo, ".pre-commit-config.yaml");
    let wt = cleo.add_work_tree();
    assert_work_tree_works(&cleo, &wt, "TOKEN=one\n");

    // husky 9's folder is ignored, so a new work tree has no hooks until husky writes it.
    let dan = sand.person("dan");
    let log = dan
        .repo
        .join("husky.log")
        .to_string_lossy()
        .replace('\\', "/");
    husky_team_repo(&dan, &log);
    npm_install_husky_9(&dan);
    let init = dan.hush(&["init"]);
    add_printed_lines(&dan, &init.stderr);
    protect(&dan, ".husky");
    // git runs dan's husky folder for the checkout, but nothing would refuse a plaintext
    // commit in the new work tree, so hush writes none there yet.
    let dir = dan.repo.with_file_name("dan-wt");
    let add = dan.git(&["worktree", "add", "-q", "-b", "wt", &dir.to_string_lossy()]);
    assert!(add.status.success(), "{}", add.combined());
    // One line: what is missing, the step, and what hush did not do.
    let said = "run npx husky, then hush init. The protected files were not written here; \
                hush init writes them once that is done.";
    assert!(
        add.stderr
            .lines()
            .any(|line| line.starts_with("hush: warning:") && line.ends_with(said)),
        "{}",
        add.combined()
    );
    let wt = dan.at(dir);
    assert!(!wt.repo.join(".env").exists());
    let early = wt.hush(&["init"]);
    assert!(!early.status.success(), "{}", early.combined());
    assert!(
        early
            .stderr
            .contains("husky has not written .husky/_ in this work tree, so git runs no hooks here: run npx husky, then hush init"),
        "{}",
        early.combined()
    );
    assert!(!wt.repo.join(".husky/_").exists());
    npm_install_husky_9(&wt);
    wt.hush_ok(&["init"]);
    assert_eq!(wt.git_ok(&["status", "--porcelain"]), "");
    assert_work_tree_works(&dan, &wt, "TOKEN=one\n");
}

/// Finishes hush init, protects `.env` and commits it with everything hush init wrote.
fn protect(person: &Person, config: &str) {
    person.git_ok(&["add", config]);
    person.hush_ok(&["init"]);
    person.write(".env", "TOKEN=one\n");
    person.hush_ok(&["add", ".env"]);
    person.git_ok(&["add", ".gitignore", ".gitattributes"]);
    let commit = person.git(&["commit", "-m", "protect"]);
    assert!(commit.status.success(), "{}", commit.combined());
}

#[test]
fn husky_9_in_a_monorepo_package_gets_lines_for_that_package() {
    let sand = Sandbox::new("husky-monorepo");
    let ada = sand.person("ada");
    ada.init_repo();
    fs::create_dir_all(ada.repo.join("frontend/.husky")).unwrap();
    ada.write("frontend/.husky/pre-commit", "true\n");
    ada.commit_all("husky in frontend");
    husky_9_install_in(&ada, "frontend/.husky");
    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(
        init.stderr.contains("--- frontend/.husky/pre-commit"),
        "{}",
        init.combined()
    );
    assert!(
        !init.stderr.contains("core.hooksPath points at"),
        "{}",
        init.combined()
    );
    let written = add_printed_lines(&ada, &init.stderr);
    assert!(
        written
            .iter()
            .all(|path| path.starts_with(ada.repo.join("frontend/.husky")))
    );
    assert!(
        ada.repo
            .join("frontend/.husky/_/reference-transaction")
            .is_file()
    );
    let init = ada.hush(&["init"]);
    assert!(init.status.success(), "{}", init.combined());
    assert!(
        init.stdout.contains("hooks: husky 9 runs hush"),
        "{}",
        init.combined()
    );
    ada.write(".env", "TOKEN=one\n");
    ada.hush_ok(&["add", ".env"]);
    ada.git_ok(&["add", "-A"]);
    ada.git_ok(&["commit", "-m", "protect"]);
    ada.write(".env", "TOKEN=two\n");
    ada.write("notes.txt", "n\n");
    ada.git_ok(&["add", "notes.txt"]);
    let sealed = ada.git(&["commit", "-m", "edit"]);
    assert!(
        sealed.stderr.contains("sealed your edits to .env"),
        "{}",
        sealed.combined()
    );
    ada.git_ok(&["add", "-f", ".env"]);
    assert!(
        !ada.git(&["commit", "--no-verify", "-m", "leak"])
            .status
            .success()
    );

    ada.git_ok(&["rm", "-q", "--cached", ".env"]);

    // git clean -xfd and npm install leave husky's files but not hush's guard beside them.
    fs::remove_file(ada.repo.join("frontend/.husky/_/reference-transaction")).unwrap();
    let warned = ada.git(&["checkout", "-q", "-b", "after-clean"]);
    assert!(
        warned
            .stderr
            .contains("Run hush init to write it again; there is nothing to commit."),
        "{}",
        warned.combined()
    );
    ada.hush_ok(&["init"]);
    assert!(
        ada.repo
            .join("frontend/.husky/_/reference-transaction")
            .is_file()
    );

    // A new work tree needs the package's prepare script to write frontend/.husky/_.
    let wt = ada.add_work_tree();
    let early = wt.hush(&["init"]);
    assert!(
        early
            .stderr
            .contains("run npm run prepare in frontend, then hush init"),
        "{}",
        early.combined()
    );
}

#[test]
fn a_pre_commit_config_pre_commit_cannot_read_is_named_not_blamed_on_install() {
    let sand = Sandbox::new("precommit-invalid");
    let ada = sand.person("ada");
    ada.init_repo();
    ada.write(
        ".pre-commit-config.yaml",
        "repos:\n- repo: local\n  hooks:\n  - name: no id\n",
    );
    ada.commit_all("pre-commit");
    pre_commit_install(&ada);
    // pre-commit's own answer for this file.
    let tools = ada.home.join("pre-commit-cli");
    write_tool(
        &tools,
        "pre-commit",
        "#!/bin/sh\n[ \"$1\" = validate-config ] && { echo '==> At Hook(id=MISSING)'; echo '=====> Missing required key: id'; exit 1; }\nexit 0\n",
    );
    ada.add_tools(&tools);
    let init = ada.hush(&["init"]);
    assert!(!init.status.success(), "{}", init.combined());
    assert!(
        init.stderr.contains("pre-commit cannot read .pre-commit-config.yaml, so it runs no hook (==> At Hook(id=MISSING) =====> Missing required key: id)"),
        "{}",
        init.combined()
    );
    assert!(
        !init.stderr.contains("is not installed yet"),
        "{}",
        init.combined()
    );
    let status = ada.hush_ok(&["status"]);
    assert!(status.contains("pre-commit cannot read"), "{status}");
}
