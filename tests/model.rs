//! Model-based randomized test of hush's guarantees.
//!
//! Each sequence builds a bare remote and three clones (ada, bob, cy), then drives them
//! through random sequences of real git and hush commands: editing secrets and other
//! files, protecting and unprotecting files, adding and removing recipients, commits of
//! every kind, branches, merges, rebases, cherry-picks, reverts, resets, stashes, pulls
//! and pushes. When git stops on a conflict or a hush refusal, the model either follows
//! the printed steps or aborts, as a person would.
//!
//! After every step it checks, across every clone and the remote:
//!
//! - G1: no blob reachable from any ref holds a secret value in plaintext;
//! - G3: every `.encrypt` listed in its commit's `encrypt.toml`, on any ref but the stash,
//!   declares that recipient list's digest, holds one age stanza per recipient, and opens
//!   for exactly those of the three people who are listed;
//! - G2: the newest value each person wrote to each protected file still exists somewhere
//!   that person can reach: the file, its `.hush-incoming`, or a `.encrypt` in the work
//!   tree, the index, a commit or the reflog. And each new commit a person makes holds, in
//!   every `.encrypt` they can open whose path that commit's `encrypt.toml` lists, a
//!   parent's value or the value in their work tree when they committed (with no plaintext
//!   copy there, the `.encrypt` they had staged); a revert, rebase, cherry-pick or merge
//!   may also hold any value an earlier commit held, and a `--no-verify` commit, which
//!   skips the sealing hook, is exempt;
//! - G4: no file git tracks holds a secret value in the work tree.
//!
//! Secret values look like `SECRET-<seed>-<n>` and are written only into protected files,
//! so finding one in a reachable blob is a leak.
//!
//! Run the short fixed-seed version with `cargo test --test model`. Run the long one with
//! `HUSH_MODEL_SEEDS=3000 cargo test --release --test model -- --nocapture`; see
//! CONTRIBUTING.md. `HUSH_MODEL_FIRST_SEED` and `HUSH_MODEL_STEPS` change the range and length.

mod common;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::{Person, Sandbox};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Files the model may protect. One sits in a subfolder.
const SECRET_PATHS: [&str; 3] = ["app.env", "db.env", "conf/api.key"];
const NAMES: [&str; 3] = ["ada", "bob", "cy"];

#[test]
fn random_sequences_keep_every_guarantee() {
    let seeds = env_number("HUSH_MODEL_SEEDS", 40);
    let first = env_number("HUSH_MODEL_FIRST_SEED", 1);
    let steps = env_number("HUSH_MODEL_STEPS", 30);
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get()) as u64;
    let next = Arc::new(AtomicU64::new(first));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let total_steps = Arc::new(AtomicU64::new(0));
    let stats: Arc<Mutex<HashMap<String, (u64, u64)>>> = Arc::default();
    let handles: Vec<_> = (0..workers.min(seeds))
        .map(|_| {
            let (next, failures, total_steps, stats) = (
                next.clone(),
                failures.clone(),
                total_steps.clone(),
                stats.clone(),
            );
            std::thread::spawn(move || {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= first + seeds {
                        break;
                    }
                    let mut world = World::new(seed);
                    let outcome = world.run(steps);
                    total_steps.fetch_add(world.steps_run, Ordering::Relaxed);
                    let mut stats = stats.lock().unwrap();
                    for (command, (ok, failed)) in &world.stats {
                        let entry = stats.entry(command.clone()).or_default();
                        entry.0 += ok;
                        entry.1 += failed;
                    }
                    match outcome {
                        Err(report) => {
                            eprintln!("{report}");
                            failures.lock().unwrap().push(seed);
                        }
                        Ok(()) if std::env::var_os("HUSH_MODEL_VERBOSE").is_some() => {
                            eprintln!("{}", world.report("passed"));
                        }
                        Ok(()) => {}
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let failures = failures.lock().unwrap();
    let mut stats: Vec<_> = stats.lock().unwrap().clone().into_iter().collect();
    stats.sort();
    for (command, (ok, failed)) in stats {
        eprintln!("model: {command:<24} {ok:>7} succeeded {failed:>7} failed");
    }
    eprintln!(
        "model: {seeds} sequences (seeds {first}..{}), {} steps, {} failed",
        first + seeds - 1,
        total_steps.load(Ordering::Relaxed),
        failures.len()
    );
    assert!(failures.is_empty(), "failing seeds: {failures:?}");
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A small deterministic generator (xorshift64*), so a seed always replays the same choices.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n.max(1)
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.below(items.len())])
        }
    }
}

/// One clone and the person working in it.
struct Actor {
    person: Person,
    public_key: String,
    identity: age::pq::Identity,
    /// The newest value this person wrote to each protected path.
    newest: HashMap<String, String>,
}

struct World {
    sand: Sandbox,
    remote: std::path::PathBuf,
    actors: Vec<Actor>,
    rng: Rng,
    seed: u64,
    counter: u64,
    log: Vec<String>,
    steps_run: u64,
    /// Problems found while a step ran, reported by the next check.
    violations: Vec<String>,
    /// How often each kind of command succeeded and failed.
    stats: HashMap<String, (u64, u64)>,
    /// Blob ids already checked for leaks, and `(commit)` ids already checked for G3.
    clean_blobs: HashSet<String>,
    checked_commits: HashSet<String>,
    /// Decrypted `.encrypt` blobs by id: the plaintext, or `None` when no one can open it.
    opened: HashMap<String, Option<Vec<u8>>>,
    /// Every protected value any commit checked so far has held.
    committed_values: HashSet<Vec<u8>>,
    /// Decrypted `.encrypt` blobs by id and person: `None` when that person cannot open it.
    values: HashMap<(String, usize), Option<Vec<u8>>>,
}

/// What a person's clone looked like just before a command that can create commits.
struct Before {
    tips: Vec<String>,
    work: Vec<Vec<u8>>,
    /// `(path, blob id)` of each staged or work-tree `.encrypt` whose plaintext is not on
    /// disk: with no copy of its own, the person can only commit one of those.
    unwritten: Vec<(String, String)>,
}

impl World {
    fn new(seed: u64) -> Self {
        let sand = Sandbox::new(&format!("model{seed}"));
        let remote = sand.bare();
        let mut world = World {
            actors: Vec::new(),
            remote,
            sand,
            rng: Rng::new(seed),
            seed,
            counter: 0,
            log: Vec::new(),
            steps_run: 0,
            stats: HashMap::new(),
            violations: Vec::new(),
            clean_blobs: HashSet::new(),
            checked_commits: HashSet::new(),
            opened: HashMap::new(),
            committed_values: HashSet::new(),
            values: HashMap::new(),
        };
        world.set_up();
        world
    }

    /// ada commits a note, protects one file and pushes; bob and cy clone and run
    /// `hush init`; ada adds them as recipients and they pull.
    fn set_up(&mut self) {
        let ada = self.sand.person("ada");
        ada.init_repo();
        ada.write("notes.txt", "notes\n");
        ada.commit_all("notes");
        ada.hush_ok(&["init"]);
        let value = self.fresh_value();
        ada.write(SECRET_PATHS[0], &value);
        ada.hush_ok(&["add", SECRET_PATHS[0]]);
        ada.commit_all("protect");
        ada.git_ok(&["remote", "add", "origin", &self.remote.to_string_lossy()]);
        ada.git_ok(&["push", "-u", "origin", "main"]);
        self.actors.push(Actor::new(ada));
        self.committed_values.insert(value.clone().into_bytes());
        self.actors[0].newest.insert(SECRET_PATHS[0].into(), value);
        for name in &NAMES[1..] {
            let person = self.sand.person(name);
            person.clone_from(&self.sand, &self.remote);
            person.hush_ok(&["init"]);
            self.actors.push(Actor::new(person));
        }
        for who in 1..self.actors.len() {
            let key = self.actors[who].public_key.clone();
            self.actors[0]
                .person
                .hush_ok(&["recipient", "add", NAMES[who], &key]);
        }
        self.actors[0]
            .person
            .git_ok(&["commit", "-m", "add recipients"]);
        self.actors[0].person.git_ok(&["push"]);
        for actor in &self.actors[1..] {
            actor.person.git_ok(&["pull", "--no-edit"]);
        }
    }

    fn run(&mut self, steps: u64) -> Result<(), String> {
        for _ in 0..steps {
            let who = self.rng.below(self.actors.len());
            self.step(who);
            self.steps_run += 1;
            if let Err(problem) = self.check() {
                return Err(self.report(&problem));
            }
        }
        Ok(())
    }

    fn report(&self, problem: &str) -> String {
        format!(
            "model seed {} failed after {} steps: {problem}\nsteps:\n  {}",
            self.seed,
            self.steps_run,
            self.log.join("\n  ")
        )
    }

    fn fresh_value(&mut self) -> String {
        self.counter += 1;
        format!("SECRET-{}-{}\n", self.seed, self.counter)
    }

    /// Runs one command and records it in the log. Returns whether it succeeded.
    fn exec(&mut self, who: usize, program: &str, args: &[&str]) -> (bool, String) {
        let makes_commits = program == "git"
            && args.iter().any(|arg| {
                ["commit", "merge", "rebase", "cherry-pick", "revert", "pull"].contains(arg)
            });
        let before = makes_commits.then(|| self.before(who));
        let person = &self.actors[who].person;
        let out = if program == "hush" {
            person.hush(args)
        } else {
            person.git(args)
        };
        let ok = out.status.success();
        let shown: Vec<&str> = args
            .iter()
            .map(|arg| if arg.len() > 40 { "<key>" } else { arg })
            .collect();
        let why = if ok {
            String::new()
        } else {
            // The last line hush or git gave as the reason, to make a failing seed readable.
            let reason = out
                .stderr
                .lines()
                .rfind(|line| {
                    line.starts_with("hush:")
                        || line.starts_with("fatal:")
                        || line.starts_with("error:")
                })
                .or_else(|| out.stdout.lines().find(|line| !line.trim().is_empty()))
                .unwrap_or("");
            format!(
                "  [failed: {}]",
                reason.chars().take(160).collect::<String>()
            )
        };
        self.log.push(format!(
            "{}: {program} {}{why}",
            person.name,
            shown.join(" ")
        ));
        let kind: Vec<&str> = std::iter::once(program)
            .chain(
                args.iter()
                    .copied()
                    .filter(|arg| !arg.starts_with('-') && !arg.contains('='))
                    .take(if args.first() == Some(&"recipient") {
                        2
                    } else {
                        1
                    }),
            )
            .collect();
        let entry = self.stats.entry(kind.join(" ")).or_default();
        if ok {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
        if program == "git" {
            // Once git tracks a protected path, git writes and deletes that file on checkout,
            // merge, abort, reset and stash pop as it does any other; SECURITY.md lists this
            // outside the guarantees, so the person's value there is no longer hush's to keep.
            let mut args = vec!["ls-files", "--"];
            args.extend(SECRET_PATHS);
            for rel in self.lines(who, &args) {
                self.actors[who].newest.remove(&rel);
            }
        }
        if let Some(before) = before {
            // --no-verify skips the hook that seals, so the commit holds whatever was
            // sealed last; G2 is stated for commits made with the hooks on.
            let checked = !args.contains(&"--no-verify");
            let replays = args.iter().any(|arg| {
                ["merge", "rebase", "cherry-pick", "revert", "pull", "-C"].contains(arg)
            });
            self.check_new_commits(who, &before, checked, replays);
        }
        (ok, out.combined())
    }

    fn before(&self, who: usize) -> Before {
        let repo = &self.actors[who].person.repo;
        let mut tips = self.lines(
            who,
            &[
                "for-each-ref",
                "--format=%(objectname)",
                "refs/heads",
                "refs/remotes",
                "refs/tags",
            ],
        );
        tips.extend(self.lines(who, &["rev-parse", "--verify", "--quiet", "HEAD"]));
        let work = SECRET_PATHS
            .iter()
            .filter_map(|rel| fs::read(repo.join(rel)).ok())
            .collect();
        let unwritten = SECRET_PATHS
            .iter()
            .filter(|rel| !repo.join(rel).exists())
            .flat_map(|rel| {
                // The staged `.encrypt`, and the one in the work tree, which a commit that
                // names paths takes instead.
                let cipher = format!("{rel}.encrypt");
                let staged = self.lines(
                    who,
                    &["rev-parse", "--verify", "--quiet", &format!(":{cipher}")],
                );
                let on_disk = if repo.join(&cipher).is_file() {
                    self.lines(who, &["hash-object", "--", &cipher])
                } else {
                    Vec::new()
                };
                staged
                    .into_iter()
                    .chain(on_disk)
                    .map(|id| (rel.to_string(), id))
                    .collect::<Vec<_>>()
            })
            .collect();
        Before {
            tips,
            work,
            unwritten,
        }
    }

    /// G2, per commit: every commit the command added to a branch or `HEAD` holds, in each
    /// `.encrypt` the committer can open, a parent's value or one from the committer's work
    /// tree before or after the command. Replaying commands may also bring back any value
    /// an earlier commit held. This is what catches a commit that seals an older value.
    fn check_new_commits(&mut self, who: usize, before: &Before, checked: bool, replays: bool) {
        let repo = self.actors[who].person.repo.clone();
        let mut args = vec!["rev-list", "--reverse", "--branches", "HEAD", "--not"];
        args.extend(before.tips.iter().map(String::as_str));
        let after = self.before(who);
        let earlier = self.committed_values.clone();
        for commit in self.lines(who, &args) {
            // Only files the commit's own encrypt.toml lists are hush's to seal: a leftover
            // `.encrypt` beside an unlisted path is an ordinary file (SECURITY.md, G2).
            let config_spec = format!("{commit}:encrypt.toml");
            let config_bytes = git_raw(&repo, &["cat-file", "blob", &config_spec], b"");
            let listed: Vec<String> =
                toml::from_str::<Config>(&String::from_utf8_lossy(&config_bytes))
                    .map(|config| config.file.into_iter().map(|file| file.path).collect())
                    .unwrap_or_default();
            let parents = self.lines(who, &["rev-list", "--parents", "-n", "1", &commit]);
            let parents: Vec<String> = parents
                .first()
                .map(|line| line.split(' ').skip(1).map(str::to_string).collect())
                .unwrap_or_default();
            for rel in SECRET_PATHS {
                // A commit that tracks the path itself is outside G2 (SECURITY.md): git, not
                // hush, decides what the leftover `.encrypt` beside it holds.
                let plain = format!("{commit}:{rel}");
                if !git_raw(&repo, &["rev-parse", "--verify", "--quiet", &plain], b"").is_empty() {
                    continue;
                }
                // Recorded whoever can open it, so a later replay of it is recognised.
                if let Some(value) = (0..self.actors.len())
                    .find_map(|anyone| self.value_in(&repo, &commit, rel, anyone))
                {
                    self.committed_values.insert(value);
                }
                if !checked || !listed.iter().any(|path| path == rel) {
                    continue;
                }
                let Some(value) = self.value_in(&repo, &commit, rel, who) else {
                    continue;
                };
                let from_parent = parents
                    .iter()
                    .any(|parent| self.value_in(&repo, parent, rel, who).as_ref() == Some(&value));
                let from_work = before.work.contains(&value) || after.work.contains(&value);
                let spec = format!("{commit}:{rel}.encrypt");
                let id = self.lines(who, &["rev-parse", "--verify", "--quiet", &spec]);
                let staged = before
                    .unwritten
                    .iter()
                    .any(|(path, staged)| path == rel && id.first() == Some(staged));
                let replayed = replays && earlier.contains(&value);
                if !(from_parent || from_work || staged || replayed) {
                    self.violations.push(format!(
                        "{} made commit {commit} whose {rel}.encrypt holds {}, which is neither a parent's value nor what was on disk",
                        NAMES[who],
                        String::from_utf8_lossy(&value).trim()
                    ));
                }
            }
        }
    }

    /// The plaintext of `rel.encrypt` in `commit`, when the person `who` can open it.
    fn value_in(&mut self, repo: &Path, commit: &str, rel: &str, who: usize) -> Option<Vec<u8>> {
        let spec = format!("{commit}:{rel}.encrypt");
        let id = String::from_utf8_lossy(&git_raw(
            repo,
            &["rev-parse", "--verify", "--quiet", &spec],
            b"",
        ))
        .trim()
        .to_string();
        if id.is_empty() {
            return None;
        }
        if let Some(value) = self.values.get(&(id.clone(), who)) {
            return value.clone();
        }
        let cipher = git_raw(repo, &["cat-file", "blob", &id], b"");
        let value = open(&cipher, &self.actors[who].identity);
        self.values.insert((id, who), value.clone());
        value
    }

    fn step(&mut self, who: usize) {
        match self.rng.below(25) {
            0..=3 => self.edit_secret(who),
            4 => self.edit_notes(who),
            5 => self.protect_new_file(who),
            6 => self.unprotect(who),
            7..=8 => self.change_recipients(who),
            9..=11 => self.commit(who),
            12 => self.switch_branch(who),
            13..=14 => self.combine(who),
            15 => self.undo(who),
            16 => self.stash(who),
            17..=18 => self.pull(who),
            19 => self.push(who),
            20 => self.finish_waiting(who),
            21 => self.recipients_change_under_a_new_secret(who),
            22 => self.seal_edit_and_commit_the_sealed_file(who),
            23 => self.undo_a_recipient_change_by_hand(who),
            _ => {
                let command = if self.rng.chance(50) {
                    "encrypt"
                } else {
                    "decrypt"
                };
                self.exec(who, "hush", &[command]);
            }
        }
    }

    /// The case G3 is hardest on: someone changes the recipients and pushes while this
    /// person commits a new secret, then this person pulls by merge or rebase.
    fn recipients_change_under_a_new_secret(&mut self, who: usize) {
        let other = (who + 1 + self.rng.below(self.actors.len() - 1)) % self.actors.len();
        self.pull(other);
        self.change_recipients(other);
        self.exec(other, "git", &["commit", "-m", "recipients"]);
        self.push(other);
        self.edit_secret(who);
        self.commit(who);
        self.pull(who);
    }

    /// The case only the guard catches: a person changes the recipients, then undoes the
    /// change to `encrypt.toml` by hand, leaving files sealed to the other list, and commits
    /// everything. hush must refuse; the person then re-seals as the message says.
    fn undo_a_recipient_change_by_hand(&mut self, who: usize) {
        self.change_recipients(who);
        self.exec(who, "git", &["checkout", "HEAD", "--", "encrypt.toml"]);
        self.exec(who, "git", &["add", "-A"]);
        let verify = if self.rng.chance(50) {
            "--no-verify"
        } else {
            "--verify"
        };
        self.counter += 1;
        let message = format!("change {}", self.counter);
        if !self.exec(who, "git", &["commit", verify, "-m", &message]).0 {
            self.exec(who, "hush", &["encrypt", "--force"]);
        }
    }

    /// The case partial commits are hardest on: a person seals, edits again, then commits
    /// only the `.encrypt` file, as an IDE that commits selected files does.
    fn seal_edit_and_commit_the_sealed_file(&mut self, who: usize) {
        let listed = self.listed(who);
        let Some(rel) = self.rng.pick(&listed).cloned() else {
            return;
        };
        let repo = self.actors[who].person.repo.clone();
        // Secret values go only into files git does not track, so G4 can tell hush's
        // writes from the person's.
        if repo.join(format!("{rel}.hush-incoming")).exists() || self.is_tracked(who, &rel) {
            return;
        }
        for seal in [true, false] {
            let value = self.fresh_value();
            fs::write(repo.join(&rel), &value).unwrap();
            self.log.push(format!("{}: write {rel}", NAMES[who]));
            self.actors[who].newest.insert(rel.clone(), value);
            if seal {
                self.exec(who, "hush", &["encrypt"]);
            }
        }
        self.counter += 1;
        let message = format!("change {}", self.counter);
        let named = format!("{rel}.encrypt");
        let only = if self.rng.chance(50) { "-o" } else { "--" };
        self.exec(who, "git", &["commit", "-m", &message, only, &named]);
    }

    fn edit_secret(&mut self, who: usize) {
        let listed = self.listed(who);
        let Some(rel) = self.rng.pick(&listed).cloned() else {
            return;
        };
        let repo = self.actors[who].person.repo.clone();
        // Secret values go only into files git does not track, so G4 can tell hush's
        // writes from the person's.
        if repo.join(format!("{rel}.hush-incoming")).exists() || self.is_tracked(who, &rel) {
            return;
        }
        let value = self.fresh_value();
        if let Some(dir) = repo.join(&rel).parent() {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(repo.join(&rel), &value).unwrap();
        self.log.push(format!("{}: write {rel}", NAMES[who]));
        self.actors[who].newest.insert(rel, value);
        // People usually commit right after an edit, often with several commits in a row.
        while self.rng.chance(40) {
            self.commit(who);
        }
    }

    fn edit_notes(&mut self, who: usize) {
        self.counter += 1;
        let text = format!("note {}\n", self.counter);
        self.actors[who].person.write("notes.txt", &text);
        self.log.push(format!("{}: write notes.txt", NAMES[who]));
    }

    fn protect_new_file(&mut self, who: usize) {
        let listed = self.listed(who);
        let free: Vec<&str> = SECRET_PATHS
            .iter()
            .copied()
            .filter(|rel| !listed.iter().any(|l| l == rel))
            .collect();
        let Some(rel) = self.rng.pick(&free).map(|rel| rel.to_string()) else {
            return;
        };
        let repo = self.actors[who].person.repo.clone();
        if repo.join(&rel).exists() {
            return;
        }
        let value = self.fresh_value();
        if let Some(dir) = repo.join(&rel).parent() {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(repo.join(&rel), &value).unwrap();
        self.log.push(format!("{}: write {rel}", NAMES[who]));
        if self.exec(who, "hush", &["add", &rel]).0 {
            self.actors[who].newest.insert(rel, value);
        } else {
            // A refused `hush add` changes nothing, so the person deletes the new file again.
            fs::remove_file(repo.join(&rel)).unwrap();
        }
    }

    fn unprotect(&mut self, who: usize) {
        let listed = self.listed(who);
        let Some(rel) = self.rng.pick(&listed).cloned() else {
            return;
        };
        if self.exec(who, "hush", &["remove", &rel]).0 {
            self.actors[who].newest.remove(&rel);
            let path = self.actors[who].person.repo.join(&rel);
            if self.rng.chance(50) {
                // The person no longer treats the file as secret and deletes their copy.
                let _ = fs::remove_file(path);
            } else {
                // Or publishes it: ordinary content, committed as plaintext. Teammates still
                // protect the path until they run hush remove, and their pulls must never
                // write decrypted content over the file git now tracks.
                self.counter += 1;
                fs::write(&path, format!("public {}\n", self.counter)).unwrap();
                self.log
                    .push(format!("{}: write {rel} (public)", NAMES[who]));
                self.exec(who, "git", &["add", "-f", "--", &rel]);
            }
        }
    }

    fn change_recipients(&mut self, who: usize) {
        let Some(config) = self.config(who) else {
            return;
        };
        let other = self.rng.below(self.actors.len());
        let name = NAMES[other];
        if config.recipient.iter().any(|r| r.name == name) {
            // Removing your own key is refused unless forced; both are exercised.
            if other == who && self.rng.chance(50) {
                self.exec(who, "hush", &["recipient", "remove", name, "--force"]);
            } else {
                self.exec(who, "hush", &["recipient", "remove", name]);
            }
        } else {
            let key = self.actors[other].public_key.clone();
            self.exec(who, "hush", &["recipient", "add", name, &key]);
        }
    }

    fn commit(&mut self, who: usize) {
        self.counter += 1;
        let message = format!("change {}", self.counter);
        if self.rng.chance(10) {
            return self.force_add_plaintext(who, &message);
        }
        // Whether the commit takes the whole index, so it must carry every current secret.
        let mut whole_index = true;
        let named;
        let args: Vec<&str> = match self.rng.below(8) {
            0 => vec!["commit", "-a", "-m", &message],
            1 => {
                self.edit_notes(who);
                whole_index = false;
                vec!["commit", "-o", "notes.txt", "-m", &message]
            }
            2 => vec!["commit", "-a", "--amend", "--no-edit"],
            6 => {
                // A commit naming one sealed file: git builds it from a temporary index.
                let listed = self.listed(who);
                let Some(rel) = self.rng.pick(&listed).cloned() else {
                    return;
                };
                whole_index = false;
                named = format!("{rel}.encrypt");
                let only = if self.rng.chance(50) { "-o" } else { "--" };
                vec!["commit", "-m", &message, only, &named]
            }
            3 => {
                self.exec(who, "git", &["add", "-A"]);
                whole_index = false;
                vec!["commit", "--no-verify", "-m", &message]
            }
            4 => {
                // Only the other file is staged: hush has to bring the secrets along itself.
                self.edit_notes(who);
                self.exec(who, "git", &["add", "notes.txt"]);
                vec!["commit", "-m", &message]
            }
            _ => {
                self.exec(who, "git", &["add", "-A"]);
                vec!["commit", "-m", &message]
            }
        };
        let (mut ok, output) = self.exec(who, "git", &args);
        if !ok && output.contains("run the same git commit again") {
            ok = self.exec(who, "git", &args).0;
        }
        if ok && whole_index {
            self.check_commit_carries_plaintext(who);
        }
    }

    /// G2: a commit that took the whole index carries the plaintext as it was on disk, for
    /// every protected file this person can decrypt. Otherwise a later commit or checkout
    /// would quietly put an older value back.
    fn check_commit_carries_plaintext(&mut self, who: usize) {
        let repo = self.actors[who].person.repo.clone();
        let tracked = self.lines(who, &["ls-files"]);
        for rel in self.listed(who) {
            let Ok(plain) = fs::read(repo.join(&rel)) else {
                continue;
            };
            if repo.join(format!("{rel}.hush-incoming")).exists() || tracked.contains(&rel) {
                continue;
            }
            let spec = format!("HEAD:{rel}.encrypt");
            let cipher = git_raw(&repo, &["cat-file", "blob", &spec], b"");
            if cipher.is_empty() {
                continue;
            }
            match open(&cipher, &self.actors[who].identity) {
                Some(committed) if committed != plain => self.violations.push(format!(
                    "{} committed {spec} holding an older value than {rel} on disk",
                    NAMES[who]
                )),
                _ => {}
            }
        }
    }

    /// Stages a protected file by force, as an IDE or `git add -f` can, and tries to commit it.
    /// hush must refuse; the person then follows the printed advice.
    fn force_add_plaintext(&mut self, who: usize, message: &str) {
        let repo = self.actors[who].person.repo.clone();
        let present: Vec<&str> = SECRET_PATHS
            .iter()
            .copied()
            .filter(|rel| repo.join(rel).is_file())
            .collect();
        let Some(rel) = self.rng.pick(&present).map(|rel| rel.to_string()) else {
            return;
        };
        self.exec(who, "git", &["add", "-f", "--", &rel]);
        let verify = if self.rng.chance(50) {
            "--no-verify"
        } else {
            "--verify"
        };
        let (committed, _) = self.exec(who, "git", &["commit", verify, "-m", message]);
        if !committed {
            self.exec(who, "git", &["rm", "-q", "--cached", "--", &rel]);
        }
    }

    fn switch_branch(&mut self, who: usize) {
        let branches = self.branches(who);
        if self.rng.chance(25) || branches.len() < 2 {
            self.counter += 1;
            let name = format!("topic{}", self.counter);
            self.exec(who, "git", &["checkout", "-b", &name]);
        } else if let Some(branch) = self.rng.pick(&branches).cloned() {
            self.exec(who, "git", &["checkout", &branch]);
        }
    }

    /// Merge, rebase or cherry-pick from another branch, local or remote.
    fn combine(&mut self, who: usize) {
        self.exec(who, "git", &["fetch", "-q", "origin"]);
        let mut sources = self.branches(who);
        sources.extend(self.remote_branches(who));
        let Some(source) = self.rng.pick(&sources).cloned() else {
            return;
        };
        let (ok, _) = match self.rng.below(3) {
            0 => self.exec(who, "git", &["merge", "--no-edit", &source]),
            1 => self.exec(who, "git", &["rebase", "--autostash", &source]),
            _ => {
                let range = format!("HEAD..{source}");
                let picks = self.lines(who, &["rev-list", "--max-count=5", &range]);
                let Some(commit) = self.rng.pick(&picks).cloned() else {
                    return;
                };
                self.exec(who, "git", &["cherry-pick", &commit])
            }
        };
        if !ok {
            self.settle(who);
        }
    }

    fn undo(&mut self, who: usize) {
        let (ok, _) = match self.rng.below(5) {
            0 => self.exec(who, "git", &["revert", "--no-edit", "HEAD"]),
            1 => self.exec(who, "git", &["reset", "--hard", "HEAD~1"]),
            2 => self.exec(who, "git", &["reset", "--hard"]),
            3 => self.exec(who, "git", &["reset", "--soft", "HEAD~1"]),
            _ => self.exec(who, "git", &["reset", "HEAD~1"]),
        };
        if !ok {
            self.settle(who);
        }
    }

    fn stash(&mut self, who: usize) {
        let has_stash = !self.lines(who, &["stash", "list"]).is_empty();
        if has_stash && self.rng.chance(60) {
            if !self.exec(who, "git", &["stash", "pop"]).0 {
                self.settle(who);
            }
        } else {
            self.exec(who, "git", &["stash"]);
        }
    }

    fn pull(&mut self, who: usize) {
        let branch = self.current_branch(who);
        let (ok, _) = if self.rng.chance(30) {
            self.exec(
                who,
                "git",
                &[
                    "pull",
                    "--no-edit",
                    "--rebase",
                    "--autostash",
                    "origin",
                    &branch,
                ],
            )
        } else {
            self.exec(
                who,
                "git",
                &["pull", "--no-edit", "--no-rebase", "origin", &branch],
            )
        };
        if !ok {
            self.settle(who);
        }
    }

    fn push(&mut self, who: usize) {
        let branch = self.current_branch(who);
        let target = format!("HEAD:refs/heads/{branch}");
        self.exec(who, "git", &["push", "origin", &target]);
    }

    /// Merges every `.hush-incoming` the way the printed steps say: the person writes the
    /// merged value, deletes the incoming copy and runs `hush encrypt`.
    fn finish_waiting(&mut self, who: usize) {
        let repo = self.actors[who].person.repo.clone();
        let mut merged_any = false;
        let tracked = self.lines(who, &["ls-files"]);
        for rel in SECRET_PATHS {
            let incoming = repo.join(format!("{rel}.hush-incoming"));
            // hush does not list a path git tracks among the waiting files.
            if incoming.exists() && !tracked.iter().any(|path| path == rel) {
                let value = self.fresh_value();
                fs::write(repo.join(rel), &value).unwrap();
                fs::remove_file(&incoming).unwrap();
                self.log.push(format!(
                    "{}: merge {rel}.hush-incoming into {rel}",
                    NAMES[who]
                ));
                self.actors[who].newest.insert(rel.to_string(), value);
                merged_any = true;
            }
        }
        if merged_any {
            self.exec(who, "hush", &["encrypt"]);
        }
    }

    /// After git stopped, either follows hush's and git's steps to the end, or aborts.
    fn settle(&mut self, who: usize) {
        if self.rng.chance(60) {
            for _ in 0..3 {
                if !self.in_progress(who) {
                    return;
                }
                self.resolve_conflicts(who);
                if self.continue_operation(who) {
                    return;
                }
            }
        }
        self.abort(who);
    }

    fn resolve_conflicts(&mut self, who: usize) {
        let unmerged: Vec<String> = {
            let mut paths: Vec<String> = self
                .lines(who, &["ls-files", "-u", "-z"])
                .join("\0")
                .split('\0')
                .filter_map(|entry| entry.split_once('\t').map(|(_, path)| path.to_string()))
                .collect();
            paths.sort();
            paths.dedup();
            paths
        };
        for path in unmerged {
            if path.ends_with(".encrypt") {
                continue; // hush decrypt and hush encrypt below handle these.
            }
            if path == "encrypt.toml" {
                let side = if self.rng.chance(50) {
                    "--ours"
                } else {
                    "--theirs"
                };
                if self.exec(who, "git", &["checkout", side, "--", &path]).0 {
                    self.exec(who, "git", &["add", "--", &path]);
                }
                continue;
            }
            // Text files: keep the lines of both sides.
            let ours = self.show(who, &format!(":2:{path}"));
            let theirs = self.show(who, &format!(":3:{path}"));
            let mut lines: Vec<String> = Vec::new();
            for line in ours
                .iter()
                .chain(theirs.iter())
                .flat_map(|text| text.lines())
            {
                if !lines.iter().any(|l| l == line) {
                    lines.push(line.to_string());
                }
            }
            let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
            self.actors[who].person.write(&path, &text);
            self.exec(who, "git", &["add", "--", &path]);
        }
        self.exec(who, "hush", &["decrypt"]);
        self.finish_waiting(who);
        self.exec(who, "hush", &["encrypt"]);
    }

    fn continue_operation(&mut self, who: usize) -> bool {
        let git_dir = self.actors[who].person.repo.join(".git");
        let args: &[&str] =
            if git_dir.join("rebase-merge").exists() || git_dir.join("rebase-apply").exists() {
                &["-c", "core.editor=true", "rebase", "--continue"]
            } else if git_dir.join("CHERRY_PICK_HEAD").exists() {
                &["-c", "core.editor=true", "cherry-pick", "--continue"]
            } else if git_dir.join("REVERT_HEAD").exists() {
                &["-c", "core.editor=true", "revert", "--continue"]
            } else if git_dir.join("MERGE_HEAD").exists() {
                &["commit", "--no-edit"]
            } else {
                return true;
            };
        let (ok, output) = self.exec(who, "git", args);
        if !ok && output.contains("run the same git commit again") {
            return self.exec(who, "git", args).0;
        }
        if !ok && output.contains("you have staged changes") {
            // A pick hush refused counts as done, so it is re-created as hush's message says.
            let done =
                fs::read_to_string(git_dir.join("rebase-merge").join("done")).unwrap_or_default();
            if let Some(pick) = done
                .lines()
                .rev()
                .find_map(|line| line.split_whitespace().nth(1))
            {
                let pick = pick.to_string();
                self.exec(who, "git", &["commit", "-C", &pick]);
                return self.exec(who, "git", args).0;
            }
        }
        ok
    }

    fn abort(&mut self, who: usize) {
        let git_dir = self.actors[who].person.repo.join(".git");
        if git_dir.join("rebase-merge").exists() || git_dir.join("rebase-apply").exists() {
            self.exec(who, "git", &["rebase", "--abort"]);
        }
        if git_dir.join("CHERRY_PICK_HEAD").exists() {
            self.exec(who, "git", &["cherry-pick", "--abort"]);
        }
        if git_dir.join("REVERT_HEAD").exists() {
            self.exec(who, "git", &["revert", "--abort"]);
        }
        if git_dir.join("MERGE_HEAD").exists() {
            self.exec(who, "git", &["merge", "--abort"]);
        }
        if !self.lines(who, &["ls-files", "-u"]).is_empty() {
            // A stash pop that stopped half way: the stash itself is kept.
            self.exec(who, "git", &["reset", "--hard", "HEAD"]);
        }
    }

    fn in_progress(&self, who: usize) -> bool {
        let git_dir = self.actors[who].person.repo.join(".git");
        [
            "rebase-merge",
            "rebase-apply",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "MERGE_HEAD",
        ]
        .iter()
        .any(|name| git_dir.join(name).exists())
            || !self.lines(who, &["ls-files", "-u"]).is_empty()
    }

    // ---- reading the clones ----

    fn is_tracked(&self, who: usize, rel: &str) -> bool {
        !self.lines(who, &["ls-files", "--", rel]).is_empty()
    }

    fn config(&self, who: usize) -> Option<Config> {
        let text = fs::read_to_string(self.actors[who].person.repo.join("encrypt.toml")).ok()?;
        toml::from_str(&text).ok()
    }

    fn listed(&self, who: usize) -> Vec<String> {
        self.config(who)
            .map(|config| config.file.into_iter().map(|file| file.path).collect())
            .unwrap_or_default()
    }

    fn lines(&self, who: usize, args: &[&str]) -> Vec<String> {
        let out = self.actors[who].person.git(args);
        if !out.status.success() {
            return Vec::new();
        }
        out.stdout
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn show(&self, who: usize, spec: &str) -> Option<String> {
        let out = self.actors[who].person.git(&["cat-file", "blob", spec]);
        out.status.success().then_some(out.stdout)
    }

    fn branches(&self, who: usize) -> Vec<String> {
        self.lines(
            who,
            &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
        )
    }

    fn remote_branches(&self, who: usize) -> Vec<String> {
        self.lines(
            who,
            &[
                "for-each-ref",
                "--format=%(refname:short)",
                "refs/remotes/origin",
            ],
        )
        .into_iter()
        .filter(|name| name != "origin/HEAD" && name != "origin")
        .collect()
    }

    fn current_branch(&self, who: usize) -> String {
        self.lines(who, &["symbolic-ref", "--short", "-q", "HEAD"])
            .pop()
            .unwrap_or_else(|| "main".into())
    }

    // ---- the invariants ----

    fn check(&mut self) -> Result<(), String> {
        if let Some(problem) = self.violations.first() {
            return Err(problem.clone());
        }
        let mut repos: Vec<std::path::PathBuf> = self
            .actors
            .iter()
            .map(|actor| actor.person.repo.clone())
            .collect();
        repos.push(self.remote.clone());
        for repo in &repos {
            self.check_no_plaintext(repo)?;
            self.check_seals(repo)?;
        }
        for who in 0..self.actors.len() {
            self.check_tracked_untouched(who)?;
            self.check_nothing_lost(who)?;
        }
        Ok(())
    }

    /// G4: hush never writes decrypted content over a file git tracks. Secret values are
    /// written only to protected files, so one in a tracked file's work-tree copy came from
    /// hush.
    fn check_tracked_untouched(&self, who: usize) -> Result<(), String> {
        let repo = &self.actors[who].person.repo;
        let marker = format!("SECRET-{}-", self.seed);
        for rel in self.lines(who, &["ls-files"]) {
            let bytes = fs::read(repo.join(&rel)).unwrap_or_default();
            if contains(&bytes, marker.as_bytes()) {
                return Err(format!(
                    "{}'s tracked file {rel} holds a secret value",
                    NAMES[who]
                ));
            }
        }
        Ok(())
    }

    /// G1: no blob reachable from any ref contains a secret value.
    fn check_no_plaintext(&mut self, repo: &Path) -> Result<(), String> {
        let objects = git_raw(repo, &["rev-list", "--objects", "--all"], b"");
        let mut fresh = Vec::new();
        for line in String::from_utf8_lossy(&objects).lines() {
            let (id, path) = line.split_once(' ').unwrap_or((line, ""));
            if !self.clean_blobs.contains(id) {
                fresh.push((id.to_string(), path.to_string()));
            }
        }
        let marker = format!("SECRET-{}-", self.seed);
        for (id, path, bytes) in read_blobs(repo, &fresh) {
            if contains(&bytes, marker.as_bytes()) {
                return Err(format!(
                    "plaintext secret in blob {id} ({path}) in {}",
                    repo.display()
                ));
            }
            self.clean_blobs.insert(id);
        }
        Ok(())
    }

    /// G3: each listed `.encrypt` names its commit's recipients and opens for exactly them.
    fn check_seals(&mut self, repo: &Path) -> Result<(), String> {
        // A stash records the index as it stands, without hooks; its contents are checked
        // again when they are committed. Every other ref counts.
        let commits = git_raw(repo, &["rev-list", "--exclude=refs/stash", "--all"], b"");
        for commit in String::from_utf8_lossy(&commits).lines() {
            if !self
                .checked_commits
                .insert(format!("{}:{commit}", repo.display()))
            {
                continue;
            }
            let config_spec = format!("{commit}:encrypt.toml");
            let config_bytes = git_raw(repo, &["cat-file", "blob", &config_spec], b"");
            let Ok(config) = toml::from_str::<Config>(&String::from_utf8_lossy(&config_bytes))
            else {
                continue;
            };
            let keys: Vec<&str> = config.recipient.iter().map(|r| r.key.as_str()).collect();
            let digest = recipients_digest(&keys);
            for file in &config.file {
                let spec = format!("{commit}:{}.encrypt", file.path);
                let cipher = git_raw(repo, &["cat-file", "blob", &spec], b"");
                if cipher.is_empty() {
                    continue;
                }
                let header = format!("hushencrypt v1 recipients-sha256={digest}\n");
                if !cipher.starts_with(header.as_bytes()) {
                    return Err(format!(
                        "{spec} in {} does not name its commit's recipients",
                        repo.display()
                    ));
                }
                let stanzas = recipient_stanzas(&cipher);
                if stanzas != keys.len() {
                    return Err(format!(
                        "{spec} in {} holds {stanzas} recipient stanzas for {} recipients",
                        repo.display(),
                        keys.len()
                    ));
                }
                for actor in &self.actors {
                    let listed = keys.contains(&actor.public_key.as_str());
                    if open(&cipher, &actor.identity).is_some() != listed {
                        return Err(format!(
                            "{spec} in {}: {} {} decrypt it",
                            repo.display(),
                            actor.person.name,
                            if listed { "cannot" } else { "can" }
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// G2: the newest value each person wrote is still somewhere they can reach.
    fn check_nothing_lost(&mut self, who: usize) -> Result<(), String> {
        let repo = self.actors[who].person.repo.clone();
        let mut places: Vec<Vec<u8>> = Vec::new();
        let mut ciphers: Vec<(String, String)> = Vec::new();
        for rel in SECRET_PATHS {
            for name in [
                rel.to_string(),
                format!("{rel}.hush-incoming"),
                format!("{rel}.encrypt"),
            ] {
                if let Ok(bytes) = fs::read(repo.join(&name)) {
                    places.push(bytes);
                }
            }
        }
        let objects = git_raw(&repo, &["rev-list", "--objects", "--all", "--reflog"], b"");
        for line in String::from_utf8_lossy(&objects).lines() {
            if let Some((id, path)) = line.split_once(' ') {
                if path.ends_with(".encrypt") {
                    ciphers.push((id.to_string(), path.to_string()));
                }
            }
        }
        let staged = git_raw(&repo, &["ls-files", "-s"], b"");
        for line in String::from_utf8_lossy(&staged).lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[3].ends_with(".encrypt") {
                ciphers.push((fields[1].to_string(), fields[3].to_string()));
            }
        }
        let unopened: Vec<(String, String)> = ciphers
            .iter()
            .filter(|(id, _)| !self.opened.contains_key(id))
            .cloned()
            .collect();
        for (id, _, bytes) in read_blobs(&repo, &unopened) {
            let text = self
                .actors
                .iter()
                .find_map(|actor| open(&bytes, &actor.identity));
            self.opened.insert(id, text);
        }
        for (id, _) in &ciphers {
            if let Some(Some(text)) = self.opened.get(id) {
                places.push(text.clone());
            }
        }
        let decrypted: Vec<Vec<u8>> = places
            .iter()
            .filter(|bytes| bytes.starts_with(b"hushencrypt v1 "))
            .filter_map(|bytes| {
                self.actors
                    .iter()
                    .find_map(|actor| open(bytes, &actor.identity))
            })
            .collect();
        places.extend(decrypted);
        for (rel, value) in &self.actors[who].newest {
            if !places.iter().any(|bytes| contains(bytes, value.as_bytes())) {
                return Err(format!(
                    "{}'s newest value for {rel} ({}) is gone",
                    self.actors[who].person.name,
                    value.trim()
                ));
            }
        }
        Ok(())
    }
}

impl Actor {
    fn new(person: Person) -> Self {
        let text = fs::read_to_string(person.identity_file()).unwrap();
        let line = text
            .lines()
            .find(|line| line.starts_with("AGE-SECRET-KEY"))
            .expect("identity file has a key")
            .to_string();
        let identity = age::pq::Identity::from_str(&line).expect("post-quantum identity");
        let public_key = person.hush_ok(&["whoami"]).trim().to_string();
        Actor {
            person,
            public_key,
            identity,
            newest: HashMap::new(),
        }
    }
}

/// The parts of `encrypt.toml` the model reads.
#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    recipient: Vec<RecipientEntry>,
    #[serde(default)]
    file: Vec<FileEntry>,
}

#[derive(Deserialize)]
struct RecipientEntry {
    name: String,
    key: String,
}

#[derive(Deserialize)]
struct FileEntry {
    path: String,
}

/// The `.encrypt` header digest, computed independently of hush's own code.
fn recipients_digest(keys: &[&str]) -> String {
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    for key in sorted {
        hasher.update(key.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// How many recipient stanzas the age header after hush's first line holds. age may add
/// "grease" stanzas that no key opens; they are not recipients.
fn recipient_stanzas(file: &[u8]) -> usize {
    String::from_utf8_lossy(file)
        .lines()
        .skip(2)
        .take_while(|line| !line.starts_with("---"))
        .filter_map(|line| line.strip_prefix("-> "))
        .filter(|stanza| {
            let kind = stanza.split(' ').next().unwrap_or("");
            !kind.ends_with("-grease")
        })
        .count()
}

/// Decrypts a `.encrypt` file: skip the header line, then read a standard age file.
fn open(file: &[u8], identity: &age::pq::Identity) -> Option<Vec<u8>> {
    let newline = file.iter().position(|&b| b == b'\n')?;
    let decryptor = age::Decryptor::new(&file[newline + 1..]).ok()?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .ok()?;
    let mut text = Vec::new();
    reader.read_to_end(&mut text).ok()?;
    Some(text)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Runs git with no hooks or config from the machine; returns stdout, empty on failure.
fn git_raw(repo: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", repo.join("no-such-gitconfig"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("git on PATH");
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    if output.status.success() {
        output.stdout
    } else {
        Vec::new()
    }
}

/// Reads blobs in one `git cat-file --batch`; non-blob objects are skipped.
fn read_blobs(repo: &Path, objects: &[(String, String)]) -> Vec<(String, String, Vec<u8>)> {
    if objects.is_empty() {
        return Vec::new();
    }
    let input: String = objects.iter().map(|(id, _)| format!("{id}\n")).collect();
    let out = git_raw(repo, &["cat-file", "--batch"], input.as_bytes());
    let mut result = Vec::new();
    let mut rest = &out[..];
    for (id, path) in objects {
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 1..];
        let fields: Vec<&str> = header.split(' ').collect();
        if fields.len() != 3 {
            continue; // "<id> missing"
        }
        let size: usize = fields[2].parse().unwrap_or(0);
        let body = rest[..size].to_vec();
        rest = &rest[size + 1..];
        if fields[1] == "blob" {
            result.push((id.clone(), path.clone(), body));
        }
    }
    result
}
