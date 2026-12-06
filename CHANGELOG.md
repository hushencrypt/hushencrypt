# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-06

### Changed

- Docs: link age to the Rust implementation (rage) and the format spec.

## [0.1.0] - 2026-12-06

First release.

### Added

- `hush init`, `add`, `remove`, `encrypt`, `decrypt`, `recipient add`, `recipient remove`, `recipient list`, `whoami`, and `status`. `hush --help` lists every command; `--help` works after any command.
- Post-quantum age recipients only: ML-KEM-768 with X25519, keys starting `age1pq`. The `legacy` feature of the [`age`](https://crates.io/crates/age) crate ([rage](https://github.com/str4d/rage)) stays off. Keys are validated when `encrypt.toml` is read, and unknown fields are refused.
- The `.encrypt` format: one header line with a SHA-256 of the sorted recipient keys, then a standard [age](https://age-encryption.org/v1) file.
- Git hooks: `pre-commit` and `pre-merge-commit` seal edited files and check the index; `reference-transaction` checks every new commit before a branch or `HEAD` moves, which covers `--no-verify`, merges, rebases, cherry-picks and reverts; `post-merge`, `post-checkout`, and `post-rewrite` write the readable files. Requires git 2.28 or newer.
- Hook managers: with husky 8 or 9, lefthook, the pre-commit framework or a `core.hooksPath` set for the repository, hush writes nothing into files the tool owns and prints the exact lines to commit into its config; `hush init` exits with an error until they are there, and claims the hooks are installed only after a test checkout (and, for lefthook and pre-commit, a run of the tool) shows hush's hooks running. The plaintext guard is a script hush writes itself (for husky 9, in `.husky/_`), so `HUSKY=0`, `LEFTHOOK=0` and pre-commit's `SKIP=` do not turn it off, and `package.json` is not changed. Where hush is not installed and `hush init` never ran, such as a CI job, the committed blocks refuse only a commit that holds a protected plaintext; in a clone where `hush init` ran, every commit without hush is refused. The checkout hooks never fail a checkout. lefthook 1 and 2 are supported, as is husky on a package folder in a monorepo; the pre-commit item is printed at the indentation of the existing `repos:` items, and `hush init` reports what `pre-commit validate-config` rejects and a lefthook `skip:` on hush's hooks. An existing hook in `.git/hooks` is never overwritten.
- Linked work trees (`git worktree add`) share the clone's hush setup: the checkout writes the protected files, and commits there are sealed and checked. With husky 9, whose `.husky/_` each work tree needs, `hush init` names the command to run there.
- In a clone where `hush init` never ran, such as a CI job, the hooks need no key, write nothing into the clone, and refuse a staged protected plaintext, with or without hush installed. Only `hush init` marks a clone as set up (`.git/hush/initialized`).
- In a husky 9 work tree where husky has not written `.husky/_`, hush writes no plaintext until `npx husky` and `hush init`.
- `pre-commit run --all-files` and `lefthook run` outside a commit check for staged plaintext and stage nothing.
- A commit made without hush's commit hook (`--no-verify`, cherry-pick, revert, a hook manager switch, or a hook manager not running it) while a protected file has an unsealed edit gets a warning that the edit is not in it, also when the hook approved the same tree for a commit that git then abandoned.
- A per-clone list of every path hush has protected, kept until `hush remove`, so a protected path stays protected on branches that do not list it. A missing list is rebuilt from the history of `encrypt.toml`. When a teammate stops protecting a file, a pull says so and names `hush remove <path>`.
- Per-clone sync state in `.git/hush/`, so hush can tell a local edit from a teammate's change. When both changed, the committed version is written to `<file>.hush-incoming` and nothing is sealed over it until you merge. Damaged state falls back to the same safe path.
- Merge and rebase conflicts on `.encrypt` files resolve with the same steps.
- A pull prints recipients and protected paths added or removed in `encrypt.toml`.
- `hush recipient remove` refuses to remove your own key without `--force`.
- `hush status` reports missing hooks, a damaged identity, damaged `.encrypt` files, stale seals, staged ciphertext that differs from the file on disk, and protected paths git tracks.
- `hush add` checks everything before writing, removes a protected path from the index when it was already tracked, and refuses paths inside a submodule. Older commits are left as they are.
- Prebuilt binaries for Linux, macOS, and Windows on x86_64 and arm64, with `SHA256SUMS` and build provenance attestations. Releases are built only after the CI checks pass.

### Security

- [SECURITY.md](https://github.com/hushencrypt/hushencrypt/blob/main/SECURITY.md) states four guarantees, the trust model and the limits. End-to-end tests and a randomized model-based test check the guarantees; `cargo test` runs 40 model sequences. On this release's code, a further 200 sequences of 30 steps passed.
- A commit is refused if an `.encrypt` file's age header holds a different number of recipients than `encrypt.toml` lists, as well as when its header line declares different recipients.
- A branch moved onto commits that only a tag or the stash reaches, or that a fetch writes straight into a local branch, is checked like a new commit.
- A commit is refused while a work-tree `.encrypt` that your key cannot open hides an edit to a file whose committed version you can open; the message names the `git restore` line that puts the committed version back.
- Output that cannot be written (a full disk) makes the command exit non-zero.
- Plaintext and the identity file are created mode 0600 on Unix, at creation, not by a later chmod of a world-readable file.

[0.1.1]: https://github.com/hushencrypt/hushencrypt/releases/tag/v0.1.1
[0.1.0]: https://github.com/hushencrypt/hushencrypt/releases/tag/v0.1.0
