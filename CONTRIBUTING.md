# Contributing

Bug fixes and tests are welcome. Open an issue before a large change.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

`tests/model.rs` is a randomized model-based test: it drives three clones and a bare remote through random git and hush operations and checks the guarantees in [SECURITY.md](SECURITY.md) after every step. `cargo test` runs 40 fixed seeds of 30 steps, about a minute on a four-core Linux machine. `HUSH_MODEL_SEEDS` and `HUSH_MODEL_STEPS` change that; CI sets them lower on macOS and Windows, where the test is much slower, and the release workflow runs the full length on every OS. Before a release, and after any change to `src/hooks.rs`, `src/guard.rs`, `src/sync.rs` or `src/install.rs`, run the long version, about an hour on eight cores:

```sh
HUSH_MODEL_SEEDS=3000 HUSH_MODEL_STEPS=40 cargo test --release --test model -- --nocapture
```

Each seed is deterministic. `HUSH_MODEL_FIRST_SEED=<n> HUSH_MODEL_SEEDS=1 HUSH_MODEL_VERBOSE=1` replays one seed and prints every command.

To release, replace `Unreleased` in the top heading of `CHANGELOG.md` with the date of the tag.

The minimum supported Rust is 1.87 (`rust-version` in `Cargo.toml`). CI also builds with the toolchain in `rust-toolchain.toml`.

Do not commit a real secret, a private key, or the contents of a protected file. Reports of vulnerabilities go to jack@hushencrypt.com, not to a public issue.
