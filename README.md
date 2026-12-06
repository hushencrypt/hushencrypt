# HushEncrypt

**Keep your `.env` and other secret files in git, encrypted to each teammate's own post-quantum key.** Edit the file, run `hush encrypt`, commit. Only ciphertext is committed and pushed; the readable file exists only on the machines of the people you added, and git hooks refuse any commit that would carry it.

- **No shared password.** Each person has their own key. Adding or removing someone re-encrypts the files; nobody passes a secret around in chat.
- **Git does the delivery.** Run `hush init` once per clone. When you pull, switch branches or rebase, hooks write the files your key can open, and keep your own edits when both sides changed.
- **Checked on every local route into history.** Plain commits, `--no-verify`, merges, rebases and cherry-picks are all checked before a branch moves: no protected plaintext, and every `.encrypt` declaring, and sealed to, exactly the recipients in that commit's `encrypt.toml`.
- **Post-quantum from the first commit.** Every file key is wrapped with ML-KEM-768 and X25519 ([age](https://age-encryption.org/v1) hybrid recipients) by the Rust [`age`](https://crates.io/crates/age) crate ([rage](https://github.com/str4d/rage)). Ciphertext recorded today stays sealed unless both are broken.
- **For developer machines.** hush never needs a key in CI and does not deliver secrets to servers or pipelines.

hush is new and has not had an independent security audit. [SECURITY.md](https://github.com/hushencrypt/hushencrypt/blob/main/SECURITY.md) lists what it protects and where it stops.

Docs: https://hushencrypt.com/docs/

## Install

```sh
cargo install hushencrypt --locked
```

Prebuilt binaries with `SHA256SUMS` are on the [releases page](https://github.com/hushencrypt/hushencrypt/releases/latest). Each archive has a build provenance attestation, which the GitHub CLI can check:

```sh
gh attestation verify hush-x86_64-unknown-linux-gnu.tar.gz --repo hushencrypt/hushencrypt
```

The binary is called `hush`.

## Quick start

```sh
git init
hush init
printf 'TOKEN=replace-me\n' > .env
hush add .env
git commit -m "Protect .env"
```

On a new repository the first `hush init` prints:

```
hush: added you to encrypt.toml as "<name>". Anyone who can read the repository will see this name; edit it there before you commit if you prefer another.
hush: hooks: installed
hush: your public key (long by design: post-quantum). Send this line to a teammate:
age1pq...
```

`<name>` comes from `git config user.name`, or your login name when that is unset. `hush init` also marks `*.encrypt` binary in `.gitattributes` and gitignores `*.hush-incoming` and hush's temporary files (`*.hush-tmp-*`). From a subdirectory it prints the repository root and waits for `y`. hush needs git 2.28 or newer.

`hush add .env` encrypts the file to every recipient as `.env.encrypt`, adds `.env` to `.gitignore`, and stages `.env.encrypt`, `encrypt.toml` and the lines it added to `.gitignore` and `.gitattributes`. It checks everything before it writes anything, so a refused `hush add` leaves the repository as it was. If `.env` was already committed, see [A file that was already committed](#a-file-that-was-already-committed).

## Editing a protected file

```sh
hush encrypt
git commit -m "Update API token"
```

`hush encrypt` seals every protected file you edited and stages its `.encrypt` file. `hush encrypt --force` re-seals every file.

The pre-commit hook also seals edited files into any plain `git commit`, `git commit -a` or `git commit -p`, and prints `hush: sealed your edits to <file> into this commit`, so a local tweak to a shared file is shared with that commit. Keep settings only you need in a separate gitignored file (such as `.env.local`). If nothing else was staged, git may already have decided there is nothing to commit by the time the hook runs; run the same `git commit` again. A commit that names paths (`git commit -o <path>` or `git commit <path>`) works on a temporary copy of the index that hush cannot add to: it goes through when it names no `.encrypt` file and not `encrypt.toml`, leaving your edit for a later commit, and otherwise it is refused until you run `hush encrypt` and commit again. Your edit is never dropped or reverted silently.

## Adding a teammate

Sam clones the repository, runs `hush init`, and sends you the `age1pq...` line it prints (`hush whoami` prints it again later). You add Sam:

```sh
hush recipient add Sam "age1pq..."
git commit -m "Add Sam"
git push
```

`hush recipient add` re-encrypts every protected file and stages `encrypt.toml` and the rewritten `.encrypt` files. When Sam pulls, the hooks write every file Sam's key can now open. In a repository that uses husky, Sam runs `npm install` before `hush init`.

`hush recipient remove Sam` re-encrypts the files without Sam's key. Sam can still open the ciphertext in old commits, and in commits a teammate seals on a branch that does not have the removal yet, so rotate every value Sam could read. Removing your own key needs `--force`, because afterwards only someone still listed can give you access again.

A key is checked when `encrypt.toml` is read: a malformed or classic (non-`age1pq`) key is an error that names the recipient. So is any field hush does not know, such as a misspelt `recipient`, rather than being ignored.

## When someone else changed the same file

hush remembers, inside `.git/hush/`, the ciphertext you last decrypted or sealed for each file. That is how it tells your edits apart from a teammate's:

- Only the committed version changed (a pull, checkout, rebase, revert or reset): hush writes it over your file. `git revert` and `git reset` run no hook, so that happens at your next commit or `hush decrypt`. After `git reset --hard` drops a commit you sealed, your file still holds that commit's value, which is now only in the reflog, so hush treats the file as out of date and writes the committed version over it. To keep the dropped value, run `hush decrypt`, write the value into the file again, and run `hush encrypt`.
- Only your file changed: hush seals it.
- Both changed: hush keeps your file as it is and writes the committed version beside it as `<file>.hush-incoming`, which is gitignored.

Until you have merged the two, hush will not seal that file and refuses every commit, so your old value can never be committed over the new one. To finish:

1. Copy what you need from `<file>.hush-incoming` into `<file>`.
2. Delete `<file>.hush-incoming`.
3. Run `hush encrypt`.
4. Commit, or continue the merge, rebase or cherry-pick that stopped, as hush's message says.

The same steps resolve a git conflict on a `.encrypt` file. After `git pull` reports the conflict, run `hush decrypt` (or `hush encrypt`): it writes the other side to `<file>.hush-incoming` and prints these steps. `hush decrypt` exits with status 1 while a file is waiting. Never edit a `.encrypt` file by hand.

## When encrypt.toml changes

Every `.encrypt` file starts with one line naming a SHA-256 of the recipient list it was sealed to. Before a commit, hush checks that each `.encrypt` file matches the recipients in that commit's `encrypt.toml`. After a merge or rebase that changed the recipients, it re-seals what your key can open and asks you to commit again; if your key cannot open a file, it refuses and says who has to re-seal it. `hush status` reports a file sealed to other recipients, and so does a pull.

After a pull or checkout, hush prints every recipient and protected path that was added or removed since this work tree last synced. Adding your own key is marked `(you)`. It never writes decrypted content over a file git tracks.

## A file that was already committed

`hush add` removes a tracked file from the index, so the next commit deletes the plaintext and adds the ciphertext. Your copy on disk is untouched. Older commits still contain the plaintext and hush does not rewrite history, so treat those values as exposed and rotate them.

## Stopping protection

`hush remove <path>` deletes the `.encrypt` file and the `encrypt.toml` entry and stages both. The plaintext and its `.gitignore` line stay. To commit the file as plaintext from then on, delete its line from `.gitignore` and `git add` it.

Every path hush has protected in a clone stays protected there, on every branch, until `hush remove` is run **in that clone**, so each teammate who had the file runs it too. On a branch whose `encrypt.toml` does not list it, hush says so; the file stays on disk, git ignores it and its `.hush-incoming` copy through `.git/info/exclude`, and commits that add it are refused.

When a teammate stops protecting a file and commits it as plaintext, your next pull says `- protected file <path> (this clone keeps protecting it until you run hush remove <path>)` and `<path> is now committed as plaintext on this branch`. Your other commits go through; a commit that changes that file is refused until you run `hush remove <path>`. Git writes the committed file over your copy during that pull, as it does for any tracked file, so seal and commit an edit first if you want to keep it. hush does not drop the path for you, because the plaintext on your disk was written while it was protected, and only you can say it is no longer secret.

## Your key

`hush init` creates your identity file outside the repository, mode 0600 on Unix:

- Windows: `%APPDATA%\hushencrypt\identity.txt`
- macOS: `~/Library/Application Support/hushencrypt/identity.txt`
- Linux and others: `$XDG_CONFIG_HOME/hushencrypt/identity.txt`, or `~/.config/hushencrypt/identity.txt`

Back it up offline like an SSH key; never commit or upload it. If you lose it, ask a teammate to add your new key. If the file is there but damaged, hush names it and stops; it never replaces it, so restore it from your backup.

On a new laptop, either restore the identity file from your backup, or run `hush init` in a clone and ask a teammate to `hush recipient add` the new key (and remove the old one if the old laptop is gone).

## Commands

```
hush init                        Set up this clone: your key, encrypt.toml, hooks, plaintext
hush add <path>                  Protect a file: seal it, stage the ciphertext, gitignore it
hush remove <path>               Stop protecting a file; your plaintext stays on disk
hush encrypt [--force]           Seal edited files and stage them (--force: every file)
hush decrypt                     Write every file your key can open, keeping local edits
hush recipient add <name> <key>  Give someone access and re-encrypt every file
hush recipient remove <name>     Remove someone and re-encrypt; old commits stay readable to them
                                 (--force: also when <name> is your own key)
hush recipient list              Print each recipient's full public key
hush whoami                      Print your public key, to send to a teammate
hush status                      Show recipients and the state of each file
```

`hush --help` (or `-h` after any command) prints this list. `hush whoami`, `--help` and `--version` work outside a repository.

`hush status` writes nothing. It reports missing hooks, a damaged identity, and for each file one state with the command that fixes it: `up to date`, `not encrypted yet`, `edited, not encrypted yet`, `not written here yet`, `out of date`, `changed here and in git`, `waiting` for a `.hush-incoming` merge, `merge conflict`, `not encrypted to your key` (with the `git restore` line that puts back the committed version when that one opens for you), `sealed to other recipients than encrypt.toml`, `staged ... differs from the file on disk`, `cannot read` a damaged `.encrypt`, `tracked by git as plaintext`, `missing` when neither file exists, or `unknown` when your identity cannot be read.

A damaged `.encrypt` file is named in every message about it and does not stop work on the other files.

## Hooks

hush uses six git hooks:

- **pre-commit** and **pre-merge-commit** seal edited files into the commit and refuse protected plaintext, stale seals, and commits while a `.hush-incoming` file is waiting.
- **reference-transaction** checks every new commit before a branch or `HEAD` moves to it. That covers the routes that skip the commit hooks: `git commit --no-verify`, cherry-pick, rebase, revert, merges, and a branch made from a tag or the stash.
- **post-checkout**, **post-merge** and **post-rewrite** write the readable files, keeping local edits as described above.

In a repository without a hook manager, `hush init` writes all six into `.git/hooks` and prints `hush: hooks: installed`. It never overwrites a hook it did not write: for an existing `.git/hooks/<hook>` it prints the lines to add to it instead. Each script is POSIX sh, so Git for Windows runs it too, and it runs `hush` from `PATH`.

Each hook hush writes, and each block for husky or a hooks folder, first checks that `hush` is on `PATH`. Without it, in a clone where hush is set up (`hush init` ran there, which it records in `.git/hush/initialized`; hush's hooks never create it), a commit is refused with `hush: hush is not on PATH, so this commit is refused`; checkouts, pulls and fetches still work but leave the protected files as they were, with a warning; and reference-transaction lets every ref update through that adds no new commit to a branch (switching, fetching, resetting, deleting a branch, tagging), and refuses the rest. In a clone where `hush init` never ran, such as a CI job, a commit goes through without hush unless it adds or changes a protected plaintext: a file that `encrypt.toml` lists, or whose `.encrypt` is staged or committed beside it (the exact rules are under [Using husky, lefthook, pre-commit or a committed hooks folder](#using-husky-lefthook-pre-commit-or-a-committed-hooks-folder)). That check needs only git.

`hush init` reports the hooks as installed only after it has seen git run them: it switches to the commit already checked out (`git checkout HEAD`, which changes nothing but runs post-checkout) and checks that hush's hook ran. In a lefthook or pre-commit repository it also runs hush's commit hook through that tool. While running, hush also checks: if a new commit was made without hush's commit hook (because of `--no-verify`, a cherry-pick or revert, or a hook manager not running it) and a protected file has an edit that is not sealed, it warns that the edit is not in the commit. It tells an edit apart by the file's size, modification time and, except on Windows, inode change time, so on Windows an edit that keeps the size and puts the modification time back (`touch -r`) is not noticed; `hush status` still lists the file as edited. `hush status` shows `hooks: missing (...)` when git would not run one of the six, and every hush command that writes files, and every checkout, warns about it. A `core.hooksPath` from your global or system git config is shared by every repository, so `hush init` stops and prints the `git config core.hooksPath "<this clone's .git/hooks>"` line to run first; the path is absolute, so linked work trees use the same hooks. The hooks in the global folder, such as a company-wide secret scanner, then no longer run in this repository.

A work tree made with `git worktree add` shares its clone's hooks and hush setup: the checkout writes the protected files into it, and commits there are sealed and checked as in the main work tree. husky 9 is the exception, below.

### Using husky, lefthook, pre-commit or a committed hooks folder

When `hush init` finds husky (a `.husky` folder), lefthook (`lefthook.yml` or `.lefthook.yml`), the pre-commit framework (`.pre-commit-config.yaml`) or a `core.hooksPath` set for this repository, it writes nothing into hook files the tool owns. It prints the exact lines to commit into the tool's own config instead, then exits with an error until they are in place; run `hush init` again to check. Committing them means every clone runs hush.

The plaintext guard, `reference-transaction`, is a script hush writes itself in every case except husky 8 and a committed hooks folder, because no manager can run it. So no manager switch turns it off: `HUSKY=0`, `LEFTHOOK=0`, `--no-verify` and pre-commit's `SKIP=` skip the commit hooks, and a plaintext commit is still refused. Each person gets the guard by running `hush init` in their clone.

- **husky 9** (`.husky/<hook>` files, `core.hooksPath` set to `.husky/_` by `npm install`): add the printed block to each of the five `.husky/<hook>` files, starting a new file with `#!/usr/bin/env sh`, and commit them. `hush init` writes the guard to `.husky/_/reference-transaction`, which husky 9 neither creates nor removes, and which husky's `.gitignore` keeps out of commits; `package.json` stays as it is, so `npm ci` with `HUSKY=0`, or without a `.git` folder, works as before. A teammate runs `npm install`, then `hush init`. Run before `npm install`, `hush init` says husky has not installed its hooks yet. `git clean -xfd` deletes `.husky/_` and the guard with it; after `npm install`, run `hush init` again (there is nothing to commit). `.husky/_` is not shared between work trees, so git runs no hooks in a new linked work tree until husky writes it there: `hush init` in that work tree says to run `npx husky`, then `hush init`. Until then hush writes no plaintext into that work tree, since nothing there would refuse committing it; `hush init` writes it.
- **husky in a package folder** (a monorepo whose `package.json` runs `cd .. && husky frontend/.husky`, so `core.hooksPath` is `frontend/.husky/_`): the same, with the files in `frontend/.husky/`; `hush init` prints those paths. In a new work tree, run `npm run prepare` in `frontend`, then `hush init`.
- **husky 8** (`core.hooksPath` is `.husky`, or `<package>/.husky`): the same blocks in six `.husky/<hook>` files, `reference-transaction` included. husky 8 runs them directly, so `HUSKY=0` does not skip the guard.
- **lefthook**: add the printed `commands` (one `hush` command per hook) to `lefthook.yml`, commit, and run `lefthook install`. lefthook prints a summary on every run, and a `reference-transaction` hook runs on every ref update, so hush keeps that one hook in `.git/hooks`, where lefthook leaves it alone. lefthook skips a pre-commit command when nothing is staged; if you edited only protected files, run `hush encrypt` before committing, or check `hush status`, which lists the file as edited and not sealed yet. `hush init` and `hush status` report a `skip:` on a hook hush uses or on its `hush` command. That check is best-effort: it reads `lefthook.yml` only, so it misses a skip in `lefthook-local.yml` and a `tags:` filter (`hush init`'s test run does catch a skip in `lefthook-local.yml`), and a commit whose edit such a skip left out gets the warning above. Checked with lefthook 1.13 and 2.3.
- **pre-commit** (3.2 or newer, which has the `pre-commit`, `pre-merge-commit` and `post-*` stage names): add the printed `- repo: local` item to the `repos:` list you already have (a second `repos:` key would make pre-commit ignore the first, and `hush init` refuses it), add the printed `default_install_hook_types` line at the top level, commit, and run `pre-commit install`. hush prints the item at the indentation of the items already in your `repos:` list, so it pastes as it is; if pre-commit cannot read the file, `hush init` shows what `pre-commit validate-config` says. The `default_install_hook_types` line makes `pre-commit install` set up the checkout, merge and rewrite hooks too; your own hooks that have no `stages:` would then also run on those, so `hush init` also prints `default_stages: [pre-commit]`, which keeps them on commits. The commit hooks have `verbose: true`, so pre-commit shows hush's `sealed your edits to …` line; a checkout prints one `Passed` line for hush. pre-commit has no `reference-transaction` hook type, so hush keeps that one in `.git/hooks`.
- **A committed hooks folder** (`core.hooksPath` pointing at, say, `.githooks`): add the printed block to each `<folder>/<hook>` file and commit them.

The lefthook and pre-commit snippets also run where hush has nothing to do: in a clone where `hush init` has not run, such as a CI job, and where hush is not installed. There the commit hooks refuse a staged protected plaintext and nothing else, and the checkout hooks do nothing. Where hush is installed but `hush init` has not run, the hooks need no key, write nothing into the clone, and refuse everything the blocks below refuse without hush, except a version of a file that is already on a remote-tracking branch while the staged `encrypt.toml` no longer lists it, as when a teammate stopped protecting it. A clone that ran `hush init` keeps the guard. `pre-commit run --all-files` and `lefthook run`, outside a commit, check for staged plaintext but seal and stage nothing. On pre-commit.ci, which has no hush, skip them in `.pre-commit-config.yaml`:

```yaml
ci:
  skip: [hush-pre-commit, hush-pre-merge-commit, hush-post-checkout, hush-post-merge, hush-post-rewrite]
```

Locally, `SKIP=hush-pre-commit git commit …` skips one hook for one commit; hush then warns if that left an edit out. In every layout, the checkout, merge and rewrite hooks never fail a checkout. Where hush is installed but `hush init` has not run in that clone or on that machine, they print one line saying so. Where hush is not on `PATH`, the default, husky and hooks-folder hooks print a warning, and the lefthook and pre-commit ones print nothing.

In CI, set `HUSKY=0` for `npm ci`, as husky recommends, so that no husky hooks run there. A CI job that installs husky's hooks and commits without hush, such as a release bot, still works: in a clone where `hush init` never ran, a commit without hush is refused only when it holds a protected plaintext.

The block for `pre-commit` is:

```sh
# hush: seal edited protected files into the commit, and refuse plaintext.
if command -v hush >/dev/null 2>&1; then
  hush hook pre-commit "$@" || exit $?
else
  if [ -f "$(git rev-parse --git-common-dir)/hush/initialized" ]; then
    echo "hush: hush is not on PATH, so this commit is refused. Install it, or add its folder to the PATH your git client uses." >&2
    exit 1
  fi
  # A staged file that encrypt.toml lists (staged, committed or in the work tree, as on a
  # new orphan branch), or whose .encrypt is staged or committed.
  (
    # Left of ||, this subshell goes on past a failing command, even with sh -e as husky runs.
    list="$(git rev-parse --git-dir)/hush-listed-$$"
    trap "rm -f -- \"\$list\"" EXIT
    ci=
    if [ "$(git config --bool core.ignorecase)" = true ]; then ci=-i; fi
    (
      (git -c core.quotePath=false ls-files; git -c core.quotePath=false ls-tree -r --name-only HEAD) |
        sed -n -e "s/^\(..*\)\.encrypt\$/\1/p" -e "s/\.encrypt\"\$/\"/p"
      (git show :encrypt.toml; git show HEAD:encrypt.toml; top=$(git rev-parse --show-toplevel) && cat "$top/encrypt.toml") |
        sed -n "s/^ *path *= *\"\([^\"\\\\][^\"\\\\]*\)\" *\$/\1/p"
    ) 2>/dev/null >"$list" || exit 2
    found=$(git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR | grep -Fx $ci -f "$list")
    # grep exits 1 when nothing matches; anything else is an error, and nothing was checked.
    case $? in 0) ;; 1) exit 0 ;; *) exit 2 ;; esac
    printf "%s\n" "$found" | while IFS= read -r f; do
      # The name as one shell word to paste, dollar-quoted when git prints it quoted.
      q=$(printf "\047")
      case "$f" in
        \"*) w="\$$q$(printf "%s" "$f" | sed -e "s/^\"//" -e "s/\"\$//" -e "s/$q/\\\\$q/g")$q" ;;
        *[!A-Za-z0-9_./+@%=:,-]*) w="$q$(printf "%s" "$f" | sed "s/$q/$q\\\\$q$q/g")$q" ;;
        *) w=$f ;;
      esac
      printf "hush: %s is protected plaintext, so this commit is refused. Unstage it: git rm --cached -- %s\n" "$f" "$w" >&2
    done
    exit 1
  ) || case $? in
    2) echo "hush: could not check the staged files for protected plaintext, so this commit is refused." >&2; exit 1 ;;
    *) exit 1 ;;
  esac
fi
```

and for `reference-transaction`:

```sh
# hush: refuse new commits that hold protected plaintext, even with --no-verify.
# Git runs this for every ref update; only the prepared stage can stop one.
if [ "$1" = prepared ]; then
  if command -v hush >/dev/null 2>&1; then
    hush hook reference-transaction "$@" || exit $?
  else
    # Without hush, allow updates that add no commit (switching, fetching, resetting), and
    # where hush init never ran, as in a CI job, commits without a protected plaintext.
    while read -r old new ref; do
      case "$ref" in HEAD|refs/heads/*) ;; *) continue ;; esac
      # HEAD is not a commit yet on a new orphan branch.
      # husky runs hooks with sh -e, so a git command that may fail ends in || true.
      head=$(git rev-parse -q --verify HEAD </dev/null || true)
      commits=$(git rev-list "$new" --not --branches --remotes $head 2>/dev/null </dev/null || true)
      [ -n "$commits" ] || continue
      if [ -f "$(git rev-parse --git-common-dir </dev/null)/hush/initialized" ]; then
        echo "hush: hush is not on PATH, so new commits cannot go on $ref. Install it, or add its folder to the PATH your git client uses." >&2
        exit 1
      fi
      # Each new commit is checked against what it and its parents hold, and the work tree.
      for c in $commits; do
        (
          # Left of ||, this subshell goes on past a failing command, even with sh -e as husky runs.
          list="$(git rev-parse --git-dir)/hush-listed-$$"
          trap "rm -f -- \"\$list\"" EXIT
          ci=
          if [ "$(git config --bool core.ignorecase)" = true ]; then ci=-i; fi
          trees="$c $(git rev-parse "$c^@")"
          (
            for t in $trees; do git -c core.quotePath=false ls-tree -r --name-only "$t"; done |
              sed -n -e "s/^\(..*\)\.encrypt\$/\1/p" -e "s/\.encrypt\"\$/\"/p"
            (for t in $trees; do git show "$t:encrypt.toml"; done; top=$(git rev-parse --show-toplevel) && cat "$top/encrypt.toml") |
              sed -n "s/^ *path *= *\"\([^\"\\\\][^\"\\\\]*\)\" *\$/\1/p"
          ) 2>/dev/null >"$list" || exit 2
          found=$(git -c core.quotePath=false diff-tree -r -m --root --name-only --no-commit-id --diff-filter=ACMR "$c" | grep -Fx $ci -f "$list")
          # grep exits 1 when nothing matches; anything else is an error, and nothing was checked.
          case $? in 0) ;; 1) exit 0 ;; *) exit 2 ;; esac
          printf "%s\n" "$found" | while IFS= read -r f; do
            q=$(printf "\047")
            case "$f" in
              \"*) w="\$$q$(printf "%s" "$f" | sed -e "s/^\"//" -e "s/\"\$//" -e "s/$q/\\\\$q/g")$q" ;;
              *[!A-Za-z0-9_./+@%=:,-]*) w="$q$(printf "%s" "$f" | sed "s/$q/$q\\\\$q$q/g")$q" ;;
              *) w=$f ;;
            esac
            printf "hush: %s is protected plaintext, so new commits cannot go on %s. Unstage it with git rm --cached -- %s, then commit again.\n" "$f" "$ref" "$w" >&2
          done
          exit 1
        ) </dev/null || case $? in
          2) printf "hush: could not check %s for protected plaintext, so new commits cannot go on %s.\n" "$c" "$ref" >&2; exit 1 ;;
          *) exit 1 ;;
        esac
      done
    done
  fi
fi
```

`hush init` prints the ones each tool needs, already indented for the tool's file.

Without hush, the blocks refuse a commit that adds or changes a file that `encrypt.toml` lists or whose `.encrypt` is there too: the commit hook looks at the index and `HEAD`, the guard at each new commit and its parents, and both at the work tree's `encrypt.toml`, which covers a new orphan branch. They compare names as git prints them, so names with spaces, quotes, tabs or non-ASCII characters are covered, and they ignore the case of ASCII letters where `core.ignorecase` is true. They read only `path = "…"` lines without escapes, the form hush writes for a path without a quote, a backslash or a control character; other paths are covered by their `.encrypt`. In a clone where `hush init` never ran, a path whose `.encrypt` and `encrypt.toml` line were both removed in earlier commits is no longer protected: the blocks do not see it, and hush treats it as declassified, as after `hush remove`, so a later commit can add it. A clone where `hush init` ran keeps refusing it until `hush remove` there. The other way round, merging a branch on which the team stopped protecting a file is refused by the blocks, because your side of the merge still holds its `.encrypt`; make that merge with hush installed. In the lefthook and pre-commit snippets, the commit hooks refuse only these without hush even in a clone where `hush init` ran; there the guard refuses the commit instead.

## The .encrypt format

```
hushencrypt v1 recipients-sha256=<64 hex digits>
<a standard binary age file>
```

The digest is SHA-256 over the recipients' keys, sorted, each followed by a newline. Everything after the first line is an ordinary [age](https://age-encryption.org/v1) file, so `tail -n +2 .env.encrypt | age -d -i identity.txt` decrypts it without hush, with [age](https://github.com/FiloSottile/age) 1.3 or newer.

`encrypt.toml` holds `[[recipient]]` entries (`name`, `key`) and `[[file]]` entries (`path`). hush 0.1 refuses any field it does not know rather than ignoring it, so a later version that adds a field will need everyone on the team to upgrade before that field is committed; the changelog will say when that happens. The `hushencrypt v1` header changes only with a new format version; hush 0.1 reports a file with any other header as unreadable rather than guessing.

## Resetting hush's state

hush keeps per-clone state in `.git/hush/`: the last synced ciphertext of each file and `encrypt.toml`, `protected`, the paths this clone protects, `version`, the layout of this state, and `initialized`, written only by `hush init`, which marks the clone as set up. A hush that finds a `version` it does not know stops and says so rather than misreading the state; delete `.git/hush` and run `hush init` to rebuild it. If that state is damaged or deleted, hush does not guess: a file that differs from its committed version is treated as changed on both sides, so the committed version goes to `<file>.hush-incoming` and nothing is lost. A missing `protected` list is rebuilt from every path that any `encrypt.toml` in the history has listed, except paths git tracks now, so deleting `.git/hush` never leaves a path unprotected that the history protected.

## Compared with similar tools

| | Encrypts | Keys | Readable copy | Post-quantum key wrapping |
|---|---|---|---|---|
| **hush** | whole files | one [age](https://age-encryption.org/v1) key per person | gitignored, written by hooks | always: ML-KEM-768 + X25519 |
| git-crypt | whole files, via clean/smudge filters | GPG per person, or one shared key | at the tracked path | depends on the GPG key; none with a shared key |
| transcrypt | whole files, via clean/smudge filters | one shared passphrase | at the tracked path | none: one shared secret |
| git-secret | whole files | GPG per person | gitignored, explicit `reveal` | depends on the GPG key |
| SOPS | values inside YAML, JSON, ENV and INI | [age](https://age-encryption.org/v1), PGP or cloud KMS | decrypted on demand, often in CI | depends on the key backend |
| dotenvx | values inside `.env` | one secp256k1 key per environment | decrypted at run time, often in CI or production | no |
| [age](https://age-encryption.org/v1) + scripts | whatever your scripts encrypt | [age](https://age-encryption.org/v1) keys you manage | wherever your scripts write it | if you use `age1pq` keys |

Clean/smudge tools put the readable file at the tracked path, so a clone where the filter is not set up commits plaintext. hush keeps the readable file at a gitignored path and checks every commit before a branch moves to it.

A quantum attack on encrypted files goes after the public-key step that wraps each file key, not the symmetric cipher. hush wraps every file key with ML-KEM-768 as well as X25519. A tool built on one shared symmetric secret has no public-key step to attack, but everyone shares that secret, and removing a person means choosing and distributing a new one.

Whole-file encryption means a one-line edit rewrites the whole ciphertext; there is no per-value diff. hush does not hide file names, recipient names and keys, or ciphertext size.

## Troubleshooting

**"If git now says there is nothing to commit, run the same git commit again."** You edited only protected files, so git had nothing staged when it started the commit. The hook has sealed and staged the `.encrypt` files; run the same command again.

**"another version is waiting beside each of these files"** A teammate changed a file you have also edited, a merge or rebase hit a conflict on its `.encrypt` file, or a stash you applied holds a different version. In a rebase, the waiting version is your own commit being replayed. Follow the four steps in [When someone else changed the same file](#when-someone-else-changed-the-same-file).

**git reports a conflict in a `.encrypt` file.** Run `hush decrypt`. It writes the other side to `<file>.hush-incoming` and prints the same four steps. A rebase can stop once for each of your commits that changed the file.

**"refusing to commit: ... is protected plaintext"** A protected file was staged, usually by `git add -f`. Run the `git rm --cached -- <path>` line hush printed; the file stays on disk.

**"refusing to commit: <path> changed. encrypt.toml no longer lists it"** A teammate stopped protecting the file and committed it, and you changed it. Run `hush remove <path>` to stop protecting it here too, or `git checkout HEAD -- <path>` to drop your change.

**"refusing to put these commits on <branch>"** A branch was about to move onto commits that already exist and hold protected plaintext: `git fetch origin <branch>:<branch>`, a branch made from a tag or from the stash (`git branch rescue stash@{0}`), or `git reset --hard <tag>`. No branch moved. Git may already have changed your files; `git reset -q`, then `git checkout -- .` puts them back. A plain `git fetch origin` is not checked, because hush does not check again what a remote already has.

**"hush cannot seal your edits to <path>"** The `.encrypt` file in your work tree is sealed without your key (for example after removing yourself and then checking out `encrypt.toml` again), so hush cannot tell whether it is newer than your file. Run `git restore --staged --worktree <path>.encrypt` to put back the committed version; or someone whose key opens it runs `hush encrypt --force` and commits.

**"refusing to commit: ... is not sealed to exactly the recipients in encrypt.toml"** Run `hush encrypt` and commit again. If a rebase stopped, hush prints the `git commit -C <commit>` line that re-creates the commit before `git rebase --continue`.

**"... uses a temporary index"** You committed with paths named on the command line, including a sealed file or `encrypt.toml`, while an edit was not sealed yet. Run `hush encrypt`, then commit again.

**"... but hush is not on PATH" from a GUI git client.** GUI clients often run hooks with a shorter `PATH` than your terminal. Without hush, in a clone where `hush init` ran, commits are refused (by the commit hook, or with lefthook and pre-commit by the guard), and switching branches or pulling still works but leaves the protected files as they were until you run `hush decrypt`. Add the folder that holds `hush` (`~/.cargo/bin` after `cargo install`) to the PATH your client uses, or start the client from a terminal.

**"not encrypted to your key"** If it says your key is not in `encrypt.toml`, no one has added you, or you were removed: send the line `hush whoami` prints to someone with access. If it says "yet", you are listed but the file was sealed before you were; someone who can open it runs `hush encrypt --force` and commits.

**"core.hooksPath is set in your global git config"** Run the `git config core.hooksPath "…"` line hush printed in this repository, then `hush init`. It names this clone's `.git/hooks` by its absolute path, which linked work trees (`git worktree add`) share. The hooks in the global folder then stop running in this repository; if one of them matters, such as a secret scanner, use a hooks folder for this repository instead (see [Hooks](#using-husky-lefthook-pre-commit-or-a-committed-hooks-folder)) and call it from there next to hush's lines.

**"git does not run all of hush's hooks yet"** from `hush init`, or **"hooks: missing"** from `hush status`. The repository uses a hook manager or a committed hooks folder; add the lines `hush init` printed and commit them (see [Hooks](#using-husky-lefthook-pre-commit-or-a-committed-hooks-folder)). In a husky repository, run `npm install` first. If it says **"git ran no hush hook for a test checkout"**, the lines are in the config but the tool does not run them on checkout: check the hook's `stages:` (pre-commit) or that the tool's hooks are installed (`pre-commit install`, `lefthook install`). **"pre-commit cannot read .pre-commit-config.yaml"** quotes `pre-commit validate-config`; usually hush's item is not lined up with the other items under `repos:`. **"husky has not written .husky/_ in this work tree"**: run the command it names in that work tree, then `hush init`. **"there is nothing to commit"** after the list: only hush's own guard is missing, for example after `git clean -xfd`; `hush init` writes it again.

**"hush's commit hook did not run for this commit, so your edits to … are not in it"** The commit went in without hush's pre-commit hook (`git commit --no-verify`, `git cherry-pick`, `git revert`, `SKIP=`, `LEFTHOOK=0`, `HUSKY=0`, a `skip:` in lefthook, or a hook manager that is not running it), while a protected file had an edit. The commit holds the previous sealed version, not plaintext. Run `hush encrypt` and commit to include the edit; if you used none of those, run `hush init` to see why the hook did not run.

**A protected file reappears when you pop a stash.** `git stash --all` (or `-u`) also stashes the readable copies of protected files. A checkout before the pop runs hush's hooks, which write them again, so `git stash pop` stops with `already exists, no checkout`. Delete those readable files (they are written again from the `.encrypt` files), then pop. Popping straight away works.

**pre-commit and the `.hush-incoming` file.** Before running hooks, pre-commit puts aside unstaged changes, including an unstaged `.encrypt` file (from `hush encrypt` without staging, say). hush then compares your file with the staged `.encrypt`, cannot tell which is newer, and writes the committed version to `<file>.hush-incoming` instead of guessing. Stage the `.encrypt` file (`hush encrypt` stages it), or follow the steps for a waiting file.

**Every commit is refused on an old branch.** A branch made before the repository used hush still tracks the plaintext (say `.env`) and has no `encrypt.toml`. Once a clone protects `.env`, hush refuses commits on that branch until it stops tracking the file: run `git rm --cached -- .env` there and commit. The file stays on disk.

**Git LFS.** `git lfs install` adds its own `pre-push`, `post-checkout`, `post-commit` and `post-merge` hooks; two of them are hooks hush also uses. Without a hook manager, `hush init` leaves an existing hook alone and prints the lines to add: put hush's lines after the `git lfs` line in `.git/hooks/post-checkout` and `.git/hooks/post-merge`. If `git lfs install` runs after `hush init`, it does not replace hush's hooks; it says the hooks exist, and `git lfs update --manual` prints the lines to add (`git lfs update --force` would replace hush's hooks; do not use it). With a hook manager, add git lfs to the manager's config as its documentation says, next to hush's lines. Do not track `.encrypt` files with LFS: hush reads them from the work tree and from git, and an LFS pointer is not a ciphertext.

## Examples

Sample config files with fake values live in [`examples/`](https://github.com/hushencrypt/hushencrypt/tree/main/examples). Copy that folder into a new repository and try hush there; [`examples/README.md`](https://github.com/hushencrypt/hushencrypt/blob/main/examples/README.md) has the commands.

## Build

Rust 1.87 or newer. Edition 2024. `rust-toolchain.toml` pins 1.100.1, which CI and releases use.

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

Releases are built by `.github/workflows/release.yml` when a `vX.Y.Z` tag is pushed, after the CI checks pass. Running that workflow by hand builds the same binaries and `SHA256SUMS` and publishes nothing. Publishing to crates.io is manual.

## License

Apache-2.0. See [LICENSE](https://github.com/hushencrypt/hushencrypt/blob/main/LICENSE).
