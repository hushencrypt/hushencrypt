//! Running the `git` binary. This is the only module that starts git.
//! Output that might be file contents is returned to the caller; it is never put in an error string.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::config::{self, CIPHER_SUFFIX};
use crate::error::Error;

/// The oldest git hush works with: `reference-transaction` hooks arrived in 2.28.
const MIN_GIT: (u32, u32) = (2, 28);

/// A git work tree.
#[derive(Debug, Clone)]
pub struct Repo {
    root: PathBuf,
    /// Directory the command was started from. Init uses it to notice a subdirectory.
    cwd: PathBuf,
}

impl Repo {
    /// The repository that contains the process's current directory.
    pub fn discover() -> Result<Self, Error> {
        Self::discover_from(&std::env::current_dir()?)
    }

    /// The repository that contains `start`.
    pub fn discover_from(start: &Path) -> Result<Self, Error> {
        let output = git_at(start, &["rev-parse", "--show-toplevel"])?;
        if !output.status.success() {
            let detail = stderr(&output);
            if detail.contains("not a git repository") {
                return Err(Error::NotARepository);
            }
            return Err(Error::Git {
                args: "rev-parse --show-toplevel".into(),
                detail,
            });
        }
        let root = PathBuf::from(stdout(&output).trim());
        Ok(Repo {
            root,
            cwd: start.to_path_buf(),
        })
    }

    /// Absolute path of the work tree root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory the command started in.
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// `git config --get`, or `None` when the key is unset.
    pub fn config_get(&self, key: &str) -> Result<Option<String>, Error> {
        let output = self.run(&["config", "--get", key])?;
        if output.status.success() {
            let value = stdout(&output).trim().to_string();
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value))
            }
        } else if output.status.code() == Some(1) && stderr(&output).is_empty() {
            Ok(None)
        } else {
            Err(git_failure("config --get", &output))
        }
    }

    /// The hooks directory git will run, which honours `core.hooksPath` (including `~`).
    ///
    /// A `core.hooksPath` from global or system config is shared by every repository on
    /// the machine, so hush refuses to install there.
    pub fn hooks_dir(&self) -> Result<PathBuf, Error> {
        let output = self.run(&["config", "--show-scope", "--get", "core.hooksPath"])?;
        if output.status.success() {
            let line = stdout(&output);
            let (scope, value) = line.trim().split_once('\t').unwrap_or(("", line.trim()));
            if scope != "local" && scope != "worktree" {
                // Absolute, so that linked work trees, whose .git is a file, find it too.
                let own = crate::output::shown(&self.common_path("hooks")?);
                return Err(Error::Message(format!(
                    "core.hooksPath is set in your {scope} git config ({value}), so hooks there run in \
                     every repository that uses it. Give this repository its own hooks folder with \
                     `git config core.hooksPath \"{own}\"`, then run hush init again. The hooks in {value}, \
                     such as a company secret scanner, then stop running in this repository"
                )));
            }
        }
        self.git_path("hooks")
    }

    /// Absolute path of `name` inside this work tree's git directory.
    pub fn git_path(&self, name: &str) -> Result<PathBuf, Error> {
        let output = self.run(&["rev-parse", "--git-path", name])?;
        self.ok(&output, "rev-parse --git-path")?;
        let path = PathBuf::from(stdout(&output).trim());
        Ok(if path.is_absolute() {
            path
        } else {
            self.root.join(path)
        })
    }

    /// The directory git runs hooks from, whatever `core.hooksPath` says. Used to check
    /// that hush's hooks are still the ones git will run.
    pub fn active_hooks_dir(&self) -> Result<PathBuf, Error> {
        self.git_path("hooks")
    }

    /// Absolute path of `name` in the git directory shared by every work tree of this clone.
    pub fn common_path(&self, name: &str) -> Result<PathBuf, Error> {
        let output = self.run(&["rev-parse", "--git-common-dir"])?;
        self.ok(&output, "rev-parse --git-common-dir")?;
        let dir = PathBuf::from(stdout(&output).trim());
        let dir = if dir.is_absolute() {
            dir
        } else {
            self.root.join(dir)
        };
        Ok(dir.join(name))
    }

    /// Whether git treats `A` and `a` as the same path in this repository.
    pub fn ignores_case(&self) -> Result<bool, Error> {
        let output = self.run(&["config", "--type=bool", "--get", "core.ignorecase"])?;
        Ok(output.status.success() && stdout(&output).trim() == "true")
    }

    /// Fails unless the installed git is new enough for hush's hooks.
    pub fn require_supported_git(&self) -> Result<(), Error> {
        let output = self.run(&["version"])?;
        self.ok(&output, "version")?;
        let text = stdout(&output);
        let mut numbers = text
            .split_whitespace()
            .nth(2)
            .unwrap_or("")
            .split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0));
        let found = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
        if found < MIN_GIT {
            return Err(Error::Message(format!(
                "hush needs git {}.{} or newer; this is {}",
                MIN_GIT.0,
                MIN_GIT.1,
                text.trim()
            )));
        }
        Ok(())
    }

    /// Whether git is committing from a temporary index, as `git commit -o`, `git commit <paths>`
    /// and some IDEs do. Changes hush stages there would not reach the real index.
    pub fn uses_temporary_index(&self) -> Result<bool, Error> {
        let Some(value) = std::env::var_os("GIT_INDEX_FILE") else {
            return Ok(false);
        };
        let given = PathBuf::from(value);
        let given = if given.is_absolute() {
            given
        } else {
            std::env::current_dir()?.join(given)
        };
        // `rev-parse --git-path index` answers with GIT_INDEX_FILE itself, so build the
        // path of the real index from the git directory instead.
        let output = self.run(&["rev-parse", "--absolute-git-dir"])?;
        self.ok(&output, "rev-parse --absolute-git-dir")?;
        let git_dir = PathBuf::from(stdout(&output).trim());
        let index = git_dir.join("index");
        let lock = git_dir.join("index.lock");
        let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => a == b,
        };
        Ok(!same(&given, &index) && !same(&given, &lock))
    }

    /// Whether this commit would be empty. Git decides that from the index as it stood before the hook.
    ///
    /// `git diff --cached --quiet` is exit 0 when the index matches HEAD. With no commit yet,
    /// some git versions refuse that diff, so an empty index is checked directly.
    /// Paths whose staged version differs from HEAD (every staged path before the first commit).
    pub fn staged_paths(&self) -> Result<Vec<String>, Error> {
        let output = if self.rev("HEAD")?.is_some() {
            self.run(&["diff", "--cached", "--name-only", "--no-renames", "-z"])?
        } else {
            self.run(&["ls-files", "-z"])?
        };
        self.ok(&output, "diff --cached")?;
        Ok(split_z(&output.stdout))
    }

    pub fn nothing_staged(&self) -> Result<bool, Error> {
        let output = self.run(&["diff", "--cached", "--quiet"])?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => {
                if self.rev("HEAD")?.is_some() {
                    return Err(git_failure("diff --cached --quiet", &output));
                }
                let listed = self.run(&["ls-files"])?;
                self.ok(&listed, "ls-files")?;
                Ok(listed.stdout.is_empty())
            }
        }
    }

    /// Whether `rel` is in the index. A gitignored file that was never removed stays tracked.
    pub fn is_tracked(&self, rel: &str) -> Result<bool, Error> {
        Ok(!self.tracked(&[rel.to_string()])?.is_empty())
    }

    /// Which of `rels` are in the index.
    pub fn tracked(&self, rels: &[String]) -> Result<Vec<String>, Error> {
        if rels.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["ls-files", "-z", "--"];
        args.extend(rels.iter().map(String::as_str));
        let output = self.run(&args)?;
        self.ok(&output, "ls-files")?;
        Ok(split_z(&output.stdout))
    }

    /// Drops `rel` from the index and leaves the work tree file in place.
    pub fn remove_from_index(&self, rel: &str) -> Result<(), Error> {
        let output = self.run(&["rm", "--cached", "--", rel])?;
        self.ok(&output, "rm --cached")
    }

    /// Whether `rel` occurs in any commit. A repository with no commits counts as no.
    pub fn path_in_history(&self, rel: &str) -> Result<bool, Error> {
        let output = self.run(&["log", "--all", "-n", "1", "--pretty=%H", "--", rel])?;
        if output.status.success() {
            return Ok(!stdout(&output).trim().is_empty());
        }
        let detail = stderr(&output);
        if detail.contains("does not have any commits") {
            return Ok(false);
        }
        Err(Error::Git {
            args: format!("log -- {rel}"),
            detail,
        })
    }

    /// Stages `rels`. An empty list does nothing.
    pub fn stage(&self, rels: &[String]) -> Result<(), Error> {
        if rels.is_empty() {
            return Ok(());
        }
        let mut args = vec!["add", "--"];
        for rel in rels {
            args.push(rel);
        }
        let output = self.run(&args)?;
        self.ok(&output, "add")
    }

    /// Raw blob at `rev:rel`, or `None` when that path is not in the revision.
    pub fn blob_at(&self, rev: &str, rel: &str) -> Result<Option<Vec<u8>>, Error> {
        let spec = format!("{rev}:{rel}");
        let output = self.run(&["cat-file", "blob", &spec])?;
        if output.status.success() {
            return Ok(Some(output.stdout));
        }
        let detail = stderr(&output);
        if detail.contains("exists on disk, but not in")
            || detail.contains("does not exist")
            || detail.contains("Not a valid object name")
            || detail.contains("invalid object name")
            || detail.contains("bad revision")
        {
            return Ok(None);
        }
        Err(Error::Git {
            args: format!("cat-file blob {spec}"),
            detail,
        })
    }

    /// The staged copy of `rel`, or `None` when it is not in the index.
    pub fn index_blob(&self, rel: &str) -> Result<Option<Vec<u8>>, Error> {
        self.blob_at("", rel)
    }

    /// Every file in `commit`, as `(blob id, path)`.
    pub fn tree_files(&self, commit: &str) -> Result<Vec<(String, String)>, Error> {
        let output = self.run(&["ls-tree", "-r", "-z", "--full-tree", commit])?;
        self.ok(&output, "ls-tree")?;
        let mut files = Vec::new();
        for entry in split_z(&output.stdout) {
            // "<mode> <type> <id>\t<path>"
            let Some((meta, path)) = entry.split_once('\t') else {
                continue;
            };
            let mut fields = meta.split(' ');
            if let (Some(_), Some("blob"), Some(id)) = (fields.next(), fields.next(), fields.next())
            {
                files.push((id.to_string(), path.to_string()));
            }
        }
        Ok(files)
    }

    /// Every merged file in the index, as `(blob id, path)`.
    pub fn index_files(&self) -> Result<Vec<(String, String)>, Error> {
        let output = self.run(&["ls-files", "-s", "-z"])?;
        self.ok(&output, "ls-files -s")?;
        let mut files = Vec::new();
        for entry in split_z(&output.stdout) {
            // "<mode> <id> <stage>\t<path>"
            let Some((meta, path)) = entry.split_once('\t') else {
                continue;
            };
            let fields: Vec<&str> = meta.split(' ').collect();
            if let [_, id, "0"] = fields.as_slice() {
                files.push((id.to_string(), path.to_string()));
            }
        }
        Ok(files)
    }

    /// A whole blob by id.
    pub fn blob(&self, id: &str) -> Result<Vec<u8>, Error> {
        let output = self.run(&["cat-file", "blob", id])?;
        self.ok(&output, "cat-file blob")?;
        Ok(output.stdout)
    }

    /// The first `limit` bytes of a blob, without reading the rest of a large file.
    pub fn blob_start(&self, id: &str, limit: usize) -> Result<Vec<u8>, Error> {
        let mut child = git_command(&self.root, &["cat-file", "blob", id])
            .stderr(Stdio::null())
            .spawn()?;
        let mut start = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout.take(limit as u64).read_to_end(&mut start)?;
        }
        // Closing the pipe early ends git with SIGPIPE, which is expected here.
        let _ = child.kill();
        let _ = child.wait();
        Ok(start)
    }

    /// Commits reachable from `tip` that hush has not checked: the ones no branch, no
    /// remote-tracking branch and not `HEAD` reaches yet. Tags and the stash do not count,
    /// since nothing checks what they point at.
    pub fn new_commits(&self, tip: &str) -> Result<Vec<String>, Error> {
        let mut args = vec!["rev-list", tip, "--not", "--branches", "--remotes"];
        if self.rev("HEAD")?.is_some() {
            args.push("HEAD");
        }
        let output = self.run(&args)?;
        self.ok(&output, "rev-list --not --branches --remotes")?;
        Ok(stdout(&output).lines().map(str::to_string).collect())
    }

    /// Whether some ref (a tag or the stash, say) already reaches `tip`: then a ref update
    /// onto it moves a branch to existing commits rather than adding a new one.
    pub fn already_referenced(&self, tip: &str) -> Result<bool, Error> {
        let output = self.run(&["rev-list", "-1", tip, "--not", "--all"])?;
        self.ok(&output, "rev-list --not --all")?;
        Ok(stdout(&output).trim().is_empty())
    }

    /// Files that differ between `parent` and `commit`, as `(new blob id, path)`. A deleted
    /// file has no new id.
    pub fn changed_files(
        &self,
        parent: &str,
        commit: &str,
    ) -> Result<Vec<(Option<String>, String)>, Error> {
        let output = self.run(&["diff-tree", "-r", "-z", "--no-renames", parent, commit])?;
        self.ok(&output, "diff-tree")?;
        let mut changed = Vec::new();
        let mut entries = split_z(&output.stdout).into_iter();
        // ":<old mode> <new mode> <old id> <new id> <status>", then the path.
        while let (Some(meta), Some(path)) = (entries.next(), entries.next()) {
            let new_id = meta.split(' ').nth(3).unwrap_or_default();
            let deleted = meta.ends_with('D') || new_id.bytes().all(|byte| byte == b'0');
            changed.push(((!deleted).then(|| new_id.to_string()), path));
        }
        Ok(changed)
    }

    /// The blob id of `rel` in `commit`, if it has one.
    pub fn file_in(&self, commit: &str, rel: &str) -> Result<Option<String>, Error> {
        let spec = format!("{commit}:{rel}");
        let output = self.run(&["rev-parse", "--verify", "--quiet", &spec])?;
        Ok(output
            .status
            .success()
            .then(|| stdout(&output).trim().to_string()))
    }

    /// The parents of `commit`.
    pub fn parents(&self, commit: &str) -> Result<Vec<String>, Error> {
        let output = self.run(&["rev-list", "--parents", "-n", "1", commit])?;
        self.ok(&output, "rev-list --parents")?;
        Ok(stdout(&output)
            .split_whitespace()
            .skip(1)
            .map(str::to_string)
            .collect())
    }

    /// Whether `bytes`, as the content of `rel`, is in any commit a ref or reflog reaches.
    pub fn is_committed(&self, rel: &str, bytes: &[u8]) -> Result<bool, Error> {
        let id = self.hash_object(bytes, false)?;
        Ok(!self.commits_with(&id, rel)?.is_empty())
    }

    /// Whether the tip of a remote-tracking branch holds blob `id` at `rel` while its own
    /// `encrypt.toml` does not list `rel`: a teammate ran `hush remove` and pushed the file.
    pub fn released_upstream(&self, id: &str, rel: &str) -> Result<bool, Error> {
        let output = self.run(&["for-each-ref", "--format=%(objectname)", "refs/remotes"])?;
        self.ok(&output, "for-each-ref")?;
        for tip in stdout(&output).lines() {
            if self.file_in(tip, rel)?.as_deref() != Some(id) {
                continue;
            }
            let Some(config_id) = self.file_in(tip, config::FILE_NAME)? else {
                continue;
            };
            let text = String::from_utf8_lossy(&self.blob(&config_id)?).into_owned();
            if config::Config::parse(&text).is_ok_and(|config| !config.protects(rel)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Commits a ref or reflog reaches that hold blob `id` at `rel`, newest first, at most a few.
    pub fn commits_with(&self, id: &str, rel: &str) -> Result<Vec<String>, Error> {
        let find = format!("--find-object={id}");
        let output = self.run(&[
            "log",
            "--all",
            "--reflog",
            "-n",
            "8",
            "--format=%H",
            &find,
            "--",
            rel,
        ])?;
        // A repository without commits has nothing committed.
        if !output.status.success() {
            return Ok(Vec::new());
        }
        Ok(stdout(&output).lines().map(str::to_string).collect())
    }

    /// Every `path` any commit on any ref added to `encrypt.toml`.
    pub fn paths_ever_listed(&self) -> Result<Vec<String>, Error> {
        let output = self.run(&[
            "log",
            "--all",
            "--format=",
            "--patch",
            "--unified=0",
            "--no-renames",
            "--no-ext-diff",
            "--",
            config::FILE_NAME,
        ])?;
        // A repository without commits has no history to read.
        if !output.status.success() {
            return Ok(Vec::new());
        }
        let mut paths: Vec<String> = Vec::new();
        for line in stdout(&output).lines() {
            let Some(added) = line.strip_prefix('+') else {
                continue;
            };
            if !added.trim_start().starts_with("path") {
                continue;
            }
            // Each `path = "..."` line is a TOML document of its own.
            let Ok(table) = added.parse::<toml::Table>() else {
                continue;
            };
            if let Some(toml::Value::String(path)) = table.get("path") {
                if !paths.contains(path) {
                    paths.push(path.clone());
                }
            }
        }
        Ok(paths)
    }

    /// Stages `bytes` as the content of `rel`, leaving the work tree file alone.
    pub fn stage_bytes(&self, rel: &str, bytes: &[u8]) -> Result<(), Error> {
        let id = self.hash_object(bytes, true)?;
        let info = format!("100644,{id},{rel}");
        let output = self.run(&["update-index", "--add", "--cacheinfo", &info])?;
        self.ok(&output, "update-index --cacheinfo")
    }

    fn hash_object(&self, bytes: &[u8], write: bool) -> Result<String, Error> {
        let mut args = vec!["hash-object", "--stdin"];
        if write {
            args.push("-w");
        }
        let mut child = git_command(&self.root, &args)
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes)?;
        }
        let output = child.wait_with_output()?;
        self.ok(&output, "hash-object")?;
        Ok(stdout(&output).trim().to_string())
    }

    /// One side of an unmerged path: stage 2 is the checked-out side, stage 3 the incoming one.
    pub fn unmerged_side(&self, stage: u8, rel: &str) -> Result<Option<Vec<u8>>, Error> {
        // A side can be missing (one side deleted the file), so look it up rather than
        // reading `:<stage>:<path>` and parsing git's error.
        let output = self.run(&["ls-files", "-s", "-z", "--", rel])?;
        self.ok(&output, "ls-files -s")?;
        let wanted = stage.to_string();
        for entry in split_z(&output.stdout) {
            let Some((meta, path)) = entry.split_once('\t') else {
                continue;
            };
            if let [_, id, found] = meta.split(' ').collect::<Vec<_>>().as_slice() {
                if *found == wanted && path == rel {
                    return Ok(Some(self.blob(id)?));
                }
            }
        }
        Ok(None)
    }

    /// Resolves `rev` to a commit id, or `None` when it does not exist.
    /// The tree the index would commit (the temporary one, inside a `git commit <paths>`).
    pub fn write_tree(&self) -> Result<String, Error> {
        let output = self.run(&["write-tree"])?;
        self.ok(&output, "write-tree")?;
        Ok(stdout(&output).trim().to_string())
    }

    /// The tree of `commit`.
    pub fn tree_of(&self, commit: &str) -> Result<String, Error> {
        let spec = format!("{commit}^{{tree}}");
        let output = self.run(&["rev-parse", "--verify", &spec])?;
        self.ok(&output, "rev-parse ^{tree}")?;
        Ok(stdout(&output).trim().to_string())
    }

    pub fn rev(&self, rev: &str) -> Result<Option<String>, Error> {
        let spec = format!("{rev}^{{commit}}");
        let output = self.run(&["rev-parse", "--verify", "--quiet", &spec])?;
        if output.status.success() {
            Ok(Some(stdout(&output).trim().to_string()))
        } else {
            Ok(None)
        }
    }

    /// The branch HEAD points at, such as `refs/heads/main`, or `None` when HEAD is detached.
    pub fn head_branch(&self) -> Result<Option<String>, Error> {
        let output = self.run(&["symbolic-ref", "-q", "HEAD"])?;
        Ok(output
            .status
            .success()
            .then(|| stdout(&output).trim().to_string()))
    }

    /// Ciphertext paths that are unmerged. hush does not try to merge them.
    pub fn unmerged_encrypt_files(&self) -> Result<Vec<String>, Error> {
        let output = self.run(&["ls-files", "-u", "-z"])?;
        self.ok(&output, "ls-files -u")?;
        let mut paths = Vec::new();
        for entry in split_z(&output.stdout) {
            // "<mode> <id> <stage>\t<path>"; the path itself may contain a tab.
            let Some((_, path)) = entry.split_once('\t') else {
                continue;
            };
            if path.ends_with(CIPHER_SUFFIX) && !paths.iter().any(|known| known == path) {
                paths.push(path.to_string());
            }
        }
        Ok(paths)
    }

    /// Whether the work tree copy of `rel` differs from the index, or is untracked.
    pub fn needs_stage(&self, rel: &str) -> Result<bool, Error> {
        if !self.is_tracked(rel)? {
            return Ok(true);
        }
        let output = self.run(&["diff", "--quiet", "--", rel])?;
        match output.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(git_failure("diff --quiet", &output)),
        }
    }

    /// Runs git with `HUSH_PROBE=nonce`, which hush's hooks record instead of doing their
    /// work. Returns whether git succeeded.
    pub fn probe(&self, args: &[&str], nonce: &str) -> Result<bool, Error> {
        let output = git_command(&self.root, args)
            .env("HUSH_PROBE", nonce)
            .output()
            .map_err(|err| Error::io_at(&self.root, err))?;
        Ok(output.status.success())
    }

    fn run(&self, args: &[&str]) -> Result<Output, Error> {
        // Protected paths are file names, never globs or `:(magic)` pathspecs.
        let mut literal = vec!["--literal-pathspecs"];
        literal.extend_from_slice(args);
        git_at(&self.root, &literal)
    }

    fn ok(&self, output: &Output, args: &str) -> Result<(), Error> {
        if output.status.success() {
            Ok(())
        } else {
            Err(git_failure(args, output))
        }
    }
}

fn git_failure(args: &str, output: &Output) -> Error {
    Error::Git {
        args: args.into(),
        detail: stderr(output),
    }
}

fn git_command(cwd: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("--no-pager")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn git_at(cwd: &Path, args: &[&str]) -> Result<Output, Error> {
    git_command(cwd, args).output().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::Git {
                args: args.join(" "),
                detail: "git is not installed or not on PATH".into(),
            }
        } else {
            Error::Io {
                path: None,
                source: err,
            }
        }
    })
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    const LIMIT: usize = 2000;
    cap_chars(String::from_utf8_lossy(&output.stderr).trim(), LIMIT)
}

fn cap_chars(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn split_z(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("hush-git-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        // Git reports real paths. On macOS the temp dir sits behind a
        // symlink (/var -> /private/var), so resolve it before comparing.
        path.canonicalize().unwrap()
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.invalid")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.invalid")
            .status()
            .unwrap();
        assert!(status.success(), "git {} failed", args.join(" "));
    }

    #[test]
    fn discover_hooks_history_and_stage() {
        let root = temp();
        git(&root, &["init", "-b", "main"]);
        git(&root, &["config", "user.name", "Ada"]);
        git(&root, &["config", "user.email", "ada@example.invalid"]);
        let nested = root.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let repo = Repo::discover_from(&nested).unwrap();
        assert_eq!(
            repo.root().canonicalize().unwrap(),
            root.canonicalize().unwrap()
        );

        let hooks = repo.hooks_dir().unwrap();
        assert!(hooks.ends_with("hooks"));
        assert!(!repo.path_in_history("notes.txt").unwrap());

        fs::write(root.join("notes.txt"), b"hello").unwrap();
        repo.stage(&["notes.txt".into()]).unwrap();
        let staged = repo.index_files().unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].1, "notes.txt");
        git(&root, &["commit", "-m", "add notes"]);
        assert!(repo.path_in_history("notes.txt").unwrap());
        let blob = repo.blob_at("HEAD", "notes.txt").unwrap().unwrap();
        assert_eq!(blob, b"hello");
        assert!(repo.blob_at("HEAD", "missing.txt").unwrap().is_none());

        git(&root, &["config", "core.hooksPath", ".githooks"]);
        let custom = repo.hooks_dir().unwrap();
        // Git's toplevel does not use the \\?\ prefix that canonicalize() adds on Windows.
        assert_eq!(custom, repo.root().join(".githooks"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stderr_cap_does_not_split_a_multibyte_character() {
        let text = "aéb";
        assert_eq!(cap_chars(text, 2), "a");
        assert_eq!(cap_chars(text, 1), "a");
        assert_eq!(cap_chars(text, 4), "aéb");
    }
}
