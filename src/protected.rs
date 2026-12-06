//! The paths this clone has ever protected.
//!
//! `encrypt.toml` differs between branches, so it cannot say on its own which plaintext
//! files are on this disk. hush therefore keeps a per-clone list in `.git/hush/protected`.
//! A path joins it when hush first protects or writes it, and leaves only through
//! `hush remove`. The hooks refuse to commit any path on it, on every branch. The list
//! is mirrored into `.git/info/exclude`, with each file's `.hush-incoming` copy and hush's
//! temporary files, so `git add -A` skips them everywhere.

use std::path::PathBuf;

use crate::config;
use crate::error::Error;
use crate::files;
use crate::git::Repo;

const BEGIN: &str =
    "# hushencrypt: files this clone protects (managed by hush; change with hush remove)";
const END: &str = "# end hushencrypt";

/// The ever-protected list of one clone.
pub struct Protected {
    list: PathBuf,
    exclude: PathBuf,
}

impl Protected {
    /// The list shared by every work tree of `repo`'s clone.
    ///
    /// A missing list (a new clone, or `.git/hush` deleted) is rebuilt from every path any
    /// `encrypt.toml` in the history listed, leaving out paths git tracks now, which hush
    /// never writes.
    pub fn open(repo: &Repo) -> Result<Self, Error> {
        let protected = Self {
            list: repo.common_path("hush/protected")?,
            exclude: repo.common_path("info/exclude")?,
        };
        if !protected.list.is_file() {
            protected.save(Self::from_history(repo)?)?;
        }
        Ok(protected)
    }

    /// The list a missing one is rebuilt with, without writing it: every path any
    /// `encrypt.toml` in the history listed, except paths git tracks now.
    pub fn from_history(repo: &Repo) -> Result<Vec<String>, Error> {
        let listed = repo.paths_ever_listed()?;
        let tracked = repo.tracked(&listed)?;
        Ok(listed
            .into_iter()
            .filter(|rel| !tracked.contains(rel) && config::validate_stored_path(rel).is_ok())
            .collect())
    }

    /// Every path on the list, exactly as written: a path may begin or end with a space.
    /// A damaged line is skipped rather than failing every commit.
    pub fn paths(&self) -> Result<Vec<String>, Error> {
        if !self.list.is_file() {
            return Ok(Vec::new());
        }
        let bytes = files::read(&self.list)?;
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| !line.is_empty() && !line.contains('\u{FFFD}'))
            .map(str::to_string)
            .collect())
    }

    /// Adds `rels`. Does nothing when they are all listed already.
    pub fn add(&self, rels: &[String]) -> Result<(), Error> {
        let mut paths = self.paths()?;
        let before = paths.len();
        for rel in rels {
            if !paths.contains(rel) {
                paths.push(rel.clone());
            }
        }
        if paths.len() == before && self.exclude_is_current(&paths)? {
            return Ok(());
        }
        self.save(paths)
    }

    /// Takes `rel` off the list. Returns whether it was there.
    pub fn remove(&self, rel: &str) -> Result<bool, Error> {
        let mut paths = self.paths()?;
        let before = paths.len();
        paths.retain(|path| path != rel);
        let was_listed = paths.len() != before;
        if was_listed {
            self.save(paths)?;
        }
        Ok(was_listed)
    }

    fn save(&self, mut paths: Vec<String>) -> Result<(), Error> {
        paths.sort();
        paths.dedup();
        if let Some(dir) = self.list.parent() {
            files::ensure_dir(dir, 0o755)?;
        }
        let mut text = String::new();
        for path in &paths {
            text.push_str(path);
            text.push('\n');
        }
        files::atomic_write(&self.list, text.as_bytes(), 0o644)?;
        self.write_exclude(&paths)
    }

    fn exclude_is_current(&self, paths: &[String]) -> Result<bool, Error> {
        let current = self.read_exclude()?;
        Ok(current == with_block(&current, paths))
    }

    fn read_exclude(&self) -> Result<String, Error> {
        if !self.exclude.is_file() {
            return Ok(String::new());
        }
        Ok(String::from_utf8_lossy(&files::read(&self.exclude)?).into_owned())
    }

    fn write_exclude(&self, paths: &[String]) -> Result<(), Error> {
        let current = self.read_exclude()?;
        let updated = with_block(&current, paths);
        if updated == current {
            return Ok(());
        }
        if let Some(dir) = self.exclude.parent() {
            files::ensure_dir(dir, 0o755)?;
        }
        files::atomic_write(
            &self.exclude,
            updated.as_bytes(),
            files::mode_or(&self.exclude, 0o644),
        )
    }
}

/// `exclude` with hush's block replaced by one listing `paths`, or removed when there are none.
fn with_block(exclude: &str, paths: &[String]) -> String {
    let mut kept = String::new();
    let mut inside = false;
    for line in exclude.lines() {
        if line == BEGIN {
            inside = true;
        } else if inside && line == END {
            inside = false;
        } else if !inside {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    if paths.is_empty() {
        return kept;
    }
    if !kept.is_empty() && !kept.ends_with("\n\n") {
        kept.push('\n');
    }
    kept.push_str(BEGIN);
    kept.push('\n');
    for path in paths {
        let pattern = config::gitignore_pattern(path);
        kept.push_str(&format!(
            "/{pattern}\n/{pattern}{}\n",
            config::INCOMING_SUFFIX
        ));
    }
    kept.push_str(&format!("*{}*\n", config::TEMP_MARKER));
    kept.push_str(END);
    kept.push('\n');
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_with_spaces_at_either_end_is_kept_exactly() {
        let dir = std::env::temp_dir().join(format!("hush-protected-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let protected = Protected {
            list: dir.join("protected"),
            exclude: dir.join("exclude"),
        };
        protected
            .save(vec![" lead.env".into(), "trail.env ".into()])
            .unwrap();
        assert_eq!(protected.paths().unwrap(), vec![" lead.env", "trail.env "]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_exclude_block_is_replaced_and_removed_without_touching_other_lines() {
        let start = "# git's own comment\n*.log\n";
        let one = with_block(start, &["config/.env".into()]);
        assert!(one.starts_with(start));
        assert!(one.contains("\n/config/.env\n/config/.env.hush-incoming\n*.hush-tmp-*\n"));
        let two = with_block(&one, &["config/.env".into(), "#odd name".into()]);
        assert_eq!(two.matches(BEGIN).count(), 1);
        assert!(two.contains("\n/\\#odd\\ name\n"));
        let none = with_block(&two, &[]);
        assert_eq!(none.trim_end(), start.trim_end());
    }
}
