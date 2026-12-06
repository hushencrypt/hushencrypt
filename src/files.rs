//! Atomic file writes. A crash mid-write must not leave a truncated key or ciphertext.
//! Private files are created mode 0600, not written world-readable and chmodded afterwards.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config;
use crate::error::Error;

/// Writes `bytes` to `path` by creating a temporary file in the same directory, then renaming it.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    if path.is_dir() {
        return Err(Error::io_at(
            path,
            io::Error::new(io::ErrorKind::AlreadyExists, "is a directory"),
        ));
    }
    let tmp = temp_path(path);
    let write_result = write_new(&tmp, bytes, mode);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = persist(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Reads a whole file. Used for config-sized plaintext and ciphertext, which fit in memory.
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|err| Error::io_at(path, err))
}

/// Removes `path` when it exists. A missing file is not an error.
pub fn remove_if_exists(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::io_at(path, err)),
    }
}

/// Permission bits of the file at `path`, or `default` when it does not exist.
/// Replacing a file keeps the mode its owner chose. Off Unix this is always `default`.
pub fn mode_or(path: &Path, default: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            return metadata.permissions().mode() & 0o777;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    default
}

/// Creates `path` if needed. On Unix the mode is applied at creation (subject to umask).
pub fn ensure_dir(path: &Path, mode: u32) -> Result<(), Error> {
    if path.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path)
            .map_err(|err| Error::io_at(path, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir_all(path).map_err(|err| Error::io_at(path, err))?;
    }
    Ok(())
}

/// Refuses when a parent directory is a symlink that leaves the repository.
pub fn ensure_within(root: &Path, path: &Path) -> Result<(), Error> {
    let parent = path.parent().unwrap_or(path);
    if !parent.exists() {
        return Ok(());
    }
    let root = root.canonicalize().map_err(|err| Error::io_at(root, err))?;
    let parent = parent
        .canonicalize()
        .map_err(|err| Error::io_at(parent, err))?;
    if parent.starts_with(&root) {
        Ok(())
    } else {
        Err(Error::Message(
            "refusing to write outside the repository".into(),
        ))
    }
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut file = options.open(path).map_err(|err| Error::io_at(path, err))?;
    file.write_all(bytes)
        .map_err(|err| Error::io_at(path, err))?;
    file.sync_all().map_err(|err| Error::io_at(path, err))?;
    Ok(())
}

fn persist(tmp: &Path, dest: &Path) -> Result<(), Error> {
    // std::fs::rename replaces an existing file on Unix and on Windows
    // (MoveFileExW with MOVEFILE_REPLACE_EXISTING, or SetFileInformationByHandle).
    fs::rename(tmp, dest).map_err(|err| Error::io_at(dest, err))
}

fn temp_path(dest: &Path) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let name = dest.file_name().unwrap_or_default().to_os_string();
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(&name);
    tmp.push(format!("{}{}-{n}", config::TEMP_MARKER, std::process::id()));
    dest.with_file_name(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("hush-files-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_file() {
        let dir = dir();
        let path = dir.join("note.txt");
        atomic_write(&path, b"one", 0o600).unwrap();
        atomic_write(&path, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().contains("hush-tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_0600_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let path = dir.join("secret.txt");
        atomic_write(&path, b"hidden", 0o600).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
