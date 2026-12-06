//! Where the private key lives, and creating it the first time someone runs hush.
//! The key stays in the per-user config directory. It is never written into a repository.

#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::Identity;
use crate::error::Error;
use crate::files;

/// Which operating-system layout to use. Split out so every layout can be tested on one machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsFamily {
    /// `%APPDATA%\hushencrypt\identity.txt`
    Windows,
    /// `~/Library/Application Support/hushencrypt/identity.txt`
    Macos,
    /// `$XDG_CONFIG_HOME/hushencrypt/identity.txt`, or `~/.config/...` when that variable is unset.
    Unix,
}

/// The environment values the path depends on.
#[derive(Clone, Debug)]
pub struct IdentityEnv {
    /// Layout for this machine.
    pub os: OsFamily,
    /// Home directory. Unused on Windows, where `%APPDATA%` is the root.
    pub home: Option<PathBuf>,
    /// `%APPDATA%`.
    pub appdata: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`. An empty value means unset.
    pub xdg: Option<PathBuf>,
}

impl IdentityEnv {
    fn from_process() -> Self {
        let home = env_path("HOME").or_else(|| env_path("USERPROFILE"));
        let appdata = env_path("APPDATA");
        let xdg = env_path("XDG_CONFIG_HOME");
        let os = if cfg!(windows) {
            OsFamily::Windows
        } else if cfg!(target_os = "macos") {
            OsFamily::Macos
        } else {
            OsFamily::Unix
        };
        Self {
            os,
            home,
            appdata,
            xdg,
        }
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

/// Resolves the identity file for `env`.
pub fn identity_path_from(env: &IdentityEnv) -> Result<PathBuf, Error> {
    let path = match env.os {
        OsFamily::Windows => env
            .appdata
            .as_ref()
            .ok_or_else(|| Error::Message("APPDATA is not set".into()))?
            .join("hushencrypt")
            .join("identity.txt"),
        OsFamily::Macos => env
            .home
            .as_ref()
            .ok_or_else(|| Error::Message("could not locate a home directory (set HOME)".into()))?
            .join("Library")
            .join("Application Support")
            .join("hushencrypt")
            .join("identity.txt"),
        OsFamily::Unix => {
            let base = match &env.xdg {
                Some(xdg) => xdg.clone(),
                None => env
                    .home
                    .as_ref()
                    .ok_or_else(|| {
                        Error::Message("could not locate a home directory (set HOME)".into())
                    })?
                    .join(".config"),
            };
            base.join("hushencrypt").join("identity.txt")
        }
    };
    Ok(path)
}

/// The identity file for this process.
pub fn identity_path() -> Result<PathBuf, Error> {
    identity_path_from(&IdentityEnv::from_process())
}

/// Loads the identity, creating it mode 0600 when this machine has none yet.
pub fn load_or_create() -> Result<Identity, Error> {
    load_or_create_at(&identity_path()?)
}

fn load_or_create_at(path: &Path) -> Result<Identity, Error> {
    if path.is_file() {
        tighten(path)?;
        return load_at(path);
    }
    if let Some(parent) = path.parent() {
        files::ensure_dir(parent, 0o700)?;
    }
    let identity = Identity::generate();
    // `to_file_text` is the secret. It is written and dropped, never logged.
    let text = identity.to_file_text();
    files::atomic_write(path, text.as_bytes(), 0o600)?;
    Ok(identity)
}

/// Loads an identity that `hush init` already created.
pub fn load() -> Result<Identity, Error> {
    let path = identity_path()?;
    if !path.is_file() {
        return Err(Error::Message(
            "no identity yet; run hush init on this machine".into(),
        ));
    }
    tighten(&path)?;
    load_at(&path)
}

fn load_at(path: &Path) -> Result<Identity, Error> {
    let bytes = files::read(path)?;
    let damaged = |problem: String| {
        Error::Message(format!(
            "{}: {problem}. hush will not replace it; restore it from your backup",
            path.display()
        ))
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| damaged("identity file is not UTF-8".into()))?;
    Identity::from_file_text(text).map_err(|err| damaged(err.to_string()))
}

fn tighten(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path).map_err(|err| Error::io_at(path, err))?;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions).map_err(|err| Error::io_at(path, err))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_the_platform_convention() {
        let home = PathBuf::from("/home/ada");
        let appdata = PathBuf::from("C:/Users/ada/AppData/Roaming");
        let xdg = PathBuf::from("/xdg");

        let windows = identity_path_from(&IdentityEnv {
            os: OsFamily::Windows,
            home: Some(home.clone()),
            appdata: Some(appdata.clone()),
            xdg: Some(xdg.clone()),
        })
        .unwrap();
        assert_eq!(windows, appdata.join("hushencrypt").join("identity.txt"));

        let macos = identity_path_from(&IdentityEnv {
            os: OsFamily::Macos,
            home: Some(home.clone()),
            appdata: Some(appdata),
            xdg: Some(xdg.clone()),
        })
        .unwrap();
        assert_eq!(
            macos,
            home.join("Library")
                .join("Application Support")
                .join("hushencrypt")
                .join("identity.txt")
        );

        let unix = identity_path_from(&IdentityEnv {
            os: OsFamily::Unix,
            home: Some(home.clone()),
            appdata: None,
            xdg: Some(xdg.clone()),
        })
        .unwrap();
        assert_eq!(unix, xdg.join("hushencrypt").join("identity.txt"));

        let fallback = identity_path_from(&IdentityEnv {
            os: OsFamily::Unix,
            home: Some(home.clone()),
            appdata: None,
            xdg: None,
        })
        .unwrap();
        assert_eq!(
            fallback,
            home.join(".config")
                .join("hushencrypt")
                .join("identity.txt")
        );
    }

    #[test]
    fn windows_without_appdata_is_an_error() {
        let err = identity_path_from(&IdentityEnv {
            os: OsFamily::Windows,
            home: Some(PathBuf::from("/home/ada")),
            appdata: None,
            xdg: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("APPDATA"));
    }

    #[cfg(unix)]
    #[test]
    fn creating_an_identity_is_0600_and_stable() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hush-id-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("hushencrypt").join("identity.txt");
        let first = load_or_create_at(&path).unwrap();
        let second = load_or_create_at(&path).unwrap();
        assert_eq!(first.public_key(), second.public_key());
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&first.public_key()));
        assert!(text.contains("AGE-SECRET-KEY-PQ-"));
        let _ = fs::remove_dir_all(&dir);
    }
}
