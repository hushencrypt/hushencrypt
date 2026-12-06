//! Process helpers for the integration tests. Each person gets a private home directory.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct Sandbox {
    pub root: PathBuf,
    bin: PathBuf,
}

pub struct Person {
    pub name: String,
    pub home: PathBuf,
    pub repo: PathBuf,
    bin: PathBuf,
    /// Folders put first on PATH, for stand-ins of tools such as lefthook.
    tools: std::cell::RefCell<Vec<PathBuf>>,
}

pub struct Out {
    pub status: std::process::ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl Sandbox {
    pub fn new(label: &str) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("hush-it-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let exe = PathBuf::from(env!("CARGO_BIN_EXE_hush"));
        Self {
            root,
            bin: exe.parent().unwrap().to_path_buf(),
        }
    }

    pub fn bare(&self) -> PathBuf {
        let path = self.root.join("remote.git");
        let status = Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        path
    }

    pub fn person(&self, name: &str) -> Person {
        let home = self.root.join(format!("{name}-home"));
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(home.join("AppData").join("Roaming")).unwrap();
        fs::write(home.join("gitconfig"), "").unwrap();
        Person {
            name: name.to_string(),
            home,
            repo: self.root.join(name),
            bin: self.bin.clone(),
            tools: Default::default(),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Person {
    pub fn init_repo(&self) {
        fs::create_dir_all(&self.repo).unwrap();
        self.git_ok(&["init", "-b", "main"]);
        self.git_ok(&["config", "user.name", &self.name]);
        self.git_ok(&[
            "config",
            "user.email",
            &format!("{}@example.invalid", self.name),
        ]);
        self.git_ok(&["config", "core.autocrlf", "false"]);
    }

    pub fn hush(&self, args: &[&str]) -> Out {
        self.hush_in(&self.repo, args, "")
    }

    pub fn hush_in(&self, dir: &Path, args: &[&str], stdin: &str) -> Out {
        self.spawn("hush", dir, args, stdin)
    }

    pub fn hush_ok(&self, args: &[&str]) -> String {
        let out = self.hush(args);
        assert!(
            out.status.success(),
            "hush {} failed\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
        out.stdout
    }

    pub fn git(&self, args: &[&str]) -> Out {
        self.spawn("git", &self.repo, args, "")
    }

    /// Runs git in `dir` with this person's home and PATH. Used for `git clone`.
    pub fn git_from(&self, dir: &Path, args: &[&str]) -> Out {
        self.spawn("git", dir, args, "")
    }

    pub fn git_ok(&self, args: &[&str]) -> String {
        let out = self.git(args);
        assert!(
            out.status.success(),
            "git {} failed\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
        out.stdout
    }

    /// Clones `remote` into this person's repo folder and sets their git identity.
    pub fn clone_from(&self, sand: &Sandbox, remote: &Path) {
        let cloned = self.git_from(
            &sand.root,
            &[
                "clone",
                &remote.to_string_lossy(),
                &self.repo.to_string_lossy(),
            ],
        );
        assert!(cloned.status.success(), "{}", cloned.combined());
        self.git_ok(&["config", "user.name", &self.name]);
        self.git_ok(&[
            "config",
            "user.email",
            &format!("{}@example.invalid", self.name),
        ]);
        self.git_ok(&["config", "core.autocrlf", "false"]);
    }

    /// Reads a file in this person's work tree.
    pub fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.repo.join(rel)).unwrap()
    }

    /// Writes a file in this person's work tree.
    pub fn write(&self, rel: &str, text: &str) {
        fs::write(self.repo.join(rel), text).unwrap();
    }

    /// Raw bytes of `spec`, such as `HEAD:.env.encrypt`.
    pub fn blob(&self, spec: &str) -> Vec<u8> {
        let out = self.spawn_raw("git", &["cat-file", "blob", spec]);
        assert!(out.status.success(), "git cat-file blob {spec} failed");
        out.stdout
    }

    /// Every path in the tree of `rev`.
    pub fn tree(&self, rev: &str) -> Vec<String> {
        self.git_ok(&["ls-tree", "-r", "--name-only", rev])
            .lines()
            .map(str::to_string)
            .collect()
    }

    pub fn commit_all(&self, message: &str) {
        self.git_ok(&["add", "-A"]);
        self.git_ok(&["commit", "-m", message]);
    }

    pub fn identity_file(&self) -> PathBuf {
        if cfg!(windows) {
            self.home
                .join("AppData")
                .join("Roaming")
                .join("hushencrypt")
                .join("identity.txt")
        } else if cfg!(target_os = "macos") {
            self.home
                .join("Library")
                .join("Application Support")
                .join("hushencrypt")
                .join("identity.txt")
        } else {
            self.home
                .join(".config")
                .join("hushencrypt")
                .join("identity.txt")
        }
    }

    fn spawn(&self, program: &str, dir: &Path, args: &[&str], stdin: &str) -> Out {
        Out::from_output(self.run(program, dir, args, stdin))
    }

    fn spawn_raw(&self, program: &str, args: &[&str]) -> Output {
        self.run(program, &self.repo, args, "")
    }

    /// Runs git with a PATH on which no `hush` can be found, like a GUI client that lacks it.
    pub fn git_without_hush(&self, args: &[&str]) -> Out {
        Out::from_output(self.run_with(false, "git", &self.repo, args, "", &[]))
    }

    /// The same person working in another folder of the same clone: a linked work tree.
    pub fn at(&self, repo: PathBuf) -> Person {
        Person {
            name: self.name.clone(),
            home: self.home.clone(),
            repo,
            bin: self.bin.clone(),
            tools: self.tools.clone(),
        }
    }

    /// Runs `git worktree add` for a new branch `wt`, and returns the person working there.
    pub fn add_work_tree(&self) -> Person {
        let dir = self.repo.with_file_name(format!("{}-wt", self.name));
        let add = self.git(&["worktree", "add", "-q", "-b", "wt", &dir.to_string_lossy()]);
        assert!(add.status.success(), "{}", add.combined());
        self.at(dir)
    }

    /// Puts `dir` first on PATH for every later command.
    pub fn add_tools(&self, dir: &Path) {
        self.tools.borrow_mut().insert(0, dir.to_path_buf());
    }

    /// Runs git with extra environment variables, such as `HUSKY=0` or `CI=true`.
    pub fn git_with_env(&self, env: &[(&str, &str)], args: &[&str]) -> Out {
        Out::from_output(self.run_with(true, "git", &self.repo, args, "", env))
    }

    fn run(&self, program: &str, dir: &Path, args: &[&str], stdin: &str) -> Output {
        self.run_with(true, program, dir, args, stdin, &[])
    }

    fn run_with(
        &self,
        with_hush: bool,
        program: &str,
        dir: &Path,
        args: &[&str],
        stdin: &str,
        env: &[(&str, &str)],
    ) -> Output {
        let has_hush = |dir: &Path| dir.join("hush").is_file() || dir.join("hush.exe").is_file();
        let mut path = self.tools.borrow().clone();
        if with_hush {
            path.push(self.bin.clone());
        }
        if let Some(current) = std::env::var_os("PATH") {
            path.extend(std::env::split_paths(&current).filter(|dir| with_hush || !has_hush(dir)));
        }
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(dir)
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("APPDATA", self.home.join("AppData").join("Roaming"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.join("gitconfig"))
            .env("GIT_AUTHOR_NAME", &self.name)
            .env("GIT_AUTHOR_EMAIL", format!("{}@example.invalid", self.name))
            .env("GIT_COMMITTER_NAME", &self.name)
            .env(
                "GIT_COMMITTER_EMAIL",
                format!("{}@example.invalid", self.name),
            )
            .env("GIT_TERMINAL_PROMPT", "0")
            // The tests' own CI must not change what hush does in them.
            .env_remove("CI")
            .env_remove("HUSKY")
            .env_remove("HUSH_PROBE")
            .envs(env.iter().copied())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Out {
    fn from_output(output: Output) -> Self {
        Self {
            status: output.status,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// Alice protects a file, Bob is added, and both have the plaintext.
pub fn pair(sand: &Sandbox, remote: &Path, contents: &str) -> (Person, Person) {
    let alice = sand.person("alice");
    alice.init_repo();
    alice.write(".env", contents);
    alice.hush_ok(&["init"]);
    alice.hush_ok(&["add", ".env"]);
    alice.git_ok(&["commit", "-m", "protect"]);
    alice.git_ok(&["remote", "add", "origin", &remote.to_string_lossy()]);
    alice.git_ok(&["push", "-u", "origin", "main"]);

    let bob = sand.person("bob");
    bob.clone_from(sand, remote);
    bob.hush_ok(&["init"]);
    let key = bob.hush_ok(&["whoami"]);
    alice.hush_ok(&["recipient", "add", "bob", key.trim()]);
    assert_staged(&alice, &[".env.encrypt", "encrypt.toml"]);
    alice.git_ok(&["commit", "-m", "add bob"]);
    alice.git_ok(&["push"]);
    let pulled = bob.git(&["pull", "--no-ff"]);
    assert!(pulled.status.success(), "{}", pulled.combined());
    assert_eq!(bob.read(".env"), contents);
    (alice, bob)
}

pub fn assert_staged(person: &Person, expected: &[&str]) {
    let staged = person.git_ok(&["diff", "--cached", "--name-only"]);
    let mut lines: Vec<&str> = staged.lines().filter(|line| !line.is_empty()).collect();
    lines.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(lines, expected, "staged:\n{staged}");
}

/// The real location of an existing `path`, for comparing two spellings of one place: links
/// are followed (`/var` is `/private/var` on macOS), Windows short names such as `RUNNER~1`
/// become long ones, and the `\\?\` prefix Windows canonical paths carry is dropped.
pub fn real_path(path: &Path) -> PathBuf {
    let real = path
        .canonicalize()
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let text = real.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(plain) if !plain.starts_with("UNC") => PathBuf::from(plain),
        _ => real,
    }
}

/// Writes a stand-in for a command-line tool such as lefthook: a POSIX sh `script` at
/// `dir/name`. Windows cannot run that directly, so beside it goes `name.cmd`, which runs it
/// with Git for Windows' sh, as npm's `.cmd` shims run a tool.
pub fn write_tool(dir: &Path, name: &str, script: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), script).unwrap();
    make_executable(&dir.join(name));
    if cfg!(windows) {
        let shim = format!("@\"{}\" \"%~dp0{name}\" %*\r\n", git_sh().display());
        fs::write(dir.join(format!("{name}.cmd")), shim).unwrap();
    }
}

/// Git for Windows' sh.exe, which is not always on PATH: `git --exec-path` is
/// `<git>/mingw64/libexec/git-core`, and sh is in `<git>/usr/bin` or `<git>/bin`.
fn git_sh() -> PathBuf {
    let out = Command::new("git").arg("--exec-path").output().unwrap();
    let exec = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    let top = exec.ancestors().nth(3).unwrap().to_path_buf();
    [top.join("usr/bin/sh.exe"), top.join("bin/sh.exe")]
        .into_iter()
        .find(|sh| sh.is_file())
        .unwrap_or_else(|| panic!("no sh.exe under {}", top.display()))
}

pub fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Does what `hush init` asked for in a hook folder: appends each printed `--- <file>` block
/// to that file, starting a missing one with a shebang, and makes it executable.
pub fn add_printed_lines(person: &Person, printed: &str) -> Vec<PathBuf> {
    let mut changed = Vec::new();
    let mut current: Option<(PathBuf, String)> = None;
    let mut finish = |block: Option<(PathBuf, String)>| {
        if let Some((path, lines)) = block {
            let mut text = fs::read_to_string(&path).unwrap_or_else(|_| "#!/bin/sh\n".to_string());
            text.push_str(&lines);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            make_executable(&path);
            changed.push(path);
        }
    };
    for line in printed.lines() {
        if let Some(file) = line.strip_prefix("--- ") {
            finish(current.take());
            current = Some((person.repo.join(file), String::new()));
        } else if line.starts_with("hush:") {
            finish(current.take());
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push_str(line);
            lines.push('\n');
        }
    }
    finish(current.take());
    changed
}

/// In a linked work tree `wt` of `main`'s clone, where `.env` is protected and holds `value`:
/// edits are sealed, plaintext is refused, and the main work tree gets the edit on merge.
pub fn assert_work_tree_works(main: &Person, wt: &Person, value: &str) {
    assert_eq!(wt.read(".env"), value);
    wt.write(".env", "TOKEN=work-tree\n");
    wt.write("wt.txt", "w\n");
    wt.git_ok(&["add", "wt.txt"]);
    let commit = wt.git(&["commit", "-m", "in the work tree"]);
    assert!(commit.status.success(), "{}", commit.combined());
    assert!(!wt.tree("HEAD").contains(&".env".to_string()));
    assert_ne!(wt.blob("HEAD:.env.encrypt"), wt.blob("main:.env.encrypt"));
    wt.git_ok(&["add", "-f", ".env"]);
    for args in [
        &["commit", "-m", "leak"][..],
        &["commit", "--no-verify", "-m", "leak"],
    ] {
        let refused = wt.git(args);
        assert!(
            !refused.status.success(),
            "{args:?}\n{}",
            refused.combined()
        );
    }
    wt.git_ok(&["rm", "-q", "--cached", ".env"]);
    main.git_ok(&["merge", "-q", "wt"]);
    assert_eq!(main.read(".env"), "TOKEN=work-tree\n");
}
