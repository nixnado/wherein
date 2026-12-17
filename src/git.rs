// SPDX-License-Identifier: Apache-2.0

//! The files Git would let a person see in a project: tracked ones and untracked ones it does not
//! ignore.
//!
//! Starting Git takes several milliseconds, more than reading the files of a small project. So the
//! tracked files are read from Git's index file directly, and Git itself is asked only for the
//! untracked ones, while the tracked files are already being read. When the repository is set up
//! in a way the index reader does not follow, Git lists every file instead.

use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use crate::{
    Error,
    files::MAX_LISTED,
    read::{open_read, open_read_under, parallel},
};

/// A larger index is left to Git.
const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;
/// A larger Git config or ignore file is left to Git instead of read into memory.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum directories visited by the native untracked probe before deferring to Git.
const MAX_PROBE_DIRS: usize = 4096;
/// Minimum encoded size of one Git index entry (fixed header + NUL), used to bound preallocation.
const MIN_INDEX_ENTRY_BYTES: usize = 63;
/// The length of the checksum that ends an index of a SHA-1 repository.
const CHECKSUM_BYTES: usize = 20;
/// Settings in the environment that change where Git finds a repository, its work tree or its
/// index. With any of them set, Git lists the files itself.
const LOCATION_SETTINGS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
];

/// Editors often inject HTTP and credential settings for remote access.
/// These cannot change the local index or ignore rules. Defer to Git for
/// any other section, malformed environment or unusually long list.
fn config_requires_git() -> bool {
    config_requires_git_with(|name| env::var_os(name))
}

fn config_requires_git_with(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    let Some(count) = get("GIT_CONFIG_COUNT") else {
        return false;
    };
    let Some(count) = count.to_str() else {
        return true;
    };
    let Ok(count @ 0..=64) = count.parse::<usize>() else {
        return true;
    };
    (0..count).any(|i| {
        let Some(key) = get(&format!("GIT_CONFIG_KEY_{i}")) else {
            return true;
        };
        let Some(key) = key.to_str() else {
            return true;
        };
        !remote_only_key(key) || get(&format!("GIT_CONFIG_VALUE_{i}")).is_none()
    })
}

fn remote_only_key(key: &str) -> bool {
    let Some((section, rest)) = key.split_once('.') else {
        return false;
    };
    let name = rest.rsplit('.').next().unwrap_or_default();
    matches!(section, "http" | "credential")
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !key.contains(['\r', '\n'])
}

/// The `git` program to run.
///
/// - On macOS `/usr/bin/git` is an Xcode stand-in that looks up developer tools on every run.
/// - On Windows `...\Git\cmd\git.exe` (and `...\Git\bin\git.exe`) is a small wrapper shim that
///   spawns `...\Git\ucrt64\bin\git.exe` (or `mingw64\bin\git.exe`), doubling process-creation
///   and antivirus-scan overhead (~15 ms extra per invocation).
///
/// When `PATH` resolves to one of those wrappers, the underlying `git` binary is run directly.
pub(crate) fn program() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let first = env::var_os("PATH").and_then(|paths| {
            env::split_paths(&paths)
                .map(|folder| folder.join("git"))
                .find(|candidate| candidate.is_file())
        });
        if first.as_deref() == Some(Path::new("/usr/bin/git"))
            && env::var_os("DEVELOPER_DIR").is_none()
        {
            // The folder `xcode-select` chose; the link is owned by the system.
            if let Ok(developer) = fs::read_link("/var/db/xcode_select_link") {
                let git = developer.join("usr/bin/git");
                if developer.is_absolute() && git.is_file() {
                    return git;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

        let first = env::var_os("PATH").and_then(|paths| {
            env::split_paths(&paths)
                .map(|folder| folder.join("git.exe"))
                .find(|candidate| candidate.is_file())
        });
        if let Some(found) = first
            && let Some(parent) = found.parent()
            && let Some(dir_name) = parent.file_name().and_then(|name| name.to_str())
            && (dir_name.eq_ignore_ascii_case("cmd") || dir_name.eq_ignore_ascii_case("bin"))
            && let Some(prefix) = parent.parent()
        {
            for rel in [
                r"ucrt64\bin\git.exe",
                r"mingw64\bin\git.exe",
                r"mingw32\bin\git.exe",
            ] {
                let direct = prefix.join(rel);
                if let Ok(meta) = fs::symlink_metadata(&direct)
                    && meta.is_file()
                    && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
                {
                    return direct;
                }
            }
        }
    }
    PathBuf::from("git")
}

/// `git ls-files` in `root` with `selection`, started. Git's file system monitor and untracked
/// cache are turned off, because a repository's own configuration could name a program for the
/// monitor to run.
fn ls_files(root: &Path, selection: &[&str]) -> Result<Child, Error> {
    if !root.is_dir() {
        return Err(Error::Root);
    }
    Command::new(program())
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "ls-files",
            "-z",
        ])
        .args(selection)
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Error::GitUnavailable,
            _ => Error::Root,
        })
}

/// The paths a `git ls-files -z` prints, once it has finished.
fn listed(child: Child) -> Result<Vec<String>, Error> {
    let output = child
        .wait_with_output()
        .map_err(|_| Error::NotARepository)?;
    if !output.status.success() {
        return Err(Error::NotARepository);
    }
    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .filter_map(|path| String::from_utf8(path.to_vec()).ok())
        .collect())
}

/// How untracked files will be collected for a [`Listing`].
enum Untracked {
    /// Proven empty by the native directory probe: no `git` subprocess was needed.
    Empty,
    /// A background `git ls-files --others --exclude-standard` process is running.
    Git(Child),
    /// Already collected by the tagged Git fallback.
    Collected(Vec<String>),
}

/// A listing of a project's files under way: the tracked files are known, and untracked files are
/// either already proven empty or being listed by Git in the background.
pub(crate) struct Listing {
    pub tracked: Vec<String>,
    untracked: Untracked,
}

impl Listing {
    /// Starts listing the files of the project at `root`. Nothing when the tracked files cannot be
    /// read from the index, and Git has to list every file.
    pub fn start(root: &Path) -> Result<Option<Self>, Error> {
        Self::start_inner(root, false)
    }

    /// Preserve tracked status even when Git must supply the entire listing.
    pub fn start_canonical(root: &Path) -> Result<Self, Error> {
        if let Some(listing) = Self::start_inner(root, true)? {
            return Ok(listing);
        }

        // Only untracked paths are subject to the extra build-directory exclusions.
        let entries = listed(ls_files(
            root,
            &["-t", "--cached", "--others", "--exclude-standard"],
        )?)?;
        let mut tracked = Vec::new();
        let mut others = Vec::new();
        for mut entry in entries {
            let Some((tag, _)) = entry.split_once(' ') else {
                return Err(Error::NotARepository);
            };
            let paths = if tag == "?" {
                &mut others
            } else {
                &mut tracked
            };
            entry.drain(..tag.len() + 1);
            paths.push(entry);
        }
        Ok(Self {
            tracked,
            untracked: Untracked::Collected(others),
        })
    }

    fn start_inner(root: &Path, is_canonical: bool) -> Result<Option<Self>, Error> {
        if LOCATION_SETTINGS
            .iter()
            .any(|setting| env::var_os(setting).is_some())
            || config_requires_git()
        {
            return Ok(None);
        }
        let Some(info) = tracked_inner(root, is_canonical) else {
            return Ok(None);
        };
        // On small/medium repos, a fast native tree probe avoids spawning `git ls-files --others`
        // when the working tree has no untracked files. Above 8,000 tracked files, spawn `git`
        // immediately so its directory walk overlaps with multi-threaded file indexing.
        if info.at_repo_top
            && !info.files.is_empty()
            && info.files.len() <= 8_000
            && untracked_is_empty(&info.root, &info.common_dir, &info.files)
        {
            return Ok(Some(Self {
                tracked: info.files,
                untracked: Untracked::Empty,
            }));
        }
        let untracked = ls_files(root, &["--others", "--exclude-standard"])?;
        Ok(Some(Self {
            tracked: info.files,
            untracked: Untracked::Git(untracked),
        }))
    }

    /// The untracked files Git does not ignore, once it has listed them. An error when Git found
    /// no repository, even though an index was read.
    pub fn untracked(self) -> Result<Vec<String>, Error> {
        match self.untracked {
            Untracked::Empty => Ok(Vec::new()),
            Untracked::Git(child) => listed(child),
            Untracked::Collected(paths) => Ok(paths),
        }
    }
}

/// The files Git would let a person see in the project at `root`: tracked ones and untracked ones
/// that are not ignored, in no particular order.
pub fn git_files(root: &Path) -> Result<Vec<String>, Error> {
    match Listing::start(root)? {
        Some(mut listing) => {
            let mut files = std::mem::take(&mut listing.tracked);
            files.extend(listing.untracked()?);
            Ok(files)
        }
        None => every_file(root),
    }
}

/// Every file Git would let a person see, listed by Git.
pub(crate) fn every_file(root: &Path) -> Result<Vec<String>, Error> {
    listed(ls_files(
        root,
        &["--cached", "--others", "--exclude-standard"],
    )?)
}

/// Tracked files read directly from `.git/index`, plus repository paths needed by the native
/// untracked probe.
struct TrackedInfo {
    files: Vec<String>,
    root: PathBuf,
    common_dir: PathBuf,
    at_repo_top: bool,
}

/// The tracked files under `root`, relative to it, as the index lists them. Nothing when the
/// repository is set up in a way this does not follow: a work tree configured elsewhere, another
/// hash than SHA-1, configuration that includes other files, or an index that is split or sparse.
#[cfg(test)]
fn tracked(root: &Path) -> Option<Vec<String>> {
    tracked_inner(root, false).map(|info| info.files)
}

fn tracked_inner(root: &Path, is_canonical: bool) -> Option<TrackedInfo> {
    let canonical;
    let root = if is_canonical {
        root
    } else {
        canonical = fs::canonicalize(root).ok()?;
        &canonical
    };
    let (top, git) = repository(root)?;
    let prefix = root.strip_prefix(&top).ok()?;
    let mut under = String::new();
    for part in prefix.components() {
        let part = part.as_os_str().to_str()?;
        if part.eq_ignore_ascii_case(".git") {
            return None;
        }
        under.push_str(part);
        under.push('/');
    }

    let common = match read_small_under(&top, &git.join("commondir")) {
        Some(common) => git.join(common.trim_end()),
        None => git.clone(),
    };
    for config in [common.join("config"), git.join("config.worktree")] {
        let text = match read_bounded_under_opt(&top, &config, MAX_CONFIG_BYTES) {
            Ok(None) => continue,
            Ok(Some(bytes)) => bytes,
            Err(()) => return None,
        };
        let text = String::from_utf8_lossy(&text).to_ascii_lowercase();
        if ["worktree", "objectformat", "include"]
            .iter()
            .any(|setting| text.contains(setting))
        {
            return None;
        }
    }

    let index_path = git.join("index");
    let (index, index_len) = match open_read_under(&top, &index_path) {
        Ok(file) => {
            let meta = file.metadata().ok()?;
            if !meta.is_file() || meta.len() > MAX_INDEX_BYTES {
                return None;
            }
            (file, usize::try_from(meta.len()).unwrap_or(0))
        }
        // A repository with nothing added yet has no index.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(TrackedInfo {
                files: Vec::new(),
                root: root.to_owned(),
                common_dir: common,
                at_repo_top: under.is_empty(),
            });
        }
        // A symlink, pipe or device at `.git/index` is never opened here.
        Err(_) => return None,
    };
    let mut bytes = Vec::with_capacity(index_len);
    index
        .take(MAX_INDEX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_INDEX_BYTES {
        return None;
    }
    let max_possible = bytes.len() / MIN_INDEX_ENTRY_BYTES;
    let hint = usize::try_from(count_hint(&bytes))
        .unwrap_or(0)
        .min(max_possible)
        .min(MAX_LISTED);
    let mut files = Vec::with_capacity(hint);
    each_entry(&bytes, |path| {
        if let Some(path) = path.strip_prefix(under.as_bytes())
            && let Ok(path) = std::str::from_utf8(path)
        {
            files.push(path.to_owned());
        }
    })?;
    files.dedup();
    Some(TrackedInfo {
        files,
        root: root.to_owned(),
        common_dir: common,
        at_repo_top: under.is_empty(),
    })
}

/// Conservative, strictly sound subset of `.gitignore` / `.git/info/exclude` positive rules.
///
/// Only unambiguous positive rules are stored (never negations, character classes, escapes, or
/// globstars). If any `!` negation appears in the loaded ignore files, `allow_prune` is cleared so
/// the probe never skips a directory or file that a negation could re-include. Therefore this
/// matcher can never over-ignore: any uncertain entry simply causes the probe to return `false`
/// and defer to `git ls-files --others --exclude-standard`.
#[derive(Default)]
struct SimpleIgnore {
    allow_prune: bool,
    anchored_dirs: Vec<String>,
    anchored_any: Vec<String>,
    name_dirs: Vec<String>,
    name_any: Vec<String>,
    extensions: Vec<String>,
}

impl SimpleIgnore {
    /// Loads positive ignore rules from `root/.gitignore` and `git_dir/info/exclude`.
    /// Returns `None` if an ignore file exists but is a symlink, unreadable, or exceeds
    /// [`MAX_CONFIG_BYTES`].
    fn load(root: &Path, git_dir: &Path) -> Option<Self> {
        let mut ignore = Self {
            allow_prune: true,
            ..Self::default()
        };
        for path in [
            root.join(".gitignore"),
            git_dir.join("info").join("exclude"),
        ] {
            match read_bounded_under_opt(root, &path, MAX_CONFIG_BYTES) {
                Ok(None) => continue,
                Ok(Some(bytes)) => ignore.parse(&String::from_utf8_lossy(&bytes)),
                Err(()) => return None,
            }
        }
        Some(ignore)
    }

    fn parse(&mut self, text: &str) {
        for raw in text.lines() {
            let line = raw.trim_end_matches('\r').trim_end_matches(' ');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('!') {
                // A negation rule can re-include files; disable pruning so Git decides.
                self.allow_prune = false;
                return;
            }
            // Skip any pattern with escapes, character classes, or `?` wildcards.
            if line.contains(['\\', '[', ']', '?']) {
                continue;
            }
            let dir_only = line.ends_with('/');
            let trimmed = line.strip_suffix('/').unwrap_or(line);
            if trimmed.is_empty() {
                continue;
            }
            if let Some(anchored) = trimmed.strip_prefix('/') {
                if anchored.is_empty() || anchored.contains(['*', '/']) {
                    continue;
                }
                if dir_only {
                    self.anchored_dirs.push(anchored.to_owned());
                } else {
                    self.anchored_any.push(anchored.to_owned());
                }
                continue;
            }
            if trimmed.contains('/') {
                continue;
            }
            if let Some(suffix) = trimmed.strip_prefix('*') {
                if !suffix.is_empty() && !suffix.contains('*') && !dir_only {
                    self.extensions.push(suffix.to_owned());
                }
                continue;
            }
            if trimmed.contains('*') {
                continue;
            }
            if dir_only {
                self.name_dirs.push(trimmed.to_owned());
            } else {
                self.name_any.push(trimmed.to_owned());
            }
        }
    }

    fn matches_dir(&self, rel: &str, name: &str) -> bool {
        if !self.allow_prune {
            return false;
        }
        let at_root = !rel.contains('/');
        (at_root
            && (self.anchored_dirs.iter().any(|p| p == name)
                || self.anchored_any.iter().any(|p| p == name)))
            || self.name_dirs.iter().any(|p| p == name)
            || self.name_any.iter().any(|p| p == name)
    }

    fn matches_file(&self, rel: &str, name: &str) -> bool {
        if !self.allow_prune {
            return false;
        }
        let at_root = !rel.contains('/');
        (at_root && self.anchored_any.iter().any(|p| p == name))
            || self.name_any.iter().any(|p| p == name)
            || self.extensions.iter().any(|ext| name.ends_with(ext))
    }
}

/// Returns `true` if `sorted` contains `path`.
#[inline]
fn is_tracked(sorted: &[String], path: &str) -> bool {
    sorted
        .binary_search_by(|entry| entry.as_str().cmp(path))
        .is_ok()
}

/// Returns `true` if `sorted` contains any path starting with `dir_prefix` (which must end in `/`).
#[inline]
fn has_tracked_under(sorted: &[String], dir_prefix: &str) -> bool {
    let idx = sorted.partition_point(|entry| entry.as_str() < dir_prefix);
    sorted
        .get(idx)
        .is_some_and(|entry| entry.starts_with(dir_prefix))
}

/// Returns `true` if `entry` is a symlink or (on Windows) any reparse point such as an NTFS
/// junction. Never follows links.
fn entry_is_reparse(entry: &fs::DirEntry) -> Option<bool> {
    let ft = entry.file_type().ok()?;
    #[cfg(windows)]
    {
        if ft.is_symlink() {
            return Some(true);
        }
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        let meta = entry.metadata().ok()?;
        Some(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        Some(ft.is_symlink())
    }
}

/// Returns `true` if a nested `.gitignore` file contains a `!` negation (or cannot be safely
/// read), in which case pruning inside that subtree is unsafe.
fn gitignore_file_has_negation(root: &Path, path: &Path) -> bool {
    match read_bounded_under_opt(root, path, MAX_CONFIG_BYTES) {
        Ok(Some(bytes)) => String::from_utf8_lossy(&bytes)
            .lines()
            .any(|line| line.trim_end_matches('\r').starts_with('!')),
        Ok(None) => false,
        Err(()) => true,
    }
}

/// Walks the working tree at `root` to prove whether `git ls-files --others --exclude-standard`
/// is empty without spawning `git`.
///
/// Soundness contract: returns `true` **only** when every file on disk is either in `tracked` or
/// provably matched by a negation-free positive rule in `.gitignore` / `.git/info/exclude`, with
/// no symlinks/junctions outside `tracked`, no nested `.git` repositories, and no I/O errors.
/// Returns `false` at the first counterexample or uncertainty so the caller falls back to `git`.
fn untracked_is_empty(root: &Path, git_dir: &Path, tracked: &[String]) -> bool {
    let Some(ignore) = SimpleIgnore::load(root, git_dir) else {
        return false;
    };
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    let mut top_dirs: Vec<String> = Vec::new();
    let mut prefix_buf = String::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return false;
        };
        if name == ".git" {
            continue;
        }
        let Some(reparse) = entry_is_reparse(&entry) else {
            return false;
        };
        if reparse {
            if is_tracked(tracked, name) {
                continue;
            }
            return false;
        }
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_dir() {
            if is_tracked(tracked, name) {
                // Gitlink / submodule: let Git decide.
                return false;
            }
            prefix_buf.clear();
            prefix_buf.push_str(name);
            prefix_buf.push('/');
            if !has_tracked_under(tracked, &prefix_buf) && ignore.matches_dir(name, name) {
                continue;
            }
            top_dirs.push(name.to_owned());
        } else if ft.is_file() {
            if is_tracked(tracked, name) || ignore.matches_file(name, name) {
                continue;
            }
            return false;
        } else {
            return false;
        }
    }

    if top_dirs.is_empty() {
        return true;
    }

    let abort = AtomicBool::new(false);
    let visited = AtomicUsize::new(1);

    let walk_subtree = |start_rel: &String| {
        let mut stack: Vec<(PathBuf, String)> = vec![(root.join(start_rel), start_rel.clone())];
        let mut rel_buf = String::with_capacity(128);
        while let Some((dir_path, dir_rel)) = stack.pop() {
            if abort.load(Ordering::Relaxed) {
                return;
            }
            if visited.fetch_add(1, Ordering::Relaxed) >= MAX_PROBE_DIRS {
                abort.store(true, Ordering::Relaxed);
                return;
            }
            let Ok(entries) = fs::read_dir(&dir_path) else {
                abort.store(true, Ordering::Relaxed);
                return;
            };
            rel_buf.clear();
            rel_buf.push_str(&dir_rel);
            rel_buf.push('/');
            let base_len = rel_buf.len();
            for entry in entries {
                if abort.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(entry) = entry else {
                    abort.store(true, Ordering::Relaxed);
                    return;
                };
                let os_name = entry.file_name();
                let Some(name) = os_name.to_str() else {
                    abort.store(true, Ordering::Relaxed);
                    return;
                };
                if name == ".git" {
                    // Nested repository / submodule inside a subdirectory: let Git handle it.
                    abort.store(true, Ordering::Relaxed);
                    return;
                }
                if name == ".gitignore" && gitignore_file_has_negation(root, &entry.path()) {
                    abort.store(true, Ordering::Relaxed);
                    return;
                }
                rel_buf.truncate(base_len);
                rel_buf.push_str(name);
                let Some(reparse) = entry_is_reparse(&entry) else {
                    abort.store(true, Ordering::Relaxed);
                    return;
                };
                if reparse {
                    if is_tracked(tracked, &rel_buf) {
                        continue;
                    }
                    abort.store(true, Ordering::Relaxed);
                    return;
                }
                let Ok(ft) = entry.file_type() else {
                    abort.store(true, Ordering::Relaxed);
                    return;
                };
                if ft.is_dir() {
                    if is_tracked(tracked, &rel_buf) {
                        abort.store(true, Ordering::Relaxed);
                        return;
                    }
                    rel_buf.push('/');
                    let has_tracked = has_tracked_under(tracked, &rel_buf);
                    rel_buf.pop();
                    if !has_tracked && ignore.matches_dir(&rel_buf, name) {
                        continue;
                    }
                    stack.push((entry.path(), rel_buf.clone()));
                } else if ft.is_file() {
                    if is_tracked(tracked, &rel_buf) || ignore.matches_file(&rel_buf, name) {
                        continue;
                    }
                    abort.store(true, Ordering::Relaxed);
                    return;
                } else {
                    abort.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
    };

    if top_dirs.len() >= 4 {
        parallel(&top_dirs, || (), |_, dir| walk_subtree(dir));
    } else {
        for dir in &top_dirs {
            walk_subtree(dir);
            if abort.load(Ordering::Relaxed) {
                return false;
            }
        }
    }
    !abort.load(Ordering::Relaxed)
}

/// The top of the work tree that holds `root` and its Git folder, found as Git finds them: the
/// nearest folder with a `.git` folder, or a `.git` file naming one.
fn repository(root: &Path) -> Option<(PathBuf, PathBuf)> {
    for folder in root.ancestors() {
        let dot_git = folder.join(".git");
        let Ok(metadata) = fs::symlink_metadata(&dot_git) else {
            continue;
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return None;
            }
        }
        if metadata.is_dir() {
            return Some((folder.to_owned(), dot_git));
        }
        if metadata.is_file() {
            let text = read_small(&dot_git)?;
            let named = text.strip_prefix("gitdir:")?.trim();
            return Some((folder.to_owned(), folder.join(named)));
        }
        return None;
    }
    None
}

/// Reads a small regular file under canonical `root` up to `limit` bytes without following
/// symlinks or blocking on pipes.
///
/// Returns `Ok(None)` when the file does not exist, `Ok(Some(bytes))` on a regular file within
/// `limit`, and `Err(())` when it is a symlink, non-regular file, larger than `limit`, or
/// unreadable.
fn read_bounded_under_opt(root: &Path, path: &Path, limit: u64) -> Result<Option<Vec<u8>>, ()> {
    let file = match open_read_under(root, path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(Some(bytes))
}

/// A small text file under canonical `root`, such as `.git/commondir`.
fn read_small_under(root: &Path, path: &Path) -> Option<String> {
    String::from_utf8(read_bounded_under_opt(root, path, 4096).ok()??).ok()
}

/// Reads a small regular file up to `limit` bytes without following symlinks or blocking on pipes.
/// Returns `None` if the file is missing, non-regular, or larger than `limit`.
fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = open_read(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// A small text file, such as a `.git` file naming the Git folder.
fn read_small(path: &Path) -> Option<String> {
    String::from_utf8(read_bounded(path, 4096)?).ok()
}

fn count_hint(index: &[u8]) -> u32 {
    index
        .get(8..12)
        .and_then(|bytes| bytes.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

/// Calls `each` with the path of every entry of a Git index, in its order, which is sorted. An
/// entry in conflict is there once per side. Nothing when the index is not one this follows:
/// versions 2 to 4, SHA-1, not split and not sparse.
fn each_entry(index: &[u8], mut each: impl FnMut(&[u8])) -> Option<()> {
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(index.get(at..at + 4)?.try_into().ok()?))
    };
    if index.get(..4)? != b"DIRC" {
        return None;
    }
    let version = word(4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = word(8)?;
    let end = index.len().checked_sub(CHECKSUM_BYTES)?;
    // Stat data, the object's hash and the flags.
    const FIXED: usize = 40 + CHECKSUM_BYTES + 2;
    let mut at = 12;
    let mut path: Vec<u8> = Vec::new();
    for _ in 0..count {
        let start = at;
        let flags = u16::from_be_bytes(
            index
                .get(start + FIXED - 2..start + FIXED)?
                .try_into()
                .ok()?,
        );
        at = start + FIXED;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return None;
            }
            at += 2;
        }
        if version == 4 {
            // The path is the previous one with some bytes taken off its end and new ones added.
            let (strip, after) = varint(index, at)?;
            let keep = path.len().checked_sub(strip)?;
            path.truncate(keep);
            at = after;
            let length = memchr::memchr(0, index.get(at..end)?)?;
            path.extend_from_slice(&index[at..at + length]);
            at += length + 1;
        } else {
            let length = memchr::memchr(0, index.get(at..end)?)?;
            let slice = &index[at..at + length];
            // The entry is padded with one to eight NUL bytes to a multiple of eight.
            at = start + ((at - start + length + 8) & !7);
            if at > end {
                return None;
            }
            each(slice);
            continue;
        }
        if at > end {
            return None;
        }
        each(&path);
    }
    // Extensions follow, each a signature and a length. A split or sparse index lists only part
    // of the files here.
    while at < end {
        let signature = index.get(at..at + 4)?;
        if signature == b"link" || signature == b"sdir" {
            return None;
        }
        let length = usize::try_from(word(at + 4)?).ok()?;
        at = at.checked_add(8)?.checked_add(length)?;
    }
    (at == end).then_some(())
}

/// A number in Git's variable-length encoding at `at`, and where it ends.
fn varint(bytes: &[u8], mut at: usize) -> Option<(usize, usize)> {
    let mut byte = *bytes.get(at)?;
    at += 1;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        byte = *bytes.get(at)?;
        at += 1;
        value = value
            .checked_add(1)?
            .checked_mul(128)?
            .checked_add(usize::from(byte & 0x7f))?;
    }
    Some((value, at))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn only_remote_config_sections_can_skip_the_git_fallback() {
        for key in [
            "http.followRedirects",
            "credential.https://example.org/git/.helper",
        ] {
            assert!(remote_only_key(key), "{key}");
        }
        for key in [
            "core.excludesFile",
            "core.worktree",
            "include.path",
            "extensions.objectFormat",
            "httpx.proxy",
            "credential",
            "http.",
            "http.bad key",
            "credential.\n.helper",
        ] {
            assert!(!remote_only_key(key), "{key:?}");
        }
    }

    #[test]
    fn config_requires_git_handles_boundary_and_malformed_env() {
        use std::ffi::OsString;

        let from_pairs = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, OsString)> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), OsString::from(*v)))
                .collect();
            config_requires_git_with(|name| {
                pairs
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            })
        };

        assert!(!from_pairs(&[]));
        assert!(!from_pairs(&[("GIT_CONFIG_COUNT", "0")]));
        assert!(!from_pairs(&[
            ("GIT_CONFIG_COUNT", "2"),
            ("GIT_CONFIG_KEY_0", "http.followRedirects"),
            ("GIT_CONFIG_VALUE_0", "false"),
            (
                "GIT_CONFIG_KEY_1",
                "credential.https://example.org/git/.helper",
            ),
            ("GIT_CONFIG_VALUE_1", "store"),
        ]));

        // Malformed or oversized counts must conservatively defer to Git.
        for bad_count in ["", "-1", "abc", "65", "999999"] {
            assert!(
                from_pairs(&[("GIT_CONFIG_COUNT", bad_count)]),
                "count={bad_count:?}"
            );
        }
        // Missing key or missing value must defer to Git.
        assert!(from_pairs(&[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "http.proxy"),
        ]));
        assert!(from_pairs(&[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_VALUE_0", "http://127.0.0.1:8080"),
        ]));
        // Mixed remote + local section must defer to Git.
        assert!(from_pairs(&[
            ("GIT_CONFIG_COUNT", "2"),
            ("GIT_CONFIG_KEY_0", "http.proxy"),
            ("GIT_CONFIG_VALUE_0", "http://127.0.0.1:8080"),
            ("GIT_CONFIG_KEY_1", "core.excludesFile"),
            ("GIT_CONFIG_VALUE_1", "/tmp/excludes"),
        ]));
        // Exact 64 remote-only entries stay on the native fast path.
        let mut max_remote = vec![("GIT_CONFIG_COUNT".to_owned(), OsString::from("64"))];
        for i in 0..64 {
            max_remote.push((format!("GIT_CONFIG_KEY_{i}"), OsString::from("http.proxy")));
            max_remote.push((format!("GIT_CONFIG_VALUE_{i}"), OsString::from("")));
        }
        assert!(!config_requires_git_with(|name| {
            max_remote
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }));

        // Non-UTF8 key must defer to Git; non-UTF8 value on a remote-only key is harmless.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let bad_utf8 = OsStr::from_bytes(b"http.\xff").to_os_string();
            assert!(config_requires_git_with(|name| match name {
                "GIT_CONFIG_COUNT" => Some(OsString::from("1")),
                "GIT_CONFIG_KEY_0" => Some(bad_utf8.clone()),
                "GIT_CONFIG_VALUE_0" => Some(OsString::from("1")),
                _ => None,
            }));
            assert!(!config_requires_git_with(|name| match name {
                "GIT_CONFIG_COUNT" => Some(OsString::from("1")),
                "GIT_CONFIG_KEY_0" => Some(OsString::from("http.proxy")),
                "GIT_CONFIG_VALUE_0" => Some(bad_utf8.clone()),
                _ => None,
            }));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let bad_utf16 = OsString::from_wide(&[b'h' as u16, b't' as u16, 0xD800]);
            assert!(config_requires_git_with(|name| match name {
                "GIT_CONFIG_COUNT" => Some(OsString::from("1")),
                "GIT_CONFIG_KEY_0" => Some(bad_utf16.clone()),
                "GIT_CONFIG_VALUE_0" => Some(OsString::from("1")),
                _ => None,
            }));
            assert!(!config_requires_git_with(|name| match name {
                "GIT_CONFIG_COUNT" => Some(OsString::from("1")),
                "GIT_CONFIG_KEY_0" => Some(OsString::from("http.proxy")),
                "GIT_CONFIG_VALUE_0" => Some(bad_utf16.clone()),
                _ => None,
            }));
        }
    }

    fn git(root: &Path, arguments: &[&str]) -> Vec<u8> {
        let output = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git runs");
        assert!(output.status.success(), "git {arguments:?}");
        output.stdout
    }

    fn by_git(root: &Path) -> Vec<String> {
        let listed = git(root, &["ls-files", "-z", "--cached"]);
        let mut files: Vec<String> = listed
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(|path| String::from_utf8(path.to_vec()).expect("UTF-8"))
            .collect();
        files.dedup();
        files
    }

    fn project(version: &str) -> tempfile::TempDir {
        let folder = tempfile::tempdir().expect("a folder");
        let root = folder.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "index.version", version]);
        for path in [
            "README.md",
            "src/lib.rs",
            "src/a_rather_long_folder_name/with/a_long_file_name_of_its_own.rs",
            "src/a_rather_long_folder_name/with/another.rs",
            "src/b.rs",
            "docs/café.md",
            "z",
        ] {
            let path = root.join(path);
            fs::create_dir_all(path.parent().expect("a folder")).expect("folders");
            fs::write(path, "text\n").expect("a file");
        }
        git(root, &["add", "-A"]);
        folder
    }

    #[test]
    fn the_index_lists_what_git_lists_in_each_version() {
        for version in ["2", "3", "4"] {
            let folder = project(version);
            let root = folder.path();
            // An entry added with intent only has extended flags, which need version 3 or later.
            fs::write(root.join("src/new.rs"), "x").expect("a file");
            git(root, &["add", "-N", "--", "src/new.rs"]);
            assert_eq!(tracked(root), Some(by_git(root)), "version {version}");
            let sub = root.join("src/a_rather_long_folder_name");
            assert_eq!(
                tracked(&sub),
                Some(by_git(&sub)),
                "version {version} below the top"
            );
        }
    }

    #[test]
    fn an_index_this_does_not_follow_is_left_to_git() {
        let folder = project("2");
        let root = folder.path();
        let index = fs::read(root.join(".git/index")).expect("the index");
        assert!(each_entry(&index, |_| ()).is_some());
        assert!(each_entry(&index[..index.len() - 1], |_| ()).is_none());
        let mut split = index.clone();
        split[4..8].copy_from_slice(&5u32.to_be_bytes());
        assert!(each_entry(&split, |_| ()).is_none());

        git(root, &["config", "core.worktree", "/elsewhere"]);
        assert_eq!(tracked(root), None);
    }

    #[test]
    fn a_crafted_index_with_huge_entry_count_does_not_overallocate() {
        let folder = tempfile::tempdir().expect("a folder");
        let root = folder.path();
        git(root, &["init", "-q"]);
        // Valid DIRC v2 magic with count = u32::MAX (4 billion entries) in a 32-byte file.
        let mut crafted = vec![0u8; 32];
        crafted[..4].copy_from_slice(b"DIRC");
        crafted[4..8].copy_from_slice(&2u32.to_be_bytes());
        crafted[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        fs::write(root.join(".git/index"), crafted).expect("crafted index");
        assert_eq!(tracked(root), None);
    }

    #[test]
    fn a_new_repository_has_no_tracked_files_and_git_lists_the_rest() {
        let folder = tempfile::tempdir().expect("a folder");
        let root = folder.path();
        git(root, &["init", "-q"]);
        fs::write(root.join("new.rs"), "x").expect("a file");
        assert_eq!(tracked(root), Some(Vec::new()));
        assert_eq!(git_files(root).expect("listed"), ["new.rs"]);
        assert!(OsStr::new("git") == program().as_os_str() || program().is_absolute());
    }

    #[test]
    fn simple_ignore_matches_positive_rules_and_disables_on_negation() {
        let mut ignore = SimpleIgnore {
            allow_prune: true,
            ..SimpleIgnore::default()
        };
        ignore.parse("# comment\n/target\n__pycache__/\n*.log\n.DS_Store\n");
        assert!(ignore.allow_prune);
        assert!(ignore.matches_dir("target", "target"));
        assert!(!ignore.matches_dir("sub/target", "target"));
        assert!(ignore.matches_dir("sub/__pycache__", "__pycache__"));
        assert!(!ignore.matches_file("sub/__pycache__", "__pycache__"));
        assert!(ignore.matches_file("sub/debug.log", "debug.log"));
        assert!(ignore.matches_file("sub/.DS_Store", ".DS_Store"));

        // Any `!` negation disables pruning so Git makes the final decision.
        ignore.parse("!important.log\n");
        assert!(!ignore.allow_prune);
        assert!(!ignore.matches_dir("target", "target"));
        assert!(!ignore.matches_file("debug.log", "debug.log"));
    }

    #[test]
    fn native_untracked_probe_matches_git_across_clean_ignored_dirty_and_negation_repos() {
        let folder = project("2");
        let root = folder.path();
        let git_dir = root.join(".git");
        let tracked_files = tracked(root).expect("tracked");

        // 1. Clean repo: probe proves untracked is empty without spawning git.
        assert!(untracked_is_empty(root, &git_dir, &tracked_files));
        let mut via_listing = git_files(root).expect("git_files");
        via_listing.sort();
        let mut via_git = every_file(root).expect("every_file");
        via_git.sort();
        assert_eq!(via_listing, via_git);

        // 2. Ignored build folder (like `/target`): still proven empty, zero git spawn.
        fs::write(root.join(".gitignore"), "/target\n*.log\n").expect("gitignore");
        git(root, &["add", ".gitignore"]);
        let tracked_files = tracked(root).expect("tracked");
        fs::create_dir_all(root.join("target/debug")).expect("target dir");
        fs::write(root.join("target/debug/bin.o"), "ignored").expect("ignored file");
        fs::write(root.join("src/trace.log"), "ignored").expect("ignored log");
        assert!(untracked_is_empty(root, &git_dir, &tracked_files));

        // 3. Real untracked file: probe returns false and falls back to git accurately.
        fs::write(root.join("src/untracked.rs"), "pub fn u() {}\n").expect("untracked");
        assert!(!untracked_is_empty(root, &git_dir, &tracked_files));
        let mut via_listing = git_files(root).expect("git_files");
        via_listing.sort();
        let mut via_git = every_file(root).expect("every_file");
        via_git.sort();
        assert_eq!(via_listing, via_git);
        assert!(via_listing.iter().any(|p| p == "src/untracked.rs"));
        fs::remove_file(root.join("src/untracked.rs")).expect("remove untracked");

        // 4. Negation in `.gitignore`: probe refuses to prune and defers to git.
        fs::write(root.join(".gitignore"), "/target\n*.log\n!src/trace.log\n").expect("negation");
        assert!(!untracked_is_empty(root, &git_dir, &tracked_files));
        let mut via_listing = git_files(root).expect("git_files");
        via_listing.sort();
        let mut via_git = every_file(root).expect("every_file");
        via_git.sort();
        assert_eq!(via_listing, via_git);
        assert!(via_listing.iter().any(|p| p == "src/trace.log"));
    }
}
