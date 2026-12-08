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
};

use crate::{Error, files::MAX_LISTED, read::open_read};

/// A larger index is left to Git.
const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;
/// A larger Git config file is left to Git instead of read into memory.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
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
    "GIT_CONFIG_COUNT",
];

/// The `git` program to run. On macOS `/usr/bin/git` is a stand-in that looks up the developer
/// tools each time it runs, which costs more than the listing. When it is the `git` that a search
/// of `PATH` finds, the one it would run is run directly.
fn program() -> PathBuf {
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

/// A listing of a project's files under way: the tracked files are known, and Git is still
/// looking for untracked ones.
pub(crate) struct Listing {
    pub tracked: Vec<String>,
    untracked: Child,
}

impl Listing {
    /// Starts listing the files of the project at `root`. Nothing when the tracked files cannot be
    /// read from the index, and Git has to list every file.
    pub fn start(root: &Path) -> Result<Option<Self>, Error> {
        Self::start_inner(root, false)
    }

    /// Same as [`Self::start`] when `root` is already canonical, saving a `canonicalize` call.
    pub fn start_canonical(root: &Path) -> Result<Option<Self>, Error> {
        Self::start_inner(root, true)
    }

    fn start_inner(root: &Path, is_canonical: bool) -> Result<Option<Self>, Error> {
        if LOCATION_SETTINGS
            .iter()
            .any(|setting| env::var_os(setting).is_some())
        {
            return Ok(None);
        }
        // Git starts first, so it runs while the index is read.
        let untracked = ls_files(root, &["--others", "--exclude-standard"])?;
        match tracked_inner(root, is_canonical) {
            Some(tracked) => Ok(Some(Self { tracked, untracked })),
            None => {
                let mut untracked = untracked;
                let _ = untracked.kill();
                let _ = untracked.wait();
                Ok(None)
            }
        }
    }

    /// The untracked files Git does not ignore, once it has listed them. An error when Git found
    /// no repository, even though an index was read.
    pub fn untracked(self) -> Result<Vec<String>, Error> {
        listed(self.untracked)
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

/// The tracked files under `root`, relative to it, as the index lists them. Nothing when the
/// repository is set up in a way this does not follow: a work tree configured elsewhere, another
/// hash than SHA-1, configuration that includes other files, or an index that is split or sparse.
#[cfg(test)]
fn tracked(root: &Path) -> Option<Vec<String>> {
    tracked_inner(root, false)
}

fn tracked_inner(root: &Path, is_canonical: bool) -> Option<Vec<String>> {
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

    let common = match read_small(&git.join("commondir")) {
        Some(common) => git.join(common.trim_end()),
        None => git.clone(),
    };
    for config in [common.join("config"), git.join("config.worktree")] {
        let text = match fs::symlink_metadata(&config) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(_) => read_bounded(&config, MAX_CONFIG_BYTES)?,
            Err(_) => return None,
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
    let index = match fs::symlink_metadata(&index_path) {
        Ok(metadata) if metadata.is_file() => open_read(&index_path).ok()?,
        // A repository with nothing added yet has no index.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        // A symlink, pipe or device at `.git/index` is never opened here.
        _ => return None,
    };
    let mut bytes = Vec::new();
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
        .min(MAX_LISTED * 4);
    let mut files = Vec::with_capacity(hint);
    each_entry(&bytes, |path| {
        if let Some(path) = path.strip_prefix(under.as_bytes())
            && let Ok(path) = std::str::from_utf8(path)
        {
            files.push(path.to_owned());
        }
    })?;
    files.dedup();
    Some(files)
}

/// The top of the work tree that holds `root` and its Git folder, found as Git finds them: the
/// nearest folder with a `.git` folder, or a `.git` file naming one.
fn repository(root: &Path) -> Option<(PathBuf, PathBuf)> {
    for folder in root.ancestors() {
        let dot_git = folder.join(".git");
        let Ok(metadata) = fs::symlink_metadata(&dot_git) else {
            continue;
        };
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

/// Reads a small regular file up to `limit` bytes without following symlinks or blocking on pipes.
/// Returns `None` if the file is missing, non-regular, or larger than `limit`.
fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    open_read(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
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
}
