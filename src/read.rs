// SPDX-License-Identifier: Apache-2.0

//! Reading a project's files safely and quickly: only regular files inside the project, without
//! following links or waiting on pipes, on several threads.

#[cfg(not(unix))]
use std::time::SystemTime;
use std::{
    fs,
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use rustc_hash::FxHashMap;
#[cfg(unix)]
use rustc_hash::FxHashSet;
#[cfg(unix)]
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

/// A larger file is listed but not read.
pub(crate) const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Threads that read and index files at the same time, at most.
const MAX_THREADS: usize = 16;
/// Files one thread takes at a time, at most.
const BATCH: usize = 64;

/// Metadata fingerprint of a regular file on disk, used to detect edits or atomic replacements
/// without re-opening unchanged files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub size: u64,
    #[cfg(unix)]
    mtime: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    file_attributes: u32,
}

impl FileStamp {
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn from_unix_stat(stat: &Stat) -> Option<Self> {
        let size = u64::try_from(stat.st_size).ok()?;
        Some(Self {
            size,
            mtime: stat.st_mtime as i64,
            mtime_nsec: stat.st_mtime_nsec as i64,
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
            ctime: stat.st_ctime as i64,
            ctime_nsec: stat.st_ctime_nsec as i64,
        })
    }

    #[cfg(not(unix))]
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;
        Self {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(windows)]
            creation_time: metadata.creation_time(),
            #[cfg(windows)]
            file_attributes: metadata.file_attributes(),
        }
    }

    /// Whether two stamps represent the same unchanged file.
    #[inline]
    pub fn matches(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self == other
        }
        #[cfg(not(unix))]
        {
            self.modified.is_some() && self == other
        }
    }
}

#[inline]
fn is_plain_dir(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_dir() && (metadata.file_attributes() & 0x400 == 0)
    }
    #[cfg(not(windows))]
    {
        metadata.is_dir()
    }
}

#[inline]
fn is_plain_file(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_file() && (metadata.file_attributes() & 0x400 == 0)
    }
    #[cfg(not(windows))]
    {
        metadata.is_file()
    }
}

/// Opens a file for reading without following a link at its last part and without waiting on a
/// pipe swapped in for it. On Windows, a path with a link or junction anywhere in it is refused.
pub fn open_read(path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if fs::symlink_metadata(ancestor)?.file_attributes() & 0x400 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
    }
    open_read_in_checked_folder(path)
}

/// Opens a file whose parent folders inside the project have already been verified by [`Folders`].
/// Still refuses a link, junction or pipe at the file itself.
fn open_read_in_checked_folder(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A pipe swapped in for a file is refused at once, not waited on.
        options.custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a link itself rather than its target so the check
        // below rejects it.
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}

pub(crate) fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

#[inline]
fn split_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// A verified handle to the project root, shared read-only across worker threads. On Unix this
/// holds an open directory descriptor so workers open folders and files via `openat` relative to
/// it without walking full paths or allocating `PathBuf`s.
pub(crate) struct RootDir {
    #[cfg(unix)]
    fd: OwnedFd,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl RootDir {
    pub fn open(root: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let fd = rustix::fs::open(
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            Some(Self { fd })
        }
        #[cfg(not(unix))]
        {
            root.is_dir().then(|| Self {
                path: root.to_owned(),
            })
        }
    }

    pub fn cursor(&self) -> DirCursor<'_> {
        #[cfg(unix)]
        {
            DirCursor {
                root: self.fd.as_fd(),
                stack: Vec::new(),
                current: String::new(),
                rel_buf: String::new(),
                failed: FxHashSet::default(),
            }
        }
        #[cfg(not(unix))]
        {
            DirCursor {
                root: &self.path,
                folders: Folders::default(),
            }
        }
    }
}

/// Per-thread directory cursor that keeps the current folder chain open via `O_DIRECTORY |
/// O_NOFOLLOW` on Unix. Because file lists are sorted alphabetically, consecutive files almost
/// always reuse the open directory descriptor at the top of the stack with zero syscalls.
pub(crate) struct DirCursor<'a> {
    #[cfg(unix)]
    root: BorrowedFd<'a>,
    #[cfg(unix)]
    stack: Vec<(String, OwnedFd)>,
    #[cfg(unix)]
    current: String,
    #[cfg(unix)]
    rel_buf: String,
    #[cfg(unix)]
    failed: FxHashSet<String>,
    #[cfg(not(unix))]
    root: &'a Path,
    #[cfg(not(unix))]
    folders: Folders,
}

impl<'a> DirCursor<'a> {
    #[cfg(unix)]
    fn enter(&mut self, folder: &str) -> Option<BorrowedFd<'_>> {
        if folder.is_empty() {
            return Some(self.root);
        }
        if folder == self.current {
            return self.stack.last().map(|(_, fd)| fd.as_fd());
        }
        if self.failed.contains(folder) {
            return None;
        }
        let mut common = 0usize;
        for (part, (existing, _)) in folder.split('/').zip(&self.stack) {
            if part == existing {
                common += 1;
            } else {
                break;
            }
        }
        self.stack.truncate(common);
        for part in folder.split('/').skip(common) {
            let parent = self
                .stack
                .last()
                .map(|(_, fd)| fd.as_fd())
                .unwrap_or(self.root);
            match rustix::fs::openat(
                parent,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => self.stack.push((part.to_owned(), fd)),
                Err(_) => {
                    self.rebuild_current();
                    self.failed.insert(folder.to_owned());
                    return None;
                }
            }
        }
        self.current.clear();
        self.current.push_str(folder);
        self.stack.last().map(|(_, fd)| fd.as_fd())
    }

    #[cfg(unix)]
    fn rebuild_current(&mut self) {
        self.current.clear();
        for (index, (part, _)) in self.stack.iter().enumerate() {
            if index > 0 {
                self.current.push('/');
            }
            self.current.push_str(part);
        }
    }

    #[cfg(unix)]
    fn open_regular(&mut self, path: &str, reuse_leaf: bool) -> Option<OwnedFd> {
        let (folder, name) = split_path(path);
        if !reuse_leaf && !folder.is_empty() && folder != self.current {
            let (parent_folder, leaf) = split_path(folder);
            self.rel_buf.clear();
            self.rel_buf.push_str(leaf);
            self.rel_buf.push('/');
            self.rel_buf.push_str(name);
            let parent_fd = if parent_folder.is_empty() {
                self.root
            } else {
                self.enter(parent_folder)?;
                self.stack
                    .last()
                    .map(|(_, fd)| fd.as_fd())
                    .unwrap_or(self.root)
            };
            let leaf_stat = rustix::fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            if FileType::from_raw_mode(leaf_stat.st_mode as _) != FileType::Directory {
                return None;
            }
            rustix::fs::openat(
                parent_fd,
                self.rel_buf.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()
        } else {
            let dirfd = self.enter(folder)?;
            rustix::fs::openat(
                dirfd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()
        }
    }

    /// Reads up to `limit` bytes of a regular file inside the project into `bytes`.
    /// When `reuse_leaf` is false for a folder not already open, validates the final folder
    /// component with `statat` instead of opening and immediately closing a directory descriptor.
    pub fn read_regular(
        &mut self,
        path: &str,
        reuse_leaf: bool,
        limit: usize,
        bytes: &mut Vec<u8>,
    ) -> Option<(u64, ReadOutcome)> {
        #[cfg(unix)]
        {
            let fd = self.open_regular(path, reuse_leaf)?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            let size = u64::try_from(stat.st_size).ok()?;
            if size > MAX_FILE_BYTES {
                return Some((size, ReadOutcome::Oversized));
            }
            let wanted = size.min(limit as u64);
            bytes.clear();
            bytes.reserve(usize::try_from(wanted).unwrap_or(limit));
            fs::File::from(fd).take(wanted).read_to_end(bytes).ok()?;
            let outcome = if memchr::memchr(0, bytes).is_some() {
                ReadOutcome::Binary
            } else {
                ReadOutcome::Text
            };
            Some((size, outcome))
        }
        #[cfg(not(unix))]
        {
            let _ = reuse_leaf;
            if !self.folders.inside(self.root, folder_of(path)) {
                return None;
            }
            let (full, size) = regular_file(self.root, path)?;
            if size > MAX_FILE_BYTES {
                return Some((size, ReadOutcome::Oversized));
            }
            let outcome = if read_into(&full, size, limit, bytes).is_some() {
                ReadOutcome::Text
            } else {
                ReadOutcome::Binary
            };
            Some((size, outcome))
        }
    }

    /// Stats a regular file inside the project without opening it, for cache validation.
    pub fn stat_regular(&mut self, path: &str, reuse_leaf: bool) -> Option<FileStamp> {
        #[cfg(unix)]
        {
            let (folder, name) = split_path(path);
            let stat = if !reuse_leaf && !folder.is_empty() && folder != self.current {
                let (parent_folder, leaf) = split_path(folder);
                self.rel_buf.clear();
                self.rel_buf.push_str(leaf);
                self.rel_buf.push('/');
                self.rel_buf.push_str(name);
                let parent_fd = if parent_folder.is_empty() {
                    self.root
                } else {
                    self.enter(parent_folder)?;
                    self.stack
                        .last()
                        .map(|(_, fd)| fd.as_fd())
                        .unwrap_or(self.root)
                };
                let leaf_stat =
                    rustix::fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW).ok()?;
                if FileType::from_raw_mode(leaf_stat.st_mode as _) != FileType::Directory {
                    return None;
                }
                rustix::fs::statat(parent_fd, self.rel_buf.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                    .ok()?
            } else {
                let dirfd = self.enter(folder)?;
                rustix::fs::statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW).ok()?
            };
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            FileStamp::from_unix_stat(&stat)
        }
        #[cfg(not(unix))]
        {
            let _ = reuse_leaf;
            if !self.folders.inside(self.root, folder_of(path)) {
                return None;
            }
            regular_file_stamped(self.root, path).map(|(_, stamp)| stamp)
        }
    }

    /// Opens, stats, and reads a regular file on a cache miss in one open without re-statting the
    /// path.
    pub fn read_regular_stamped(
        &mut self,
        path: &str,
        reuse_leaf: bool,
        limit: usize,
        bytes: &mut Vec<u8>,
    ) -> Option<(FileStamp, ReadOutcome)> {
        #[cfg(unix)]
        {
            let fd = self.open_regular(path, reuse_leaf)?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            let stamp = FileStamp::from_unix_stat(&stat)?;
            if stamp.size > MAX_FILE_BYTES {
                return Some((stamp, ReadOutcome::Oversized));
            }
            let wanted = stamp.size.min(limit as u64);
            bytes.clear();
            bytes.reserve(usize::try_from(wanted).unwrap_or(limit));
            fs::File::from(fd).take(wanted).read_to_end(bytes).ok()?;
            let outcome = if memchr::memchr(0, bytes).is_some() {
                ReadOutcome::Binary
            } else {
                ReadOutcome::Text
            };
            Some((stamp, outcome))
        }
        #[cfg(not(unix))]
        {
            let _ = reuse_leaf;
            if !self.folders.inside(self.root, folder_of(path)) {
                return None;
            }
            let (full, stamp) = regular_file_stamped(self.root, path)?;
            if stamp.size > MAX_FILE_BYTES {
                return Some((stamp, ReadOutcome::Oversized));
            }
            let outcome = if read_into(&full, stamp.size, limit, bytes).is_some() {
                ReadOutcome::Text
            } else {
                ReadOutcome::Binary
            };
            Some((stamp, outcome))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    Text,
    Binary,
    Oversized,
}

/// Which folders of a project really are inside it: folders, and no part of them a link or
/// junction. A folder swapped for a link would otherwise lead out of the project. Each folder is
/// checked once, with one look at it rather than at every part of its path.
#[derive(Default)]
pub(crate) struct Folders {
    known: FxHashMap<String, bool>,
}

impl Folders {
    pub fn inside(&mut self, root: &Path, folder: &str) -> bool {
        if folder.is_empty() {
            return true;
        }
        if let Some(&inside) = self.known.get(folder) {
            return inside;
        }
        let inside = self.inside(root, folder_of(folder))
            && fs::symlink_metadata(root.join(folder))
                .is_ok_and(|metadata| is_plain_dir(&metadata));
        self.known.insert(folder.to_owned(), inside);
        inside
    }
}

/// The full path and metadata stamp of a regular file, or nothing when it is not one. A file that
/// is not a link itself is where its folder really is, so in a folder [`Folders`] lets through it
/// is inside the project.
/// Only a regular file is ever opened, so a device or a pipe in the project is never touched.
#[cfg(not(unix))]
pub(crate) fn regular_file_stamped(root: &Path, path: &str) -> Option<(PathBuf, FileStamp)> {
    let full = root.join(path);
    let metadata = fs::symlink_metadata(&full).ok()?;
    is_plain_file(&metadata).then(|| (full, FileStamp::from_metadata(&metadata)))
}

/// The full path and size of a regular file, or nothing when it is not one.
pub(crate) fn regular_file(root: &Path, path: &str) -> Option<(PathBuf, u64)> {
    let full = root.join(path);
    let metadata = fs::symlink_metadata(&full).ok()?;
    is_plain_file(&metadata).then_some((full, metadata.len()))
}

/// `work` done for every item (with its index), keeping `Some` results in the order of `items`,
/// on up to [`MAX_THREADS`] threads with guided self-scheduling. Merging chunk slices directly
/// avoids intermediate `Vec<Option<R>>` copies.
pub(crate) fn parallel_filter_map_indexed<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> Option<R> + Sync,
) -> Vec<R> {
    let threads = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_THREADS)
        .min(items.len().div_ceil(4));
    if threads <= 1 {
        let mut state = state();
        return items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| work(&mut state, index, item))
            .collect();
    }
    let total = items.len();
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut state = state();
        let mut chunks: Vec<(usize, Vec<R>)> = Vec::new();
        loop {
            let mut cur = next.load(Ordering::Relaxed);
            let (start, end) = loop {
                if cur >= total {
                    return chunks;
                }
                let remaining = total - cur;
                // Guided self-scheduling: large chunks early preserve directory-cursor locality
                // and low atomic contention; small chunks at the tail prevent slow cores or
                // large files from stalling the remaining threads.
                let chunk = (remaining / (threads * 4)).clamp(4, BATCH).min(remaining);
                let target = cur + chunk;
                match next.compare_exchange_weak(cur, target, Ordering::Relaxed, Ordering::Relaxed)
                {
                    Ok(_) => break (cur, target),
                    Err(actual) => cur = actual,
                }
            };
            let mut chunk_out = Vec::with_capacity(end - start);
            for (offset, item) in items[start..end].iter().enumerate() {
                if let Some(value) = work(&mut state, start + offset, item) {
                    chunk_out.push(value);
                }
            }
            if !chunk_out.is_empty() {
                chunks.push((start, chunk_out));
            }
        }
    };
    let mut all_chunks: Vec<(usize, Vec<R>)> = Vec::new();
    thread::scope(|scope| {
        // The calling thread works too, so everything is done even if no helper could start.
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, worker).ok())
            .collect();
        all_chunks.extend(worker());
        for helper in helpers {
            let done = helper
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            all_chunks.extend(done);
        }
    });
    all_chunks.sort_unstable_by_key(|(start, _)| *start);
    let total_out: usize = all_chunks.iter().map(|(_, chunk)| chunk.len()).sum();
    let mut out = Vec::with_capacity(total_out);
    for (_, mut chunk) in all_chunks {
        out.append(&mut chunk);
    }
    out
}

/// `work` done for every item (with its index), on up to [`MAX_THREADS`] threads, with the
/// results in the order of `items`. Each thread keeps its own `state`, such as buffers it reuses.
pub(crate) fn parallel_indexed<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> R + Sync,
) -> Vec<R> {
    parallel_filter_map_indexed(items, state, |state, index, item| {
        Some(work(state, index, item))
    })
}

/// `work` done for every item, on up to [`MAX_THREADS`] threads, with the results in the order of
/// `items`. Each thread keeps its own `state`, such as buffers it reuses.
pub(crate) fn parallel<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, &T) -> R + Sync,
) -> Vec<R> {
    parallel_indexed(items, state, |state, _, item| work(state, item))
}

/// A file of the index read again, in full up to [`MAX_FILE_BYTES`], now that it is shown. The
/// index keeps no text, and of each file of a large project only a share.
pub(crate) fn reread(root: &Path, path: &str) -> Option<(String, u64)> {
    if !Folders::default().inside(root, folder_of(path)) {
        return None;
    }
    let (full, size) = regular_file(root, path)?;
    let mut bytes = Vec::new();
    read_into(&full, size, MAX_FILE_BYTES as usize, &mut bytes)?;
    let read = bytes.len() as u64;
    Some((String::from_utf8_lossy(&bytes).into_owned(), read))
}

/// Reads the start of a file of `size` bytes into `bytes`, up to `limit`, reusing its memory.
/// Caller must have verified parent folders via [`Folders::inside`] and that `full` is a regular
/// file. Nothing when the file holds a NUL byte, the mark of a binary file.
pub(crate) fn read_into(full: &Path, size: u64, limit: usize, bytes: &mut Vec<u8>) -> Option<()> {
    // Asking for no more than the size it had saves a read that only finds the end.
    let wanted = size.min(limit as u64);
    bytes.clear();
    bytes.reserve(usize::try_from(wanted).unwrap_or(limit));
    open_read_in_checked_folder(full)
        .and_then(|file| file.take(wanted).read_to_end(bytes))
        .ok()?;
    memchr::memchr(0, bytes).is_none().then_some(())
}
