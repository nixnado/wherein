// SPDX-License-Identifier: MIT

//! Reading a project's files safely and quickly: only regular files inside the project, without
//! following links or waiting on pipes, on several threads.

use std::{
    fs,
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::SystemTime,
};

use rustc_hash::FxHashMap;

/// A larger file is listed but not read.
pub(crate) const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Threads that read and index files at the same time, at most.
const MAX_THREADS: usize = 16;
/// Files one thread takes at a time, at most.
const BATCH: usize = 32;

/// Metadata fingerprint of a regular file on disk, used to detect edits or atomic replacements
/// without re-opening unchanged files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub size: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    file_attributes: u32,
}

impl FileStamp {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;
        Self {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            dev: metadata.dev(),
            #[cfg(unix)]
            ino: metadata.ino(),
            #[cfg(unix)]
            ctime: metadata.ctime(),
            #[cfg(unix)]
            ctime_nsec: metadata.ctime_nsec(),
            #[cfg(windows)]
            creation_time: metadata.creation_time(),
            #[cfg(windows)]
            file_attributes: metadata.file_attributes(),
        }
    }

    /// Whether two stamps represent the same unchanged file. Filesystems that do not report a
    /// modification time are never treated as unchanged.
    #[inline]
    pub fn matches(&self, other: &Self) -> bool {
        self.modified.is_some() && self == other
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
pub(crate) fn regular_file_stamped(root: &Path, path: &str) -> Option<(PathBuf, FileStamp)> {
    let full = root.join(path);
    let metadata = fs::symlink_metadata(&full).ok()?;
    is_plain_file(&metadata).then(|| (full, FileStamp::from_metadata(&metadata)))
}

/// The full path and size of a regular file, or nothing when it is not one.
pub(crate) fn regular_file(root: &Path, path: &str) -> Option<(PathBuf, u64)> {
    let (full, stamp) = regular_file_stamped(root, path)?;
    Some((full, stamp.size))
}

/// `work` done for every item, on up to [`MAX_THREADS`] threads, with the results in the order of
/// `items`. Each thread keeps its own `state`, such as buffers it reuses.
pub(crate) fn parallel<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, &T) -> R + Sync,
) -> Vec<R> {
    let threads = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_THREADS)
        .min(items.len().div_ceil(4));
    if threads <= 1 {
        let mut state = state();
        return items.iter().map(|item| work(&mut state, item)).collect();
    }
    let batch = (items.len() / (threads * 4)).clamp(1, BATCH);
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut state = state();
        let mut done = Vec::new();
        loop {
            let start = next.fetch_add(batch, Ordering::Relaxed);
            if start >= items.len() {
                break done;
            }
            for (index, item) in items.iter().enumerate().skip(start).take(batch) {
                done.push((index, work(&mut state, item)));
            }
        }
    };
    let mut results: Vec<Option<R>> = items.iter().map(|_| None).collect();
    thread::scope(|scope| {
        // The calling thread works too, so everything is done even if no helper could start.
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, worker).ok())
            .collect();
        let mine = worker();
        for helper in helpers {
            let done = helper
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            for (index, result) in done {
                results[index] = Some(result);
            }
        }
        for (index, result) in mine {
            results[index] = Some(result);
        }
    });
    results
        .into_iter()
        .map(|result| result.expect("every item is taken by one thread"))
        .collect()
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
