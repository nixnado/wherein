// SPDX-License-Identifier: Apache-2.0

//! Reading a project's files safely and quickly: only regular files inside the project, without
//! following links or waiting on pipes, on several threads.

#[cfg(not(unix))]
use std::path::PathBuf;
#[cfg(not(unix))]
use std::sync::RwLock;
#[cfg(not(unix))]
use std::time::SystemTime;
use std::{
    fs,
    io::{self, Read},
    num::NonZeroUsize,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

#[cfg(not(unix))]
use rustc_hash::FxHashMap;
#[cfg(unix)]
use rustc_hash::FxHashSet;
#[cfg(unix)]
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

/// A larger file is listed but not read.
pub(crate) const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Shared total-bytes read budget across parallel workers so every file up to [`MAX_FILE_BYTES`]
/// is read in full whenever the repository's readable text fits within the total cap (256 MiB),
/// while strictly bounding total bytes read across all files to `total_cap` even on adversarial
/// repositories with up to 250,000 files.
///
/// For any repository whose readable text fits within `total_cap` (which covers typical repos up
/// to ~50k files), the pool never exhausts and every readable file up to [`MAX_FILE_BYTES`] is
/// read in full deterministically regardless of thread scheduling.
pub(crate) struct ReadBudget {
    guaranteed: usize,
    guaranteed_remaining: AtomicUsize,
    pool: AtomicUsize,
}

impl ReadBudget {
    pub fn new(file_count: usize, total_cap: usize, guaranteed: usize) -> Self {
        let per_file_guaranteed = guaranteed.min(total_cap / file_count.max(1));
        let reserved = file_count
            .saturating_mul(per_file_guaranteed)
            .min(total_cap);
        Self {
            guaranteed: per_file_guaranteed,
            guaranteed_remaining: AtomicUsize::new(reserved),
            pool: AtomicUsize::new(total_cap.saturating_sub(reserved)),
        }
    }

    fn take_from(counter: &AtomicUsize, want: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            let grant = want.min(current);
            if grant == 0 {
                return 0;
            }
            match counter.compare_exchange_weak(
                current,
                current - grant,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return grant,
                Err(actual) => current = actual,
            }
        }
    }

    /// Reserves up to `wanted` bytes (clamped to [`MAX_FILE_BYTES`]) for one file.
    /// Every granted byte is deducted from `guaranteed_remaining` or `pool` (whose initial sum
    /// equals `total_cap`), so total bytes granted across any combination of tracked and untracked
    /// files can never exceed `total_cap`.
    pub fn reserve(&self, wanted: usize) -> usize {
        let wanted = wanted.min(MAX_FILE_BYTES as usize);
        let base_want = wanted.min(self.guaranteed);
        let base_got = Self::take_from(&self.guaranteed_remaining, base_want);
        let pool_want = wanted.saturating_sub(base_got);
        let pool_got = Self::take_from(&self.pool, pool_want);
        base_got + pool_got
    }
}
/// `CreateFileW` flag that opens a link or junction itself rather than what it points to.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `CreateFileW` hint that the file will be read sequentially from start to end.
#[cfg(windows)]
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
/// File attribute set on symbolic links, junctions and other reparse points.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Threads that read and index files at the same time, at most.
const MAX_THREADS: usize = 16;
/// Maximum concurrent filesystem I/O threads on macOS APFS to avoid kernel `open()` lock
/// contention on 14–16-core Apple Silicon machines while still using all 8 cores on 8-core Macs.
#[cfg(target_os = "macos")]
const MAX_IO_THREADS: usize = 8;
#[cfg(not(target_os = "macos"))]
const MAX_IO_THREADS: usize = MAX_THREADS;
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

#[cfg(not(unix))]
#[inline]
fn is_plain_dir(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_dir() && (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
    }
    #[cfg(not(windows))]
    {
        metadata.is_dir()
    }
}

#[cfg(not(unix))]
#[inline]
fn is_plain_file(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_file() && (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
    }
    #[cfg(not(windows))]
    {
        metadata.is_file()
    }
}

/// Opens `path` (which must lie under an already-canonicalized `root`) for reading without
/// following links, junctions, or pipes. On Windows, checks only ancestors strictly below `root`
/// (avoiding redundant `CreateFileW` calls on OS/user ancestor directories above the canonical
/// project root) and validates the opened handle with `FILE_FLAG_OPEN_REPARSE_POINT`.
pub(crate) fn open_read_under(root: &Path, path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(rel) = path.strip_prefix(root) {
            if let Some(parent) = rel.parent() {
                let mut cur = root.to_path_buf();
                for component in parent.components() {
                    cur.push(component);
                    if fs::symlink_metadata(&cur)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT
                        != 0
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
            }
            return open_read_in_checked_folder(path);
        }
    }
    #[cfg(not(windows))]
    let _ = root;
    open_read(path)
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
            if fs::symlink_metadata(ancestor)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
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
        // below rejects it; FILE_FLAG_SEQUENTIAL_SCAN hints the cache manager for linear reads.
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

#[inline]
fn split_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// A verified handle to the project root, shared read-only across worker threads. On Unix this
/// holds an open directory descriptor so workers open folders and files via `openat` relative to
/// it without walking full paths or allocating `PathBuf`s. On non-Unix platforms it shares a
/// verified-folder cache across threads so each directory is checked at most once per pass.
pub(crate) struct RootDir {
    #[cfg(unix)]
    fd: OwnedFd,
    #[cfg(not(unix))]
    path: PathBuf,
    #[cfg(not(unix))]
    folders: SharedFolders,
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
                folders: SharedFolders::default(),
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
                failed: FxHashSet::default(),
            }
        }
        #[cfg(not(unix))]
        {
            DirCursor {
                root: &self.path,
                folders: &self.folders,
                last_folder: None,
                path_buf: PathBuf::with_capacity(self.path.as_os_str().len() + 64),
                stat_dir: None,
                stat_entries: FxHashMap::default(),
            }
        }
    }

    /// Opens `rel` (or `.` when empty) as a read-only directory descriptor strictly through
    /// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` at every component, refusing symlinks and
    /// `..` traversal without any path-based TOCTOU window.
    #[cfg(all(feature = "cli", unix))]
    pub(crate) fn open_dir_confined(&self, rel: &str) -> Option<OwnedFd> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut cur = rustix::fs::openat(self.fd.as_fd(), ".", flags, Mode::empty()).ok()?;
        if rel.is_empty() {
            return Some(cur);
        }
        for part in rel.split('/') {
            if part.is_empty() || matches!(part, "." | "..") {
                return None;
            }
            cur = rustix::fs::openat(cur.as_fd(), part, flags, Mode::empty()).ok()?;
        }
        Some(cur)
    }
}

/// Entry classification returned by [`read_dir_fd`].
#[cfg(all(feature = "cli", unix))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryKind {
    Dir,
    File,
    Other,
}

/// Opens an immediate child directory of `parent` via `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
#[cfg(all(feature = "cli", unix))]
pub(crate) fn open_child_dir(parent: BorrowedFd<'_>, name: &str) -> Option<OwnedFd> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains('/') {
        return None;
    }
    rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

/// Reads immediate entries of an already-opened confined directory descriptor without path-based
/// syscalls, falling back to `statat(AT_SYMLINK_NOFOLLOW)` when `d_type` is `DT_UNKNOWN`.
#[cfg(all(feature = "cli", unix))]
pub(crate) fn read_dir_fd(dir_fd: BorrowedFd<'_>) -> Vec<(String, DirEntryKind)> {
    let Ok(mut dir) = rustix::fs::Dir::read_from(dir_fd) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while let Some(Ok(entry)) = dir.next() {
        let raw_name = entry.file_name();
        let bytes = raw_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let Ok(name) = std::str::from_utf8(bytes) else {
            continue;
        };
        let kind = match entry.file_type() {
            FileType::Directory => DirEntryKind::Dir,
            FileType::RegularFile => DirEntryKind::File,
            FileType::Unknown => {
                match rustix::fs::statat(dir_fd, raw_name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => match FileType::from_raw_mode(st.st_mode as _) {
                        FileType::Directory => DirEntryKind::Dir,
                        FileType::RegularFile => DirEntryKind::File,
                        _ => DirEntryKind::Other,
                    },
                    Err(_) => DirEntryKind::Other,
                }
            }
            _ => DirEntryKind::Other,
        };
        out.push((name.to_owned(), kind));
    }
    out
}

/// Per-thread directory cursor that keeps the current folder chain open via `O_DIRECTORY |
/// O_NOFOLLOW` on Unix. Because file lists are sorted alphabetically, consecutive files almost
/// always reuse the open directory descriptor at the top of the stack with zero syscalls.
/// On non-Unix platforms, consecutive files reuse a zero-lock last-folder cache, a single
/// [`PathBuf`] buffer, and a per-folder `read_dir` stamp cache for fast warm cache validation.
pub(crate) struct DirCursor<'a> {
    #[cfg(unix)]
    root: BorrowedFd<'a>,
    #[cfg(unix)]
    stack: Vec<(String, OwnedFd)>,
    #[cfg(unix)]
    current: String,
    #[cfg(unix)]
    failed: FxHashSet<String>,
    #[cfg(not(unix))]
    root: &'a Path,
    #[cfg(not(unix))]
    folders: &'a SharedFolders,
    #[cfg(not(unix))]
    last_folder: Option<(String, bool)>,
    #[cfg(not(unix))]
    path_buf: PathBuf,
    #[cfg(not(unix))]
    stat_dir: Option<String>,
    #[cfg(not(unix))]
    stat_entries: FxHashMap<String, FileStamp>,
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

    /// Opens `path` strictly through open directory file descriptors (`O_DIRECTORY | O_NOFOLLOW`
    /// at every folder component, then `O_NOFOLLOW | O_NONBLOCK` on the leaf file) so no symlink
    /// swap race (TOCTOU) can escape the project root on Unix.
    #[cfg(unix)]
    fn open_regular(&mut self, path: &str) -> Option<OwnedFd> {
        let (folder, name) = split_path(path);
        let dirfd = self.enter(folder)?;
        rustix::fs::openat(
            dirfd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()
    }

    /// Opens a regular file inside the project root with macOS `O_EVTONLY | O_NOFOLLOW | O_NONBLOCK`
    /// strictly through confined parent directory descriptors for zero-latency `kqueue` watching.
    #[cfg(all(feature = "cli", target_os = "macos"))]
    pub(crate) fn open_event_file(&mut self, path: &str) -> Option<OwnedFd> {
        const O_EVTONLY: u32 = 0x8000;
        let (folder, name) = split_path(path);
        let dirfd = self.enter(folder)?;
        let fd = rustix::fs::openat(
            dirfd,
            name,
            OFlags::from_bits_retain(O_EVTONLY)
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let stat = rustix::fs::fstat(&fd).ok()?;
        if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
            return None;
        }
        Some(fd)
    }

    /// Returns whether any directory entry (regular file, symlink, FIFO, or dir) exists at `path`
    /// inside the project root via confined `statat(AT_SYMLINK_NOFOLLOW)`.
    #[cfg(all(feature = "cli", target_os = "macos"))]
    pub(crate) fn entry_exists(&mut self, path: &str) -> bool {
        let (folder, name) = split_path(path);
        let Some(dirfd) = self.enter(folder) else {
            return false;
        };
        rustix::fs::statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
    }

    /// Opens a directory inside the project root (or the root itself when `folder` is empty) with
    /// macOS `O_EVTONLY | O_DIRECTORY | O_NOFOLLOW` strictly through confined parent descriptors.
    #[cfg(all(feature = "cli", target_os = "macos"))]
    pub(crate) fn open_event_dir(&mut self, folder: &str) -> Option<OwnedFd> {
        const O_EVTONLY: u32 = 0x8000;
        let flags = OFlags::from_bits_retain(O_EVTONLY)
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC;
        if folder.is_empty() {
            return rustix::fs::openat(self.root, ".", flags, Mode::empty()).ok();
        }
        let (parent, name) = split_path(folder);
        let dirfd = self.enter(parent)?;
        rustix::fs::openat(dirfd, name, flags, Mode::empty()).ok()
    }

    /// Reads up to `budget.reserve(size)` bytes of a regular file inside the project into `bytes`.
    pub fn read_regular(
        &mut self,
        path: &str,
        budget: &ReadBudget,
        bytes: &mut Vec<u8>,
    ) -> Option<(u64, ReadOutcome)> {
        #[cfg(unix)]
        {
            let fd = self.open_regular(path)?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            let size = u64::try_from(stat.st_size).ok()?;
            if size > MAX_FILE_BYTES {
                return Some((size, ReadOutcome::Oversized));
            }
            let limit = budget.reserve(usize::try_from(size).unwrap_or(MAX_FILE_BYTES as usize));
            let wanted = usize::try_from(size.min(limit as u64)).unwrap_or(limit);
            read_known_size(&fs::File::from(fd), wanted, bytes).ok()?;
            let outcome = if memchr::memchr(0, bytes).is_some() {
                ReadOutcome::Binary
            } else {
                ReadOutcome::Text
            };
            Some((size, outcome))
        }
        #[cfg(not(unix))]
        {
            let (file, metadata) = self.open_plain(path)?;
            let size = metadata.len();
            if size > MAX_FILE_BYTES {
                return Some((size, ReadOutcome::Oversized));
            }
            let limit = budget.reserve(usize::try_from(size).unwrap_or(MAX_FILE_BYTES as usize));
            let wanted = usize::try_from(size.min(limit as u64)).unwrap_or(limit);
            read_known_size(&file, wanted, bytes).ok()?;
            Some((size, text_or_binary(bytes)))
        }
    }

    /// Checks whether `folder` and every ancestor inside `self.root` is a plain directory (no
    /// symlink or NTFS junction), using a zero-lock single-entry fast path backed by the
    /// [`RootDir`]-wide shared folder cache.
    #[cfg(not(unix))]
    fn folder_inside(&mut self, folder: &str) -> bool {
        if folder.is_empty() {
            return true;
        }
        if let Some((ref last, inside)) = self.last_folder
            && last == folder
        {
            return inside;
        }
        let inside = self.folders.inside(self.root, folder);
        match &mut self.last_folder {
            Some((last, cached)) => {
                last.clear();
                last.push_str(folder);
                *cached = inside;
            }
            None => self.last_folder = Some((folder.to_owned(), inside)),
        }
        inside
    }

    /// Reuses `self.path_buf` to build `self.root.join(rel)` without allocating per file.
    /// On Windows, pushes `/` segments separately so verbatim `\\?\` paths use native `\`
    /// separators throughout.
    #[cfg(not(unix))]
    fn joined_path(&mut self, rel: &str) -> &Path {
        self.path_buf.clear();
        self.path_buf.push(self.root);
        if !rel.is_empty() {
            #[cfg(windows)]
            for part in rel.split('/') {
                self.path_buf.push(part);
            }
            #[cfg(not(windows))]
            self.path_buf.push(rel);
        }
        &self.path_buf
    }

    /// Opens a plain regular file inside the project once, returning it with the metadata of
    /// that same open handle. The folders are checked by [`SharedFolders`]; the link, junction
    /// and file-type checks then use the very handle that is read, so nothing can be swapped in
    /// between a check and the open. On Windows every path-based call costs a full
    /// `CreateFileW` (often 100 µs or more with antivirus filters), so this halves the opens per
    /// file compared with a `symlink_metadata` check followed by an open. The stamp built from
    /// this metadata matches the one [`Self::stat_regular`] builds for an unchanged closed file.
    #[cfg(not(unix))]
    fn open_plain(&mut self, path: &str) -> Option<(fs::File, fs::Metadata)> {
        if !self.folder_inside(folder_of(path)) {
            return None;
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN);
        }
        let file = options.open(self.joined_path(path)).ok()?;
        let metadata = file.metadata().ok()?;
        is_plain_file(&metadata).then_some((file, metadata))
    }

    /// Stats a regular file inside the project without opening it, for cache validation.
    ///
    /// On Windows, enumerates each verified parent folder once via `read_dir` (`FindFirstFileExW`)
    /// so every file in that folder gets its [`FileStamp`] in a single directory scan rather than
    /// issuing one `CreateFileW` per file (~30x faster on 5,000-file repositories). Reparse points
    /// (symlinks/junctions) and non-regular files are filtered out via [`is_plain_file`].
    pub fn stat_regular(&mut self, path: &str) -> Option<FileStamp> {
        #[cfg(unix)]
        {
            let (folder, name) = split_path(path);
            let dirfd = self.enter(folder)?;
            let stat = rustix::fs::statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            FileStamp::from_unix_stat(&stat)
        }
        #[cfg(not(unix))]
        {
            let (folder, name) = split_path(path);
            if !self.folder_inside(folder) {
                return None;
            }
            if self.stat_dir.as_deref() != Some(folder) {
                self.stat_entries.clear();
                self.joined_path(folder);
                if let Ok(entries) = fs::read_dir(&self.path_buf) {
                    for entry in entries.flatten() {
                        if let Some(file_name) = entry.file_name().to_str()
                            && let Ok(meta) = entry.metadata()
                            && is_plain_file(&meta)
                        {
                            self.stat_entries
                                .insert(file_name.to_owned(), FileStamp::from_metadata(&meta));
                        }
                    }
                    match &mut self.stat_dir {
                        Some(cached) => {
                            cached.clear();
                            cached.push_str(folder);
                        }
                        None => self.stat_dir = Some(folder.to_owned()),
                    }
                } else {
                    self.stat_dir = None;
                    return regular_file_stamped(self.joined_path(path));
                }
            }
            self.stat_entries.get(name).copied()
        }
    }

    /// Opens, stats, and reads a regular file on a cache miss in one open without re-statting the
    /// path, reserving its bytes from `budget` (or using `pre_reserved` if the caller already
    /// reserved from `budget` for this file). Returns `(stamp, granted_limit, outcome)`.
    pub fn read_regular_stamped(
        &mut self,
        path: &str,
        budget: &ReadBudget,
        pre_reserved: Option<usize>,
        bytes: &mut Vec<u8>,
    ) -> Option<(FileStamp, usize, ReadOutcome)> {
        #[cfg(unix)]
        {
            let fd = self.open_regular(path)?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            let stamp = FileStamp::from_unix_stat(&stat)?;
            if stamp.size > MAX_FILE_BYTES {
                return Some((stamp, 0, ReadOutcome::Oversized));
            }
            let limit = pre_reserved.unwrap_or_else(|| {
                budget.reserve(usize::try_from(stamp.size).unwrap_or(MAX_FILE_BYTES as usize))
            });
            let wanted = usize::try_from(stamp.size.min(limit as u64)).unwrap_or(limit);
            read_known_size(&fs::File::from(fd), wanted, bytes).ok()?;
            let outcome = if memchr::memchr(0, bytes).is_some() {
                ReadOutcome::Binary
            } else {
                ReadOutcome::Text
            };
            Some((stamp, limit, outcome))
        }
        #[cfg(not(unix))]
        {
            let (file, metadata) = self.open_plain(path)?;
            let stamp = FileStamp::from_metadata(&metadata);
            if stamp.size > MAX_FILE_BYTES {
                return Some((stamp, 0, ReadOutcome::Oversized));
            }
            let limit = pre_reserved.unwrap_or_else(|| {
                budget.reserve(usize::try_from(stamp.size).unwrap_or(MAX_FILE_BYTES as usize))
            });
            let wanted = usize::try_from(stamp.size.min(limit as u64)).unwrap_or(limit);
            read_known_size(&file, wanted, bytes).ok()?;
            Some((stamp, limit, text_or_binary(bytes)))
        }
    }

    /// Reads a regular file up to [`MAX_FILE_BYTES`] through the same confined directory cursor
    /// used during indexing, returning its lossy UTF-8 text and byte count. Rejects symlinks,
    /// pipes/devices, and binary files containing a NUL byte.
    pub fn reread_text(&mut self, path: &str) -> Option<(String, u64)> {
        #[cfg(unix)]
        let bytes = {
            let fd = self.open_regular(path)?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            let size = u64::try_from(stat.st_size).ok()?;
            let wanted = usize::try_from(size.min(MAX_FILE_BYTES)).unwrap_or(0);
            let mut bytes = Vec::new();
            read_known_size(&fs::File::from(fd), wanted, &mut bytes).ok()?;
            bytes
        };
        #[cfg(not(unix))]
        let bytes = {
            let (file, metadata) = self.open_plain(path)?;
            let wanted = usize::try_from(metadata.len().min(MAX_FILE_BYTES)).unwrap_or(0);
            let mut bytes = Vec::new();
            read_known_size(&file, wanted, &mut bytes).ok()?;
            bytes
        };
        if memchr::memchr(0, &bytes).is_some() {
            return None;
        }
        let read = bytes.len() as u64;
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        Some((text, read))
    }
}

/// Reads up to `wanted` bytes of `file` into `bytes`, whose length ends as the number read.
///
/// The caller already knows the size from `fstat`, so this reads straight into a buffer of that
/// size: usually one `read` call per file, where `Read::read_to_end` on a `Take` (which has no
/// size hint) reads in growing 8 KiB steps and needs two or more. `resize` only zero-fills bytes
/// past the buffer's previous length, and each worker reuses its buffer, so that cost is small.
/// A file that shrinks while being read ends early; one that grows is cut at `wanted`.
fn read_known_size(mut file: &fs::File, wanted: usize, bytes: &mut Vec<u8>) -> io::Result<()> {
    bytes.resize(wanted, 0);
    let mut filled = 0;
    while filled < wanted {
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                bytes.truncate(filled);
                return Err(error);
            }
        }
    }
    bytes.truncate(filled);
    Ok(())
}

/// Text unless the bytes hold a NUL byte, the mark of a binary file.
#[cfg(not(unix))]
#[inline]
fn text_or_binary(bytes: &[u8]) -> ReadOutcome {
    if memchr::memchr(0, bytes).is_some() {
        ReadOutcome::Binary
    } else {
        ReadOutcome::Text
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    Text,
    Binary,
    Oversized,
}

/// Which folders of a project really are inside it: folders, and no part of them a link or
/// junction. Shared across worker threads on non-Unix platforms (Unix uses `DirCursor` with
/// `openat(O_DIRECTORY | O_NOFOLLOW)`).
#[cfg(not(unix))]
#[derive(Default)]
struct SharedFolders {
    known: RwLock<FxHashMap<String, bool>>,
}

#[cfg(not(unix))]
impl SharedFolders {
    fn inside(&self, root: &Path, folder: &str) -> bool {
        if folder.is_empty() {
            return true;
        }
        {
            let map = self.known.read().unwrap_or_else(|err| err.into_inner());
            if let Some(&inside) = map.get(folder) {
                return inside;
            }
        }
        let inside = self.inside(root, folder_of(folder))
            && fs::symlink_metadata(join_native(root, folder))
                .is_ok_and(|metadata| is_plain_dir(&metadata));
        self.known
            .write()
            .unwrap_or_else(|err| err.into_inner())
            .insert(folder.to_owned(), inside);
        inside
    }
}

/// Joins a slash-separated relative path onto `root`, using native `\` separators on Windows
/// so verbatim `\\?\` paths remain normalized.
#[cfg(not(unix))]
fn join_native(root: &Path, rel: &str) -> PathBuf {
    let mut path = PathBuf::with_capacity(root.as_os_str().len() + 1 + rel.len());
    path.push(root);
    #[cfg(windows)]
    for part in rel.split('/') {
        path.push(part);
    }
    #[cfg(not(windows))]
    path.push(rel);
    path
}

/// Fallback single-path metadata stamp when `read_dir` is unavailable for a verified folder.
#[cfg(not(unix))]
fn regular_file_stamped(full: &Path) -> Option<FileStamp> {
    let metadata = fs::symlink_metadata(full).ok()?;
    is_plain_file(&metadata).then(|| FileStamp::from_metadata(&metadata))
}

/// `work` done for every item (with its index), keeping `Some` results in the order of `items`,
/// on up to [`MAX_THREADS`] threads with guided self-scheduling. Merging chunk slices directly
/// avoids intermediate `Vec<Option<R>>` copies.
pub(crate) fn parallel_filter_map_indexed<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> Option<R> + Sync,
) -> Vec<R> {
    parallel_filter_map_with_threads(items, MAX_THREADS, state, work)
}

/// Like [`parallel_filter_map_indexed`], capped at [`MAX_IO_THREADS`] for filesystem-heavy passes.
pub(crate) fn parallel_filter_map_io<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> Option<R> + Sync,
) -> Vec<R> {
    parallel_filter_map_with_threads(items, MAX_IO_THREADS, state, work)
}

fn parallel_filter_map_with_threads<T: Sync, S, R: Send>(
    items: &[T],
    max_threads: usize,
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> Option<R> + Sync,
) -> Vec<R> {
    let threads = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(max_threads)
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

/// Like [`parallel_indexed`], capped at [`MAX_IO_THREADS`] for filesystem-heavy passes.
pub(crate) fn parallel_indexed_io<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize, &T) -> R + Sync,
) -> Vec<R> {
    parallel_filter_map_io(items, state, |state, index, item| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_regular_matches_read_regular_stamped_and_detects_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("a/b")).expect("dirs");
        fs::write(root.join("root.rs"), "pub fn r() {}\n").expect("root.rs");
        fs::write(root.join("a/one.rs"), "pub fn one() {}\n").expect("one.rs");
        fs::write(root.join("a/b/two.rs"), "pub fn two() {}\n").expect("two.rs");

        let root_dir = RootDir::open(root).expect("root_dir");
        let budget = ReadBudget::new(3, 1024 * 1024, 2048);
        let mut cursor = root_dir.cursor();
        let mut buf = Vec::new();

        for rel in ["a/b/two.rs", "a/one.rs", "root.rs"] {
            let (read_stamp, _, outcome) = cursor
                .read_regular_stamped(rel, &budget, None, &mut buf)
                .expect("read_regular_stamped");
            assert_eq!(outcome, ReadOutcome::Text);
            let stat_stamp = cursor.stat_regular(rel).expect("stat_regular");
            assert!(
                read_stamp.matches(&stat_stamp),
                "stamp mismatch for {rel}: read={read_stamp:?} stat={stat_stamp:?}"
            );
        }

        // Editing a file changes the stamp seen by a fresh cursor (as on the next Workspace turn).
        let before = root_dir
            .cursor()
            .stat_regular("a/one.rs")
            .expect("before edit");
        fs::write(root.join("a/one.rs"), "pub fn one_updated() -> u32 { 1 }\n").expect("rewrite");
        let after = root_dir
            .cursor()
            .stat_regular("a/one.rs")
            .expect("after edit");
        assert!(!before.matches(&after));

        // Deleting a file makes stat_regular return None.
        fs::remove_file(root.join("a/one.rs")).expect("remove");
        assert!(root_dir.cursor().stat_regular("a/one.rs").is_none());
    }

    #[test]
    fn read_budget_strictly_bounds_total_bytes_even_at_250k_files() {
        let total_cap = 256 * 1024 * 1024;
        let files = 250_000;
        let budget = ReadBudget::new(files, total_cap, 2048);
        let mut granted: usize = 0;
        for _ in 0..files {
            granted += budget.reserve(MAX_FILE_BYTES as usize);
        }
        assert!(
            granted <= total_cap,
            "granted {granted} exceeded total_cap {total_cap}"
        );
        assert!(granted > 0);

        // Even when created for 1 tracked file and reused across 249,999 untracked files, total
        // bytes granted across tracked + untracked combined must still stay <= total_cap.
        let mixed = ReadBudget::new(1, total_cap, 2048);
        let mut mixed_granted: usize = 0;
        for _ in 0..files {
            mixed_granted += mixed.reserve(MAX_FILE_BYTES as usize);
        }
        assert!(
            mixed_granted <= total_cap,
            "mixed tracked+untracked granted {mixed_granted} exceeded total_cap {total_cap}"
        );
        assert_eq!(mixed_granted, total_cap);

        // On normal repos whose readable bytes fit inside total_cap, every file gets full size.
        let small = ReadBudget::new(5_000, total_cap, 2048);
        for _ in 0..5_000 {
            assert_eq!(small.reserve(4096), 4096);
        }
    }

    #[test]
    fn fuzz_dir_cursor_stat_and_read_stay_consistent_across_random_mutations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let rels = [
            "top.rs",
            "a/one.rs",
            "a/two.rs",
            "a/deep/three.rs",
            "b/four.rs",
            "b/five.bin",
        ];
        for rel in rels {
            let full = root.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, format!("// init {rel}\n")).expect("init write");
        }

        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut present = [true; 6];
        let mut binary = [false; 6];
        let budget = ReadBudget::new(rels.len(), 1024 * 1024, 2048);

        for step in 0..64 {
            let idx = (next_u64() as usize) % rels.len();
            let full = root.join(rels[idx]);
            match next_u64() % 4 {
                0 => {
                    // Delete file.
                    if present[idx] {
                        fs::remove_file(&full).expect("remove");
                        present[idx] = false;
                        binary[idx] = false;
                    }
                }
                1 => {
                    // Write variable-length UTF-8 text (including CRLF).
                    let reps = 1 + ((next_u64() as usize) % 24);
                    let content =
                        format!("pub fn step_{step}_{idx}() -> u64 {{ {reps} }}\r\n").repeat(reps);
                    fs::write(&full, content).expect("write text");
                    present[idx] = true;
                    binary[idx] = false;
                }
                2 => {
                    // Write binary payload containing NUL bytes.
                    let mut raw = format!("bin_{step}_{idx}").into_bytes();
                    raw.push(0);
                    raw.extend_from_slice(&[0xff, 0xfe, (step & 0xff) as u8]);
                    fs::write(&full, raw).expect("write binary");
                    present[idx] = true;
                    binary[idx] = true;
                }
                _ => {
                    // Atomic rename replacement.
                    let tmp = root.join(format!("tmp_{step}_{idx}.part"));
                    fs::write(&tmp, format!("pub fn renamed_{step}_{idx}() {{}}\n"))
                        .expect("write tmp");
                    fs::rename(&tmp, &full).expect("rename");
                    present[idx] = true;
                    binary[idx] = false;
                }
            }

            let root_dir = RootDir::open(root).expect("RootDir::open");
            let mut stat_cursor = root_dir.cursor();
            let mut read_cursor = root_dir.cursor();
            let mut buf = Vec::new();
            for (i, rel) in rels.iter().enumerate() {
                let st = stat_cursor.stat_regular(rel);
                let rd = read_cursor.read_regular_stamped(rel, &budget, None, &mut buf);
                if !present[i] {
                    assert!(st.is_none(), "step {step}: deleted {rel} should not stat");
                    assert!(rd.is_none(), "step {step}: deleted {rel} should not read");
                } else {
                    let st = st.expect("present file must stat");
                    let (rd_stamp, _, outcome) = rd.expect("present file must read");
                    assert!(
                        st.matches(&rd_stamp),
                        "step {step}: stamp mismatch for {rel}: stat={st:?} read={rd_stamp:?}"
                    );
                    let expected = if binary[i] {
                        ReadOutcome::Binary
                    } else {
                        ReadOutcome::Text
                    };
                    assert_eq!(outcome, expected, "step {step}: outcome mismatch for {rel}");
                }
            }
        }
    }
}
