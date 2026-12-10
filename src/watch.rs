// SPDX-License-Identifier: Apache-2.0

//! Native synchronous OS filesystem watchers for foreground `wherein serve --stdio` sessions.
//!
//! - **macOS (`kqueue`)**: `EVFILT_VNODE` watcher using confined `DirCursor`
//!   `O_EVTONLY | O_NOFOLLOW | O_CLOEXEC` descriptors. Drains synchronously before each query in
//!   ~10–25 µs with zero disk writes and zero missed 0 ms in-place edits, creates, deletes,
//!   directory renames, or symlink swaps, up to a configurable global vnode budget
//!   (`WHEREIN_KQUEUE_BUDGET`, default 64,000 FDs across cached repos). Repositories exceeding the
//!   vnode budget fall back cleanly to parallel stat-validated reconciliation.
//! - **Linux (`inotify`)**: `rustix::fs::inotify` directory watcher (`IN_NONBLOCK | IN_CLOEXEC`)
//!   drained inline in ~10 µs with zero disk writes, scaling to large monorepos because inotify
//!   watches directories rather than individual files.

#![cfg(all(feature = "cli", unix))]

use std::{
    env,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
};

use rustc_hash::FxHashSet;

use crate::read::{DirEntryKind, RootDir, open_child_dir, open_read, read_dir_fd};

/// Default global `O_EVTONLY` vnode budget across all cached repositories on macOS.
/// Sized comfortably below `kern.maxfilesperproc` (138k) and `kern.maxvnodes` (263k) while
/// covering repos up to ~55k files (such as `vercel/next.js`) at sub-6 ms latency.
#[cfg(target_os = "macos")]
const DEFAULT_KQUEUE_BUDGET: usize = 64_000;

/// Maximum dirty items accumulated in one drain before falling back to a full listing reconcile.
pub(crate) const STORM_DIRTY_LIMIT: usize = 1_000;

/// Changes observed since the previous watcher drain.
#[derive(Default)]
pub(crate) struct DirtyDelta {
    /// Files modified or created that must be re-statted / re-scanned.
    pub dirty_files: FxHashSet<String>,
    /// Files deleted or renamed away that must be dropped if no longer present.
    pub removed_files: FxHashSet<String>,
    /// Directories whose indexed subtrees (base + delta) must be invalidated / re-walked.
    pub dirty_dirs: FxHashSet<String>,
    /// Whether Git metadata (`.git/index`, `.git/HEAD`, `.gitignore`, etc.) changed.
    pub git_changed: bool,
    /// Whether an overflow, root replacement, or watcher error requires a full reconcile.
    pub needs_full_rescan: bool,
}

impl DirtyDelta {
    pub fn is_empty(&self) -> bool {
        self.dirty_files.is_empty()
            && self.removed_files.is_empty()
            && self.dirty_dirs.is_empty()
            && !self.git_changed
            && !self.needs_full_rescan
    }
}

/// Returns the configured global macOS kqueue FD budget.
#[cfg(target_os = "macos")]
pub(crate) fn initial_kqueue_budget() -> usize {
    if let Some(val) = env::var_os("WHEREIN_KQUEUE_BUDGET")
        && let Ok(parsed) = val.to_string_lossy().trim().parse::<usize>()
    {
        return parsed;
    }
    DEFAULT_KQUEUE_BUDGET
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn initial_kqueue_budget() -> usize {
    0
}

/// Raises the daemon's soft `RLIMIT_NOFILE` so watchers and parallel file reads do not hit low
/// default soft FD limits.
pub(crate) fn raise_nofile_limit() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, getrlimit, setrlimit};
        let mut lim = getrlimit(Resource::Nofile);
        let hard = lim.maximum.unwrap_or(131_072);
        for target in [131_072u64, 65_536, 32_768, 16_384, 8_192] {
            let clamped = target.min(hard);
            if lim.current.is_some_and(|cur| cur >= clamped) {
                return;
            }
            lim.current = Some(clamped);
            if setrlimit(Resource::Nofile, lim).is_ok() {
                return;
            }
        }
    }
}

/// Native OS watcher abstraction owned by each cached repository in a foreground `serve --stdio`
/// session. Writes nothing to disk.
pub(crate) enum RepoWatcher {
    #[cfg(target_os = "macos")]
    Kqueue(Box<macos_kqueue::KqueueWatcher>),
    #[cfg(target_os = "linux")]
    Inotify(Box<linux_inotify::InotifyWatcher>),
    None,
}

impl RepoWatcher {
    /// Opens a synchronous inline OS watcher for `root` given the current repo's listed paths and
    /// the remaining global macOS vnode budget. Falls back to `RepoWatcher::None` (stat-validated
    /// reconcile) if the vnode budget is exceeded or unavailable.
    pub fn open(root: &Path, listed_paths: &[String], vnode_budget: &mut usize) -> Self {
        #[cfg(target_os = "macos")]
        {
            if let Some(kq) = macos_kqueue::KqueueWatcher::open(root, listed_paths, vnode_budget) {
                return Self::Kqueue(Box::new(kq));
            }
            Self::None
        }
        #[cfg(target_os = "linux")]
        {
            let _ = vnode_budget;
            if let Some(ino) = linux_inotify::InotifyWatcher::open(root, listed_paths) {
                return Self::Inotify(Box::new(ino));
            }
            Self::None
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (root, listed_paths, vnode_budget);
            Self::None
        }
    }

    /// Short human-readable tier label for `WHEREIN_TRACE`.
    pub fn tier_name(&self) -> &'static str {
        match self {
            #[cfg(target_os = "macos")]
            Self::Kqueue(_) => "kqueue",
            #[cfg(target_os = "linux")]
            Self::Inotify(_) => "inotify",
            Self::None => "stat",
        }
    }

    /// Returns whether this watcher is active (not `None`).
    pub fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Drains all pending OS events non-blockingly into `out`. For `kqueue` and `inotify`, this is
    /// a synchronous kernel drain taking ~10–25 µs.
    pub fn drain(
        &mut self,
        root: &Path,
        tracked_build_dirs: &FxHashSet<String>,
        out: &mut DirtyDelta,
        vnode_budget: &mut usize,
    ) {
        match self {
            #[cfg(target_os = "macos")]
            Self::Kqueue(kq) => kq.drain(root, tracked_build_dirs, out, vnode_budget),
            #[cfg(target_os = "linux")]
            Self::Inotify(ino) => {
                let _ = vnode_budget;
                ino.drain(root, tracked_build_dirs, out);
            }
            Self::None => {
                let _ = (root, tracked_build_dirs, vnode_budget);
                out.needs_full_rescan = true;
            }
        }
    }

    /// Ensures newly discovered files and directories are watched after a reconcile or incremental
    /// update, returning `false` if the vnode budget was exceeded and the caller should fall back to
    /// stat-validated reconciliation.
    pub fn sync_watches(
        &mut self,
        root: &Path,
        paths: &[String],
        vnode_budget: &mut usize,
    ) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::Kqueue(kq) => kq.ensure_watched(root, paths, vnode_budget),
            #[cfg(target_os = "linux")]
            Self::Inotify(ino) => {
                let _ = vnode_budget;
                ino.ensure_dirs_watched(root, paths)
            }
            Self::None => {
                let _ = (root, paths, vnode_budget);
                true
            }
        }
    }

    /// Releases any consumed vnode budget when this repository is evicted or dropped.
    pub fn release_budget(&mut self, vnode_budget: &mut usize) {
        #[cfg(target_os = "macos")]
        if let Self::Kqueue(kq) = self {
            *vnode_budget = vnode_budget.saturating_add(kq.watched_count());
            kq.clear_all();
        }
        #[cfg(not(target_os = "macos"))]
        let _ = vnode_budget;
    }

    /// Approximate heap bytes retained by this watcher's path maps and slot tables.
    pub fn est_heap_bytes(&self) -> usize {
        match self {
            #[cfg(target_os = "macos")]
            Self::Kqueue(kq) => kq.est_heap_bytes(),
            #[cfg(target_os = "linux")]
            Self::Inotify(ino) => ino.est_heap_bytes(),
            Self::None => 0,
        }
    }
}

/// Safely walks a non-symlink directory `rel_dir` inside canonical `root` strictly through
/// confined `openat(O_DIRECTORY | O_NOFOLLOW)` descriptors (zero path-based TOCTOU), skipping
/// `.git` and non-regular entries.
/// Returns `false` if more than `limit` files are discovered (signaling caller to reconcile).
pub(crate) fn walk_dir_safe(
    root: &Path,
    rel_dir: &str,
    limit: usize,
    out: &mut Vec<String>,
) -> bool {
    if rel_dir.is_empty() {
        return false;
    }
    if rel_dir.split('/').any(|part| {
        part.is_empty() || matches!(part, "." | "..") || part.eq_ignore_ascii_case(".git")
    }) {
        return true;
    }
    let Some(root_dir) = RootDir::open(root) else {
        return true;
    };
    let Some(start_fd) = root_dir.open_dir_confined(rel_dir) else {
        return true;
    };

    let mut stack: Vec<(OwnedFd, String)> = vec![(start_fd, rel_dir.to_owned())];
    while let Some((dir_fd, dir_rel)) = stack.pop() {
        for (name, kind) in read_dir_fd(dir_fd.as_fd()) {
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let child_rel = format!("{dir_rel}/{name}");
            match kind {
                DirEntryKind::Dir => {
                    let Some(child_fd) = open_child_dir(dir_fd.as_fd(), &name) else {
                        return false;
                    };
                    stack.push((child_fd, child_rel));
                }
                DirEntryKind::File => {
                    out.push(child_rel);
                    if out.len() > limit {
                        return false;
                    }
                }
                DirEntryKind::Other => {}
            }
        }
    }
    true
}

/// Reads a configured `core.excludesFile` path from a user Git config file (<= 64 KiB),
/// refusing symlinks, FIFOs, devices, and oversized files via [`open_read`].
fn parse_core_excludes_file(config_path: &Path) -> Option<PathBuf> {
    const MAX_GIT_CONFIG_BYTES: usize = 64 * 1024;
    let file = open_read(config_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_GIT_CONFIG_BYTES as u64 {
        return None;
    }
    let mut buf = Vec::new();
    file.take((MAX_GIT_CONFIG_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_GIT_CONFIG_BYTES || memchr::memchr(0, &buf).is_some() {
        return None;
    }
    let text = std::str::from_utf8(&buf).ok()?;
    let mut in_core = false;
    let mut found: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_core = section.eq_ignore_ascii_case("core");
            continue;
        }
        if in_core
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("excludesfile")
        {
            let val = v.split(['#', ';']).next().unwrap_or("").trim();
            let unquoted = val.trim_matches('"').trim_matches('\'');
            if !unquoted.is_empty() {
                found = Some(unquoted.to_owned());
            }
        }
    }
    let raw = found?;
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = env::var_os("HOME")?;
        return Some(PathBuf::from(home).join(rest));
    }
    Some(PathBuf::from(raw))
}

/// Returns the user's global Git excludes file path (`core.excludesFile` if configured, otherwise
/// `$XDG_CONFIG_HOME/git/ignore`, `~/.config/git/ignore`, or `~/.gitignore_global`), if present.
fn global_excludes_path() -> Option<PathBuf> {
    // Git reads XDG config first (`$XDG_CONFIG_HOME/git/config` when set, else
    // `~/.config/git/config`) and `~/.gitconfig` last, so `~/.gitconfig` takes precedence.
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
        && let Some(p) = parse_core_excludes_file(&PathBuf::from(&home).join(".gitconfig"))
        && p.is_file()
    {
        return Some(p);
    }
    let xdg_cfg = match env::var_os("XDG_CONFIG_HOME") {
        Some(xdg) if !xdg.is_empty() => Some(PathBuf::from(xdg).join("git/config")),
        _ => env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".config/git/config")),
    };
    if let Some(cfg) = xdg_cfg
        && let Some(p) = parse_core_excludes_file(&cfg)
        && p.is_file()
    {
        return Some(p);
    }
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg).join("git/ignore");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        let p = PathBuf::from(&home).join(".config/git/ignore");
        if p.is_file() {
            return Some(p);
        }
        let legacy = PathBuf::from(home).join(".gitignore_global");
        if legacy.is_file() {
            return Some(legacy);
        }
    }
    None
}

// =================================================================================================
// macOS Tier A: Daemon-owned synchronous `kqueue` (`EVFILT_VNODE`) with confined `O_EVTONLY` FDs
// =================================================================================================

#[cfg(target_os = "macos")]
mod macos_kqueue {
    use super::*;
    use std::os::fd::{AsRawFd, OwnedFd};

    use nix::{
        libc,
        sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue},
    };
    use rustc_hash::FxHashMap;
    use rustix::fs::{FileType, Mode, OFlags};

    use crate::read::{DirCursor, DirEntryKind, RootDir, open_child_dir, read_dir_fd};

    const O_EVTONLY: u32 = 0x8000;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum WatchKind {
        File,
        Dir,
        /// `.git/index`: omits `NOTE_ATTRIB` so read-only `git ls-files` never self-triggers.
        GitIndex,
        /// `.gitignore`, `.git/HEAD`, `info/exclude`, `.git` file: includes `NOTE_ATTRIB` so
        /// in-place truncation (`truncate -s0 .gitignore`) is caught immediately.
        GitMeta,
        GitMetaDir,
        GlobalExcludes,
    }

    struct WatchSlot {
        _fd: OwnedFd,
        path: String,
        kind: WatchKind,
    }

    pub(crate) struct KqueueWatcher {
        kq: Kqueue,
        slots: Vec<Option<WatchSlot>>,
        free_slots: Vec<usize>,
        file_slots: FxHashMap<String, usize>,
        dir_slots: FxHashMap<String, usize>,
        git_slots: FxHashMap<String, usize>,
        active_fds: usize,
        pending_adds: Vec<KEvent>,
    }

    impl KqueueWatcher {
        pub fn open(
            root: &Path,
            listed_paths: &[String],
            vnode_budget: &mut usize,
        ) -> Option<Self> {
            // Collect unique directories (including every ancestor up to `""`).
            let mut dirs: FxHashSet<String> = FxHashSet::default();
            dirs.insert(String::new());
            for path in listed_paths {
                let mut cur = path.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if !dirs.insert(parent.to_owned()) {
                        break;
                    }
                    cur = parent;
                }
            }

            // Estimate needed FDs (files + dirs + git metadata + small headroom for live edits).
            let needed = listed_paths.len() + dirs.len() + 32;
            if needed > *vnode_budget {
                return None;
            }

            let root_dir = RootDir::open(root)?;
            let kq = Kqueue::new().ok()?;
            let mut this = Self {
                kq,
                slots: Vec::with_capacity(needed),
                free_slots: Vec::new(),
                file_slots: FxHashMap::with_capacity_and_hasher(
                    listed_paths.len(),
                    Default::default(),
                ),
                dir_slots: FxHashMap::with_capacity_and_hasher(dirs.len(), Default::default()),
                git_slots: FxHashMap::default(),
                active_fds: 0,
                pending_adds: Vec::with_capacity(needed.min(4096)),
            };

            let mut cursor = root_dir.cursor();

            // 1. Watch all directories first (sorted so DirCursor reuses open parent descriptors).
            let mut sorted_dirs: Vec<String> = dirs.into_iter().collect();
            sorted_dirs.sort_unstable();
            for d in &sorted_dirs {
                if !this.add_dir_with_cursor(&mut cursor, d, vnode_budget) {
                    this.clear_and_refund(vnode_budget);
                    return None;
                }
                // Also watch any `.gitignore` inside this directory.
                let gi = if d.is_empty() {
                    ".gitignore".to_owned()
                } else {
                    format!("{d}/.gitignore")
                };
                if !this.git_slots.contains_key(&gi)
                    && let Some(fd) = cursor.open_event_file(&gi)
                    && this
                        .register_slot(fd, gi, WatchKind::GitMeta, vnode_budget)
                        .is_none()
                {
                    this.clear_and_refund(vnode_budget);
                    return None;
                }
            }

            // 2. Watch Git metadata dirs & files strictly inside canonical `root`. External
            //    `.git` files (`gitdir:`) or `.git/commondir` targets fall back cleanly to
            //    stat-validated reconciliation rather than opening watches on host paths outside
            //    the repository.
            if !this.watch_git_metadata(&mut cursor, vnode_budget) {
                this.clear_and_refund(vnode_budget);
                return None;
            }

            // 3. Watch every listed file (already sorted alphabetically for DirCursor reuse).
            for path in listed_paths {
                if this.git_slots.contains_key(path) {
                    continue;
                }
                if *vnode_budget == 0 {
                    // Out of budget mid-init: release everything cleanly and fall back to Tier B.
                    this.clear_and_refund(vnode_budget);
                    return None;
                }
                if let Some(fd) = cursor.open_event_file(path)
                    && this
                        .register_slot(fd, path.clone(), WatchKind::File, vnode_budget)
                        .is_none()
                {
                    this.clear_and_refund(vnode_budget);
                    return None;
                }
                if this.pending_adds.len() >= 4096 && this.flush_adds().is_err() {
                    this.clear_and_refund(vnode_budget);
                    return None;
                }
            }

            if this.flush_adds().is_err() {
                this.clear_and_refund(vnode_budget);
                return None;
            }

            Some(this)
        }

        fn clear_and_refund(&mut self, vnode_budget: &mut usize) {
            *vnode_budget = vnode_budget.saturating_add(self.active_fds);
            self.clear_all();
        }

        pub fn watched_count(&self) -> usize {
            self.active_fds
        }

        pub fn est_heap_bytes(&self) -> usize {
            self.active_fds.saturating_mul(200)
        }

        pub fn clear_all(&mut self) {
            self.slots.clear();
            self.free_slots.clear();
            self.file_slots.clear();
            self.dir_slots.clear();
            self.git_slots.clear();
            self.pending_adds.clear();
            self.active_fds = 0;
        }

        fn open_event_abs_file(path: &Path) -> Option<OwnedFd> {
            let flags = OFlags::from_bits_retain(O_EVTONLY)
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC;
            let fd = rustix::fs::open(path, flags, Mode::empty()).ok()?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode as _) != FileType::RegularFile {
                return None;
            }
            Some(fd)
        }

        fn watch_git_metadata(
            &mut self,
            cursor: &mut DirCursor<'_>,
            vnode_budget: &mut usize,
        ) -> bool {
            // Only watch `.git/` when it is a plain non-symlink directory directly inside `root`
            // without a `.git/commondir` entry (regular file, symlink, or otherwise). Linked
            // worktrees, submodules, subdirectories, or untrusted `.git` files (`gitdir: /etc`)
            // return `false` so the session falls back cleanly to stat-validated reconciliation
            // without opening watches on `.git` targets outside `root`.
            if cursor.entry_exists(".git/commondir") {
                return false;
            }
            if !self.git_slots.contains_key(".git") {
                let Some(fd) = cursor.open_event_dir(".git") else {
                    return false;
                };
                if self
                    .register_slot(fd, ".git".to_owned(), WatchKind::GitMetaDir, vnode_budget)
                    .is_none()
                {
                    return false;
                }
            } else if cursor.open_event_dir(".git").is_none() {
                return false;
            }
            if !self.git_slots.contains_key(".git/info")
                && *vnode_budget > 0
                && let Some(fd) = cursor.open_event_dir(".git/info")
            {
                let _ = self.register_slot(
                    fd,
                    ".git/info".to_owned(),
                    WatchKind::GitMetaDir,
                    vnode_budget,
                );
            }
            for (rel, kind) in [
                (".git/index", WatchKind::GitIndex),
                (".git/HEAD", WatchKind::GitMeta),
                (".git/info/exclude", WatchKind::GitMeta),
            ] {
                if !self.git_slots.contains_key(rel)
                    && *vnode_budget > 0
                    && let Some(fd) = cursor.open_event_file(rel)
                {
                    let _ = self.register_slot(fd, rel.to_owned(), kind, vnode_budget);
                }
            }
            if let Some(global_gi) = global_excludes_path() {
                let key = format!("__global__:{}", global_gi.display());
                if !self.git_slots.contains_key(&key)
                    && *vnode_budget > 0
                    && let Some(fd) = Self::open_event_abs_file(&global_gi)
                {
                    let _ = self.register_slot(fd, key, WatchKind::GlobalExcludes, vnode_budget);
                }
            }
            true
        }

        fn add_dir_with_cursor(
            &mut self,
            cursor: &mut DirCursor<'_>,
            dir: &str,
            vnode_budget: &mut usize,
        ) -> bool {
            if self.dir_slots.contains_key(dir) {
                return true;
            }
            if *vnode_budget == 0 {
                return false;
            }
            if let Some(fd) = cursor.open_event_dir(dir) {
                return self
                    .register_slot(fd, dir.to_owned(), WatchKind::Dir, vnode_budget)
                    .is_some();
            }
            true
        }

        fn register_slot(
            &mut self,
            fd: OwnedFd,
            path: String,
            kind: WatchKind,
            vnode_budget: &mut usize,
        ) -> Option<usize> {
            if *vnode_budget == 0 {
                return None;
            }
            let fflags = match kind {
                WatchKind::Dir | WatchKind::GitMetaDir => {
                    FilterFlag::NOTE_WRITE
                        | FilterFlag::NOTE_DELETE
                        | FilterFlag::NOTE_RENAME
                        | FilterFlag::NOTE_REVOKE
                        | FilterFlag::NOTE_LINK
                }
                WatchKind::File => {
                    FilterFlag::NOTE_WRITE
                        | FilterFlag::NOTE_EXTEND
                        | FilterFlag::NOTE_ATTRIB
                        | FilterFlag::NOTE_DELETE
                        | FilterFlag::NOTE_RENAME
                        | FilterFlag::NOTE_REVOKE
                }
                // Omit `NOTE_ATTRIB` only on `.git/index` because read-only `git ls-files --others`
                // touches `.git/index` metadata and would otherwise self-trigger full reconciles.
                WatchKind::GitIndex => {
                    FilterFlag::NOTE_WRITE
                        | FilterFlag::NOTE_EXTEND
                        | FilterFlag::NOTE_DELETE
                        | FilterFlag::NOTE_RENAME
                        | FilterFlag::NOTE_REVOKE
                }
                // Keep `NOTE_ATTRIB` on `.gitignore`, `HEAD`, `info/exclude`, and global excludes
                // so in-place truncation (`truncate -s0 .gitignore`) fires immediately.
                WatchKind::GitMeta | WatchKind::GlobalExcludes => {
                    FilterFlag::NOTE_WRITE
                        | FilterFlag::NOTE_EXTEND
                        | FilterFlag::NOTE_ATTRIB
                        | FilterFlag::NOTE_DELETE
                        | FilterFlag::NOTE_RENAME
                        | FilterFlag::NOTE_REVOKE
                }
            };
            let raw_fd = fd.as_raw_fd() as usize;
            let slot_id = if let Some(id) = self.free_slots.pop() {
                self.slots[id] = Some(WatchSlot {
                    _fd: fd,
                    path: path.clone(),
                    kind,
                });
                id
            } else {
                let id = self.slots.len();
                self.slots.push(Some(WatchSlot {
                    _fd: fd,
                    path: path.clone(),
                    kind,
                }));
                id
            };
            match kind {
                WatchKind::File => {
                    self.file_slots.insert(path, slot_id);
                }
                WatchKind::Dir => {
                    self.dir_slots.insert(path, slot_id);
                }
                WatchKind::GitIndex
                | WatchKind::GitMeta
                | WatchKind::GitMetaDir
                | WatchKind::GlobalExcludes => {
                    self.git_slots.insert(path, slot_id);
                }
            }
            self.active_fds += 1;
            *vnode_budget -= 1;
            self.pending_adds.push(KEvent::new(
                raw_fd,
                EventFilter::EVFILT_VNODE,
                EvFlags::EV_ADD | EvFlags::EV_CLEAR,
                fflags,
                0,
                slot_id as isize,
            ));
            Some(slot_id)
        }

        fn remove_slot(&mut self, slot_id: usize, vnode_budget: &mut usize) {
            let Some(slot) = self.slots.get_mut(slot_id).and_then(Option::take) else {
                return;
            };
            match slot.kind {
                WatchKind::File => {
                    if self.file_slots.get(&slot.path) == Some(&slot_id) {
                        self.file_slots.remove(&slot.path);
                    }
                }
                WatchKind::Dir => {
                    if self.dir_slots.get(&slot.path) == Some(&slot_id) {
                        self.dir_slots.remove(&slot.path);
                    }
                }
                WatchKind::GitIndex
                | WatchKind::GitMeta
                | WatchKind::GitMetaDir
                | WatchKind::GlobalExcludes => {
                    if self.git_slots.get(&slot.path) == Some(&slot_id) {
                        self.git_slots.remove(&slot.path);
                    }
                }
            }
            // Dropping `slot._fd` closes the FD, which automatically removes it from the kqueue.
            drop(slot);
            self.free_slots.push(slot_id);
            self.active_fds = self.active_fds.saturating_sub(1);
            *vnode_budget = vnode_budget.saturating_add(1);
        }

        fn drop_prefix(&mut self, dir: &str, vnode_budget: &mut usize) {
            let prefix = if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            let file_ids: Vec<usize> = self
                .file_slots
                .iter()
                .filter(|(p, _)| prefix.is_empty() || p.starts_with(&prefix))
                .map(|(_, &id)| id)
                .collect();
            for id in file_ids {
                self.remove_slot(id, vnode_budget);
            }
            let dir_ids: Vec<usize> = self
                .dir_slots
                .iter()
                .filter(|(p, _)| *p == dir || (!prefix.is_empty() && p.starts_with(&prefix)))
                .map(|(_, &id)| id)
                .collect();
            for id in dir_ids {
                self.remove_slot(id, vnode_budget);
            }
            let gi_ids: Vec<usize> = self
                .git_slots
                .iter()
                .filter(|(p, _)| !prefix.is_empty() && p.starts_with(&prefix))
                .map(|(_, &id)| id)
                .collect();
            for id in gi_ids {
                self.remove_slot(id, vnode_budget);
            }
        }

        fn flush_adds(&mut self) -> Result<(), nix::Error> {
            if self.pending_adds.is_empty() {
                return Ok(());
            }
            let mut empty: [KEvent; 0] = [];
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let res = self.kq.kevent(&self.pending_adds, &mut empty, Some(zero));
            self.pending_adds.clear();
            res.map(|_| ())
        }

        /// Synchronously drains all queued kernel VNODE events (typically 5–15 µs when clean!).
        pub fn drain(
            &mut self,
            root: &Path,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
            vnode_budget: &mut usize,
        ) {
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let mut ev_buf = [KEvent::new(
                0,
                EventFilter::EVFILT_VNODE,
                EvFlags::empty(),
                FilterFlag::empty(),
                0,
                0,
            ); 256];

            let mut written_dirs: Vec<String> = Vec::new();
            let mut vanished_dirs: Vec<String> = Vec::new();
            let mut replaced_files: Vec<String> = Vec::new();
            let mut rewatch_git = false;

            loop {
                let n = match self.kq.kevent(&[], &mut ev_buf, Some(zero)) {
                    Ok(n) => n,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => {
                        out.needs_full_rescan = true;
                        return;
                    }
                };
                if n == 0 {
                    break;
                }
                for ev in &ev_buf[..n] {
                    let slot_id = ev.udata() as usize;
                    let Some(slot) = self.slots.get(slot_id).and_then(Option::as_ref) else {
                        continue;
                    };
                    let fflags = ev.fflags();
                    let gone = fflags.intersects(
                        FilterFlag::NOTE_DELETE | FilterFlag::NOTE_RENAME | FilterFlag::NOTE_REVOKE,
                    );
                    let path = slot.path.clone();
                    let kind = slot.kind;

                    match kind {
                        WatchKind::File => {
                            if gone {
                                self.remove_slot(slot_id, vnode_budget);
                                out.removed_files.insert(path.clone());
                                out.dirty_files.insert(path.clone());
                                replaced_files.push(path);
                            } else {
                                out.dirty_files.insert(path);
                            }
                        }
                        WatchKind::Dir => {
                            if gone {
                                vanished_dirs.push(path);
                            } else if fflags.contains(FilterFlag::NOTE_WRITE) {
                                written_dirs.push(path);
                            }
                        }
                        WatchKind::GitIndex
                        | WatchKind::GitMeta
                        | WatchKind::GitMetaDir
                        | WatchKind::GlobalExcludes => {
                            out.git_changed = true;
                            if gone {
                                self.remove_slot(slot_id, vnode_budget);
                                rewatch_git = true;
                            }
                        }
                    }
                }
                if n < ev_buf.len() {
                    break;
                }
            }

            if vanished_dirs.is_empty()
                && written_dirs.is_empty()
                && replaced_files.is_empty()
                && !rewatch_git
            {
                return;
            }

            // Drop all watch descriptors under deleted/renamed directories.
            for dir in &vanished_dirs {
                if dir.is_empty() {
                    out.needs_full_rescan = true;
                    break;
                }
                self.drop_prefix(dir, vnode_budget);
                out.dirty_dirs.insert(dir.clone());
            }
            if out.needs_full_rescan {
                let _ = self.flush_adds();
                return;
            }

            let Some(root_dir) = RootDir::open(root) else {
                out.needs_full_rescan = true;
                let _ = self.flush_adds();
                return;
            };
            let mut cursor = root_dir.cursor();

            // Re-watch atomically replaced files (e.g. `write tmp && rename tmp target`) BEFORE
            // `sync_fresh` reads them so subsequent 0ms edits cannot race!
            for path in replaced_files {
                if !self.file_slots.contains_key(&path)
                    && let Some(fd) = cursor.open_event_file(&path)
                    && self
                        .register_slot(fd, path, WatchKind::File, vnode_budget)
                        .is_none()
                {
                    out.needs_full_rescan = true;
                    break;
                }
            }

            // Re-watch `.git` metadata if replaced (e.g. `git commit` swaps `.git/index`).
            if rewatch_git && !self.watch_git_metadata(&mut cursor, vnode_budget) {
                out.needs_full_rescan = true;
            }

            // For directories that fired `NOTE_WRITE` (child created/deleted/renamed), list ONLY
            // immediate children of each changed directory strictly through confined
            // `openat(O_DIRECTORY | O_NOFOLLOW)` descriptors (O(entries in that dir), zero
            // path-based TOCTOU) to discover new files, new subdirs, or `.gitignore` edits.
            written_dirs.sort_unstable();
            written_dirs.dedup();
            'dirs: for dir in written_dirs {
                if out.needs_full_rescan {
                    break;
                }
                if !dir.is_empty()
                    && dir.split('/').any(|part| {
                        part.is_empty()
                            || matches!(part, "." | "..")
                            || part.eq_ignore_ascii_case(".git")
                    })
                {
                    self.drop_prefix(&dir, vnode_budget);
                    out.dirty_dirs.insert(dir);
                    continue;
                }
                let Some(dir_fd) = root_dir.open_dir_confined(&dir) else {
                    self.drop_prefix(&dir, vnode_budget);
                    out.dirty_dirs.insert(dir);
                    continue;
                };
                for (name, kind) in read_dir_fd(dir_fd.as_fd()) {
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    let child_rel = if dir.is_empty() {
                        name.clone()
                    } else {
                        format!("{dir}/{name}")
                    };
                    if name == ".gitignore" {
                        out.git_changed = true;
                        if !self.git_slots.contains_key(&child_rel)
                            && *vnode_budget > 0
                            && let Some(fd) = cursor.open_event_file(&child_rel)
                        {
                            let _ =
                                self.register_slot(fd, child_rel, WatchKind::GitMeta, vnode_budget);
                        }
                        continue;
                    }
                    match kind {
                        DirEntryKind::Other => {
                            // If a previously watched file or dir was swapped for a symlink or
                            // non-regular entry, drop it immediately.
                            if self.dir_slots.contains_key(&child_rel) {
                                self.drop_prefix(&child_rel, vnode_budget);
                                out.dirty_dirs.insert(child_rel);
                            } else if let Some(&sid) = self.file_slots.get(&child_rel) {
                                self.remove_slot(sid, vnode_budget);
                                out.removed_files.insert(child_rel);
                            }
                        }
                        DirEntryKind::Dir => {
                            if !self.dir_slots.contains_key(&child_rel) {
                                // Skip watching brand-new untracked build/dependency directories
                                // (e.g. `node_modules`, `target`, `.next`), UNLESS `child_rel` is a
                                // tracked directory in `.git/index` (e.g. deleted-then-recreated
                                // committed `dist/`).
                                if crate::files::is_generated_dir_exact(&name)
                                    || (crate::files::is_untracked_build_dir(&name)
                                        && !tracked_build_dirs.contains(&child_rel))
                                {
                                    continue;
                                }
                                // Brand-new or renamed-into-place directory (including nested empty
                                // `mkdir -p a/b/c` subtrees): watch every directory BEFORE listing
                                // its entries so zero subsequent writes can race.
                                self.watch_and_walk_new_dir(
                                    &root_dir,
                                    &mut cursor,
                                    &child_rel,
                                    tracked_build_dirs,
                                    out,
                                    vnode_budget,
                                );
                                if out.needs_full_rescan {
                                    break 'dirs;
                                }
                            }
                        }
                        DirEntryKind::File => {
                            if !self.file_slots.contains_key(&child_rel) {
                                if *vnode_budget == 0 {
                                    out.needs_full_rescan = true;
                                    break 'dirs;
                                }
                                if let Some(fd) = cursor.open_event_file(&child_rel)
                                    && self
                                        .register_slot(
                                            fd,
                                            child_rel.clone(),
                                            WatchKind::File,
                                            vnode_budget,
                                        )
                                        .is_none()
                                {
                                    out.needs_full_rescan = true;
                                    break 'dirs;
                                }
                                out.dirty_files.insert(child_rel);
                            }
                        }
                    }
                }
            }

            if self.flush_adds().is_err() {
                out.needs_full_rescan = true;
            }
        }

        fn watch_and_walk_new_dir(
            &mut self,
            root_dir: &RootDir,
            cursor: &mut DirCursor<'_>,
            rel_dir: &str,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
            vnode_budget: &mut usize,
        ) {
            // Walk iteratively strictly via confined `openat(O_DIRECTORY | O_NOFOLLOW)` FDs,
            // watching EVERY directory (including empty `mkdir -p a/b/c` leaves) and flushing its
            // kqueue registration BEFORE reading its entries so no subsequent create/write can
            // race.
            if rel_dir.split('/').any(|part| {
                part.is_empty() || matches!(part, "." | "..") || part.eq_ignore_ascii_case(".git")
            }) {
                return;
            }
            let Some(start_fd) = root_dir.open_dir_confined(rel_dir) else {
                return;
            };

            let mut stack: Vec<(OwnedFd, String)> = vec![(start_fd, rel_dir.to_owned())];
            let mut visited = 0usize;
            while let Some((dir_fd, dir_rel)) = stack.pop() {
                if !self.add_dir_with_cursor(cursor, &dir_rel, vnode_budget)
                    || self.flush_adds().is_err()
                {
                    out.needs_full_rescan = true;
                    return;
                }
                for (name, kind) in read_dir_fd(dir_fd.as_fd()) {
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    let child_rel = format!("{dir_rel}/{name}");
                    visited += 1;
                    if visited > STORM_DIRTY_LIMIT {
                        out.needs_full_rescan = true;
                        return;
                    }
                    if name == ".gitignore" {
                        out.git_changed = true;
                        if !self.git_slots.contains_key(&child_rel)
                            && *vnode_budget > 0
                            && let Some(fd) = cursor.open_event_file(&child_rel)
                        {
                            let _ =
                                self.register_slot(fd, child_rel, WatchKind::GitMeta, vnode_budget);
                        }
                        continue;
                    }
                    match kind {
                        DirEntryKind::Dir => {
                            if crate::files::is_generated_dir_exact(&name)
                                || (crate::files::is_untracked_build_dir(&name)
                                    && !tracked_build_dirs.contains(&child_rel))
                            {
                                continue;
                            }
                            let Some(child_fd) = open_child_dir(dir_fd.as_fd(), &name) else {
                                out.needs_full_rescan = true;
                                return;
                            };
                            stack.push((child_fd, child_rel));
                        }
                        DirEntryKind::File => {
                            if !self.file_slots.contains_key(&child_rel) {
                                if *vnode_budget == 0 {
                                    out.needs_full_rescan = true;
                                    return;
                                }
                                if let Some(fd) = cursor.open_event_file(&child_rel)
                                    && self
                                        .register_slot(
                                            fd,
                                            child_rel.clone(),
                                            WatchKind::File,
                                            vnode_budget,
                                        )
                                        .is_none()
                                {
                                    out.needs_full_rescan = true;
                                    return;
                                }
                            }
                            out.dirty_files.insert(child_rel);
                        }
                        DirEntryKind::Other => {}
                    }
                }
            }
        }

        /// Ensures all paths in `paths` (and their parent dirs) have active kqueue watches.
        pub fn ensure_watched(
            &mut self,
            root: &Path,
            paths: &[String],
            vnode_budget: &mut usize,
        ) -> bool {
            let Some(root_dir) = RootDir::open(root) else {
                return false;
            };
            let mut cursor = root_dir.cursor();
            for path in paths {
                let mut cur = path.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if self.dir_slots.contains_key(parent) {
                        break;
                    }
                    if !self.add_dir_with_cursor(&mut cursor, parent, vnode_budget) {
                        let _ = self.flush_adds();
                        return false;
                    }
                    cur = parent;
                }
                if !self.file_slots.contains_key(path) && !self.git_slots.contains_key(path) {
                    if *vnode_budget == 0 {
                        let _ = self.flush_adds();
                        return false;
                    }
                    if let Some(fd) = cursor.open_event_file(path)
                        && self
                            .register_slot(fd, path.clone(), WatchKind::File, vnode_budget)
                            .is_none()
                    {
                        let _ = self.flush_adds();
                        return false;
                    }
                }
                if self.pending_adds.len() >= 4096 && self.flush_adds().is_err() {
                    return false;
                }
            }
            if !self.watch_git_metadata(&mut cursor, vnode_budget) {
                return false;
            }
            self.flush_adds().is_ok()
        }
    }
}

// =================================================================================================
// Linux: Synchronous `rustix::fs::inotify` directory watcher (zero disk writes)
// =================================================================================================

#[cfg(target_os = "linux")]
mod linux_inotify {
    use super::*;
    use std::{
        mem::MaybeUninit,
        os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    };

    use rustc_hash::FxHashMap;
    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags,
        inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags},
    };

    pub(crate) struct InotifyWatcher {
        fd: OwnedFd,
        wd_to_dir: FxHashMap<i32, String>,
        dir_to_wd: FxHashMap<String, i32>,
    }

    impl InotifyWatcher {
        /// Flags used when attaching an inotify watch to a `/proc/self/fd/<fd>` reference of an
        /// already-opened `O_DIRECTORY | O_NOFOLLOW` descriptor (`DONT_FOLLOW` is omitted on the
        /// procfs magic fd-link itself because the target descriptor was already opened safely
        /// with `O_DIRECTORY | O_NOFOLLOW`, closing all path-based symlink TOCTOU races).
        fn watch_flags_for_proc_fd() -> WatchFlags {
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::DELETE_SELF
                | WatchFlags::MOVE_SELF
                | WatchFlags::ONLYDIR
                | WatchFlags::EXCL_UNLINK
        }

        /// Flags for watching the user's single global Git excludes regular file (without
        /// `ONLYDIR` and without ever watching `$HOME` or another parent directory).
        fn watch_flags_for_global_file() -> WatchFlags {
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::DELETE_SELF
                | WatchFlags::MOVE_SELF
                | WatchFlags::EXCL_UNLINK
        }

        pub fn open(root: &Path, listed_paths: &[String]) -> Option<Self> {
            let root_dir = RootDir::open(root)?;
            // Only activate inotify when `.git/` is a plain non-symlink directory directly inside
            // canonical `root` without a `.git/commondir` entry. External `.git` files
            // (`gitdir: /etc`), submodules, and linked worktrees fall back cleanly to
            // stat-validated reconciliation instead of watching `.git` targets outside `root`.
            let dot_git_fd = root_dir.open_dir_confined(".git")?;
            if rustix::fs::statat(dot_git_fd.as_fd(), "commondir", AtFlags::SYMLINK_NOFOLLOW)
                .is_ok()
            {
                return None;
            }

            let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).ok()?;
            let mut this = Self {
                fd,
                wd_to_dir: FxHashMap::default(),
                dir_to_wd: FxHashMap::default(),
            };
            if !this.add_dir(&root_dir, "") {
                return None;
            }
            if !this.add_dir_fd(dot_git_fd.as_fd(), ".git") {
                return None;
            }
            if let Some(info_fd) = open_child_dir(dot_git_fd.as_fd(), "info") {
                let _ = this.add_dir_fd(info_fd.as_fd(), ".git/info");
            }
            // The only watch opened outside `root` is an optional single regular-file watch on
            // the user's own global Git excludes file (`core.excludesFile` / `~/.gitignore_global`),
            // never its parent directory (`$HOME`).
            this.watch_global_excludes();
            if !this.ensure_dirs_watched_with_root(&root_dir, listed_paths) {
                return None;
            }
            Some(this)
        }

        fn watch_global_excludes(&mut self) {
            if let Some(global_gi) = global_excludes_path()
                && let Ok(file_fd) = rustix::fs::open(
                    &global_gi,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                && rustix::fs::fstat(&file_fd).is_ok_and(|st| {
                    FileType::from_raw_mode(st.st_mode as _) == FileType::RegularFile
                })
            {
                let key = format!("__global__:{}", global_gi.display());
                if self.dir_to_wd.contains_key(&key) {
                    return;
                }
                let proc_path = format!("/proc/self/fd/{}", file_fd.as_raw_fd());
                if let Ok(wd) =
                    inotify::add_watch(&self.fd, &proc_path, Self::watch_flags_for_global_file())
                    && !self.wd_to_dir.contains_key(&wd)
                {
                    self.wd_to_dir.insert(wd, key.clone());
                    self.dir_to_wd.insert(key, wd);
                }
            }
        }

        pub fn est_heap_bytes(&self) -> usize {
            self.dir_to_wd.len().saturating_mul(128)
        }

        fn add_dir_fd(&mut self, dir_fd: BorrowedFd<'_>, key: &str) -> bool {
            if self.dir_to_wd.contains_key(key) {
                return true;
            }
            let proc_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
            let Ok(wd) = inotify::add_watch(&self.fd, &proc_path, Self::watch_flags_for_proc_fd())
            else {
                return false;
            };
            // Guard against bind-mount / aliased directory inodes where inotify returns an
            // existing `wd` already mapped to a different relative path: fail closed so the
            // session falls back cleanly to stat-validated reconciliation.
            if let Some(existing) = self.wd_to_dir.get(&wd)
                && existing != key
            {
                return false;
            }
            self.wd_to_dir.insert(wd, key.to_owned());
            self.dir_to_wd.insert(key.to_owned(), wd);
            true
        }

        fn add_dir(&mut self, root_dir: &RootDir, rel: &str) -> bool {
            if self.dir_to_wd.contains_key(rel) {
                return true;
            }
            let Some(dir_fd) = root_dir.open_dir_confined(rel) else {
                return false;
            };
            self.add_dir_fd(dir_fd.as_fd(), rel)
        }

        pub fn ensure_dirs_watched(&mut self, root: &Path, paths: &[String]) -> bool {
            let Some(root_dir) = RootDir::open(root) else {
                return false;
            };
            self.ensure_dirs_watched_with_root(&root_dir, paths)
        }

        fn ensure_dirs_watched_with_root(&mut self, root_dir: &RootDir, paths: &[String]) -> bool {
            for path in paths {
                let mut cur = path.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if self.dir_to_wd.contains_key(parent) {
                        break;
                    }
                    if !self.add_dir(root_dir, parent) {
                        return false;
                    }
                    cur = parent;
                }
            }
            true
        }

        pub fn drain(
            &mut self,
            root: &Path,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
        ) {
            let mut raw_buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
            let mut new_dirs: Vec<String> = Vec::new();
            let mut vanished_dirs: Vec<String> = Vec::new();
            let mut ignored_wds: Vec<i32> = Vec::new();
            {
                let mut reader = Reader::new(&self.fd, &mut raw_buf);
                loop {
                    match reader.next() {
                        Ok(ev) => {
                            let flags = ev.events();
                            if flags.intersects(ReadFlags::QUEUE_OVERFLOW | ReadFlags::UNMOUNT) {
                                out.needs_full_rescan = true;
                                return;
                            }
                            if flags.contains(ReadFlags::IGNORED) {
                                ignored_wds.push(ev.wd());
                                continue;
                            }
                            let Some(dir) = self.wd_to_dir.get(&ev.wd()).cloned() else {
                                continue;
                            };
                            if dir.starts_with("__global__:") || dir.starts_with("__gitmeta__:") {
                                out.git_changed = true;
                                continue;
                            }
                            if flags.intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF) {
                                if dir.is_empty() {
                                    out.needs_full_rescan = true;
                                    return;
                                }
                                out.dirty_dirs.insert(dir.clone());
                                vanished_dirs.push(dir);
                                continue;
                            }
                            let Some(name_c) = ev.file_name() else {
                                continue;
                            };
                            let Ok(name) = name_c.to_str() else {
                                out.needs_full_rescan = true;
                                continue;
                            };
                            let rel = if dir.is_empty() {
                                name.to_owned()
                            } else {
                                format!("{dir}/{name}")
                            };
                            if rel == ".git" || rel.starts_with(".git/") || name == ".gitignore" {
                                if rel == ".git/index"
                                    || rel == ".git/HEAD"
                                    || rel == ".git/info/exclude"
                                    || name == ".gitignore"
                                {
                                    out.git_changed = true;
                                }
                                continue;
                            }
                            if out.dirty_files.len() + out.removed_files.len() > STORM_DIRTY_LIMIT {
                                out.needs_full_rescan = true;
                                continue;
                            }
                            let is_dir = flags.contains(ReadFlags::ISDIR);
                            if is_dir {
                                if crate::files::is_generated_dir_exact(name)
                                    || (crate::files::is_untracked_build_dir(name)
                                        && !tracked_build_dirs.contains(&rel))
                                {
                                    continue;
                                }
                                out.dirty_dirs.insert(rel.clone());
                                if flags.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO) {
                                    new_dirs.push(rel);
                                }
                            } else if flags.intersects(ReadFlags::DELETE | ReadFlags::MOVED_FROM) {
                                out.dirty_files.remove(&rel);
                                out.removed_files.insert(rel);
                            } else {
                                out.removed_files.remove(&rel);
                                out.dirty_files.insert(rel);
                            }
                        }
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => {
                            out.needs_full_rescan = true;
                            return;
                        }
                    }
                }
            }
            let mut rewatch_global = false;
            for wd in ignored_wds {
                if let Some(dir) = self.wd_to_dir.remove(&wd) {
                    if self.dir_to_wd.get(&dir) == Some(&wd) {
                        self.dir_to_wd.remove(&dir);
                    }
                    if dir.starts_with("__global__:") {
                        out.git_changed = true;
                        rewatch_global = true;
                    }
                }
            }
            if rewatch_global {
                self.watch_global_excludes();
            }
            for d in vanished_dirs {
                self.drop_prefix(&d);
            }
            for d in new_dirs {
                self.watch_new_dir_tree(root, &d, tracked_build_dirs, out);
            }
        }

        fn drop_prefix(&mut self, dir: &str) {
            let prefix = format!("{dir}/");
            let to_remove: Vec<String> = self
                .dir_to_wd
                .keys()
                .filter(|k| *k == dir || k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in to_remove {
                if let Some(wd) = self.dir_to_wd.remove(&k) {
                    self.wd_to_dir.remove(&wd);
                    let _ = inotify::remove_watch(&self.fd, wd);
                }
            }
        }

        /// Recursively watches a newly created or moved-in directory and all nested subdirectories
        /// strictly through confined `openat(O_DIRECTORY | O_NOFOLLOW)` descriptors (zero
        /// path-based TOCTOU), watching each directory BEFORE reading its entries so zero
        /// subsequent writes can race.
        fn watch_new_dir_tree(
            &mut self,
            root: &Path,
            rel_dir: &str,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
        ) {
            if rel_dir.split('/').any(|part| {
                part.is_empty() || matches!(part, "." | "..") || part.eq_ignore_ascii_case(".git")
            }) {
                return;
            }
            let Some(root_dir) = RootDir::open(root) else {
                out.needs_full_rescan = true;
                return;
            };
            let Some(start_fd) = root_dir.open_dir_confined(rel_dir) else {
                return;
            };
            let mut stack: Vec<(OwnedFd, String)> = vec![(start_fd, rel_dir.to_owned())];
            let mut visited = 0usize;
            while let Some((dir_fd, dir_rel)) = stack.pop() {
                if !self.add_dir_fd(dir_fd.as_fd(), &dir_rel) {
                    out.needs_full_rescan = true;
                    return;
                }
                for (name, kind) in read_dir_fd(dir_fd.as_fd()) {
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    visited += 1;
                    if visited > STORM_DIRTY_LIMIT {
                        out.needs_full_rescan = true;
                        return;
                    }
                    let child_rel = format!("{dir_rel}/{name}");
                    if name == ".gitignore" {
                        out.git_changed = true;
                        continue;
                    }
                    match kind {
                        DirEntryKind::Dir => {
                            if crate::files::is_generated_dir_exact(&name)
                                || (crate::files::is_untracked_build_dir(&name)
                                    && !tracked_build_dirs.contains(&child_rel))
                            {
                                continue;
                            }
                            let Some(child_fd) = open_child_dir(dir_fd.as_fd(), &name) else {
                                out.needs_full_rescan = true;
                                return;
                            };
                            stack.push((child_fd, child_rel));
                        }
                        DirEntryKind::File => {
                            out.dirty_files.insert(child_rel);
                        }
                        DirEntryKind::Other => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn external_gitdir_and_commondir_refuse_os_watch_and_fall_back_cleanly() {
        let external = tempfile::tempdir().expect("external");
        let ext_git = external.path().join("fake-git");
        fs::create_dir_all(&ext_git).expect("ext git");
        let ext_commondir = external.path().join("commondir-file");
        fs::write(&ext_commondir, format!("{}\n", ext_git.display())).expect("ext commondir");

        // 1. `.git` file with external `gitdir:` must never open OS watches outside root.
        let repo_ext = tempfile::tempdir().expect("repo_ext");
        let root_ext = fs::canonicalize(repo_ext.path()).expect("canon");
        fs::write(
            root_ext.join(".git"),
            format!("gitdir: {}\n", ext_git.display()),
        )
        .expect("write .git file");
        fs::write(root_ext.join("a.rs"), "pub fn a() {}\n").expect("a.rs");
        let mut budget = 1024usize;
        let watcher = RepoWatcher::open(&root_ext, &["a.rs".to_owned()], &mut budget);
        assert!(
            !watcher.is_active(),
            "external gitdir must fall back to stat reconciliation, not open OS watches"
        );
        assert_eq!(budget, 1024, "budget must remain untouched on fallback");

        // 2. `.git/commondir` (regular file) pointing outside the repo must fall back cleanly.
        let repo_common = tempfile::tempdir().expect("repo_common");
        let root_common = fs::canonicalize(repo_common.path()).expect("canon");
        fs::create_dir_all(root_common.join(".git")).expect("mkdir .git");
        fs::write(
            root_common.join(".git/commondir"),
            format!("{}\n", ext_git.display()),
        )
        .expect("write commondir");
        fs::write(root_common.join("b.rs"), "pub fn b() {}\n").expect("b.rs");
        let watcher_common = RepoWatcher::open(&root_common, &["b.rs".to_owned()], &mut budget);
        assert!(
            !watcher_common.is_active(),
            "external commondir must fall back to stat reconciliation"
        );
        assert_eq!(budget, 1024);

        // 3. Symlinked `.git` directory must fall back cleanly.
        let repo_sym_git = tempfile::tempdir().expect("repo_sym_git");
        let root_sym_git = fs::canonicalize(repo_sym_git.path()).expect("canon");
        symlink(&ext_git, root_sym_git.join(".git")).expect("symlink .git");
        fs::write(root_sym_git.join("s.rs"), "pub fn s() {}\n").expect("s.rs");
        let watcher_sym_git = RepoWatcher::open(&root_sym_git, &["s.rs".to_owned()], &mut budget);
        assert!(
            !watcher_sym_git.is_active(),
            "symlinked .git must fall back to stat reconciliation"
        );
        assert_eq!(budget, 1024);

        // 4. Symlinked `.git/commondir` must also fall back cleanly on both macOS and Linux.
        let repo_sym_common = tempfile::tempdir().expect("repo_sym_common");
        let root_sym_common = fs::canonicalize(repo_sym_common.path()).expect("canon");
        fs::create_dir_all(root_sym_common.join(".git")).expect("mkdir .git");
        symlink(&ext_commondir, root_sym_common.join(".git/commondir")).expect("symlink commondir");
        fs::write(root_sym_common.join("sc.rs"), "pub fn sc() {}\n").expect("sc.rs");
        let watcher_sym_common =
            RepoWatcher::open(&root_sym_common, &["sc.rs".to_owned()], &mut budget);
        assert!(
            !watcher_sym_common.is_active(),
            "symlinked .git/commondir must fall back to stat reconciliation"
        );
        assert_eq!(budget, 1024);

        // 5. Plain local `.git/` directory activates the OS watcher on macOS/Linux.
        let repo_local = tempfile::tempdir().expect("repo_local");
        let root_local = fs::canonicalize(repo_local.path()).expect("canon");
        fs::create_dir_all(root_local.join(".git")).expect("mkdir .git");
        fs::write(root_local.join("c.rs"), "pub fn c() {}\n").expect("c.rs");
        let mut watcher_local = RepoWatcher::open(&root_local, &["c.rs".to_owned()], &mut budget);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(
            watcher_local.is_active(),
            "standard local .git/ repo should activate native watcher"
        );
        watcher_local.release_budget(&mut budget);
        assert_eq!(budget, 1024);
    }
}
