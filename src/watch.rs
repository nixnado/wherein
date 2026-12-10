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
    env, fs,
    path::{Path, PathBuf},
};

use rustc_hash::FxHashSet;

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

/// Safely walks a non-symlink directory `rel_dir` inside canonical `root` to discover files
/// introduced by a directory rename/move, skipping `.git` and symlinks.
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
    let mut cur = root.to_path_buf();
    for part in rel_dir.split('/') {
        if part.is_empty() || matches!(part, "." | "..") || part.eq_ignore_ascii_case(".git") {
            return true;
        }
        cur.push(part);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return true;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return true;
        }
    }

    let mut stack: Vec<(PathBuf, String)> = vec![(cur, rel_dir.to_owned())];
    while let Some((dir_path, dir_rel)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in entries.flatten() {
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let child_rel = format!("{dir_rel}/{name}");
            if ft.is_dir() {
                stack.push((entry.path(), child_rel));
            } else if ft.is_file() {
                out.push(child_rel);
                if out.len() > limit {
                    return false;
                }
            }
        }
    }
    true
}

/// Reads a configured `core.excludesFile` path from a user Git config file (<= 64 KiB).
fn parse_core_excludes_file(config_path: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(config_path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    let text = fs::read_to_string(config_path).ok()?;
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
    use rustix::fs::{Mode, OFlags};

    use crate::read::{DirCursor, RootDir};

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

            // 2. Watch Git metadata dirs & files (supporting both normal `.git/` repos and linked
            //    `git worktree` / submodule checkouts) plus global excludes file if present.
            if !this.watch_git_metadata(root, &mut cursor, vnode_budget) {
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

        fn open_event_abs_dir(path: &Path) -> Option<OwnedFd> {
            let flags = OFlags::from_bits_retain(O_EVTONLY)
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC;
            rustix::fs::open(path, flags, Mode::empty()).ok()
        }

        fn open_event_abs_file(path: &Path) -> Option<OwnedFd> {
            let flags = OFlags::from_bits_retain(O_EVTONLY)
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC;
            rustix::fs::open(path, flags, Mode::empty()).ok()
        }

        fn watch_git_metadata(
            &mut self,
            root: &Path,
            cursor: &mut DirCursor<'_>,
            vnode_budget: &mut usize,
        ) -> bool {
            let dot_git_is_dir = fs::symlink_metadata(root.join(".git"))
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
            if dot_git_is_dir {
                for rel in [".git", ".git/info"] {
                    if !self.git_slots.contains_key(rel)
                        && *vnode_budget > 0
                        && let Some(fd) = cursor.open_event_dir(rel)
                    {
                        let _ = self.register_slot(
                            fd,
                            rel.to_owned(),
                            WatchKind::GitMetaDir,
                            vnode_budget,
                        );
                    }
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
            } else {
                // Linked `git worktree`, submodule (`.git` file), or subdirectory of a repo:
                // resolve real `(git_dir, common_dir)` and watch them directly. If resolution or
                // watching fails, return `false` so caller falls back to stat-validated reconcile.
                let Some((git_dir, common_dir)) = crate::git::git_dirs(root) else {
                    return false;
                };
                if !self.git_slots.contains_key(".git")
                    && *vnode_budget > 0
                    && let Some(fd) = cursor.open_event_file(".git")
                {
                    let _ =
                        self.register_slot(fd, ".git".to_owned(), WatchKind::GitMeta, vnode_budget);
                }
                let git_dir_key = format!("__gitdir__:{}", git_dir.display());
                if !self.git_slots.contains_key(&git_dir_key) {
                    let Some(fd) = Self::open_event_abs_dir(&git_dir) else {
                        return false;
                    };
                    if self
                        .register_slot(fd, git_dir_key, WatchKind::GitMetaDir, vnode_budget)
                        .is_none()
                    {
                        return false;
                    }
                }
                let info_dir = common_dir.join("info");
                let info_key = format!("__gitinfo__:{}", info_dir.display());
                if !self.git_slots.contains_key(&info_key)
                    && *vnode_budget > 0
                    && let Some(fd) = Self::open_event_abs_dir(&info_dir)
                {
                    let _ = self.register_slot(fd, info_key, WatchKind::GitMetaDir, vnode_budget);
                }
                for (abs_path, kind) in [
                    (git_dir.join("index"), WatchKind::GitIndex),
                    (git_dir.join("HEAD"), WatchKind::GitMeta),
                    (info_dir.join("exclude"), WatchKind::GitMeta),
                ] {
                    let key = format!("__gitfile__:{}", abs_path.display());
                    if !self.git_slots.contains_key(&key)
                        && *vnode_budget > 0
                        && let Some(fd) = Self::open_event_abs_file(&abs_path)
                    {
                        let _ = self.register_slot(fd, key, kind, vnode_budget);
                    }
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
            if rewatch_git && !self.watch_git_metadata(root, &mut cursor, vnode_budget) {
                out.needs_full_rescan = true;
            }

            // For directories that fired `NOTE_WRITE` (child created/deleted/renamed), list ONLY
            // immediate children of each changed directory (O(entries in that dir), never the
            // whole repo!) to discover new files, new subdirs, or `.gitignore` edits.
            written_dirs.sort_unstable();
            written_dirs.dedup();
            'dirs: for dir in written_dirs {
                if out.needs_full_rescan {
                    break;
                }
                let dir_path = if dir.is_empty() {
                    root.to_path_buf()
                } else {
                    // Verify every component from root down to `dir` is a plain non-symlink dir.
                    let mut cur = root.to_path_buf();
                    let mut ok = true;
                    for part in dir.split('/') {
                        if part.is_empty()
                            || matches!(part, "." | "..")
                            || part.eq_ignore_ascii_case(".git")
                        {
                            ok = false;
                            break;
                        }
                        cur.push(part);
                        match fs::symlink_metadata(&cur) {
                            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        self.drop_prefix(&dir, vnode_budget);
                        out.dirty_dirs.insert(dir);
                        continue;
                    }
                    cur
                };

                let Ok(entries) = fs::read_dir(&dir_path) else {
                    self.drop_prefix(&dir, vnode_budget);
                    out.dirty_dirs.insert(dir);
                    continue;
                };
                for entry in entries.flatten() {
                    let os_name = entry.file_name();
                    let Some(name) = os_name.to_str() else {
                        continue;
                    };
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let child_rel = if dir.is_empty() {
                        name.to_owned()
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
                    if ft.is_symlink() {
                        // If a previously watched file or dir was swapped for a symlink, drop it!
                        if self.dir_slots.contains_key(&child_rel) {
                            self.drop_prefix(&child_rel, vnode_budget);
                            out.dirty_dirs.insert(child_rel);
                        } else if let Some(&sid) = self.file_slots.get(&child_rel) {
                            self.remove_slot(sid, vnode_budget);
                            out.removed_files.insert(child_rel);
                        }
                        continue;
                    }
                    if ft.is_dir() {
                        if !self.dir_slots.contains_key(&child_rel) {
                            // Skip watching brand-new untracked build/dependency directories
                            // (e.g. `node_modules`, `target`, `.next`), UNLESS `child_rel` is a
                            // tracked directory in `.git/index` (e.g. deleted-then-recreated
                            // committed `dist/`).
                            if crate::files::is_generated_dir_exact(name)
                                || (crate::files::is_untracked_build_dir(name)
                                    && !tracked_build_dirs.contains(&child_rel))
                            {
                                continue;
                            }
                            // Brand-new or renamed-into-place directory (including nested empty
                            // `mkdir -p a/b/c` subtrees): watch every directory BEFORE listing its
                            // entries so zero subsequent writes can race!
                            self.watch_and_walk_new_dir(
                                root,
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
                    } else if ft.is_file() && !self.file_slots.contains_key(&child_rel) {
                        if *vnode_budget == 0 {
                            out.needs_full_rescan = true;
                            break 'dirs;
                        }
                        if let Some(fd) = cursor.open_event_file(&child_rel)
                            && self
                                .register_slot(fd, child_rel.clone(), WatchKind::File, vnode_budget)
                                .is_none()
                        {
                            out.needs_full_rescan = true;
                            break 'dirs;
                        }
                        out.dirty_files.insert(child_rel);
                    }
                }
            }

            if self.flush_adds().is_err() {
                out.needs_full_rescan = true;
            }
        }

        fn watch_and_walk_new_dir(
            &mut self,
            root: &Path,
            cursor: &mut DirCursor<'_>,
            rel_dir: &str,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
            vnode_budget: &mut usize,
        ) {
            // Walk iteratively watching EVERY directory (including empty `mkdir -p a/b/c` leaves)
            // and flushing its kqueue registration BEFORE reading its entries so no subsequent
            // create/write can race.
            let mut cur = root.to_path_buf();
            for part in rel_dir.split('/') {
                if part.is_empty()
                    || matches!(part, "." | "..")
                    || part.eq_ignore_ascii_case(".git")
                {
                    return;
                }
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                    _ => return,
                }
            }

            let mut stack: Vec<(PathBuf, String)> = vec![(cur, rel_dir.to_owned())];
            let mut visited = 0usize;
            while let Some((dir_path, dir_rel)) = stack.pop() {
                if !self.add_dir_with_cursor(cursor, &dir_rel, vnode_budget)
                    || self.flush_adds().is_err()
                {
                    out.needs_full_rescan = true;
                    return;
                }
                let Ok(entries) = fs::read_dir(&dir_path) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let os_name = entry.file_name();
                    let Some(name) = os_name.to_str() else {
                        continue;
                    };
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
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
                    if ft.is_dir() {
                        if crate::files::is_generated_dir_exact(name)
                            || (crate::files::is_untracked_build_dir(name)
                                && !tracked_build_dirs.contains(&child_rel))
                        {
                            continue;
                        }
                        stack.push((entry.path(), child_rel));
                    } else if ft.is_file() {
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
            if !self.watch_git_metadata(root, &mut cursor, vnode_budget) {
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
    use std::{mem::MaybeUninit, os::fd::OwnedFd};

    use rustc_hash::FxHashMap;
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};

    pub(crate) struct InotifyWatcher {
        fd: OwnedFd,
        wd_to_dir: FxHashMap<i32, String>,
        dir_to_wd: FxHashMap<String, i32>,
    }

    impl InotifyWatcher {
        fn watch_flags() -> WatchFlags {
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::DELETE_SELF
                | WatchFlags::MOVE_SELF
                | WatchFlags::DONT_FOLLOW
                | WatchFlags::ONLYDIR
                | WatchFlags::EXCL_UNLINK
        }

        pub fn open(root: &Path, listed_paths: &[String]) -> Option<Self> {
            let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).ok()?;
            let mut this = Self {
                fd,
                wd_to_dir: FxHashMap::default(),
                dir_to_wd: FxHashMap::default(),
            };
            if !this.add_dir(root, "") {
                return None;
            }
            let dot_git_is_dir = fs::symlink_metadata(root.join(".git"))
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
            if dot_git_is_dir {
                let _ = this.add_dir(root, ".git");
                let _ = this.add_dir(root, ".git/info");
            } else {
                let (git_dir, common_dir) = crate::git::git_dirs(root)?;
                let git_key = format!("__gitmeta__:{}", git_dir.display());
                let wd = inotify::add_watch(&this.fd, &git_dir, Self::watch_flags()).ok()?;
                this.wd_to_dir.insert(wd, git_key.clone());
                this.dir_to_wd.insert(git_key, wd);
                let info_dir = common_dir.join("info");
                if info_dir.is_dir() {
                    let info_key = format!("__gitmeta__:{}", info_dir.display());
                    if let Ok(iwd) = inotify::add_watch(&this.fd, &info_dir, Self::watch_flags()) {
                        this.wd_to_dir.insert(iwd, info_key.clone());
                        this.dir_to_wd.insert(info_key, iwd);
                    }
                }
            }
            if let Some(global_gi) = global_excludes_path()
                && let Some(parent) = global_gi.parent()
            {
                let key = format!("__global__:{}", parent.display());
                if let Ok(wd) = inotify::add_watch(&this.fd, parent, Self::watch_flags()) {
                    this.wd_to_dir.insert(wd, key.clone());
                    this.dir_to_wd.insert(key, wd);
                }
            }
            if !this.ensure_dirs_watched(root, listed_paths) {
                return None;
            }
            Some(this)
        }

        pub fn est_heap_bytes(&self) -> usize {
            self.dir_to_wd.len().saturating_mul(128)
        }

        fn add_dir(&mut self, root: &Path, rel: &str) -> bool {
            if self.dir_to_wd.contains_key(rel) {
                return true;
            }
            let mut full = root.to_path_buf();
            if !rel.is_empty() {
                // Reject symlinks on any intermediate component so inotify never follows a link
                // outside `root`.
                for part in rel.split('/') {
                    if part.is_empty() || matches!(part, "." | "..") {
                        return false;
                    }
                    full.push(part);
                    match fs::symlink_metadata(&full) {
                        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                        _ => return false,
                    }
                }
            }
            let Ok(wd) = inotify::add_watch(&self.fd, &full, Self::watch_flags()) else {
                return false;
            };
            self.wd_to_dir.insert(wd, rel.to_owned());
            self.dir_to_wd.insert(rel.to_owned(), wd);
            true
        }

        pub fn ensure_dirs_watched(&mut self, root: &Path, paths: &[String]) -> bool {
            for path in paths {
                let mut cur = path.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if self.dir_to_wd.contains_key(parent) {
                        break;
                    }
                    if !self.add_dir(root, parent) {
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
            for wd in ignored_wds {
                if let Some(dir) = self.wd_to_dir.remove(&wd)
                    && self.dir_to_wd.get(&dir) == Some(&wd)
                {
                    self.dir_to_wd.remove(&dir);
                }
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
        /// (including empty `mkdir -p a/b/c` leaves), watching each directory BEFORE scanning its
        /// entries so zero subsequent writes can race.
        fn watch_new_dir_tree(
            &mut self,
            root: &Path,
            rel_dir: &str,
            tracked_build_dirs: &FxHashSet<String>,
            out: &mut DirtyDelta,
        ) {
            let mut cur = root.to_path_buf();
            for part in rel_dir.split('/') {
                if part.is_empty()
                    || matches!(part, "." | "..")
                    || part.eq_ignore_ascii_case(".git")
                {
                    return;
                }
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                    _ => return,
                }
            }
            let mut stack: Vec<(PathBuf, String)> = vec![(cur, rel_dir.to_owned())];
            let mut visited = 0usize;
            while let Some((dir_path, dir_rel)) = stack.pop() {
                if !self.add_dir(root, &dir_rel) {
                    out.needs_full_rescan = true;
                    return;
                }
                let Ok(entries) = fs::read_dir(&dir_path) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let os_name = entry.file_name();
                    let Some(name) = os_name.to_str() else {
                        continue;
                    };
                    if name.eq_ignore_ascii_case(".git") {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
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
                    if ft.is_dir() {
                        if crate::files::is_generated_dir_exact(name)
                            || (crate::files::is_untracked_build_dir(name)
                                && !tracked_build_dirs.contains(&child_rel))
                        {
                            continue;
                        }
                        stack.push((entry.path(), child_rel));
                    } else if ft.is_file() {
                        out.dirty_files.insert(child_rel);
                    }
                }
            }
        }
    }
}
