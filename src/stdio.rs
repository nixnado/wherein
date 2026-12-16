// SPDX-License-Identifier: Apache-2.0

//! Foreground persistent NDJSON session (`wherein serve --stdio [--root <dir>] [--config <file>]`).
//!
//! Keeps a bounded, in-memory LRU cache of compact inverted indexes (never raw file text and
//! never writing anything to disk) for the lifetime of the parent process. On macOS and Linux,
//! synchronous inline OS watchers (`kqueue` / `inotify`) keep cached repositories up to date
//! before each query; repositories above the macOS vnode budget, linked worktrees/external `.git`,
//! or Windows fall back cleanly to parallel stat-validated reconciliation. Repositories exceeding
//! `WHEREIN_MAX_RAM_MIB` (default 512 MiB) fall back cleanly to stateless cold scanning.

#![cfg(feature = "cli")]

#[cfg(not(unix))]
use std::time::SystemTime;
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

#[cfg(unix)]
use std::{
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
};

#[cfg(unix)]
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::{
    Budget, Config, Error, Files, Shown,
    files::{project_files_with_config_counted, select_bounded},
    git::Listing,
    index,
    inv_index::{InvertedIndex, QueryScratch},
};

#[cfg(unix)]
use crate::{
    files::credential_like,
    watch::{
        DirtyDelta, RepoWatcher, STORM_DIRTY_LIMIT, initial_kqueue_budget, raise_nofile_limit,
        walk_dir_safe,
    },
};

/// Maximum accepted NDJSON request line length (256 KiB).
const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Maximum bytes drained while skipping the remainder of an oversized NDJSON line (64 MiB).
/// If no newline appears within this bound, the session emits an error and closes cleanly instead
/// of looping indefinitely on an unterminated hostile stream.
const MAX_DRAIN_BYTES: usize = 64 * 1024 * 1024;
/// Maximum `focus` paths accepted per NDJSON request.
const MAX_FOCUS_PATHS: usize = 1_024;
/// Maximum byte length of a single `focus` entry.
const MAX_FOCUS_ENTRY_BYTES: usize = 4_096;
/// Maximum distinct repositories retained in the in-memory LRU cache.
const MAX_CACHED_REPOS: usize = 8;
/// Default aggregate in-memory heap budget across cached repositories (512 MiB).
const DEFAULT_MAX_RAM_MIB: usize = 512;

#[derive(Clone, Copy)]
enum QueryMode {
    Ask,
    Agent,
    List(usize),
}

fn deserialize_present<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let _: serde::de::IgnoredAny = serde::Deserialize::deserialize(deserializer)?;
    Ok(true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StdioRequest {
    #[serde(default)]
    root: Option<String>,
    question: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    json: bool,
    #[serde(default)]
    focus: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    config_path: bool,
}

#[derive(Serialize)]
struct StdioResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl StdioResponse {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            stdout: None,
            summary: None,
            omitted_files: None,
            trace: None,
            error: Some(msg.into()),
        }
    }
}

struct QueryOutput {
    stdout: String,
    summary: Option<String>,
    omitted_files: usize,
    trace: Option<String>,
}

struct RepoListing {
    listed: Vec<String>,
    omitted_files: usize,
    extensions: HashSet<String>,
    #[cfg(unix)]
    tracked_empty: bool,
    #[cfg(unix)]
    tracked_build_paths: FxHashSet<String>,
    #[cfg(unix)]
    tracked_build_dirs: FxHashSet<String>,
}

/// Returns `true` when `meta` describes a regular directory (not a symlink or Windows reparse
/// point such as an NTFS junction).
#[inline]
fn is_plain_dir_meta(meta: &fs::Metadata) -> bool {
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

/// Returns `true` when `meta` describes a regular file (not a symlink or Windows reparse point).
#[inline]
fn is_plain_file_meta(meta: &fs::Metadata) -> bool {
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

struct RepoEntry {
    root: PathBuf,
    #[cfg(unix)]
    root_dev: u64,
    #[cfg(unix)]
    root_ino: u64,
    #[cfg(windows)]
    root_creation_time: u64,
    index: InvertedIndex,
    omitted_files: usize,
    extensions: HashSet<String>,
    #[cfg(unix)]
    tracked_empty: bool,
    #[cfg(unix)]
    tracked_build_paths: FxHashSet<String>,
    #[cfg(unix)]
    tracked_build_dirs: FxHashSet<String>,
    #[cfg(unix)]
    watcher: RepoWatcher,
    #[cfg(unix)]
    needs_reconcile: bool,
    last_used: u64,
}

impl RepoEntry {
    fn extra_heap_bytes(&self) -> usize {
        #[cfg(unix)]
        {
            let mut extra = self.watcher.est_heap_bytes();
            extra = extra.saturating_add(
                self.tracked_build_paths
                    .iter()
                    .map(|p| p.capacity() + std::mem::size_of::<String>())
                    .sum::<usize>(),
            );
            extra = extra.saturating_add(
                self.tracked_build_dirs
                    .iter()
                    .map(|p| p.capacity() + std::mem::size_of::<String>())
                    .sum::<usize>(),
            );
            extra
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    fn heap_bytes(&self) -> usize {
        self.index
            .heap_bytes()
            .saturating_add(self.extra_heap_bytes())
    }

    #[cfg(unix)]
    fn root_matches(&self) -> bool {
        fs::symlink_metadata(&self.root).is_ok_and(|m| {
            m.is_dir()
                && !m.file_type().is_symlink()
                && m.dev() == self.root_dev
                && m.ino() == self.root_ino
        })
    }

    #[cfg(not(unix))]
    fn root_matches(&self) -> bool {
        fs::symlink_metadata(&self.root).is_ok_and(|m| {
            if !is_plain_dir_meta(&m) {
                return false;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.creation_time() != self.root_creation_time {
                    return false;
                }
            }
            true
        })
    }

    #[cfg(unix)]
    fn release_watcher(&mut self, vnode_budget: &mut usize) {
        self.watcher.release_budget(vnode_budget);
    }

    #[cfg(unix)]
    fn tier_name(&self) -> &'static str {
        self.watcher.tier_name()
    }

    #[cfg(not(unix))]
    fn tier_name(&self) -> &'static str {
        "stat"
    }
}

struct PinnedRoot {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    creation_time: u64,
}

impl PinnedRoot {
    fn open(dir: &Path) -> Result<Self, Error> {
        let path = fs::canonicalize(dir).map_err(|_| Error::Root)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| Error::Root)?;
        if !is_plain_dir_meta(&meta) {
            return Err(Error::Root);
        }
        #[cfg(windows)]
        let creation_time = {
            use std::os::windows::fs::MetadataExt;
            meta.creation_time()
        };
        Ok(Self {
            path,
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(windows)]
            creation_time,
        })
    }

    fn verify(&self, canonical: &Path) -> bool {
        if canonical != self.path {
            return false;
        }
        fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            if !is_plain_dir_meta(&meta) {
                return false;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.creation_time() != self.creation_time {
                    return false;
                }
            }
            #[cfg(unix)]
            {
                if meta.dev() != self.dev || meta.ino() != self.ino {
                    return false;
                }
            }
            true
        })
    }
}

struct SessionState {
    config: Config,
    pinned_root: Option<PinnedRoot>,
    max_ram_bytes: usize,
    trace: bool,
    repos: HashMap<PathBuf, RepoEntry>,
    /// Remembers repos whose single-repo build exceeded `max_ram_bytes` (keyed by canonical root ->
    /// root `(dev, ino)` on Unix plus `.git/index` mtime/size fingerprint) so subsequent queries go
    /// straight to stateless cold scanning instead of repeatedly opening watches and aborting.
    oversized_repos: HashMap<PathBuf, OversizedKey>,
    scratch: QueryScratch,
    tick: u64,
    #[cfg(unix)]
    vnode_budget: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OversizedKey {
    #[cfg(unix)]
    root_dev: u64,
    #[cfg(unix)]
    root_ino: u64,
    #[cfg(windows)]
    root_creation_time: u64,
    index_len: Option<u64>,
    #[cfg(unix)]
    index_mtime_sec: i64,
    #[cfg(unix)]
    index_mtime_nsec: i64,
    #[cfg(not(unix))]
    index_mtime: Option<SystemTime>,
}

fn current_oversized_key(canonical: &Path) -> Option<OversizedKey> {
    let meta = fs::symlink_metadata(canonical).ok()?;
    if !is_plain_dir_meta(&meta) {
        return None;
    }
    #[cfg(windows)]
    let root_creation_time = {
        use std::os::windows::fs::MetadataExt;
        meta.creation_time()
    };
    // Check `.git/index` strictly inside `canonical` without resolving untrusted external `gitdir:`
    // or traversing a symlinked/junctioned `.git` directory.
    let dot_git = canonical.join(".git");
    let idx_meta = fs::symlink_metadata(&dot_git)
        .ok()
        .filter(is_plain_dir_meta)
        .and_then(|_| fs::symlink_metadata(dot_git.join("index")).ok())
        .filter(is_plain_file_meta);
    Some(OversizedKey {
        #[cfg(unix)]
        root_dev: meta.dev(),
        #[cfg(unix)]
        root_ino: meta.ino(),
        #[cfg(windows)]
        root_creation_time,
        index_len: idx_meta.as_ref().map(fs::Metadata::len),
        #[cfg(unix)]
        index_mtime_sec: idx_meta.as_ref().map_or(0, MetadataExt::mtime),
        #[cfg(unix)]
        index_mtime_nsec: idx_meta.as_ref().map_or(0, MetadataExt::mtime_nsec),
        #[cfg(not(unix))]
        index_mtime: idx_meta.as_ref().and_then(|m| m.modified().ok()),
    })
}

impl SessionState {
    fn new(config: Config, pinned_root: Option<PinnedRoot>) -> Self {
        let max_ram_bytes = configured_max_ram_bytes();
        let trace = env::var_os("WHEREIN_TRACE").is_some_and(|v| !v.is_empty() && v != "0");
        Self {
            config,
            pinned_root,
            max_ram_bytes,
            trace,
            repos: HashMap::new(),
            oversized_repos: HashMap::new(),
            scratch: QueryScratch::default(),
            tick: 0,
            #[cfg(unix)]
            vnode_budget: initial_kqueue_budget(),
        }
    }

    fn total_heap_bytes(&self) -> usize {
        self.repos.values().map(RepoEntry::heap_bytes).sum()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn remove_repo(&mut self, key: &Path) {
        if let Some(entry) = self.repos.remove(key) {
            #[cfg(unix)]
            {
                let mut entry = entry;
                entry.release_watcher(&mut self.vnode_budget);
                drop(entry);
            }
            #[cfg(not(unix))]
            drop(entry);
        }
    }

    fn evict_one_lru(&mut self, keep: Option<&Path>) -> bool {
        let victim = self
            .repos
            .iter()
            .filter(|(k, _)| keep.is_none_or(|p| k.as_path() != p))
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, _)| k.clone());
        let Some(victim_key) = victim else {
            return false;
        };
        self.remove_repo(&victim_key);
        true
    }

    fn evict_all_except(&mut self, keep: Option<&Path>) {
        while self.evict_one_lru(keep) {}
    }

    fn evict_for_budget(&mut self, needed_headroom: usize, keep: Option<&Path>) {
        while self.repos.len() >= MAX_CACHED_REPOS
            || self.total_heap_bytes().saturating_add(needed_headroom) > self.max_ram_bytes
        {
            if !self.evict_one_lru(keep) {
                break;
            }
        }
    }

    fn handle_query(
        &mut self,
        root: &Path,
        mode: QueryMode,
        json: bool,
        question: &str,
        focus: &[String],
    ) -> Result<QueryOutput, Error> {
        let started = Instant::now();
        let canonical = fs::canonicalize(root).map_err(|_| Error::Root)?;
        if !canonical.is_dir() {
            return Err(Error::Root);
        }
        if let Some(pinned) = &self.pinned_root
            && !pinned.verify(&canonical)
        {
            return Err(Error::Root);
        }

        // Caching disabled (WHEREIN_MAX_RAM_MIB=0): stateless cold scan with zero disk writes.
        if self.max_ram_bytes == 0 {
            return self.execute_cold(&canonical, mode, json, question, focus, started, "cold");
        }

        // Verify cached entry's root directory identity; evict immediately if replaced or removed.
        if let Some(existing) = self.repos.get(&canonical)
            && !existing.root_matches()
        {
            self.remove_repo(&canonical);
        }

        let mut cache_hit = false;
        if self.repos.contains_key(&canonical) {
            cache_hit = true;
            let tick = self.next_tick();
            let other_bytes = self
                .total_heap_bytes()
                .saturating_sub(self.repos.get(&canonical).map_or(0, RepoEntry::heap_bytes));
            let synced_ok = self.sync_existing(&canonical, tick, other_bytes)?;
            if !synced_ok {
                // Never retry `sync_existing` on an entry whose failed compaction or bounded
                // reconcile may have emptied or left it partial. Drop this entry (releasing its
                // watcher FDs), evict any other cached repos to free the full RAM budget, and
                // attempt one clean bounded rebuild via `open_repo`; if it still exceeds the cap,
                // record it as oversized and fall back cleanly to stateless cold scanning.
                self.remove_repo(&canonical);
                self.evict_all_except(None);
                if let Some(rebuilt) = self.open_repo(&canonical)? {
                    self.repos.insert(canonical.clone(), rebuilt);
                    cache_hit = false;
                } else {
                    if let Some(key) = current_oversized_key(&canonical) {
                        if self.oversized_repos.len() >= 64 {
                            self.oversized_repos.clear();
                        }
                        self.oversized_repos.insert(canonical.clone(), key);
                    }
                    return self.execute_cold(
                        &canonical,
                        mode,
                        json,
                        question,
                        focus,
                        started,
                        "cold-ram-cap",
                    );
                }
            }
        } else {
            if let Some(&prev_key) = self.oversized_repos.get(&canonical)
                && current_oversized_key(&canonical) == Some(prev_key)
            {
                return self.execute_cold(
                    &canonical,
                    mode,
                    json,
                    question,
                    focus,
                    started,
                    "cold-ram-cap",
                );
            }
            self.oversized_repos.remove(&canonical);
            self.evict_for_budget(0, None);
            let opened = self.open_repo(&canonical)?;
            let Some(entry) = opened else {
                if let Some(key) = current_oversized_key(&canonical) {
                    if self.oversized_repos.len() >= 64 {
                        self.oversized_repos.clear();
                    }
                    self.oversized_repos.insert(canonical.clone(), key);
                }
                return self.execute_cold(
                    &canonical,
                    mode,
                    json,
                    question,
                    focus,
                    started,
                    "cold-ram-cap",
                );
            };
            self.repos.insert(canonical.clone(), entry);
        }

        let Some(entry) = self.repos.get(&canonical) else {
            return self.execute_cold(
                &canonical,
                mode,
                json,
                question,
                focus,
                started,
                "cold-ram-cap",
            );
        };
        let tier = entry.tier_name();
        let cached_files = entry.index.cached_file_count();
        let mem_bytes = entry.heap_bytes();
        let (stdout, summary, omitted_files) = render_from_index(
            &entry.root,
            &entry.index,
            &entry.extensions,
            entry.omitted_files,
            &self.config,
            mode,
            json,
            question,
            focus,
            &mut self.scratch,
        );
        let trace = self.trace.then(|| {
            format!(
                "wherein-trace: mode=stdio hit={} tier={} files={} ram={:.1}MiB elapsed={:.2}ms",
                cache_hit,
                tier,
                cached_files,
                mem_bytes as f64 / (1024.0 * 1024.0),
                started.elapsed().as_secs_f64() * 1000.0,
            )
        });
        Ok(QueryOutput {
            stdout,
            summary,
            omitted_files,
            trace,
        })
    }

    fn open_repo(&mut self, canonical: &Path) -> Result<Option<RepoEntry>, Error> {
        let meta = fs::symlink_metadata(canonical).map_err(|_| Error::Root)?;
        if !is_plain_dir_meta(&meta) {
            return Err(Error::Root);
        }
        #[cfg(unix)]
        let (root_dev, root_ino) = (meta.dev(), meta.ino());
        #[cfg(windows)]
        let root_creation_time = {
            use std::os::windows::fs::MetadataExt;
            meta.creation_time()
        };

        let listing = list_repo_files(canonical, &self.config)?;

        // Open OS watches BEFORE scanning so zero concurrent edits during build can be missed.
        #[cfg(unix)]
        let mut watcher = RepoWatcher::open(canonical, &listing.listed, &mut self.vnode_budget);

        #[cfg(unix)]
        let overhead_bytes = watcher.est_heap_bytes()
            + listing
                .tracked_build_paths
                .iter()
                .map(|p| p.capacity() + std::mem::size_of::<String>())
                .sum::<usize>()
            + listing
                .tracked_build_dirs
                .iter()
                .map(|p| p.capacity() + std::mem::size_of::<String>())
                .sum::<usize>();
        #[cfg(not(unix))]
        let overhead_bytes = 0usize;

        let remaining = self
            .max_ram_bytes
            .saturating_sub(self.total_heap_bytes())
            .saturating_sub(overhead_bytes);
        let mut built = if remaining > 0 {
            InvertedIndex::build_from_paths_bounded(canonical, &listing.listed, Some(remaining))
        } else {
            None
        };
        if built.is_none() && !self.repos.is_empty() {
            // Evict all older repos and retry with the full session RAM budget.
            self.evict_all_except(None);
            let full_remaining = self.max_ram_bytes.saturating_sub(overhead_bytes);
            if full_remaining > 0 {
                built = InvertedIndex::build_from_paths_bounded(
                    canonical,
                    &listing.listed,
                    Some(full_remaining),
                );
            }
        }
        let Some(index) = built else {
            #[cfg(unix)]
            watcher.release_budget(&mut self.vnode_budget);
            return Ok(None);
        };

        let tick = self.next_tick();
        Ok(Some(RepoEntry {
            root: canonical.to_path_buf(),
            #[cfg(unix)]
            root_dev,
            #[cfg(unix)]
            root_ino,
            #[cfg(windows)]
            root_creation_time,
            index,
            omitted_files: listing.omitted_files,
            extensions: listing.extensions,
            #[cfg(unix)]
            tracked_empty: listing.tracked_empty,
            #[cfg(unix)]
            tracked_build_paths: listing.tracked_build_paths,
            #[cfg(unix)]
            tracked_build_dirs: listing.tracked_build_dirs,
            #[cfg(unix)]
            watcher,
            #[cfg(unix)]
            needs_reconcile: false,
            last_used: tick,
        }))
    }

    /// Synchronizes an existing cached repo entry. Returns `Ok(false)` if compacting/retaining the
    /// repo exceeded the available RAM budget (`max_ram_bytes - other_bytes`).
    fn sync_existing(
        &mut self,
        canonical: &Path,
        tick: u64,
        other_bytes: usize,
    ) -> Result<bool, Error> {
        let Some(entry) = self.repos.get_mut(canonical) else {
            return Ok(false);
        };
        let cap = self
            .max_ram_bytes
            .saturating_sub(other_bytes)
            .saturating_sub(entry.extra_heap_bytes());
        entry.last_used = tick;

        #[cfg(unix)]
        {
            if entry.needs_reconcile || !entry.watcher.is_active() {
                return full_reconcile_entry(entry, &self.config, cap, &mut self.vnode_budget);
            }
            let mut delta = DirtyDelta::default();
            entry.watcher.drain(
                &entry.root,
                &entry.tracked_build_dirs,
                &mut delta,
                &mut self.vnode_budget,
            );
            apply_delta_entry(entry, delta, &self.config, cap, &mut self.vnode_budget)
        }

        #[cfg(not(unix))]
        {
            full_reconcile_entry(entry, &self.config, cap)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_cold(
        &self,
        canonical: &Path,
        mode: QueryMode,
        json: bool,
        question: &str,
        focus: &[String],
        started: Instant,
        tier: &str,
    ) -> Result<QueryOutput, Error> {
        let (stdout, summary, omitted_files) = match mode {
            QueryMode::List(count) => {
                let report = crate::rank_report_with_config(
                    canonical,
                    Files::Git,
                    question,
                    focus,
                    &self.config,
                )?;
                let best: Vec<_> = report
                    .files
                    .into_iter()
                    .filter(|f| f.score > 0.0)
                    .take(count)
                    .collect();
                let rendered = if json {
                    let mut s = serde_json::to_string_pretty(&best).unwrap_or_default();
                    s.push('\n');
                    s
                } else {
                    format_list_text(&best)
                };
                (rendered, None, report.omitted_files)
            }
            QueryMode::Ask | QueryMode::Agent => {
                let budget = match mode {
                    QueryMode::Agent => Budget::AGENT,
                    _ => Budget::ASK,
                };
                let selection = crate::gather_with_config(
                    canonical,
                    Files::Git,
                    question,
                    focus,
                    budget,
                    &self.config,
                )?;
                let summary_str = Some(format_summary(&selection));
                let omitted = selection.omitted_files();
                let rendered = if json {
                    let mut s = serde_json::to_string_pretty(&selection).unwrap_or_default();
                    s.push('\n');
                    s
                } else {
                    selection.text().to_owned()
                };
                (rendered, summary_str, omitted)
            }
        };
        let trace = self.trace.then(|| {
            format!(
                "wherein-trace: mode=stdio hit=false tier={} elapsed={:.2}ms",
                tier,
                started.elapsed().as_secs_f64() * 1000.0,
            )
        });
        Ok(QueryOutput {
            stdout,
            summary,
            omitted_files,
            trace,
        })
    }
}

#[cfg(unix)]
fn full_reconcile_entry(
    entry: &mut RepoEntry,
    config: &Config,
    cap: usize,
    vnode_budget: &mut usize,
) -> Result<bool, Error> {
    let mut listing = list_repo_files(&entry.root, config)?;
    let swapped = if !entry.watcher.is_active() {
        entry.watcher = RepoWatcher::open(&entry.root, &listing.listed, vnode_budget);
        entry.watcher.is_active()
    } else if !entry
        .watcher
        .sync_watches(&entry.root, &listing.listed, vnode_budget)
    {
        entry.watcher.release_budget(vnode_budget);
        entry.watcher = RepoWatcher::open(&entry.root, &listing.listed, vnode_budget);
        true
    } else {
        false
    };
    if swapped {
        listing = list_repo_files(&entry.root, config)?;
    }
    entry.omitted_files = listing.omitted_files;
    entry.extensions = listing.extensions;
    entry.tracked_empty = listing.tracked_empty;
    entry.tracked_build_paths = listing.tracked_build_paths;
    entry.tracked_build_dirs = listing.tracked_build_dirs;
    if !entry
        .index
        .reconcile_with_listing_bounded(&entry.root, &listing.listed, Some(cap))
    {
        return Ok(false);
    }
    let over_cap = entry.index.heap_bytes() > cap;
    if (entry.index.needs_compaction() || entry.index.defs_changed || over_cap)
        && !entry.index.compact_bounded(&entry.root, Some(cap))
    {
        return Ok(false);
    }
    entry.needs_reconcile = false;
    Ok(true)
}

#[cfg(not(unix))]
fn full_reconcile_entry(entry: &mut RepoEntry, config: &Config, cap: usize) -> Result<bool, Error> {
    let listing = list_repo_files(&entry.root, config)?;
    entry.omitted_files = listing.omitted_files;
    entry.extensions = listing.extensions;
    if !entry
        .index
        .reconcile_with_listing_bounded(&entry.root, &listing.listed, Some(cap))
    {
        return Ok(false);
    }
    let over_cap = entry.index.heap_bytes() > cap;
    let ok = if entry.index.needs_compaction() || entry.index.defs_changed || over_cap {
        entry.index.compact_bounded(&entry.root, Some(cap))
    } else {
        true
    };
    Ok(ok)
}

#[cfg(unix)]
fn apply_delta_entry(
    entry: &mut RepoEntry,
    delta: DirtyDelta,
    config: &Config,
    cap: usize,
    vnode_budget: &mut usize,
) -> Result<bool, Error> {
    if delta.needs_full_rescan
        || delta.git_changed
        || delta.dirty_files.len() + delta.removed_files.len() > STORM_DIRTY_LIMIT
    {
        return full_reconcile_entry(entry, config, cap, vnode_budget);
    }
    if delta.is_empty() {
        return Ok(true);
    }

    let mut to_dirty: Vec<String> = delta.dirty_files.into_iter().collect();
    let mut to_remove: Vec<String> = delta.removed_files.into_iter().collect();
    let dirty_dirs: Vec<String> = delta.dirty_dirs.into_iter().collect();

    if !dirty_dirs.is_empty() {
        let mut extra_check = Vec::new();
        let mut overflowed = false;
        for dir in &dirty_dirs {
            let prefix = if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            entry.index.paths_under_prefix(&prefix, &mut extra_check);
            if !walk_dir_safe(&entry.root, dir, STORM_DIRTY_LIMIT, &mut extra_check) {
                overflowed = true;
                break;
            }
            if extra_check.len() > STORM_DIRTY_LIMIT {
                overflowed = true;
                break;
            }
        }
        if overflowed {
            return full_reconcile_entry(entry, config, cap, vnode_budget);
        }
        to_dirty.extend(extra_check);
    }

    // Separate already-known/tracked paths (`untracked = false`) from genuinely new untracked
    // paths (`untracked = true`) so tracked files inside `dist/`, `target/`, `coverage/`, `venv/`
    // stay visible identically to cold `index::load_with_config`.
    let mut known_dirty = Vec::new();
    let mut new_dirty = Vec::new();
    for p in to_dirty {
        if entry.tracked_build_paths.contains(&p) || entry.index.contains_known_path(&p) {
            known_dirty.push(p);
        } else {
            new_dirty.push(p);
        }
    }
    let (mut filtered_dirty, _) = project_files_with_config_counted(known_dirty, config, false);
    let (mut filtered_new, _) = project_files_with_config_counted(new_dirty, config, true);

    if !filtered_new.is_empty() {
        let ignored = git_check_ignored(&entry.root, &filtered_new);
        if !ignored.is_empty() {
            filtered_new.retain(|p| !ignored.contains(p.as_str()));
        }
        filtered_dirty.extend(filtered_new);
        filtered_dirty.sort_unstable();
        filtered_dirty.dedup();
    }

    // In a repository with zero tracked files (all files untracked, or non-git folder),
    // adding or removing files can change the project `extensions` set; do a clean reconcile.
    if entry.tracked_empty && (!filtered_dirty.is_empty() || !to_remove.is_empty()) {
        return full_reconcile_entry(entry, config, cap, vnode_budget);
    }

    if !filtered_dirty.is_empty()
        && !entry
            .watcher
            .sync_watches(&entry.root, &filtered_dirty, vnode_budget)
    {
        return full_reconcile_entry(entry, config, cap, vnode_budget);
    }

    to_remove.retain(|p| !credential_like(p));
    if !entry
        .index
        .apply_dirty_paths_bounded(&entry.root, &filtered_dirty, &to_remove, Some(cap))
    {
        return Ok(false);
    }
    let over_cap = entry.index.heap_bytes() > cap;
    let ok = if entry.index.needs_compaction() || entry.index.defs_changed || over_cap {
        entry.index.compact_bounded(&entry.root, Some(cap))
    } else {
        true
    };
    Ok(ok)
}

#[cfg(unix)]
fn git_check_ignored(root: &Path, paths: &[String]) -> FxHashSet<String> {
    let mut ignored = FxHashSet::default();
    let Ok(mut child) = Command::new(crate::git::program())
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "check-ignore",
            "-z",
            "--stdin",
        ])
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return ignored;
    };
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut out_bytes = Vec::new();
    std::thread::scope(|scope| {
        if let Some(mut stdin) = stdin {
            scope.spawn(move || {
                let mut payload = Vec::new();
                for p in paths {
                    payload.extend_from_slice(p.as_bytes());
                    payload.push(0);
                }
                let _ = stdin.write_all(&payload);
            });
        }
        if let Some(ref mut out) = stdout {
            let _ = out.read_to_end(&mut out_bytes);
        }
    });
    let _ = child.wait();
    for part in out_bytes.split(|&b| b == 0) {
        if !part.is_empty()
            && let Ok(s) = std::str::from_utf8(part)
        {
            ignored.insert(s.to_owned());
        }
    }
    ignored
}

#[cfg(unix)]
fn collect_tracked_build_entries(tracked: &[String]) -> (FxHashSet<String>, FxHashSet<String>) {
    let mut paths = FxHashSet::default();
    let mut dirs = FxHashSet::default();
    for p in tracked {
        let Some((dir_part, _)) = p.rsplit_once('/') else {
            continue;
        };
        if dir_part
            .split('/')
            .any(crate::files::is_untracked_build_dir)
        {
            paths.insert(p.clone());
            let mut cur = dir_part;
            loop {
                if !dirs.insert(cur.to_owned()) {
                    break;
                }
                let Some((parent, _)) = cur.rsplit_once('/') else {
                    break;
                };
                cur = parent;
            }
        }
    }
    (paths, dirs)
}

fn list_repo_files(root: &Path, config: &Config) -> Result<RepoListing, Error> {
    let mut listing = Listing::start_canonical(root)?;
    let raw_tracked = std::mem::take(&mut listing.tracked);
    #[cfg(unix)]
    let (tracked_build_paths, tracked_build_dirs) = collect_tracked_build_entries(&raw_tracked);
    let (tracked, tracked_omitted) = project_files_with_config_counted(raw_tracked, config, false);
    let (untracked, untracked_omitted) =
        project_files_with_config_counted(listing.untracked()?, config, true);
    if tracked.is_empty() {
        let extensions = index::extensions(&untracked);
        return Ok(RepoListing {
            listed: untracked,
            omitted_files: untracked_omitted,
            extensions,
            #[cfg(unix)]
            tracked_empty: true,
            #[cfg(unix)]
            tracked_build_paths,
            #[cfg(unix)]
            tracked_build_dirs,
        });
    }
    let extensions = index::extensions(&tracked);
    if untracked.is_empty() {
        return Ok(RepoListing {
            listed: tracked,
            omitted_files: tracked_omitted,
            extensions,
            #[cfg(unix)]
            tracked_empty: false,
            #[cfg(unix)]
            tracked_build_paths,
            #[cfg(unix)]
            tracked_build_dirs,
        });
    }
    let mut every: Vec<String> = tracked.into_iter().chain(untracked).collect();
    every.sort_unstable();
    every.dedup();
    let (selected, merged_omitted) = select_bounded(every);
    let total_omitted = tracked_omitted
        .saturating_add(untracked_omitted)
        .saturating_add(merged_omitted);
    Ok(RepoListing {
        listed: selected,
        omitted_files: total_omitted,
        extensions,
        #[cfg(unix)]
        tracked_empty: false,
        #[cfg(unix)]
        tracked_build_paths,
        #[cfg(unix)]
        tracked_build_dirs,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_from_index(
    root: &Path,
    index: &InvertedIndex,
    extensions: &HashSet<String>,
    omitted_files: usize,
    config: &Config,
    mode: QueryMode,
    json: bool,
    question: &str,
    focus: &[String],
    scratch: &mut QueryScratch,
) -> (String, Option<String>, usize) {
    match mode {
        QueryMode::List(count) => {
            let best: Vec<_> = index
                .rank_top(question, extensions, focus, config, count, scratch)
                .into_iter()
                .filter(|f| f.score > 0.0)
                .take(count)
                .collect();
            let stdout = if json {
                let mut s = serde_json::to_string_pretty(&best).unwrap_or_default();
                s.push('\n');
                s
            } else {
                format_list_text(&best)
            };
            (stdout, None, omitted_files)
        }
        QueryMode::Ask | QueryMode::Agent => {
            let budget = match mode {
                QueryMode::Agent => Budget::AGENT,
                _ => Budget::ASK,
            };
            let (selection, visible_count) = index.build_selection(
                root,
                question,
                extensions,
                focus,
                budget,
                config,
                omitted_files,
                json,
                scratch,
            );
            let summary = Some(format_summary_with_count(&selection, visible_count));
            let stdout = if json {
                let mut s = serde_json::to_string_pretty(&selection).unwrap_or_default();
                s.push('\n');
                s
            } else {
                selection.text().to_owned()
            };
            (stdout, summary, omitted_files)
        }
    }
}

fn format_list_text(best: &[crate::Ranked]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for file in best {
        let reason = file.reason.as_deref().unwrap_or("linked to matching files");
        let _ = writeln!(out, "{:8.2}  {}  ({reason})", file.score, file.path);
    }
    out
}

fn size_label(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    }
}

fn format_summary(selection: &crate::Selection) -> String {
    format_summary_with_count(selection, selection.files().len())
}

fn format_summary_with_count(selection: &crate::Selection, file_count: usize) -> String {
    let attached: Vec<String> = selection
        .attached()
        .iter()
        .map(|file| match file.shown {
            Shown::Whole => format!("{} (whole, {})", file.path, size_label(file.bytes as u64)),
            Shown::Parts | Shown::Start => format!(
                "{} ({} of {})",
                file.path,
                size_label(file.bytes as u64),
                size_label(file.size)
            ),
        })
        .collect();
    format!(
        "wherein: {} files, {} of text{}",
        file_count,
        size_label(selection.text().len() as u64),
        if attached.is_empty() {
            String::new()
        } else {
            format!("; attached {}", attached.join(", "))
        }
    )
}

fn configured_max_ram_bytes() -> usize {
    if let Some(val) = env::var_os("WHEREIN_MAX_RAM_MIB")
        && let Ok(mib) = val.to_string_lossy().trim().parse::<usize>()
    {
        return mib.saturating_mul(1024 * 1024);
    }
    DEFAULT_MAX_RAM_MIB * 1024 * 1024
}

fn write_response(out: &mut impl Write, resp: &StdioResponse) -> io::Result<()> {
    serde_json::to_writer(&mut *out, resp)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Runs a foreground persistent NDJSON query loop on `stdin`/`stdout` until EOF.
///
/// The optional `config` is loaded once by the caller from an explicit CLI `--config <file>` path
/// (never per request and never auto-loaded from inside any scanned repository).
///
/// When `pinned_root` is `Some(dir)`, the session is pinned to that single canonical directory:
/// requests omitting `root` default to it, and requests naming any other directory are rejected.
pub fn serve(
    config: Config,
    pinned_root: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let pinned = match pinned_root {
        Some(dir) => Some(PinnedRoot::open(&dir)?),
        None => None,
    };

    #[cfg(unix)]
    raise_nofile_limit();

    let mut state = SessionState::new(config, pinned);
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut raw_buf: Vec<u8> = Vec::new();

    loop {
        raw_buf.clear();
        let n = (&mut reader)
            .take((MAX_REQUEST_BYTES as u64) + 1)
            .read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        if raw_buf.len() > MAX_REQUEST_BYTES {
            let mut drain_exceeded = false;
            if !raw_buf.ends_with(b"\n") {
                let mut drained = 0usize;
                loop {
                    let available = reader.fill_buf()?;
                    if available.is_empty() {
                        break;
                    }
                    if let Some(pos) = memchr::memchr(b'\n', available) {
                        reader.consume(pos + 1);
                        break;
                    }
                    let len = available.len();
                    reader.consume(len);
                    drained = drained.saturating_add(len);
                    if drained >= MAX_DRAIN_BYTES {
                        drain_exceeded = true;
                        break;
                    }
                }
            }
            if drain_exceeded {
                write_response(
                    &mut out,
                    &StdioResponse::err("request exceeds 256 KiB limit; closing oversized stream"),
                )?;
                break;
            }
            write_response(
                &mut out,
                &StdioResponse::err("request exceeds 256 KiB limit"),
            )?;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw_buf) else {
            write_response(&mut out, &StdioResponse::err("request is not valid UTF-8"))?;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: StdioRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                write_response(
                    &mut out,
                    &StdioResponse::err(format!("invalid request json: {e}")),
                )?;
                continue;
            }
        };
        if req.config_path {
            write_response(
                &mut out,
                &StdioResponse::err(
                    "per-request config_path is not allowed; pass --config <file> to `wherein serve --stdio` at startup",
                ),
            )?;
            continue;
        }
        if req.question.trim().is_empty() {
            write_response(&mut out, &StdioResponse::err("no question given"))?;
            continue;
        }
        if req.focus.len() > MAX_FOCUS_PATHS
            || req.focus.iter().any(|f| f.len() > MAX_FOCUS_ENTRY_BYTES)
        {
            write_response(
                &mut out,
                &StdioResponse::err("focus list exceeds allowed limits"),
            )?;
            continue;
        }
        let query_root: PathBuf = match (&state.pinned_root, req.root.as_deref()) {
            (Some(pinned), None) => {
                if !pinned.verify(&pinned.path) {
                    write_response(
                        &mut out,
                        &StdioResponse::err(
                            "pinned --root directory was replaced or swapped for a symlink",
                        ),
                    )?;
                    continue;
                }
                pinned.path.clone()
            }
            (Some(pinned), Some(given)) => match fs::canonicalize(given) {
                Ok(canon) if pinned.verify(&canon) => canon,
                _ => {
                    write_response(
                        &mut out,
                        &StdioResponse::err(
                            "request root does not match the pinned --root for this session",
                        ),
                    )?;
                    continue;
                }
            },
            (None, Some(given)) => PathBuf::from(given),
            (None, None) => {
                write_response(&mut out, &StdioResponse::err("missing root path"))?;
                continue;
            }
        };
        let mode = match req.mode.as_deref().unwrap_or("agent") {
            "ask" => QueryMode::Ask,
            "agent" => QueryMode::Agent,
            "list" => match req.limit {
                Some(0) => {
                    write_response(
                        &mut out,
                        &StdioResponse::err("--list count must be at least 1"),
                    )?;
                    continue;
                }
                Some(n) => QueryMode::List(n),
                None => QueryMode::List(10),
            },
            other => {
                write_response(
                    &mut out,
                    &StdioResponse::err(format!("unknown mode {other:?}")),
                )?;
                continue;
            }
        };

        let resp = match state.handle_query(&query_root, mode, req.json, &req.question, &req.focus)
        {
            Ok(output) => StdioResponse {
                ok: true,
                stdout: Some(output.stdout),
                summary: output.summary,
                omitted_files: Some(output.omitted_files),
                trace: output.trace,
                error: None,
            },
            Err(e) => StdioResponse::err(e.to_string()),
        };
        write_response(&mut out, &resp)?;
    }

    Ok(())
}
