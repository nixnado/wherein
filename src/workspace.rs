// SPDX-License-Identifier: Apache-2.0

//! A stat-validated in-memory session index for multi-turn agent harnesses.
//!
//! [`Workspace`] keeps compact, query-independent metadata per file (definition names, identifier
//! fingerprints and hashed normalized term counts, never raw file text and never anything on
//! disk). Between calls, unchanged files are verified with a single metadata check and never
//! re-opened; edited, replaced, added or removed files are re-indexed automatically, and folder
//! containment and symlink checks run on every call.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::{
    Budget, Config, Error, Files, Ranked, Selection, context,
    definitions::each_definition_bytes,
    files::{MAX_LISTED, project_files_with_config_counted, select_bounded},
    git::{self, Listing},
    index::{Source, extensions, read_budget},
    rank::{self, CacheScratch, CachedScan},
    read::{
        DirCursor, FileStamp, MAX_FILE_BYTES, ReadBudget, ReadOutcome, RootDir, parallel_indexed,
    },
};

/// Upper bound on retained entries when a caller passes varying [`Files::Listed`] subsets.
const MAX_CACHED_ENTRIES: usize = MAX_LISTED * 2;

/// Packed definition names of one file: one byte slice plus end offsets, avoiding per-definition
/// heap allocations.
struct PackedNames {
    bytes: Box<[u8]>,
    ends: Box<[u32]>,
}

impl PackedNames {
    fn from_slices(names: &[&[u8]]) -> Self {
        let total: usize = names.iter().map(|name| name.len()).sum();
        let mut bytes = Vec::with_capacity(total);
        let mut ends = Vec::with_capacity(names.len());
        for &name in names {
            bytes.extend_from_slice(name);
            ends.push(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        }
        Self {
            bytes: bytes.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        }
    }

    fn fill<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
        out.clear();
        let mut start = 0usize;
        for &end in &self.ends {
            let end = end as usize;
            out.push(&self.bytes[start..end]);
            start = end;
        }
    }
}

struct CachedIndex {
    defines: Arc<[u64]>,
    names: PackedNames,
    def_bloom: [u64; 4],
    scan: CachedScan,
}

enum CachedKind {
    /// Contained a NUL byte; skipped while unchanged.
    Binary,
    /// Exceeded [`MAX_FILE_BYTES`]; listed with no definitions or scan.
    Oversized,
    /// Indexed text file without retaining its raw text.
    Indexed(CachedIndex),
}

struct CachedFile {
    stamp: FileStamp,
    read_limit: usize,
    kind: CachedKind,
}

impl CachedFile {
    #[inline]
    fn is_valid(&self, stamp: &FileStamp, new_share: usize) -> bool {
        if !self.stamp.matches(stamp) {
            return false;
        }
        if stamp.size > MAX_FILE_BYTES {
            return matches!(self.kind, CachedKind::Oversized);
        }
        self.read_limit == new_share
            || (stamp.size <= self.read_limit as u64 && stamp.size <= new_share as u64)
    }

    fn materialize<'a>(
        &'a self,
        path: &str,
        query: &rank::Query,
        scratch: &mut rank::Scratch,
        name_buf: &mut Vec<&'a [u8]>,
    ) -> Option<Source> {
        match &self.kind {
            CachedKind::Binary => None,
            CachedKind::Oversized => Some(Source {
                path: path.to_owned(),
                size: self.stamp.size,
                defines: Arc::from([] as [u64; 0]),
                hits: rank::hits(path, &[], query, scratch),
                scan: None,
            }),
            CachedKind::Indexed(indexed) => {
                let may_hit_def = (indexed.def_bloom[0] & query.prefix_bloom[0])
                    | (indexed.def_bloom[1] & query.prefix_bloom[1])
                    | (indexed.def_bloom[2] & query.prefix_bloom[2])
                    | (indexed.def_bloom[3] & query.prefix_bloom[3])
                    != 0;
                let hits = if may_hit_def {
                    indexed.names.fill(name_buf);
                    rank::hits(path, name_buf, query, scratch)
                } else {
                    rank::hits(path, &[], query, scratch)
                };
                Some(Source {
                    path: path.to_owned(),
                    size: self.stamp.size,
                    defines: Arc::clone(&indexed.defines),
                    hits,
                    scan: Some(indexed.scan.to_scan(query)),
                })
            }
        }
    }
}

/// A project opened for repeated questions, keeping a compact, stat-validated index in memory
/// without storing file contents or writing anything to disk.
///
/// Unchanged files are never re-opened between calls; edited, replaced, added or removed files are
/// detected via file metadata and re-indexed automatically. Directory containment, symlink checks,
/// credential filtering and output redaction still run on every call, so results match
/// [`crate::gather`] and [`crate::rank`].
pub struct Workspace {
    root: PathBuf,
    config: Config,
    entries: FxHashMap<String, CachedFile>,
}

impl fmt::Debug for Workspace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Workspace")
            .field("root", &self.root)
            .field("config", &self.config)
            .field("cached_files", &self.entries.len())
            .finish()
    }
}

impl Workspace {
    /// Opens the project folder at `root` for repeated queries using default configuration. Fails
    /// with [`Error::Root`] if `root` does not exist or cannot be opened.
    pub fn open(root: &Path) -> Result<Self, Error> {
        Self::open_with_config(root, Config::default())
    }

    /// Opens the project folder at `root` for repeated queries with explicit user configuration.
    /// Fails with [`Error::Root`] if `root` does not exist or cannot be opened.
    pub fn open_with_config(root: &Path, config: Config) -> Result<Self, Error> {
        let root = fs::canonicalize(root).map_err(|_| Error::Root)?;
        if !root.is_dir() {
            return Err(Error::Root);
        }
        Ok(Self {
            root,
            config,
            entries: FxHashMap::default(),
        })
    }

    /// The explicit configuration bound to this workspace.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The canonical path of the project folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// How many files currently have metadata cached in memory.
    pub fn cached_files(&self) -> usize {
        self.entries.len()
    }

    /// Drops all cached file metadata so the next call re-reads every file.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The text for a model about `question`, within `budget`, from `files` of this project.
    /// Produces the same selection as [`crate::gather`], reusing cached metadata for unchanged
    /// files.
    pub fn gather(
        &mut self,
        files: Files,
        question: &str,
        budget: Budget,
    ) -> Result<Selection, Error> {
        self.gather_focused(files, question, &[], budget)
    }

    /// Like [`Self::gather`], prioritizing files inside `focus` and the files linked to them.
    pub fn gather_focused(
        &mut self,
        files: Files,
        question: &str,
        focus: &[String],
        budget: Budget,
    ) -> Result<Selection, Error> {
        let (query, sources, omitted_files) = self.load(files, question)?;
        Ok(context::build_with_config(
            &self.root,
            &query,
            &sources,
            focus,
            budget,
            &self.config,
            omitted_files,
        ))
    }

    /// The files of this project ordered by how well they match `question`, best first.
    /// Produces the same order and scores as [`crate::rank`], reusing cached metadata for
    /// unchanged files.
    pub fn rank(&mut self, files: Files, question: &str) -> Result<Vec<Ranked>, Error> {
        self.rank_focused(files, question, &[])
    }

    /// Like [`Self::rank`], prioritizing files inside `focus` and the files linked to them.
    pub fn rank_focused(
        &mut self,
        files: Files,
        question: &str,
        focus: &[String],
    ) -> Result<Vec<Ranked>, Error> {
        let (query, sources, _omitted_files) = self.load(files, question)?;
        let ranking = rank::rank_with_focus(&sources, &query, focus);
        Ok(ranking
            .order(&sources)
            .into_iter()
            .map(|index| Ranked {
                path: sources[index].path.clone(),
                score: ranking.rank[index],
                reason: ranking.reason[index]
                    .as_ref()
                    .map(|why| why.describe_with(&self.config)),
            })
            .collect())
    }

    fn load(
        &mut self,
        files: Files,
        question: &str,
    ) -> Result<(rank::Query, Vec<Source>, usize), Error> {
        let mut listing = match files {
            Files::Listed(paths) => {
                let (listed, omitted) =
                    project_files_with_config_counted(paths, &self.config, false);
                let (query, sources) = self.load_listed(&listed, question, false);
                return Ok((query, sources, omitted));
            }
            Files::Git => match Listing::start_canonical(&self.root)? {
                Some(listing) => listing,
                None => {
                    let (listed, omitted) = project_files_with_config_counted(
                        git::every_file(&self.root)?,
                        &self.config,
                        false,
                    );
                    let (query, sources) = self.load_listed(&listed, question, true);
                    return Ok((query, sources, omitted));
                }
            },
        };
        let (tracked, tracked_omitted) = project_files_with_config_counted(
            std::mem::take(&mut listing.tracked),
            &self.config,
            false,
        );
        if tracked.is_empty() {
            let (untracked, omitted) =
                project_files_with_config_counted(listing.untracked()?, &self.config, true);
            let (query, sources) = self.load_listed(&untracked, question, true);
            return Ok((query, sources, omitted));
        }
        let query = rank::Query::new(question, &extensions(&tracked));
        let budget = read_budget(tracked.len());
        let (mut sources, updates, removed) = self.index_paths(&tracked, &query, &budget);
        let (untracked, untracked_omitted) =
            project_files_with_config_counted(listing.untracked()?, &self.config, true);
        let unchanged_set =
            updates.is_empty() && removed.is_empty() && self.entries.len() == tracked.len();
        self.apply_updates(updates, removed);

        if untracked.is_empty() {
            if !unchanged_set {
                self.prune_to(&tracked);
            }
            return Ok((query, sources, tracked_omitted));
        }
        let mut every: Vec<String> = tracked.iter().chain(&untracked).cloned().collect();
        every.sort_unstable();
        every.dedup();
        let (selected, merged_omitted) = select_bounded(every);
        let kept_paths: FxHashSet<&str> = selected.iter().map(String::as_str).collect();
        let untracked: Vec<String> = untracked
            .into_iter()
            .filter(|path| kept_paths.contains(path.as_str()))
            .collect();
        sources.retain(|source| kept_paths.contains(source.path.as_str()));
        let (extra, extra_updates, extra_removed) = self.index_paths(&untracked, &query, &budget);
        self.apply_updates(extra_updates, extra_removed);
        sources.extend(extra);
        sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        self.entries
            .retain(|path, _| kept_paths.contains(path.as_str()));
        let total_omitted = tracked_omitted
            .saturating_add(untracked_omitted)
            .saturating_add(merged_omitted);
        Ok((query, sources, total_omitted))
    }

    fn load_listed(
        &mut self,
        paths: &[String],
        question: &str,
        prune_missing: bool,
    ) -> (rank::Query, Vec<Source>) {
        let query = rank::Query::new(question, &extensions(paths));
        let budget = read_budget(paths.len());
        let (sources, updates, removed) = self.index_paths(paths, &query, &budget);
        let unchanged_set =
            updates.is_empty() && removed.is_empty() && self.entries.len() == paths.len();
        self.apply_updates(updates, removed);
        if (prune_missing && !unchanged_set) || self.entries.len() > MAX_CACHED_ENTRIES {
            self.prune_to(paths);
        }
        (query, sources)
    }

    fn apply_updates(&mut self, updates: Vec<(String, CachedFile)>, removed: Vec<String>) {
        for path in removed {
            self.entries.remove(&path);
        }
        for (path, entry) in updates {
            self.entries.insert(path, entry);
        }
    }

    fn prune_to(&mut self, paths: &[String]) {
        let active: FxHashSet<&str> = paths.iter().map(String::as_str).collect();
        self.entries
            .retain(|path, _| active.contains(path.as_str()));
    }

    /// Validates every path in `paths` in parallel against `&self.entries` (read-only), reading
    /// and indexing only cache misses. Returns materialized `Source`s plus cache mutations.
    fn index_paths(
        &self,
        paths: &[String],
        query: &rank::Query,
        budget: &ReadBudget,
    ) -> (Vec<Source>, Vec<(String, CachedFile)>, Vec<String>) {
        enum Outcome {
            Skipped { remove_cached: bool },
            Hit(Option<Source>),
            Miss(Option<Source>, Box<CachedFile>),
        }

        let Some(root_dir) = RootDir::open(&self.root) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let entries = &self.entries;
        let results = parallel_indexed(
            paths,
            || {
                (
                    Vec::new(),
                    CacheScratch::default(),
                    root_dir.cursor(),
                    Vec::<&[u8]>::new(),
                )
            },
            |(bytes, scratch, cursor, hit_names), _pos, path| {
                // Fast path when cached: stat without opening, verifying folder containment on
                // every call via `openat(O_DIRECTORY | O_NOFOLLOW)` + `statat(SYMLINK_NOFOLLOW)`.
                let mut pre_reserved = None;
                if let Some(cached) = entries.get(path) {
                    let Some(stamp) = cursor.stat_regular(path) else {
                        return Outcome::Skipped {
                            remove_cached: true,
                        };
                    };
                    if cached.stamp.matches(&stamp) {
                        if stamp.size > MAX_FILE_BYTES {
                            if cached.is_valid(&stamp, 0) {
                                return Outcome::Hit(cached.materialize(
                                    path,
                                    query,
                                    &mut scratch.rank,
                                    hit_names,
                                ));
                            }
                        } else {
                            let limit = budget.reserve(
                                usize::try_from(stamp.size).unwrap_or(MAX_FILE_BYTES as usize),
                            );
                            if cached.is_valid(&stamp, limit) {
                                return Outcome::Hit(cached.materialize(
                                    path,
                                    query,
                                    &mut scratch.rank,
                                    hit_names,
                                ));
                            }
                            pre_reserved = Some(limit);
                        }
                    }
                }
                let Some(cached) =
                    build_cached_file(cursor, path, budget, pre_reserved, bytes, scratch)
                else {
                    return Outcome::Skipped {
                        remove_cached: entries.contains_key(path),
                    };
                };
                let mut miss_names = Vec::new();
                let source = cached.materialize(path, query, &mut scratch.rank, &mut miss_names);
                Outcome::Miss(source, Box::new(cached))
            },
        );

        let mut sources = Vec::with_capacity(paths.len());
        let mut updates = Vec::new();
        let mut removed = Vec::new();
        for (path, outcome) in paths.iter().zip(results) {
            match outcome {
                Outcome::Skipped { remove_cached } => {
                    if remove_cached {
                        removed.push(path.clone());
                    }
                }
                Outcome::Hit(source) => {
                    if let Some(source) = source {
                        sources.push(source);
                    }
                }
                Outcome::Miss(source, entry) => {
                    if let Some(source) = source {
                        sources.push(source);
                    }
                    updates.push((path.clone(), *entry));
                }
            }
        }
        (sources, updates, removed)
    }
}

fn build_cached_file(
    cursor: &mut DirCursor<'_>,
    path: &str,
    budget: &ReadBudget,
    pre_reserved: Option<usize>,
    bytes: &mut Vec<u8>,
    scratch: &mut CacheScratch,
) -> Option<CachedFile> {
    let (stamp, limit, outcome) = cursor.read_regular_stamped(path, budget, pre_reserved, bytes)?;
    match outcome {
        ReadOutcome::Oversized => Some(CachedFile {
            stamp,
            read_limit: limit,
            kind: CachedKind::Oversized,
        }),
        ReadOutcome::Binary => Some(CachedFile {
            stamp,
            read_limit: limit,
            kind: CachedKind::Binary,
        }),
        ReadOutcome::Text => {
            let mut names: Vec<&[u8]> = Vec::new();
            each_definition_bytes(path, bytes, |_, name| names.push(name));
            let defines = rank::defines(&names, &mut scratch.rank);
            let def_bloom = rank::definition_bloom(&names);
            let packed = PackedNames::from_slices(&names);
            let scan = rank::scan_for_cache(bytes, scratch);
            Some(CachedFile {
                stamp,
                read_limit: limit,
                kind: CachedKind::Indexed(CachedIndex {
                    defines,
                    names: packed,
                    def_bloom,
                    scan,
                }),
            })
        }
    }
}
