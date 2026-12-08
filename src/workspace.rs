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
    files::{MAX_LISTED, project_files_with_config},
    git::{self, Listing},
    index::{Source, extensions, share},
    rank::{self, CacheScratch, CachedScan},
    read::{
        DirCursor, FileStamp, MAX_FILE_BYTES, ReadOutcome, RootDir, folder_of, parallel_indexed,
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
        let (query, sources) = self.load(files, question)?;
        Ok(context::build_with_config(
            &self.root,
            &query,
            &sources,
            focus,
            budget,
            &self.config,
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
        let (query, sources) = self.load(files, question)?;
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

    fn load(&mut self, files: Files, question: &str) -> Result<(rank::Query, Vec<Source>), Error> {
        let mut listing = match files {
            Files::Listed(paths) => {
                let listed = project_files_with_config(paths, &self.config);
                return Ok(self.load_listed(&listed, question, false));
            }
            Files::Git => match Listing::start_canonical(&self.root)? {
                Some(listing) => listing,
                None => {
                    let listed =
                        project_files_with_config(git::every_file(&self.root)?, &self.config);
                    return Ok(self.load_listed(&listed, question, true));
                }
            },
        };
        let tracked = project_files_with_config(std::mem::take(&mut listing.tracked), &self.config);
        if tracked.is_empty() {
            let untracked = project_files_with_config(listing.untracked()?, &self.config);
            return Ok(self.load_listed(&untracked, question, true));
        }
        let query = rank::Query::new(question, &extensions(&tracked));
        let limit = share(tracked.len());
        let (mut sources, updates, removed) = self.index_paths(&tracked, &query, limit);
        let untracked = project_files_with_config(listing.untracked()?, &self.config);
        let unchanged_set =
            updates.is_empty() && removed.is_empty() && self.entries.len() == tracked.len();
        self.apply_updates(updates, removed);

        if untracked.is_empty() {
            if !unchanged_set {
                self.prune_to(&tracked);
            }
            return Ok((query, sources));
        }
        let last = {
            let mut every: Vec<&str> = tracked
                .iter()
                .chain(&untracked)
                .map(String::as_str)
                .collect();
            every.sort_unstable();
            every.truncate(MAX_LISTED);
            every.last().map(|&path| path.to_owned())
        };
        let kept = |path: &str| last.as_deref().is_some_and(|last| path <= last);
        let untracked: Vec<String> = untracked.into_iter().filter(|path| kept(path)).collect();
        sources.retain(|source| kept(&source.path));
        let (extra, extra_updates, extra_removed) = self.index_paths(&untracked, &query, limit);
        self.apply_updates(extra_updates, extra_removed);
        sources.extend(extra);
        sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let kept_paths: FxHashSet<&str> = tracked
            .iter()
            .filter(|path| kept(path))
            .chain(&untracked)
            .map(String::as_str)
            .collect();
        self.entries
            .retain(|path, _| kept_paths.contains(path.as_str()));
        Ok((query, sources))
    }

    fn load_listed(
        &mut self,
        paths: &[String],
        question: &str,
        prune_missing: bool,
    ) -> (rank::Query, Vec<Source>) {
        let query = rank::Query::new(question, &extensions(paths));
        let limit = share(paths.len());
        let (sources, updates, removed) = self.index_paths(paths, &query, limit);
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
        limit: usize,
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
            |(bytes, scratch, cursor, hit_names), pos, path| {
                let folder = folder_of(path);
                let reuse_leaf = paths
                    .get(pos + 1)
                    .is_some_and(|next| folder_of(next) == folder);
                // Fast path when cached: stat without opening, verifying folder containment on
                // every call via `openat(O_DIRECTORY | O_NOFOLLOW)` or `statat(SYMLINK_NOFOLLOW)`.
                if let Some(cached) = entries.get(path) {
                    let Some(stamp) = cursor.stat_regular(path, reuse_leaf) else {
                        return Outcome::Skipped {
                            remove_cached: true,
                        };
                    };
                    if cached.is_valid(&stamp, limit) {
                        return Outcome::Hit(cached.materialize(
                            path,
                            query,
                            &mut scratch.rank,
                            hit_names,
                        ));
                    }
                }
                let Some(cached) =
                    build_cached_file(cursor, path, reuse_leaf, limit, bytes, scratch)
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
    reuse_leaf: bool,
    limit: usize,
    bytes: &mut Vec<u8>,
    scratch: &mut CacheScratch,
) -> Option<CachedFile> {
    let (stamp, outcome) = cursor.read_regular_stamped(path, reuse_leaf, limit, bytes)?;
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
