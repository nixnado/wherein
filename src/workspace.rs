// SPDX-License-Identifier: Apache-2.0

//! A stat-validated in-memory session index for multi-turn agent harnesses.
//!
//! [`Workspace`] keeps a compact, query-independent inverted index and symbol link graph in memory
//! (never raw file text and never anything on disk). Between calls, unchanged files are verified
//! with a single metadata check and never re-opened; edited, replaced, added or removed files are
//! re-indexed automatically, and folder containment and symlink checks run on every call.

use std::{
    collections::HashSet,
    fmt, fs,
    path::{Path, PathBuf},
};

use crate::{
    Budget, Config, Error, Files, Ranked, Selection,
    files::{project_files_with_config_counted, select_bounded},
    git::{self, Listing},
    index,
    inv_index::{InvertedIndex, QueryScratch},
};

/// A project opened for repeated questions, keeping a compact, stat-validated inverted index in
/// memory without storing file contents or writing anything to disk.
///
/// Unchanged files are never re-opened between calls; edited, replaced, added or removed files are
/// detected via file metadata and re-indexed automatically. Directory containment, symlink checks,
/// credential filtering and output redaction still run on every call, so results match
/// [`crate::gather`] and [`crate::rank`].
pub struct Workspace {
    root: PathBuf,
    config: Config,
    max_memory_bytes: Option<usize>,
    index: Option<InvertedIndex>,
    scratch: QueryScratch,
}

impl fmt::Debug for Workspace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Workspace")
            .field("root", &self.root)
            .field("config", &self.config)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("cached_files", &self.cached_files())
            .field("memory_bytes", &self.memory_bytes())
            .finish()
    }
}

enum SyncOutcome {
    Indexed {
        omitted: usize,
        extensions: HashSet<String>,
    },
    ColdFallback,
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
            max_memory_bytes: None,
            index: None,
            scratch: QueryScratch::default(),
        })
    }

    /// Sets an upper bound (in bytes) on the retained heap memory of this workspace's in-memory
    /// index (as reported by [`Self::memory_bytes`]; peak process RSS during parallel builds or
    /// compaction can temporarily reach ~3–4× retained index heap).
    ///
    /// If indexing, reconciling, or compacting this repository would exceed `max_bytes`, the
    /// in-memory index is dropped and calls transparently fall back to stateless single-shot
    /// scanning (still with zero disk writes and identical results). Passing `0` disables caching
    /// altogether.
    pub fn with_max_memory_bytes(mut self, max_bytes: usize) -> Self {
        self.max_memory_bytes = Some(max_bytes);
        if max_bytes == 0 || self.memory_bytes() > max_bytes {
            self.index = None;
        }
        self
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
        self.index
            .as_ref()
            .map_or(0, InvertedIndex::cached_file_count)
    }

    /// Approximate heap bytes currently retained by the in-memory index (`0` when empty or after
    /// falling back to stateless scanning under [`Self::with_max_memory_bytes`]).
    pub fn memory_bytes(&self) -> usize {
        self.index.as_ref().map_or(0, InvertedIndex::heap_bytes)
    }

    /// Drops all cached file metadata so the next call re-reads every file.
    pub fn clear(&mut self) {
        self.index = None;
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
        if self.max_memory_bytes == Some(0) {
            self.index = None;
            return crate::gather_with_config(
                &self.root,
                files,
                question,
                focus,
                budget,
                &self.config,
            );
        }
        match self.sync(&files)? {
            SyncOutcome::ColdFallback => {
                crate::gather_with_config(&self.root, files, question, focus, budget, &self.config)
            }
            SyncOutcome::Indexed {
                omitted,
                extensions,
            } => {
                let Some(index) = self.index.as_ref() else {
                    return Ok(Selection::default());
                };
                let (selection, _) = index.build_selection(
                    &self.root,
                    question,
                    &extensions,
                    focus,
                    budget,
                    &self.config,
                    omitted,
                    true,
                    &mut self.scratch,
                );
                Ok(selection)
            }
        }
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
        if self.max_memory_bytes == Some(0) {
            self.index = None;
            return crate::rank_with_config(&self.root, files, question, focus, &self.config);
        }
        match self.sync(&files)? {
            SyncOutcome::ColdFallback => {
                crate::rank_with_config(&self.root, files, question, focus, &self.config)
            }
            SyncOutcome::Indexed { extensions, .. } => {
                let Some(index) = self.index.as_ref() else {
                    return Ok(Vec::new());
                };
                Ok(index.rank_all(
                    question,
                    &extensions,
                    focus,
                    &self.config,
                    &mut self.scratch,
                ))
            }
        }
    }

    fn sync(&mut self, files: &Files) -> Result<SyncOutcome, Error> {
        let (listed, omitted, extensions) = self.list_paths(files)?;
        match &mut self.index {
            None => match InvertedIndex::build_from_paths_bounded(
                &self.root,
                &listed,
                self.max_memory_bytes,
            ) {
                Some(built) => self.index = Some(built),
                None => return Ok(SyncOutcome::ColdFallback),
            },
            Some(index) => {
                if !index.reconcile_with_listing_bounded(&self.root, &listed, self.max_memory_bytes)
                {
                    self.index = None;
                    return Ok(SyncOutcome::ColdFallback);
                }
                let over_cap = self
                    .max_memory_bytes
                    .is_some_and(|cap| index.heap_bytes() > cap);
                if (index.needs_compaction() || index.defs_changed || over_cap)
                    && !index.compact_bounded(&self.root, self.max_memory_bytes)
                {
                    self.index = None;
                    return Ok(SyncOutcome::ColdFallback);
                }
            }
        }
        Ok(SyncOutcome::Indexed {
            omitted,
            extensions,
        })
    }

    /// Lists project files and computes the exact `extensions` set matching cold
    /// `index::load_with_config` (using tracked paths when non-empty, or untracked/listed paths
    /// otherwise, before reading file contents).
    fn list_paths(&self, files: &Files) -> Result<(Vec<String>, usize, HashSet<String>), Error> {
        match files {
            Files::Listed(paths) => {
                let (listed, omitted) =
                    project_files_with_config_counted(paths.iter().cloned(), &self.config, false);
                let exts = index::extensions(&listed);
                Ok((listed, omitted, exts))
            }
            Files::Git => match Listing::start_canonical(&self.root)? {
                Some(mut listing) => {
                    let (tracked, tracked_omitted) = project_files_with_config_counted(
                        std::mem::take(&mut listing.tracked),
                        &self.config,
                        false,
                    );
                    let (untracked, untracked_omitted) =
                        project_files_with_config_counted(listing.untracked()?, &self.config, true);
                    if tracked.is_empty() {
                        let exts = index::extensions(&untracked);
                        return Ok((untracked, untracked_omitted, exts));
                    }
                    let exts = index::extensions(&tracked);
                    if untracked.is_empty() {
                        return Ok((tracked, tracked_omitted, exts));
                    }
                    let mut every: Vec<String> = tracked.into_iter().chain(untracked).collect();
                    every.sort_unstable();
                    every.dedup();
                    let (selected, merged_omitted) = select_bounded(every);
                    let total_omitted = tracked_omitted
                        .saturating_add(untracked_omitted)
                        .saturating_add(merged_omitted);
                    Ok((selected, total_omitted, exts))
                }
                None => {
                    let (listed, omitted) = project_files_with_config_counted(
                        git::every_file(&self.root)?,
                        &self.config,
                        false,
                    );
                    let exts = index::extensions(&listed);
                    Ok((listed, omitted, exts))
                }
            },
        }
    }
}
