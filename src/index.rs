// SPDX-License-Identifier: Apache-2.0

//! The index of a project for one question: what ranking needs of each file, never its text.

use std::{collections::HashSet, path::Path};

use rustc_hash::FxHashSet;

use crate::{
    Config, Error, Files,
    definitions::each_definition_bytes,
    files::{MAX_LISTED, project_files_with_config_counted, select_bounded},
    git::{self, Listing},
    rank::{self, Frequencies},
    read::{ReadBudget, ReadOutcome, RootDir, parallel_filter_map_io_with_arenas},
};

/// Unused legacy parameters retained only by `ReadBudget::new`; every regular file up to
/// [`crate::read::MAX_FILE_BYTES`] (256 KiB) is read in full deterministically.
pub(crate) const MIN_READ_BYTES: usize = 2 * 1024;
/// See [`MIN_READ_BYTES`].
pub(crate) const MAX_TOTAL_READ: usize = 128 * 1024 * 1024;

/// Compact slice handle into one worker's contiguous `Vec<u64>` arena, eliminating two per-file
/// heap allocations (`defines` + `identifiers`) and allocator fragmentation slack on large repos.
#[derive(Clone, Copy, Default)]
pub(crate) struct U64Span {
    pub shard: u16,
    pub start: u32,
    pub len: u32,
}

/// Compact cold-scan result for one readable text file.
pub(crate) struct ColdScan {
    pub frequencies: Frequencies,
    pub length: u32,
    /// Fingerprints of distinct >=4-byte identifiers stored in [`SourceIndex::arenas`].
    pub identifiers: U64Span,
}

/// What the index keeps of a file. Not its text: ranking needs only counts and names, and the few
/// files that are shown are read again.
pub(crate) struct Source {
    pub path: String,
    /// The file's size on disk.
    pub size: u64,
    /// Fingerprints of the names it defines, stored in [`SourceIndex::arenas`].
    pub defines: U64Span,
    /// What its text says about the question; none when the file was too large to read.
    pub scan: Option<ColdScan>,
    pub hits: rank::Hits,
}

/// Indexed files of a single cold query together with their contiguous per-worker `u64` arenas.
#[derive(Default)]
pub(crate) struct SourceIndex {
    pub sources: Vec<Source>,
    pub arenas: Vec<Vec<u64>>,
}

impl SourceIndex {
    #[inline]
    pub(crate) fn slice(&self, span: U64Span) -> &[u64] {
        if span.len == 0 {
            return &[];
        }
        let start = span.start as usize;
        let end = start + span.len as usize;
        &self.arenas[usize::from(span.shard)][start..end]
    }

    fn extend(&mut self, mut other: SourceIndex) {
        let base_shard = u16::try_from(self.arenas.len()).unwrap_or(u16::MAX);
        for src in &mut other.sources {
            if src.defines.len > 0 {
                src.defines.shard = src.defines.shard.saturating_add(base_shard);
            }
            if let Some(ref mut scan) = src.scan
                && scan.identifiers.len > 0
            {
                scan.identifiers.shard = scan.identifiers.shard.saturating_add(base_shard);
            }
        }
        self.arenas.extend(other.arenas);
        self.sources.extend(other.sources);
    }
}

/// Reads and indexes the `files` of the project at `root` against `question`, on several threads,
/// applying any additive path exclusions in `config`. `root` is canonical. Returns `(query,
/// index, omitted_files)` where `omitted_files` is how many eligible files exceeded the
/// [`MAX_LISTED`] cap.
pub(crate) fn load_with_config(
    root: &Path,
    files: Files,
    question: &str,
    config: &Config,
) -> Result<(rank::Query, SourceIndex, usize), Error> {
    let mut listing = match files {
        Files::Listed(paths) => {
            let (listed, omitted) = project_files_with_config_counted(paths, config, false);
            let (query, index) = load_listed(root, &listed, question);
            return Ok((query, index, omitted));
        }
        Files::Git => match Listing::start_canonical(root)? {
            Some(listing) => listing,
            None => {
                let (listed, omitted) =
                    project_files_with_config_counted(git::every_file(root)?, config, false);
                let (query, index) = load_listed(root, &listed, question);
                return Ok((query, index, omitted));
            }
        },
    };
    let (tracked, tracked_omitted) =
        project_files_with_config_counted(std::mem::take(&mut listing.tracked), config, false);
    // With nothing tracked, every file is untracked: wait for Git, so the question's file types
    // are known.
    if tracked.is_empty() {
        let (untracked, omitted) =
            project_files_with_config_counted(listing.untracked()?, config, true);
        let (query, index) = load_listed(root, &untracked, question);
        return Ok((query, index, omitted));
    }
    let query = rank::Query::new(question, &extensions(&tracked));
    let budget = read_budget(tracked.len());
    let mut indexed = index(root, &tracked, &query, &budget);
    let (untracked, untracked_omitted) =
        project_files_with_config_counted(listing.untracked()?, config, true);
    if untracked.is_empty() {
        return Ok((query, indexed, tracked_omitted));
    }
    // Fast path: combined tracked + untracked fits within MAX_LISTED (always true in practice).
    // Avoids cloning all tracked paths into `every` and building an `FxHashSet` of 100k strings.
    if tracked.len().saturating_add(untracked.len()) <= MAX_LISTED {
        let unique_untracked: Vec<String> = untracked
            .into_iter()
            .filter(|path| tracked.binary_search(path).is_err())
            .collect();
        if !unique_untracked.is_empty() {
            indexed.extend(index(root, &unique_untracked, &query, &budget));
            indexed.sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        }
        let total_omitted = tracked_omitted.saturating_add(untracked_omitted);
        return Ok((query, indexed, total_omitted));
    }
    // Fallback when combined files exceed MAX_LISTED: apply priority + folder-balanced cap.
    let mut every: Vec<String> = tracked.iter().chain(&untracked).cloned().collect();
    every.sort_unstable();
    every.dedup();
    let (selected, merged_omitted) = select_bounded(every);
    let kept: FxHashSet<&str> = selected.iter().map(String::as_str).collect();
    let untracked: Vec<String> = untracked
        .into_iter()
        .filter(|path| kept.contains(path.as_str()) && tracked.binary_search(path).is_err())
        .collect();
    indexed
        .sources
        .retain(|source| kept.contains(source.path.as_str()));
    indexed.extend(index(root, &untracked, &query, &budget));
    indexed.sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let total_omitted = tracked_omitted
        .saturating_add(untracked_omitted)
        .saturating_add(merged_omitted);
    Ok((query, indexed, total_omitted))
}

fn load_listed(root: &Path, paths: &[String], question: &str) -> (rank::Query, SourceIndex) {
    let query = rank::Query::new(question, &extensions(paths));
    let budget = read_budget(paths.len());
    let indexed = index(root, paths, &query, &budget);
    (query, indexed)
}

/// The file types of a project, so that naming one in a question, as in "configuration.nix", is
/// not taken as a word to look for.
pub(crate) fn extensions(paths: &[String]) -> HashSet<String> {
    let mut found: HashSet<String> = HashSet::new();
    let mut stack = [0u8; 32];
    for path in paths {
        let Some((_, extension)) = path.rsplit_once('.') else {
            continue;
        };
        let bytes = extension.as_bytes();
        if bytes.len() <= stack.len() && bytes.is_ascii() {
            for (dst, &src) in stack.iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            if let Ok(lower) = std::str::from_utf8(&stack[..bytes.len()])
                && !found.contains(lower)
            {
                found.insert(lower.to_owned());
            }
        } else {
            let lower = extension.to_lowercase();
            if !found.contains(&lower) {
                found.insert(lower);
            }
        }
    }
    found
}

/// Deterministic per-file read budget: reads every regular file up to 256 KiB in full.
pub(crate) fn read_budget(files: usize) -> ReadBudget {
    ReadBudget::new(files, MAX_TOTAL_READ, MIN_READ_BYTES)
}

fn index(root: &Path, paths: &[String], query: &rank::Query, budget: &ReadBudget) -> SourceIndex {
    let Some(root_dir) = RootDir::open(root) else {
        return SourceIndex::default();
    };
    let (sources, arenas) = parallel_filter_map_io_with_arenas(
        paths,
        || {
            (
                (Vec::new(), rank::Scratch::default(), root_dir.cursor()),
                Vec::<u64>::new(),
            )
        },
        |(bytes, scratch, cursor), arena, shard, _pos, path| {
            let (size, outcome) = cursor.read_regular(path, budget, bytes)?;
            if outcome == ReadOutcome::Binary {
                return None;
            }
            let read_ok = outcome == ReadOutcome::Text;
            let mut names: Vec<&[u8]> = Vec::new();
            if read_ok {
                each_definition_bytes(path, bytes, |_, name| names.push(name));
            }
            let (def_start, def_len) = rank::defines_into(&names, scratch, arena);
            let hits = rank::hits(path, &names, query, scratch);
            let scan = read_ok.then(|| {
                let (frequencies, length, id_start, id_len) =
                    rank::scan_into_arena(bytes, query, scratch, arena);
                ColdScan {
                    frequencies,
                    length,
                    identifiers: U64Span {
                        shard,
                        start: id_start,
                        len: id_len,
                    },
                }
            });
            Some(Source {
                path: path.clone(),
                size,
                defines: U64Span {
                    shard,
                    start: def_start,
                    len: def_len,
                },
                hits,
                scan,
            })
        },
    );
    SourceIndex { sources, arenas }
}
