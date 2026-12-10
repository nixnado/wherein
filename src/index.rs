// SPDX-License-Identifier: Apache-2.0

//! The index of a project for one question: what ranking needs of each file, never its text.

use std::{collections::HashSet, path::Path, sync::Arc};

use rustc_hash::FxHashSet;

use crate::{
    Config, Error, Files,
    definitions::each_definition_bytes,
    files::{MAX_LISTED, project_files_with_config_counted, select_bounded},
    git::{self, Listing},
    rank,
    read::{ReadBudget, ReadOutcome, RootDir, parallel_filter_map_io},
};

/// Minimum bytes guaranteed to every file even if a repository exceeds [`MAX_TOTAL_READ`]
/// (clamped down to `MAX_TOTAL_READ / file_count` when needed so total reads stay bounded).
pub(crate) const MIN_READ_BYTES: usize = 2 * 1024;
/// What is read of the whole project, at most. Every file up to 256 KiB is read in full while
/// total bytes read stay within this cap.
pub(crate) const MAX_TOTAL_READ: usize = 256 * 1024 * 1024;

/// What the index keeps of a file. Not its text: ranking needs only counts and names, and the few
/// files that are shown are read again.
pub(crate) struct Source {
    pub path: String,
    /// The file's size on disk.
    pub size: u64,
    /// Fingerprints of the names it defines. The definitions themselves are found again for the
    /// few files whose outline is shown.
    pub defines: Arc<[u64]>,
    /// What its text says about the question; none when the file was too large to read.
    pub scan: Option<rank::Scan>,
    pub hits: rank::Hits,
}

/// Reads and indexes the `files` of the project at `root` against `question`, on several threads,
/// applying any additive path exclusions in `config`. `root` is canonical. Returns `(query,
/// sources, omitted_files)` where `omitted_files` is how many eligible files exceeded the
/// [`MAX_LISTED`] cap.
pub(crate) fn load_with_config(
    root: &Path,
    files: Files,
    question: &str,
    config: &Config,
) -> Result<(rank::Query, Vec<Source>, usize), Error> {
    let mut listing = match files {
        Files::Listed(paths) => {
            let (listed, omitted) = project_files_with_config_counted(paths, config, false);
            let (query, sources) = load_listed(root, &listed, question);
            return Ok((query, sources, omitted));
        }
        Files::Git => match Listing::start_canonical(root)? {
            Some(listing) => listing,
            None => {
                let (listed, omitted) =
                    project_files_with_config_counted(git::every_file(root)?, config, false);
                let (query, sources) = load_listed(root, &listed, question);
                return Ok((query, sources, omitted));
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
        let (query, sources) = load_listed(root, &untracked, question);
        return Ok((query, sources, omitted));
    }
    let query = rank::Query::new(question, &extensions(&tracked));
    let budget = read_budget(tracked.len());
    let mut sources = index(root, &tracked, &query, &budget);
    let (untracked, untracked_omitted) =
        project_files_with_config_counted(listing.untracked()?, config, true);
    if untracked.is_empty() {
        return Ok((query, sources, tracked_omitted));
    }
    // Fast path when combined tracked + untracked fits within MAX_LISTED: avoids cloning all
    // tracked paths into `every` and building an `FxHashSet` of every path.
    if tracked.len().saturating_add(untracked.len()) <= MAX_LISTED {
        let unique_untracked: Vec<String> = untracked
            .into_iter()
            .filter(|path| tracked.binary_search(path).is_err())
            .collect();
        if !unique_untracked.is_empty() {
            sources.extend(index(root, &unique_untracked, &query, &budget));
            sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        }
        let total_omitted = tracked_omitted.saturating_add(untracked_omitted);
        return Ok((query, sources, total_omitted));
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
    sources.retain(|source| kept.contains(source.path.as_str()));
    sources.extend(index(root, &untracked, &query, &budget));
    sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let total_omitted = tracked_omitted
        .saturating_add(untracked_omitted)
        .saturating_add(merged_omitted);
    Ok((query, sources, total_omitted))
}

fn load_listed(root: &Path, paths: &[String], question: &str) -> (rank::Query, Vec<Source>) {
    let query = rank::Query::new(question, &extensions(paths));
    let budget = read_budget(paths.len());
    let sources = index(root, paths, &query, &budget);
    (query, sources)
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

/// Shared read budget for `files` files: reads every file up to 256 KiB in full while total
/// bytes read stay within [`MAX_TOTAL_READ`], falling back to [`MIN_READ_BYTES`] if exhausted.
pub(crate) fn read_budget(files: usize) -> ReadBudget {
    ReadBudget::new(files, MAX_TOTAL_READ, MIN_READ_BYTES)
}

fn index(root: &Path, paths: &[String], query: &rank::Query, budget: &ReadBudget) -> Vec<Source> {
    let Some(root_dir) = RootDir::open(root) else {
        return Vec::new();
    };
    parallel_filter_map_io(
        paths,
        || (Vec::new(), rank::Scratch::default(), root_dir.cursor()),
        |(bytes, scratch, cursor), _pos, path| {
            let (size, outcome) = cursor.read_regular(path, budget, bytes)?;
            if outcome == ReadOutcome::Binary {
                return None;
            }
            let read_ok = outcome == ReadOutcome::Text;
            let mut names: Vec<&[u8]> = Vec::new();
            if read_ok {
                each_definition_bytes(path, bytes, |_, name| names.push(name));
            }
            Some(Source {
                path: path.clone(),
                size,
                defines: rank::defines(&names, scratch),
                hits: rank::hits(path, &names, query, scratch),
                scan: read_ok.then(|| rank::scan(bytes, query, scratch)),
            })
        },
    )
}
