// SPDX-License-Identifier: Apache-2.0

//! The index of a project for one question: what ranking needs of each file, never its text.

use std::{collections::HashSet, path::Path, sync::Arc};

use crate::{
    Config, Error, Files,
    definitions::each_definition_bytes,
    files::{MAX_LISTED, project_files_with_config},
    git::{self, Listing},
    rank,
    read::{MAX_FILE_BYTES, ReadOutcome, RootDir, folder_of, parallel_filter_map_indexed},
};

/// What every file gets of the total, at least, so a large project is indexed across all of its
/// files and not only the first ones in alphabetical order.
const MIN_READ_BYTES: usize = 2 * 1024;
/// What is read of the whole project, at most. The index keeps no text, so this bounds the time
/// it takes, not the memory.
const MAX_TOTAL_READ: usize = 128 * 1024 * 1024;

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
/// applying any additive path exclusions in `config`. `root` is canonical. A file that is not a
/// regular file inside the project, or holds a NUL byte, is left out.
pub(crate) fn load_with_config(
    root: &Path,
    files: Files,
    question: &str,
    config: &Config,
) -> Result<(rank::Query, Vec<Source>), Error> {
    let mut listing = match files {
        Files::Listed(paths) => {
            return Ok(load_listed(
                root,
                &project_files_with_config(paths, config),
                question,
            ));
        }
        Files::Git => match Listing::start_canonical(root)? {
            Some(listing) => listing,
            None => {
                return Ok(load_listed(
                    root,
                    &project_files_with_config(git::every_file(root)?, config),
                    question,
                ));
            }
        },
    };
    let tracked = project_files_with_config(std::mem::take(&mut listing.tracked), config);
    // With nothing tracked, every file is untracked: wait for Git, so the question's file types
    // are known.
    if tracked.is_empty() {
        let untracked = project_files_with_config(listing.untracked()?, config);
        return Ok(load_listed(root, &untracked, question));
    }
    let query = rank::Query::new(question, &extensions(&tracked));
    let share = share(tracked.len());
    let mut sources = index(root, &tracked, &query, share);
    let untracked = project_files_with_config(listing.untracked()?, config);
    if untracked.is_empty() {
        return Ok((query, sources));
    }
    // The files of both lists, sorted and at most as many as one list may hold.
    let mut every: Vec<&String> = tracked.iter().chain(&untracked).collect();
    every.sort_unstable();
    every.truncate(MAX_LISTED);
    let last = every.last().map(|path| (*path).clone());
    let kept = |path: &str| last.as_deref().is_some_and(|last| path <= last);
    let untracked: Vec<String> = untracked.into_iter().filter(|path| kept(path)).collect();
    sources.retain(|source| kept(&source.path));
    sources.extend(index(root, &untracked, &query, share));
    sources.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok((query, sources))
}

fn load_listed(root: &Path, paths: &[String], question: &str) -> (rank::Query, Vec<Source>) {
    let query = rank::Query::new(question, &extensions(paths));
    let sources = index(root, paths, &query, share(paths.len()));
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

/// What may be read of each of `files` files.
pub(crate) fn share(files: usize) -> usize {
    (MAX_TOTAL_READ / files.max(1)).clamp(MIN_READ_BYTES, MAX_FILE_BYTES as usize)
}

fn index(root: &Path, paths: &[String], query: &rank::Query, share: usize) -> Vec<Source> {
    let Some(root_dir) = RootDir::open(root) else {
        return Vec::new();
    };
    parallel_filter_map_indexed(
        paths,
        || (Vec::new(), rank::Scratch::default(), root_dir.cursor()),
        |(bytes, scratch, cursor), pos, path| {
            let folder = folder_of(path);
            let reuse_leaf = paths
                .get(pos + 1)
                .is_some_and(|next| folder_of(next) == folder);
            let (size, outcome) = cursor.read_regular(path, reuse_leaf, share, bytes)?;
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
