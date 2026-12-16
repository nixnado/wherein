// SPDX-License-Identifier: Apache-2.0

//! Symbol-definition link graph propagation: active-set propagation when few files match directly,
//! and a compact radix-indexed flat definition table when many files match.

use rustc_hash::FxHashMap;

use crate::index::Source;

/// Radix buckets of the definition table: one per value of a fingerprint's top 16 bits.
const BUCKETS: usize = 1 << 16;

/// The definition-table bucket of `print`. Monotonic in `print`, so bucket order is sorted order.
#[inline]
fn bucket_of(print: u64) -> usize {
    (print >> 48) as usize
}

/// The files that define one name, while there are few enough for it to say which is meant.
#[derive(Default, Clone, Copy)]
struct Owners {
    files: [u32; Owners::MOST],
    count: usize,
}

impl Owners {
    const MOST: usize = 4;

    #[inline]
    fn add(&mut self, file: usize) {
        if self.count < Self::MOST {
            self.files[self.count] = u32::try_from(file).unwrap_or(u32::MAX);
        }
        self.count += 1;
    }

    #[inline]
    fn files(&self) -> &[u32] {
        &self.files[..self.count.min(Self::MOST)]
    }
}

/// For each file, the scores of the files linked to it summed, each linked file once whether it
/// uses the file, is used by it or both. `uses` holds each file's sorted list of the files it uses.
pub(super) fn neighbour_scores(uses: &[Vec<u32>], scores: &[f64]) -> Vec<f64> {
    let mut starts = vec![0usize; uses.len() + 1];
    for &other in uses.iter().flatten() {
        starts[other as usize + 1] += 1;
    }
    for index in 1..starts.len() {
        starts[index] += starts[index - 1];
    }
    let mut used_by = vec![0u32; starts[uses.len()]];
    let mut next = starts.clone();
    for (index, files) in uses.iter().enumerate() {
        for &other in files {
            used_by[next[other as usize]] = u32::try_from(index).unwrap_or(u32::MAX);
            next[other as usize] += 1;
        }
    }
    (0..uses.len())
        .map(|index| {
            let (mine, theirs) = (&uses[index], &used_by[starts[index]..starts[index + 1]]);
            let (mut at_mine, mut at_theirs, mut sum) = (0, 0, 0.0);
            loop {
                let other = match (mine.get(at_mine), theirs.get(at_theirs)) {
                    (None, None) => break,
                    (Some(&a), Some(&b)) if a == b => {
                        at_mine += 1;
                        at_theirs += 1;
                        a
                    }
                    (Some(&a), Some(&b)) if a < b => {
                        at_mine += 1;
                        a
                    }
                    (Some(&a), None) => {
                        at_mine += 1;
                        a
                    }
                    (_, Some(&b)) => {
                        at_theirs += 1;
                        b
                    }
                };
                if other as usize != index {
                    sum += scores[other as usize];
                }
            }
            sum
        })
        .collect()
}

/// Skip names confined to one file before building a large definition table.
/// A slot records the first file (one-based), or SHARED once another file
/// touches it. Hash collisions can only keep extra names for exact matching.
struct SharedNames(Vec<u16>);

impl SharedNames {
    const SHARED: u16 = u16::MAX;
    const MAX_SLOTS: usize = 1 << 20; // 2 MiB

    fn for_dense_graph(sources: &[Source], definitions: usize) -> Option<Self> {
        // Avoid an extra scan for small tables, saturated filters or files
        // whose indices would overlap the shared marker.
        if !(BUCKETS..=Self::MAX_SLOTS).contains(&definitions)
            || sources.len() >= usize::from(Self::SHARED)
        {
            return None;
        }
        let slots = (definitions * 4).next_power_of_two().min(Self::MAX_SLOTS);
        let identifiers: usize = sources
            .iter()
            .filter_map(|s| s.scan.as_ref())
            .map(|scan| scan.identifiers.len())
            .sum();
        if identifiers > slots {
            return None;
        }

        let mut owners = vec![0; slots];
        for (file, source) in sources.iter().enumerate() {
            let owner = (file + 1) as u16;
            let uses = source
                .scan
                .as_ref()
                .map_or(&[][..], |scan| &*scan.identifiers);
            // Include definitions even when their scanner found no matching
            // token. All owners must survive together for the ambiguity limit.
            for &print in source.defines.iter().chain(uses) {
                let slot = &mut owners[print as usize & (slots - 1)];
                if *slot == 0 {
                    *slot = owner;
                } else if *slot != owner {
                    *slot = Self::SHARED;
                }
            }
        }
        Some(Self(owners))
    }

    fn may_link(&self, print: u64) -> bool {
        self.0[print as usize & (self.0.len() - 1)] == Self::SHARED
    }
}

/// Build a radix table of candidate links with at most `Owners::MOST` owners.
fn build_unique_defs(sources: &[Source]) -> (Vec<(u64, u32)>, Vec<u32>) {
    let total_defs: usize = sources.iter().map(|s| s.defines.len()).sum();
    if total_defs == 0 {
        return (Vec::new(), Vec::new());
    }
    let defines: Vec<&[u64]> = sources.iter().map(|source| &*source.defines).collect();
    let shared = SharedNames::for_dense_graph(sources, total_defs);
    let (mut defs, mut starts) = bucket_sorted_definitions(&defines, |print| {
        shared.as_ref().is_none_or(|names| names.may_link(print))
    });
    // Fingerprints never span buckets. Compact ambiguous groups in place and
    // adjust each bucket boundary instead of counting and prefix-summing again.
    let mut read = 0;
    let mut write = 0;
    for boundary in &mut starts[1..] {
        let stop = *boundary as usize;
        while read < stop {
            let mut end = read + 1;
            while end < stop && defs[end].0 == defs[read].0 {
                end += 1;
            }
            if end - read <= Owners::MOST {
                if write != read {
                    defs.copy_within(read..end, write);
                }
                write += end - read;
            }
            read = end;
        }
        *boundary = write as u32;
    }
    defs.truncate(write);
    (defs, starts)
}

#[inline]
fn lookup_def_slice<'a>(defs: &'a [(u64, u32)], starts: &[u32], print: u64) -> &'a [(u64, u32)] {
    let bucket = bucket_of(print);
    let slice = &defs[starts[bucket] as usize..starts[bucket + 1] as usize];
    if slice.is_empty() {
        return &[];
    }
    let pos = if slice.len() <= 16 {
        let mut i = 0;
        while i < slice.len() && slice[i].0 < print {
            i += 1;
        }
        i
    } else {
        slice.partition_point(|&(p, _)| p < print)
    };
    if pos >= slice.len() || slice[pos].0 != print {
        return &[];
    }
    let mut end = pos + 1;
    while end < slice.len() && slice[end].0 == print {
        end += 1;
    }
    &slice[pos..end]
}

/// Full link-graph neighbour scores when many files have non-zero direct scores.
/// Uses a compact radix-indexed flat `(fingerprint, file_index)` table (~16 bytes/definition +
/// 256 KiB prefix index) instead of a large hash map so dense repositories stay low-memory.
pub(super) fn full_neighbour_scores(sources: &[Source], direct: &[f64]) -> Vec<f64> {
    let (defs, starts) = build_unique_defs(sources);
    if defs.is_empty() {
        return vec![0.0; sources.len()];
    }

    let uses: Vec<Vec<u32>> = crate::read::parallel_indexed(
        sources,
        || (),
        |(), file, source| {
            let mut files: Vec<u32> = Vec::new();
            if let Some(scan) = &source.scan {
                for &print in scan.identifiers.iter() {
                    for &(_, owner) in lookup_def_slice(&defs, &starts, print) {
                        if owner as usize != file {
                            files.push(owner);
                        }
                    }
                }
            }
            files.sort_unstable();
            files.dedup();
            files
        },
    );
    neighbour_scores(&uses, direct)
}

/// Count and scatter retained definitions by their top 16 bits, then sort
/// each bucket to obtain the same order as a global sort.
fn bucket_sorted_definitions(
    defines: &[&[u64]],
    keep: impl Fn(u64) -> bool,
) -> (Vec<(u64, u32)>, Vec<u32>) {
    // At most 250,000 files times 200 definitions, safely within u32.
    let mut starts = vec![0u32; BUCKETS + 1];
    for prints in defines {
        for &print in prints.iter() {
            if keep(print) {
                starts[bucket_of(print)] += 1;
            }
        }
    }
    for index in 1..starts.len() {
        starts[index] += starts[index - 1];
    }

    // Fill each bucket backwards from its exclusive end. The cursors then
    // give the start offsets, with the total in the final sentinel slot.
    let mut defs = vec![(0u64, 0u32); starts[BUCKETS] as usize];
    for (index, prints) in defines.iter().enumerate() {
        let file = u32::try_from(index).unwrap_or(u32::MAX);
        for &print in prints.iter() {
            if !keep(print) {
                continue;
            }
            let slot = &mut starts[bucket_of(print)];
            *slot -= 1;
            defs[*slot as usize] = (print, file);
        }
    }
    for window in starts.windows(2) {
        let pairs = &mut defs[window[0] as usize..window[1] as usize];
        if pairs.len() > 1 {
            pairs.sort_unstable();
        }
    }
    (defs, starts)
}

/// Threshold above which [`active_neighbour_scores`] uses the compact radix definition table
/// instead of a per-identifier `candidates` hash map, avoiding 50–320 MiB transient hash-map
/// spikes on large repositories while keeping tiny active sets (`<= 64` files) zero-allocation.
const RADIX_ACTIVE_THRESHOLD: usize = 64;

/// Exact neighbour scores computed using only the active set `S = { j | direct[j] > 0 }`.
/// Because files with `direct == 0` contribute 0 to every neighbour sum, only edges incident to
/// `S` can affect any file's neighbour score.
pub(super) fn active_neighbour_scores(
    sources: &[Source],
    direct: &[f64],
    active: &[usize],
) -> Vec<f64> {
    if active.len() > RADIX_ACTIVE_THRESHOLD {
        return active_neighbour_scores_radix(sources, direct, active);
    }
    active_neighbour_scores_small(sources, direct, active)
}

#[derive(Default, Clone, Copy)]
struct ActiveSlots {
    slots: [u32; Owners::MOST],
    len: u8,
}

impl ActiveSlots {
    #[inline]
    fn push(&mut self, slot: u32) {
        if (self.len as usize) < Owners::MOST {
            self.slots[self.len as usize] = slot;
            self.len += 1;
        }
    }
    #[inline]
    fn as_slice(&self) -> &[u32] {
        &self.slots[..self.len as usize]
    }
}

fn active_neighbour_scores_radix(sources: &[Source], direct: &[f64], active: &[usize]) -> Vec<f64> {
    let count = sources.len();
    let (defs, starts) = build_unique_defs(sources);
    if defs.is_empty() {
        return vec![0.0; count];
    }

    let mut active_edges: Vec<(u32, u32)> = if active.len() >= 256 {
        let per_active = crate::read::parallel_indexed(
            active,
            || (),
            |(), slot, &file| {
                let mut edges = Vec::new();
                if let Some(scan) = &sources[file].scan {
                    let slot = slot as u32;
                    for &print in scan.identifiers.iter() {
                        for &(_, owner) in lookup_def_slice(&defs, &starts, print) {
                            if owner as usize != file {
                                edges.push((owner, slot));
                            }
                        }
                    }
                }
                edges
            },
        );
        let total: usize = per_active.iter().map(Vec::len).sum();
        let mut flat = Vec::with_capacity(total);
        for chunk in per_active {
            flat.extend(chunk);
        }
        flat
    } else {
        let mut edges = Vec::new();
        for (slot, &file) in active.iter().enumerate() {
            if let Some(scan) = &sources[file].scan {
                let slot = slot as u32;
                for &print in scan.identifiers.iter() {
                    for &(_, owner) in lookup_def_slice(&defs, &starts, print) {
                        if owner as usize != file {
                            edges.push((owner, slot));
                        }
                    }
                }
            }
        }
        edges
    };
    active_edges.sort_unstable();
    active_edges.dedup();

    let mut active_slot = vec![u32::MAX; count];
    for (slot, &file) in active.iter().enumerate() {
        active_slot[file] = slot as u32;
    }
    let mut defined_by_active: FxHashMap<u64, ActiveSlots> = FxHashMap::default();
    let mut read = 0usize;
    while read < defs.len() {
        let print = defs[read].0;
        let mut end = read + 1;
        while end < defs.len() && defs[end].0 == print {
            end += 1;
        }
        let mut slots = ActiveSlots::default();
        for &(_, owner) in &defs[read..end] {
            let slot = active_slot[owner as usize];
            if slot != u32::MAX {
                slots.push(slot);
            }
        }
        if slots.len > 0 {
            defined_by_active.insert(print, slots);
        }
        read = end;
    }
    drop(defs);
    drop(starts);
    drop(active_slot);

    finish_active_neighbours(sources, direct, active, active_edges, defined_by_active)
}

fn active_neighbour_scores_small(sources: &[Source], direct: &[f64], active: &[usize]) -> Vec<f64> {
    #[derive(Default)]
    struct Candidate {
        owners: Owners,
        defined_by_active: bool,
    }

    let count = sources.len();
    let mut candidates: FxHashMap<u64, Candidate> = FxHashMap::default();
    for &file in active {
        for &print in sources[file].defines.iter() {
            candidates.entry(print).or_default().defined_by_active = true;
        }
        if let Some(scan) = &sources[file].scan {
            for &print in scan.identifiers.iter() {
                candidates.entry(print).or_default();
            }
        }
    }
    if candidates.is_empty() {
        return vec![0.0; count];
    }

    for (index, source) in sources.iter().enumerate() {
        for &print in source.defines.iter() {
            if let Some(entry) = candidates.get_mut(&print) {
                entry.owners.add(index);
            }
        }
    }
    candidates.retain(|_, entry| entry.owners.count > 0 && entry.owners.count <= Owners::MOST);
    if candidates.is_empty() {
        return vec![0.0; count];
    }

    let mut active_edges: Vec<(u32, u32)> = Vec::new();
    for (slot, &file) in active.iter().enumerate() {
        if let Some(scan) = &sources[file].scan {
            let slot = slot as u32;
            for &print in scan.identifiers.iter() {
                if let Some(entry) = candidates.get(&print) {
                    for &owner in entry.owners.files() {
                        if owner as usize != file {
                            active_edges.push((owner, slot));
                        }
                    }
                }
            }
        }
    }
    active_edges.sort_unstable();
    active_edges.dedup();

    let mut active_slot = vec![u32::MAX; count];
    for (slot, &file) in active.iter().enumerate() {
        active_slot[file] = slot as u32;
    }
    let mut defined_by_active: FxHashMap<u64, ActiveSlots> = FxHashMap::default();
    for (&print, entry) in &candidates {
        if entry.defined_by_active {
            let mut slots = ActiveSlots::default();
            for &owner in entry.owners.files() {
                let slot = active_slot[owner as usize];
                if slot != u32::MAX {
                    slots.push(slot);
                }
            }
            if slots.len > 0 {
                defined_by_active.insert(print, slots);
            }
        }
    }

    finish_active_neighbours(sources, direct, active, active_edges, defined_by_active)
}

fn finish_active_neighbours(
    sources: &[Source],
    direct: &[f64],
    active: &[usize],
    active_edges: Vec<(u32, u32)>,
    defined_by_active: FxHashMap<u64, ActiveSlots>,
) -> Vec<f64> {
    let count = sources.len();
    if defined_by_active.is_empty() {
        let mut neighbours = vec![0.0; count];
        for &(owner, slot) in &active_edges {
            neighbours[owner as usize] += direct[active[slot as usize]];
        }
        return neighbours;
    }

    // Each file's own slice of `active_edges` (sorted by owner), so files can be scored
    // independently on several threads.
    let mut edge_starts = vec![0usize; count + 1];
    for &(owner, _) in &active_edges {
        edge_starts[owner as usize + 1] += 1;
    }
    for index in 1..edge_starts.len() {
        edge_starts[index] += edge_starts[index - 1];
    }
    // Per thread: a stamp per active slot (the last file that matched it) and the matched slots.
    // Every file sorts its matches before summing, so the result does not depend on threading.
    crate::read::parallel_indexed(
        sources,
        || (vec![u32::MAX; active.len()], Vec::<u32>::new()),
        |(stamp, matched), index, source| {
            let index_u32 = index as u32;
            matched.clear();
            for &(_, slot) in &active_edges[edge_starts[index]..edge_starts[index + 1]] {
                stamp[slot as usize] = index_u32;
                matched.push(slot);
            }
            if let Some(scan) = &source.scan {
                for &print in scan.identifiers.iter() {
                    if let Some(slots) = defined_by_active.get(&print) {
                        for &slot in slots.as_slice() {
                            if stamp[slot as usize] != index_u32 {
                                stamp[slot as usize] = index_u32;
                                if active[slot as usize] != index {
                                    matched.push(slot);
                                }
                            }
                        }
                    }
                }
            }
            if matched.len() > 1 {
                matched.sort_unstable();
            }
            matched
                .iter()
                .fold(0.0, |sum, &slot| sum + direct[active[slot as usize]])
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Owners, Source, bucket_sorted_definitions, build_unique_defs, lookup_def_slice};
    use crate::rank::Hits;

    #[test]
    fn dense_filter_preserves_links_and_rejects_collisions_and_ambiguous_names() {
        use super::{
            active_neighbour_scores_radix, active_neighbour_scores_small, full_neighbour_scores,
        };
        use crate::rank::{Scan, scan::Frequencies};

        // Enough definitions to take the dense path. Most names occur only
        // in their defining file, including names referenced there.
        let mut sources = Vec::new();
        for file in 0..512u64 {
            let mut names: Vec<_> = (file * 128..(file + 1) * 128).collect();
            let mut uses = names.clone();
            if file < 5 {
                names.push(u64::MAX); // Too many owners, even without local uses.
            }
            match file {
                0 => uses.extend([128, 129, u64::MAX]), // Two links to file 1.
                1 => uses.push(0),                      // Reciprocal link counts only once.
                2 => uses.push(1 << 32), // Same filter slot as 0, different fingerprint.
                3 => uses.push(512),     // File 4 defines this without a local use.
                4 => uses.clear(),
                _ => {}
            }
            sources.push(Source {
                path: format!("{file}.rs"),
                size: 0,
                defines: names.into(),
                hits: Hits {
                    path: 0,
                    definition: Vec::new(),
                },
                scan: Some(Scan {
                    frequencies: Frequencies::zeros(0),
                    length: uses.len() as u32,
                    identifiers: uses.into(),
                }),
            });
        }
        let (defs, starts) = build_unique_defs(&sources);
        assert!(
            lookup_def_slice(&defs, &starts, 2).is_empty(),
            "local name survived"
        );
        assert!(lookup_def_slice(&defs, &starts, u64::MAX).is_empty());

        let mut scores = vec![0.0; sources.len()];
        let active: Vec<_> = (0..90).collect();
        scores[..active.len()].fill(1.0);
        let expected = active_neighbour_scores_small(&sources, &scores, &active);
        assert_eq!(&expected[..5], &[1.0, 1.0, 0.0, 1.0, 1.0]);
        assert_eq!(full_neighbour_scores(&sources, &scores), expected);
        assert_eq!(
            active_neighbour_scores_radix(&sources, &scores, &active),
            expected
        );
    }

    #[test]
    fn compaction_preserves_bucket_boundaries_after_ambiguous_names() {
        // Drop two groups with too many owners. Retain the adjacent name at
        // the owner limit, and a single definition in the last bucket.
        let sources: Vec<_> = (0..=Owners::MOST)
            .map(|file| {
                let mut names = vec![0, 1 << 48];
                if file < Owners::MOST {
                    names.push(1);
                }
                if file == 0 {
                    names.push(u64::MAX);
                }
                Source {
                    path: format!("{file}.rs"),
                    size: 0,
                    defines: names.into(),
                    hits: Hits {
                        path: 0,
                        definition: Vec::new(),
                    },
                    scan: None,
                }
            })
            .collect();
        let (defs, starts) = build_unique_defs(&sources);
        for key in [0, 1 << 48, 2 << 48, u64::MAX - 1] {
            assert!(lookup_def_slice(&defs, &starts, key).is_empty());
        }
        assert_eq!(
            lookup_def_slice(&defs, &starts, 1),
            &[(1, 0), (1, 1), (1, 2), (1, 3)]
        );
        assert_eq!(lookup_def_slice(&defs, &starts, u64::MAX), &[(u64::MAX, 0)]);
    }

    /// The bucketed sort must give exactly the order of a global comparison sort, including
    /// duplicate fingerprints, shared top-16-bit buckets and the extremes of the key range.
    #[test]
    fn bucket_sort_matches_global_sort() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut files: Vec<Vec<u64>> = (0..300)
            .map(|_| {
                (0..next() % 40)
                    .map(|_| match next() % 4 {
                        0 => next() & 0xFFFF_0000_0000_00FF,
                        1 => 0x1234_0000_0000_0000 | (next() & 7),
                        _ => next(),
                    })
                    .collect()
            })
            .collect();
        files.push(vec![0, u64::MAX, 0, u64::MAX]);
        files.push(Vec::new());
        let defines: Vec<&[u64]> = files.iter().map(Vec::as_slice).collect();
        let mut expected: Vec<(u64, u32)> = defines
            .iter()
            .enumerate()
            .flat_map(|(file, prints)| prints.iter().map(move |&print| (print, file as u32)))
            .collect();
        expected.sort_unstable();
        assert_eq!(bucket_sorted_definitions(&defines, |_| true).0, expected);
    }

    #[test]
    fn fuzz_dense_graph_matches_small_reference_across_collisions_and_owners() {
        use super::{
            active_neighbour_scores_radix, active_neighbour_scores_small, full_neighbour_scores,
        };
        use crate::rank::{Scan, scan::Frequencies};

        let mut state = 0xD3A5_E6AF_9E37_79B9_u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let file_count = 540usize;
        // Build a pool of shared fingerprints plus lower-20-bit slot collisions.
        let shared_pool: Vec<u64> = (0..256u64)
            .map(|i| (next_u64() & !0xFFFFF) | (i & 0x3F))
            .collect();

        let mut sources = Vec::with_capacity(file_count);
        for file in 0..file_count {
            // >128 definitions per file ensures total_defs >= BUCKETS (65,536) to exercise
            // `SharedNames` filtering and in-place bucket compaction.
            let base = (file as u64 + 1) * 1000;
            let mut defines: Vec<u64> = (0..124u64).map(|k| base + k).collect();
            for _ in 0..4 {
                defines.push(shared_pool[next_u64() as usize % shared_pool.len()]);
            }
            defines.sort_unstable();
            defines.dedup();

            let scan = if file % 19 == 0 {
                None
            } else {
                let mut idents: Vec<u64> = defines.iter().copied().take(16).collect();
                for _ in 0..12 {
                    idents.push(shared_pool[next_u64() as usize % shared_pool.len()]);
                }
                // Cross-file reference to a neighbor's otherwise-local definition.
                let other = ((file + 7) % file_count) as u64 + 1;
                idents.push(other * 1000 + (file as u64 % 5));
                idents.sort_unstable();
                idents.dedup();
                Some(Scan {
                    frequencies: Frequencies::zeros(0),
                    length: idents.len() as u32,
                    identifiers: idents.into(),
                })
            };

            sources.push(Source {
                path: format!("pkg/{file}.rs"),
                size: 0,
                defines: defines.into(),
                hits: Hits {
                    path: 0,
                    definition: Vec::new(),
                },
                scan,
            });
        }

        let mut scores = vec![0.0; file_count];
        let mut active = Vec::new();
        for (idx, score) in scores.iter_mut().enumerate() {
            if next_u64() & 3 == 0 {
                *score = 1.0 + f64::from((next_u64() % 9) as u8 + 1);
                active.push(idx);
            }
        }
        assert!(active.len() > super::RADIX_ACTIVE_THRESHOLD);

        let expected = active_neighbour_scores_small(&sources, &scores, &active);
        let radix = active_neighbour_scores_radix(&sources, &scores, &active);
        let full = full_neighbour_scores(&sources, &scores);
        for i in 0..file_count {
            assert!(
                (radix[i] - expected[i]).abs() <= 1e-12,
                "radix mismatch at file {i}: {} vs {}",
                radix[i],
                expected[i]
            );
            assert!(
                (full[i] - expected[i]).abs() <= 1e-12,
                "full mismatch at file {i}: {} vs {}",
                full[i],
                expected[i]
            );
        }
    }
}
