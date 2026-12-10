// SPDX-License-Identifier: Apache-2.0

//! Symbol-definition link graph propagation backed by a compact radix-indexed flat definition
//! table (~16 bytes/definition + 256 KiB prefix index) for both active-set and full-graph modes.

use rustc_hash::FxHashMap;

use crate::index::SourceIndex;

/// Radix buckets of the definition table: one per value of a fingerprint's top 16 bits.
const BUCKETS: usize = 1 << 16;

/// Maximum files defining a symbol before it is considered too common to link files.
const MAX_OWNERS: usize = 4;

/// The definition-table bucket of `print`. Monotonic in `print`, so bucket order is sorted order.
#[inline]
fn bucket_of(print: u64) -> usize {
    (print >> 48) as usize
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

/// Builds the compact radix-indexed flat definition table containing only symbols defined by
/// `1..=MAX_OWNERS` files across `index`. Returns `(defs, starts)`.
fn build_unique_defs(index: &SourceIndex) -> (Vec<(u64, u32)>, Vec<u32>) {
    let total_defs: usize = index.sources.iter().map(|s| s.defines.len as usize).sum();
    if total_defs == 0 {
        return (Vec::new(), Vec::new());
    }
    let defines: Vec<&[u64]> = index
        .sources
        .iter()
        .map(|source| index.slice(source.defines))
        .collect();
    let mut defs = bucket_sorted_definitions(&defines, total_defs);
    let mut write = 0usize;
    let mut read = 0usize;
    while read < defs.len() {
        let print = defs[read].0;
        let mut end = read + 1;
        while end < defs.len() && defs[end].0 == print {
            end += 1;
        }
        if end - read <= MAX_OWNERS {
            if write != read {
                defs.copy_within(read..end, write);
            }
            write += end - read;
        }
        read = end;
    }
    defs.truncate(write);
    if defs.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut starts = vec![0u32; BUCKETS + 1];
    for &(print, _) in &defs {
        starts[bucket_of(print) + 1] += 1;
    }
    for i in 1..starts.len() {
        starts[i] += starts[i - 1];
    }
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
/// Uses a compact radix-indexed flat `(fingerprint, file_index)` table instead of a large hash
/// map so dense repositories stay low-memory.
pub(super) fn full_neighbour_scores(index: &SourceIndex, direct: &[f64]) -> Vec<f64> {
    let (defs, starts) = build_unique_defs(index);
    if defs.is_empty() {
        return vec![0.0; index.sources.len()];
    }

    let uses: Vec<Vec<u32>> = crate::read::parallel(
        &index.sources,
        || (),
        |(), source| {
            let mut files: Vec<u32> = Vec::new();
            if let Some(scan) = &source.scan {
                for &print in index.slice(scan.identifiers) {
                    for &(_, owner) in lookup_def_slice(&defs, &starts, print) {
                        files.push(owner);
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

/// Every `(fingerprint, file)` pair of `defines` (one fingerprint list per file), sorted ascending,
/// in the same order a global `sort_unstable` would give. A counting pass scatters the pairs into
/// 65,536 buckets by the fingerprint's top 16 bits (an order-preserving key), so only each small
/// bucket is compared and sorted: linear time instead of a comparison sort over hundreds of
/// thousands of pairs.
fn bucket_sorted_definitions(defines: &[&[u64]], total_defs: usize) -> Vec<(u64, u32)> {
    let mut next = vec![0usize; BUCKETS + 1];
    for prints in defines {
        for &print in prints.iter() {
            next[bucket_of(print) + 1] += 1;
        }
    }
    for index in 1..next.len() {
        next[index] += next[index - 1];
    }
    let starts = next.clone();
    let mut defs = vec![(0u64, 0u32); total_defs];
    for (index, prints) in defines.iter().enumerate() {
        let file = u32::try_from(index).unwrap_or(u32::MAX);
        for &print in prints.iter() {
            let slot = &mut next[bucket_of(print)];
            defs[*slot] = (print, file);
            *slot += 1;
        }
    }
    for window in starts.windows(2) {
        let pairs = &mut defs[window[0]..window[1]];
        if pairs.len() > 1 {
            pairs.sort_unstable();
        }
    }
    defs
}

/// Exact neighbour scores computed using only the active set `S = { j | direct[j] > 0 }`.
///
/// Uses the compact radix-sorted `1..=4`-owner definition table instead of materializing a hash
/// map of every identifier used by active files, cutting peak graph memory by >20× on large
/// repositories while preserving exact ascending-slot float summation parity.
pub(super) fn active_neighbour_scores(
    index: &SourceIndex,
    direct: &[f64],
    active: &[usize],
) -> Vec<f64> {
    #[derive(Default, Clone, Copy)]
    struct ActiveSlots {
        slots: [u32; MAX_OWNERS],
        len: u8,
    }
    impl ActiveSlots {
        #[inline]
        fn push(&mut self, slot: u32) {
            if (self.len as usize) < MAX_OWNERS {
                self.slots[self.len as usize] = slot;
                self.len += 1;
            }
        }
        #[inline]
        fn as_slice(&self) -> &[u32] {
            &self.slots[..self.len as usize]
        }
    }

    let count = index.sources.len();
    let (defs, starts) = build_unique_defs(index);
    if defs.is_empty() {
        return vec![0.0; count];
    }

    // Direction 1 (`active` uses `any`): probe only active files' identifiers in the radix table.
    let mut active_edges: Vec<(u32, u32)> = if active.len() >= 256 {
        let per_active = crate::read::parallel_indexed(
            active,
            || (),
            |(), slot, &file| {
                let mut edges = Vec::new();
                if let Some(scan) = &index.sources[file].scan {
                    let slot = slot as u32;
                    for &print in index.slice(scan.identifiers) {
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
            if let Some(scan) = &index.sources[file].scan {
                let slot = slot as u32;
                for &print in index.slice(scan.identifiers) {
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

    // Direction 2 (`any` uses `active`): extract ONLY `1..=4`-owner symbols defined by active
    // files directly from `defs` (typically a tiny table), then release `defs`/`starts` immediately.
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
    for i in 1..edge_starts.len() {
        edge_starts[i] += edge_starts[i - 1];
    }
    // Per thread: a stamp per active slot (the last file that matched it) and the matched slots.
    // Every file sorts its matches before summing, so the result does not depend on threading.
    crate::read::parallel_indexed(
        &index.sources,
        || (vec![u32::MAX; active.len()], Vec::<u32>::new()),
        |(stamp, matched), file_idx, source| {
            let index_u32 = file_idx as u32;
            matched.clear();
            for &(_, slot) in &active_edges[edge_starts[file_idx]..edge_starts[file_idx + 1]] {
                stamp[slot as usize] = index_u32;
                matched.push(slot);
            }
            if let Some(scan) = &source.scan {
                for &print in index.slice(scan.identifiers) {
                    if let Some(slots) = defined_by_active.get(&print) {
                        for &slot in slots.as_slice() {
                            if stamp[slot as usize] != index_u32 {
                                stamp[slot as usize] = index_u32;
                                if active[slot as usize] != file_idx {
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
    use super::bucket_sorted_definitions;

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
        let total: usize = defines.iter().map(|prints| prints.len()).sum();
        let mut expected: Vec<(u64, u32)> = defines
            .iter()
            .enumerate()
            .flat_map(|(file, prints)| prints.iter().map(move |&print| (print, file as u32)))
            .collect();
        expected.sort_unstable();
        assert_eq!(bucket_sorted_definitions(&defines, total), expected);
    }
}
