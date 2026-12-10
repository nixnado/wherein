// SPDX-License-Identifier: Apache-2.0

//! Parallel construction and compaction of [`BaseIndex`] and [`InvertedIndex`]: flat field
//! lexicon, delta-varint postings, CSR undirected link graph, and build-time heap budget checks.

use std::{
    mem::size_of,
    path::Path,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use rustc_hash::FxHashMap;

use crate::{
    index::read_budget,
    rank::{CacheScratch, each_raw_bytes, normalized_stem, tokens_bytes},
    read::{RootDir, parallel_filter_map_io, parallel_indexed},
};

use super::{
    BaseIndex, COMPACT_DELTA_THRESHOLD, InvertedIndex, MAX_OWNERS, RADIX_BUCKETS, ScannedFile,
    ScannedKind, classify_basename, def_set_hash, radix_bucket, write_varint,
};

impl BaseIndex {
    pub(crate) fn build(mut scanned: Vec<ScannedFile>) -> Self {
        if !scanned.windows(2).all(|w| w[0].path <= w[1].path) {
            scanned.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        }

        let mut binary_paths = Vec::new();
        let mut binary_stamps = Vec::new();
        let mut visible: Vec<ScannedFile> = Vec::with_capacity(scanned.len());
        for item in scanned {
            if matches!(item.kind, ScannedKind::Binary) {
                binary_paths.push(item.path);
                binary_stamps.push(item.stamp);
            } else {
                visible.push(item);
            }
        }

        let doc_count = visible.len();
        if doc_count == 0 {
            let mut empty = Self::empty();
            empty.binary_paths = binary_paths;
            empty.binary_stamps = binary_stamps;
            return empty;
        }

        // 1. Doc table, packed paths, packed definition names, basename map, extensions.
        let total_path_bytes: usize = visible.iter().map(|v| v.path.len()).sum();
        let mut paths_bytes = Vec::with_capacity(total_path_bytes);
        let mut path_ends = Vec::with_capacity(doc_count);
        let mut stamps = Vec::with_capacity(doc_count);
        let mut sizes = Vec::with_capacity(doc_count);
        let mut lengths = Vec::with_capacity(doc_count);
        let mut def_hashes = Vec::with_capacity(doc_count);

        let mut def_names_bytes = Vec::new();
        let mut def_name_ends = Vec::new();
        let mut doc_def_starts = Vec::with_capacity(doc_count + 1);
        doc_def_starts.push(0);

        let mut readme_docs = Vec::new();
        let mut root_docs = Vec::new();
        let mut special_basename_docs = Vec::new();
        let mut basename_entries: Vec<(u64, u32)> = Vec::with_capacity(doc_count);
        let mut text_doc_count = 0usize;
        let mut total_token_len = 0u64;

        for (i, item) in visible.iter().enumerate() {
            let doc_id = i as u32;
            paths_bytes.extend_from_slice(item.path.as_bytes());
            path_ends.push(paths_bytes.len() as u64);
            stamps.push(item.stamp);
            sizes.push(item.stamp.size);

            if matches!(item.path.as_str(), "README.md" | "AGENTS.md" | "CLAUDE.md") {
                readme_docs.push(doc_id);
            }

            // Basename / root classification.
            let is_root = !item.path.contains('/');
            if is_root {
                root_docs.push(doc_id);
            }
            match classify_basename(&item.path) {
                Some(h) => basename_entries.push((h, doc_id)),
                None => special_basename_docs.push(doc_id),
            }

            match &item.kind {
                ScannedKind::Oversized => {
                    lengths.push(u32::MAX);
                    def_hashes.push(0);
                }
                ScannedKind::Text {
                    defines,
                    names,
                    scan,
                    ..
                } => {
                    text_doc_count += 1;
                    total_token_len += u64::from(scan.length);
                    lengths.push(scan.length);
                    def_hashes.push(def_set_hash(defines));
                    let mut prev_end = 0usize;
                    for &end in &names.ends {
                        let end = end as usize;
                        def_names_bytes.extend_from_slice(&names.bytes[prev_end..end]);
                        def_name_ends
                            .push(u32::try_from(def_names_bytes.len()).unwrap_or(u32::MAX));
                        prev_end = end;
                    }
                }
                ScannedKind::Binary => unreachable!(),
            }
            doc_def_starts.push(u32::try_from(def_name_ends.len()).unwrap_or(u32::MAX));
        }

        // Build radix-indexed basename table.
        basename_entries.sort_unstable();
        let mut basename_hashes = Vec::new();
        let mut basename_starts = vec![0u32];
        let mut basename_docs = Vec::with_capacity(basename_entries.len());
        let mut i = 0;
        while i < basename_entries.len() {
            let h = basename_entries[i].0;
            basename_hashes.push(h);
            while i < basename_entries.len() && basename_entries[i].0 == h {
                basename_docs.push(basename_entries[i].1);
                i += 1;
            }
            basename_starts.push(basename_docs.len() as u32);
        }
        let basename_radix = build_radix_starts(&basename_hashes);

        // 2. Build Field Inverted Index (path stems + definition stems) in parallel shards.
        let (
            mut field_keys_bytes,
            field_key_ends,
            field_first_byte,
            field_path_starts,
            mut field_path_postings,
            field_def_starts,
            mut field_def_postings,
        ) = build_field_index(&visible);

        // 3. Build Content Inverted Index (64-shard radix sort + varint delta encoding).
        let (content_hashes, content_radix, content_starts, mut content_postings) =
            build_content_index(&visible);

        // 4. Build Link Graph (def_owners + undirected CSR adj + directed used_by CSR).
        let (
            adj_starts,
            mut adj_neighbors,
            used_by_starts,
            mut used_by_neighbors,
            def_owner_hashes,
            def_owner_radix,
            def_owner_counts,
            def_owner_docs,
        ) = build_link_graph(&visible);

        // Shrink variable-sized buffers to exact capacity to keep resident heap tight.
        paths_bytes.shrink_to_fit();
        def_names_bytes.shrink_to_fit();
        def_name_ends.shrink_to_fit();
        field_keys_bytes.shrink_to_fit();
        field_path_postings.shrink_to_fit();
        field_def_postings.shrink_to_fit();
        content_postings.shrink_to_fit();
        adj_neighbors.shrink_to_fit();
        used_by_neighbors.shrink_to_fit();

        Self {
            doc_count,
            text_doc_count,
            total_token_len,
            paths_bytes,
            path_ends,
            stamps,
            sizes,
            lengths,
            def_hashes,
            def_names_bytes,
            def_name_ends,
            doc_def_starts,
            readme_docs,
            root_docs,
            special_basename_docs,
            basename_hashes,
            basename_radix,
            basename_starts,
            basename_docs,
            field_keys_bytes,
            field_key_ends,
            field_first_byte,
            field_path_starts,
            field_path_postings,
            field_def_starts,
            field_def_postings,
            content_hashes,
            content_radix,
            content_starts,
            content_postings,
            adj_starts,
            adj_neighbors,
            used_by_starts,
            used_by_neighbors,
            def_owner_hashes,
            def_owner_radix,
            def_owner_counts,
            def_owner_docs,
            binary_paths,
            binary_stamps,
            cached_ask_map: std::sync::OnceLock::new(),
        }
    }
}

fn build_radix_starts(sorted_hashes: &[u64]) -> Box<[u32; RADIX_BUCKETS + 1]> {
    let mut starts = vec![0u32; RADIX_BUCKETS + 1];
    for &h in sorted_hashes {
        starts[radix_bucket(h) + 1] += 1;
    }
    for i in 1..starts.len() {
        starts[i] += starts[i - 1];
    }
    starts
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

fn push_normalized_ascii(raw: &[u8], buf: &mut Vec<u8>) -> bool {
    if raw.len() < 3 || !raw.is_ascii() {
        return false;
    }
    let (prefix_len, add_y) = normalized_stem(raw);
    let stem_len = prefix_len + usize::from(add_y);
    if stem_len < 3 {
        return false;
    }
    buf.clear();
    buf.extend_from_slice(&raw[..prefix_len]);
    buf.make_ascii_lowercase();
    if add_y {
        buf.push(b'y');
    }
    true
}

type FieldIndexParts = (
    Vec<u8>,
    Vec<u32>,
    [u32; 257],
    Vec<u64>,
    Vec<u8>,
    Vec<u64>,
    Vec<u8>,
);

fn build_field_index(visible: &[ScannedFile]) -> FieldIndexParts {
    // Collect per-doc field stems in parallel, then merge.
    // Flags: bit 0 = path, bit 1 = def_part, bit 2 = def_exact.
    let per_doc: Vec<Vec<(Vec<u8>, u8)>> = parallel_indexed(
        visible,
        || {
            (
                Vec::<u8>::new(),
                Vec::<u8>::new(),
                FxHashMap::<Vec<u8>, u8>::default(),
            )
        },
        |(path_lower, norm_buf, map), _doc_id, item| {
            map.clear();
            path_lower.clear();
            path_lower.extend_from_slice(item.path.as_bytes());
            path_lower.make_ascii_lowercase();
            for token in tokens_bytes(path_lower) {
                each_raw_bytes(token, |raw| {
                    if push_normalized_ascii(raw, norm_buf) {
                        if let Some(flags) = map.get_mut(norm_buf.as_slice()) {
                            *flags |= 1;
                        } else {
                            map.insert(norm_buf.clone(), 1);
                        }
                    }
                });
            }
            if let ScannedKind::Text { names, .. } = &item.kind {
                let mut prev = 0usize;
                for &end in &names.ends {
                    let end = end as usize;
                    let name = &names.bytes[prev..end];
                    prev = end;
                    if name.len() < 3 {
                        continue;
                    }
                    // Exact whole-name stem (matches `hits()` lines 307-320).
                    if push_normalized_ascii(name, norm_buf) {
                        if let Some(flags) = map.get_mut(norm_buf.as_slice()) {
                            *flags |= 2 | 4;
                        } else {
                            map.insert(norm_buf.clone(), 2 | 4);
                        }
                    }
                    // Split part stems (matches `hits()` lines 324-336).
                    each_raw_bytes(name, |raw| {
                        if push_normalized_ascii(raw, norm_buf) {
                            if let Some(flags) = map.get_mut(norm_buf.as_slice()) {
                                *flags |= 2;
                            } else {
                                map.insert(norm_buf.clone(), 2);
                            }
                        }
                    });
                }
            }
            map.drain().collect()
        },
    );

    // Group into 256 buckets by first byte for fast parallel sorting.
    let mut bucket_counts = [0usize; 256];
    for list in &per_doc {
        for (stem, _) in list {
            bucket_counts[usize::from(stem[0])] += 1;
        }
    }
    let mut buckets: Vec<Vec<(Vec<u8>, u32, u8)>> = bucket_counts
        .iter()
        .map(|&c| Vec::with_capacity(c))
        .collect();
    for (doc_id, list) in per_doc.into_iter().enumerate() {
        let doc_id = doc_id as u32;
        for (stem, flags) in list {
            let b = usize::from(stem[0]);
            buckets[b].push((stem, doc_id, flags));
        }
    }

    // Sort & encode each non-empty first-byte bucket.
    struct EncodedBucket {
        keys_bytes: Vec<u8>,
        key_lens: Vec<u32>,
        path_postings: Vec<u8>,
        path_lens: Vec<u32>,
        def_postings: Vec<u8>,
        def_lens: Vec<u32>,
    }

    let active_buckets: Vec<usize> = (0..256).filter(|&b| !buckets[b].is_empty()).collect();
    let encoded: Vec<(usize, EncodedBucket)> = parallel_indexed(
        &active_buckets,
        || (),
        |(), _i, &b| {
            let mut entries = Vec::with_capacity(buckets[b].len());
            for (stem, doc_id, flags) in &buckets[b] {
                entries.push((stem.as_slice(), *doc_id, *flags));
            }
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

            let mut keys_bytes = Vec::new();
            let mut key_lens = Vec::new();
            let mut path_postings = Vec::new();
            let mut path_lens = Vec::new();
            let mut def_postings = Vec::new();
            let mut def_lens = Vec::new();

            let mut idx = 0;
            while idx < entries.len() {
                let key = entries[idx].0;
                keys_bytes.extend_from_slice(key);
                key_lens.push(key.len() as u32);

                let p_start = path_postings.len();
                let d_start = def_postings.len();
                let mut prev_p = 0u32;
                let mut first_p = true;
                let mut prev_d = 0u32;
                let mut first_d = true;

                while idx < entries.len() && entries[idx].0 == key {
                    let doc_id = entries[idx].1;
                    let flags = entries[idx].2;
                    if flags & 1 != 0 {
                        let delta = if first_p {
                            first_p = false;
                            doc_id
                        } else {
                            doc_id - prev_p
                        };
                        prev_p = doc_id;
                        write_varint(&mut path_postings, delta);
                    }
                    if flags & 2 != 0 {
                        let exact = u32::from((flags & 4) != 0);
                        let delta = if first_d {
                            first_d = false;
                            doc_id
                        } else {
                            doc_id - prev_d
                        };
                        prev_d = doc_id;
                        write_varint(&mut def_postings, (delta << 1) | exact);
                    }
                    idx += 1;
                }
                path_lens.push((path_postings.len() - p_start) as u32);
                def_lens.push((def_postings.len() - d_start) as u32);
            }

            (
                b,
                EncodedBucket {
                    keys_bytes,
                    key_lens,
                    path_postings,
                    path_lens,
                    def_postings,
                    def_lens,
                },
            )
        },
    );

    let total_keys: usize = encoded.iter().map(|(_, e)| e.key_lens.len()).sum();
    let total_kb: usize = encoded.iter().map(|(_, e)| e.keys_bytes.len()).sum();
    let total_pp: usize = encoded.iter().map(|(_, e)| e.path_postings.len()).sum();
    let total_dp: usize = encoded.iter().map(|(_, e)| e.def_postings.len()).sum();

    let mut field_keys_bytes = Vec::with_capacity(total_kb);
    let mut field_key_ends = Vec::with_capacity(total_keys);
    let mut field_first_byte = [0u32; 257];
    let mut field_path_starts = Vec::with_capacity(total_keys + 1);
    let mut field_path_postings = Vec::with_capacity(total_pp);
    let mut field_def_starts = Vec::with_capacity(total_keys + 1);
    let mut field_def_postings = Vec::with_capacity(total_dp);
    field_path_starts.push(0);
    field_def_starts.push(0);

    let mut cur_key_count = 0u32;
    let mut cur_byte = 0usize;
    for (b, eb) in encoded {
        while cur_byte <= b {
            field_first_byte[cur_byte] = cur_key_count;
            cur_byte += 1;
        }
        let kb_base = field_keys_bytes.len() as u32;
        field_keys_bytes.extend_from_slice(&eb.keys_bytes);
        let mut acc = kb_base;
        for len in eb.key_lens {
            acc += len;
            field_key_ends.push(acc);
        }
        let pp_base = field_path_postings.len() as u64;
        field_path_postings.extend_from_slice(&eb.path_postings);
        let mut p_acc = pp_base;
        for len in eb.path_lens {
            p_acc += u64::from(len);
            field_path_starts.push(p_acc);
        }
        let dp_base = field_def_postings.len() as u64;
        field_def_postings.extend_from_slice(&eb.def_postings);
        let mut d_acc = dp_base;
        for len in eb.def_lens {
            d_acc += u64::from(len);
            field_def_starts.push(d_acc);
        }
        cur_key_count = field_key_ends.len() as u32;
    }
    while cur_byte <= 256 {
        field_first_byte[cur_byte] = cur_key_count;
        cur_byte += 1;
    }

    (
        field_keys_bytes,
        field_key_ends,
        field_first_byte,
        field_path_starts,
        field_path_postings,
        field_def_starts,
        field_def_postings,
    )
}

type ContentIndexParts = (Vec<u64>, Box<[u32; RADIX_BUCKETS + 1]>, Vec<u64>, Vec<u8>);

fn build_content_index(visible: &[ScannedFile]) -> ContentIndexParts {
    const SHARDS: usize = 64;
    let mut shard_counts = [0usize; SHARDS];
    for item in visible {
        if let ScannedKind::Text { scan, .. } = &item.kind {
            for &(hash, _) in scan.term_counts.iter() {
                shard_counts[(hash >> 58) as usize] += 1;
            }
        }
    }
    let mut shards: Vec<Vec<(u64, u32, u32)>> = shard_counts
        .iter()
        .map(|&c| Vec::with_capacity(c))
        .collect();
    for (doc_id, item) in visible.iter().enumerate() {
        let doc_id = doc_id as u32;
        if let ScannedKind::Text { scan, .. } = &item.kind {
            for &(hash, tf) in scan.term_counts.iter() {
                shards[(hash >> 58) as usize].push((hash, doc_id, tf));
            }
        }
    }

    struct EncodedShard {
        hashes: Vec<u64>,
        lens: Vec<u32>,
        postings: Vec<u8>,
    }

    // Sort and encode each shard in-place across threads (no full-shard `.clone()`, cutting
    // build peak RAM roughly in half).
    let encode_shard = |entries: &mut Vec<(u64, u32, u32)>| -> EncodedShard {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut hashes = Vec::new();
        let mut lens = Vec::new();
        let mut postings = Vec::with_capacity(entries.len() * 2);

        let mut idx = 0;
        while idx < entries.len() {
            let hash = entries[idx].0;
            hashes.push(hash);
            let start = postings.len();
            let mut prev = 0u32;
            let mut first = true;
            while idx < entries.len() && entries[idx].0 == hash {
                let doc_id = entries[idx].1;
                let tf = entries[idx].2;
                let delta = if first {
                    first = false;
                    doc_id
                } else {
                    doc_id - prev
                };
                prev = doc_id;
                if tf == 1 {
                    write_varint(&mut postings, delta << 1);
                } else {
                    write_varint(&mut postings, (delta << 1) | 1);
                    write_varint(&mut postings, tf - 2);
                }
                idx += 1;
            }
            lens.push((postings.len() - start) as u32);
        }
        // Release the raw shard entries immediately so peak RAM drops before merging.
        *entries = Vec::new();
        EncodedShard {
            hashes,
            lens,
            postings,
        }
    };

    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(SHARDS);
    let encoded: Vec<EncodedShard> = if workers <= 1 {
        shards.iter_mut().map(encode_shard).collect()
    } else {
        let per_worker = SHARDS.div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = shards
                .chunks_mut(per_worker)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter_mut()
                            .map(encode_shard)
                            .collect::<Vec<EncodedShard>>()
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(SHARDS);
            for h in handles {
                out.extend(h.join().unwrap_or_default());
            }
            out
        })
    };
    drop(shards);

    let total_terms: usize = encoded.iter().map(|e| e.hashes.len()).sum();
    let total_bytes: usize = encoded.iter().map(|e| e.postings.len()).sum();
    let mut content_hashes = Vec::with_capacity(total_terms);
    let mut content_starts = Vec::with_capacity(total_terms + 1);
    let mut content_postings = Vec::with_capacity(total_bytes);
    content_starts.push(0);

    for es in encoded {
        content_hashes.extend_from_slice(&es.hashes);
        let base = content_postings.len() as u64;
        content_postings.extend_from_slice(&es.postings);
        let mut acc = base;
        for len in es.lens {
            acc += u64::from(len);
            content_starts.push(acc);
        }
    }
    let content_radix = build_radix_starts(&content_hashes);
    (
        content_hashes,
        content_radix,
        content_starts,
        content_postings,
    )
}

type LinkGraphParts = (
    Vec<u64>,
    Vec<u32>,
    Vec<u64>,
    Vec<u32>,
    Vec<u64>,
    Box<[u32; RADIX_BUCKETS + 1]>,
    Vec<u8>,
    Vec<[u32; MAX_OWNERS]>,
);

fn build_link_graph(visible: &[ScannedFile]) -> LinkGraphParts {
    let doc_count = visible.len();
    let mut total_defs = 0usize;
    for item in visible {
        if let ScannedKind::Text { defines, .. } = &item.kind {
            total_defs += defines.len();
        }
    }
    if total_defs == 0 {
        return (
            vec![0; doc_count + 1],
            Vec::new(),
            vec![0; doc_count + 1],
            Vec::new(),
            Vec::new(),
            Box::new([0; RADIX_BUCKETS + 1]),
            Vec::new(),
            Vec::new(),
        );
    }

    // Radix bucket sort `(fingerprint, doc_id)` — identical to `rank::graph::bucket_sorted_definitions`.
    let mut next = vec![0usize; RADIX_BUCKETS + 1];
    for item in visible {
        if let ScannedKind::Text { defines, .. } = &item.kind {
            for &print in defines.iter() {
                next[radix_bucket(print) + 1] += 1;
            }
        }
    }
    for i in 1..next.len() {
        next[i] += next[i - 1];
    }
    let starts = next.clone();
    let mut pairs = vec![(0u64, 0u32); total_defs];
    for (doc_id, item) in visible.iter().enumerate() {
        let doc_id = doc_id as u32;
        if let ScannedKind::Text { defines, .. } = &item.kind {
            for &print in defines.iter() {
                let slot = &mut next[radix_bucket(print)];
                pairs[*slot] = (print, doc_id);
                *slot += 1;
            }
        }
    }
    for window in starts.windows(2) {
        let slice = &mut pairs[window[0]..window[1]];
        if slice.len() > 1 {
            slice.sort_unstable();
        }
    }

    // Build `def_owner_*` table (all defined symbols, storing count capped at 5).
    let mut def_owner_hashes = Vec::new();
    let mut def_owner_counts = Vec::new();
    let mut def_owner_docs = Vec::new();
    let mut read = 0usize;
    while read < pairs.len() {
        let print = pairs[read].0;
        let mut end = read + 1;
        while end < pairs.len() && pairs[end].0 == print {
            end += 1;
        }
        let count = end - read;
        let capped = count.min(MAX_OWNERS + 1) as u8;
        let mut arr = [0u32; MAX_OWNERS];
        for (slot, &(_, doc_id)) in arr.iter_mut().zip(&pairs[read..end]) {
            *slot = doc_id;
        }
        def_owner_hashes.push(print);
        def_owner_counts.push(capped);
        def_owner_docs.push(arr);
        read = end;
    }
    let def_owner_radix = build_radix_starts(&def_owner_hashes);

    // Parallel lookup of each doc's `uses` (excluding self-loops).
    let uses: Vec<Vec<u32>> = parallel_indexed(
        visible,
        || (),
        |(), doc_idx, item| {
            let mut out = Vec::new();
            let self_id = doc_idx as u32;
            if let ScannedKind::Text { scan, .. } = &item.kind {
                for &print in scan.identifiers.iter() {
                    let b = radix_bucket(print);
                    let lo = def_owner_radix[b] as usize;
                    let hi = def_owner_radix[b + 1] as usize;
                    if lo == hi {
                        continue;
                    }
                    let slice = &def_owner_hashes[lo..hi];
                    let pos = if slice.len() <= 16 {
                        let mut k = 0;
                        while k < slice.len() && slice[k] < print {
                            k += 1;
                        }
                        if k < slice.len() && slice[k] == print {
                            Some(lo + k)
                        } else {
                            None
                        }
                    } else {
                        slice.binary_search(&print).ok().map(|rel| lo + rel)
                    };
                    if let Some(idx) = pos
                        && (def_owner_counts[idx] as usize) <= MAX_OWNERS
                    {
                        let n = def_owner_counts[idx] as usize;
                        for &owner in &def_owner_docs[idx][..n] {
                            if owner != self_id {
                                out.push(owner);
                            }
                        }
                    }
                }
            }
            out.sort_unstable();
            out.dedup();
            out
        },
    );

    // Build `used_by` CSR (exact transpose of `uses`).
    let mut used_by_starts = vec![0u64; doc_count + 1];
    for list in &uses {
        for &other in list {
            used_by_starts[other as usize + 1] += 1;
        }
    }
    for i in 1..used_by_starts.len() {
        used_by_starts[i] += used_by_starts[i - 1];
    }
    let mut used_by_neighbors = vec![0u32; used_by_starts[doc_count] as usize];
    let mut write_pos = used_by_starts.clone();
    for (doc_id, list) in uses.iter().enumerate() {
        let doc_id = doc_id as u32;
        for &other in list {
            let slot = write_pos[other as usize] as usize;
            used_by_neighbors[slot] = doc_id;
            write_pos[other as usize] += 1;
        }
    }

    // Build symmetric deduplicated undirected `adj` CSR by merging `uses[i]` and `used_by[i]`.
    let mut adj_starts = vec![0u64; doc_count + 1];
    let mut adj_neighbors = Vec::with_capacity(used_by_neighbors.len() * 2);
    for doc_id in 0..doc_count {
        let mine = &uses[doc_id];
        let theirs = &used_by_neighbors
            [used_by_starts[doc_id] as usize..used_by_starts[doc_id + 1] as usize];
        let (mut i, mut j) = (0usize, 0usize);
        while i < mine.len() || j < theirs.len() {
            let next_nbr = match (mine.get(i), theirs.get(j)) {
                (Some(&a), Some(&b)) if a == b => {
                    i += 1;
                    j += 1;
                    a
                }
                (Some(&a), Some(&b)) if a < b => {
                    i += 1;
                    a
                }
                (Some(&a), None) => {
                    i += 1;
                    a
                }
                (_, Some(&b)) => {
                    j += 1;
                    b
                }
                (None, None) => break,
            };
            if next_nbr as usize != doc_id {
                adj_neighbors.push(next_nbr);
            }
        }
        adj_starts[doc_id + 1] = adj_neighbors.len() as u64;
    }

    (
        adj_starts,
        adj_neighbors,
        used_by_starts,
        used_by_neighbors,
        def_owner_hashes,
        def_owner_radix,
        def_owner_counts,
        def_owner_docs,
    )
}

/// Rough heap estimate for one scanned file during bounded parallel index construction.
pub(super) fn scanned_file_est_bytes(item: &ScannedFile) -> usize {
    let mut est = size_of::<ScannedFile>() + item.path.capacity();
    if let ScannedKind::Text {
        defines,
        names,
        scan,
        ..
    } = &item.kind
    {
        est += defines.len() * size_of::<u64>();
        est += names.bytes.len() + names.ends.len() * size_of::<u32>();
        est += scan.identifiers.len() * size_of::<u64>();
        est += scan.term_counts.len() * size_of::<(u64, u32)>();
    }
    est
}

impl InvertedIndex {
    /// Builds a fresh [`InvertedIndex`] by scanning `paths` under canonical `root` in parallel.
    #[cfg(test)]
    pub(crate) fn build_from_paths(root: &Path, paths: &[String]) -> Self {
        Self::build_from_paths_bounded(root, paths, None)
            .unwrap_or_else(|| Self::from_base(BaseIndex::empty()))
    }

    /// Builds a fresh [`InvertedIndex`] while enforcing an optional in-memory heap cap `max_bytes`.
    ///
    /// During parallel file scanning, workers track the estimated memory of scanned metadata and
    /// abort early if accumulated build state exceeds half the cap (since peak build RAM is roughly
    /// ~2× steady state). After constructing the compact [`BaseIndex`], also verifies its exact
    /// [`BaseIndex::heap_bytes`] fits within `max_bytes`; returns `None` if exceeded so callers can
    /// fall back cleanly to stateless cold streaming without writing anything to disk.
    pub(crate) fn build_from_paths_bounded(
        root: &Path,
        paths: &[String],
        max_bytes: Option<usize>,
    ) -> Option<Self> {
        let root_dir = RootDir::open(root)?;
        let budget = read_budget(paths.len());
        let build_limit = max_bytes.map(|cap| (cap / 2).max(1));
        let scanned_bytes = AtomicUsize::new(0);
        let aborted = AtomicBool::new(false);

        let scanned = parallel_filter_map_io(
            paths,
            || (Vec::new(), CacheScratch::default(), root_dir.cursor()),
            |(bytes, scratch, cursor), _pos, path| {
                if aborted.load(Ordering::Relaxed) {
                    return None;
                }
                let item = ScannedFile::scan_from_cursor(cursor, path, &budget, bytes, scratch)?;
                if let Some(limit) = build_limit {
                    let est = scanned_file_est_bytes(&item);
                    if scanned_bytes.fetch_add(est, Ordering::Relaxed) + est > limit {
                        aborted.store(true, Ordering::Relaxed);
                        return None;
                    }
                }
                Some(item)
            },
        );
        if aborted.load(Ordering::Relaxed) {
            return None;
        }
        let base = BaseIndex::build(scanned);
        if let Some(cap) = max_bytes
            && base.heap_bytes() > cap
        {
            return None;
        }
        Some(Self::from_base(base))
    }

    fn collect_live_paths(&self) -> Vec<String> {
        let mut live_paths = Vec::with_capacity(self.live_doc_count() + self.base.binary_count());
        for i in 0..self.base.doc_count {
            if !self.dead_base.contains(&(i as u32)) {
                live_paths.push(self.base.path(i as u32).to_owned());
            }
        }
        for bp in &self.base.binary_paths {
            if !self.delta.contains_key(bp) {
                live_paths.push(bp.clone());
            }
        }
        for path in self.delta.keys() {
            live_paths.push(path.clone());
        }
        live_paths.sort_unstable();
        live_paths.dedup();
        live_paths
    }

    /// Rebuilds the base segment cleanly from all currently live paths under `root`, dropping the
    /// old base segment first so compaction never holds two full copies in memory.
    /// Returns `false` if rebuilding exceeded `max_bytes` (leaving `self` empty for cold fallback).
    pub(crate) fn compact_bounded(&mut self, root: &Path, max_bytes: Option<usize>) -> bool {
        let live_paths = self.collect_live_paths();
        *self = Self::from_base(BaseIndex::empty());
        if let Some(rebuilt) = Self::build_from_paths_bounded(root, &live_paths, max_bytes) {
            *self = rebuilt;
            true
        } else {
            false
        }
    }

    /// Rebuilds the base segment cleanly from all currently live paths under `root`.
    #[cfg(test)]
    pub(crate) fn compact(&mut self, root: &Path) {
        let _ = self.compact_bounded(root, None);
    }

    /// Whether the index has enough delta mutations or tombstones to merit compaction.
    /// Threshold scales smoothly with repository size so huge repos avoid frequent full rebuilds.
    pub(crate) fn needs_compaction(&self) -> bool {
        let limit = COMPACT_DELTA_THRESHOLD.max(self.base.doc_count / 64);
        self.delta.len() >= limit
            || (self.base.doc_count > 0 && self.dead_base.len() * 20 >= self.base.doc_count)
    }
}
