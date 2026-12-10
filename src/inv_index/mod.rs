// SPDX-License-Identifier: Apache-2.0

//! Compact, in-memory, query-independent inverted index and CSR symbol link graph for
//! sub-millisecond multi-turn ranking (never stores raw file text and never writes to disk).
//!
//! Design goals:
//! - 100% safe Rust (`#![forbid(unsafe_code)]`), zero external serialization crates, zero disk I/O.
//! - Exact ranking parity with `rank::rank_with_focus`: exact BM25 content scoring, exact +
//!   prefix path/definition matching via a sorted field lexicon, basename-indexed named-file
//!   detection, and exact undirected link-graph neighbor summation in ascending path order.
//! - Compact base segment + small mutable delta overlay so single-file edits, additions, and
//!   deletions apply incrementally without rebuilding the base index.
//! - Accurate heap-memory accounting and build-time budget abort so `Workspace` sessions stay
//!   bounded in RAM without writing anything to disk.

mod build;
mod delta;
mod query;
#[cfg(test)]
mod tests;

use std::{mem::size_of, sync::Arc};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::{
    definitions::each_definition_bytes,
    rank::{
        CacheScratch, CachedScan, MAX_TERMS, Reason, Scratch, defines, definition_bloom,
        scan_for_cache,
    },
    read::{DirCursor, FileStamp, ReadBudget, ReadOutcome},
};

/// Radix buckets for 64-bit hash tables (top 16 bits -> O(1) narrow slice).
const RADIX_BUCKETS: usize = 1 << 16;
/// Maximum owners of a symbol fingerprint for link-graph inclusion (matches `rank::graph::Owners::MOST`).
const MAX_OWNERS: usize = 4;
/// Maximum delta entries before compacting into a fresh base segment.
const COMPACT_DELTA_THRESHOLD: usize = 256;

#[inline]
fn radix_bucket(hash: u64) -> usize {
    (hash >> 48) as usize
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ (h >> 32)
}

/// Computes a deterministic 64-bit fingerprint of a file's defined symbol set (`0` when empty).
/// Used to detect whether an edit changed top-level symbol definitions vs a pure body-only edit.
#[inline]
fn def_set_hash(defines: &[u64]) -> u64 {
    if defines.is_empty() {
        return 0;
    }
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &fp in defines {
        for &b in &fp.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    let out = h ^ (h >> 32);
    if out == 0 { 1 } else { out }
}

#[inline]
pub(super) fn is_mention_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-')
}

/// Classifies a path's basename identically for both monolithic and chunked index builds:
/// returns `Some(hash)` for normal basenames indexed in `basename_hashes`, or `None` for
/// short, delimited, or heavily punctuated basenames (`> 7` non-word chars, which could span more
/// than `MAX_WINDOW = 16` boundary steps inside a punctuated prompt chunk) placed in
/// `special_basename_docs` and checked directly with `rank::mentions()`.
#[inline]
fn classify_basename(path: &str) -> Option<u64> {
    let raw_base = path.rsplit('/').next().unwrap_or(path);
    let base_lower = if raw_base.is_ascii() {
        raw_base.to_ascii_lowercase()
    } else {
        raw_base.to_lowercase()
    };
    if base_lower.len() < 2
        || base_lower
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b':' | b'"' | b'\'' | b'`' | b'\\'))
        || base_lower
            .chars()
            .filter(|&ch| !is_mention_word_char(ch))
            .count()
            > 7
    {
        None
    } else {
        Some(fnv1a_64(base_lower.as_bytes()))
    }
}

#[inline]
fn write_varint(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint(bytes: &[u8], at: &mut usize) -> Option<u32> {
    let mut out = 0u32;
    let mut shift = 0u32;
    while *at < bytes.len() {
        let b = bytes[*at];
        *at += 1;
        out |= u32::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
    None
}

/// Packed definition names of one file: one byte slice plus end offsets.
#[derive(Clone)]
pub(crate) struct PackedNames {
    bytes: Box<[u8]>,
    ends: Box<[u32]>,
}

impl PackedNames {
    pub(crate) fn from_slices(names: &[&[u8]]) -> Self {
        let total: usize = names.iter().map(|n| n.len()).sum();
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

    pub(crate) fn fill<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
        out.clear();
        let mut start = 0usize;
        for &end in &self.ends {
            let end = end as usize;
            out.push(&self.bytes[start..end]);
            start = end;
        }
    }
}

/// Per-file scan result produced during parallel indexing.
pub(crate) enum ScannedKind {
    Binary,
    Oversized,
    Text {
        defines: Arc<[u64]>,
        names: PackedNames,
        def_bloom: [u64; 4],
        scan: CachedScan,
    },
}

/// One scanned file with its metadata stamp, ready for base build or delta insertion.
pub(crate) struct ScannedFile {
    pub(crate) path: String,
    pub(crate) stamp: FileStamp,
    pub(crate) kind: ScannedKind,
}

impl ScannedFile {
    pub(crate) fn scan_from_cursor(
        cursor: &mut DirCursor<'_>,
        path: &str,
        budget: &ReadBudget,
        bytes: &mut Vec<u8>,
        scratch: &mut CacheScratch,
    ) -> Option<Self> {
        let (stamp, _limit, outcome) = cursor.read_regular_stamped(path, budget, None, bytes)?;
        let kind = match outcome {
            ReadOutcome::Oversized => ScannedKind::Oversized,
            ReadOutcome::Binary => ScannedKind::Binary,
            ReadOutcome::Text => {
                let mut names: Vec<&[u8]> = Vec::new();
                each_definition_bytes(path, bytes, |_, name| names.push(name));
                let def_prints = defines(&names, &mut scratch.rank);
                let def_bloom = definition_bloom(&names);
                let packed = PackedNames::from_slices(&names);
                let scan = scan_for_cache(bytes, scratch);
                ScannedKind::Text {
                    defines: def_prints,
                    names: packed,
                    def_bloom,
                    scan,
                }
            }
        };
        Some(Self {
            path: path.to_owned(),
            stamp,
            kind,
        })
    }
}

/// Immutable, compact inverted index over a sorted set of visible (Text + Oversized) files.
pub(crate) struct BaseIndex {
    /// Number of visible (Text + Oversized) documents.
    doc_count: usize,
    /// Number of Text documents (excluding Oversized) for BM25 `docs`.
    text_doc_count: usize,
    /// Sum of token lengths across all Text documents for BM25 `average`.
    total_token_len: u64,

    // --- Doc table (SoA, indexed by doc_id in 0..doc_count, sorted ascending by path) ---
    paths_bytes: Vec<u8>,
    path_ends: Vec<u64>,
    stamps: Vec<FileStamp>,
    sizes: Vec<u64>,
    /// Token count per doc; `u32::MAX` indicates an Oversized file (no scan).
    lengths: Vec<u32>,
    /// Deterministic 64-bit hash of each doc's sorted defined symbol fingerprints (`0` if none).
    def_hashes: Vec<u64>,

    /// Packed definition names across all docs for exact `Reason::Defines`/`Heading` reconstruction.
    def_names_bytes: Vec<u8>,
    def_name_ends: Vec<u32>,
    /// Length `doc_count + 1`: range into `def_name_ends` for each doc.
    doc_def_starts: Vec<u32>,

    /// Doc IDs whose path is `README.md`, `AGENTS.md`, or `CLAUDE.md`.
    readme_docs: Vec<u32>,
    /// Doc IDs at repository root (no `/`) checked directly for `NAMED`.
    root_docs: Vec<u32>,
    /// Doc IDs with whitespace or len < 2 in basename, checked directly for `NAMED_BY_FILE_NAME`.
    special_basename_docs: Vec<u32>,

    /// Sorted `(fnv1a(basename_lower), doc_start, doc_len)` with 16-bit radix table.
    basename_hashes: Vec<u64>,
    basename_radix: Box<[u32; RADIX_BUCKETS + 1]>,
    basename_starts: Vec<u32>,
    basename_docs: Vec<u32>,

    // --- Field inverted index (paths + definitions, sorted bytewise lexicon for prefix search) ---
    field_keys_bytes: Vec<u8>,
    field_key_ends: Vec<u32>,
    field_first_byte: [u32; 257],
    field_path_starts: Vec<u64>,
    field_path_postings: Vec<u8>,
    field_def_starts: Vec<u64>,
    field_def_postings: Vec<u8>,

    // --- Content inverted index (exact BM25 term hashes) ---
    content_hashes: Vec<u64>,
    content_radix: Box<[u32; RADIX_BUCKETS + 1]>,
    content_starts: Vec<u64>,
    content_postings: Vec<u8>,

    // --- Link graph ---
    /// Undirected deduplicated neighbor adjacency list in CSR form (sorted ascending per doc).
    adj_starts: Vec<u64>,
    adj_neighbors: Vec<u32>,
    /// Directed `used_by` CSR list (files that use a valid symbol defined by `doc_id`).
    used_by_starts: Vec<u64>,
    used_by_neighbors: Vec<u32>,
    /// Defined symbol owner lookup (sorted by fingerprint, radix-indexed) for delta out-edges.
    def_owner_hashes: Vec<u64>,
    def_owner_radix: Box<[u32; RADIX_BUCKETS + 1]>,
    /// Number of base owners (`1..=5`, where `5` means `> 4` overflowed).
    def_owner_counts: Vec<u8>,
    def_owner_docs: Vec<[u32; MAX_OWNERS]>,

    /// Binary files skipped during indexing (sorted by path) so unchanged binaries are never re-read.
    binary_paths: Vec<String>,
    binary_stamps: Vec<FileStamp>,

    /// Lazily cached question-independent ASK folder summary map (default `Budget::ASK.map`,
    /// 0 omitted files, no config filters, no delta).
    cached_ask_map: std::sync::OnceLock<String>,
}

/// Reusable per-query scratch memory so querying 100k files does zero large allocations.
pub(crate) struct QueryScratch {
    generation: u32,
    cand_gen: Vec<u32>,
    cand_slot: Vec<u32>,
    candidates: Vec<CandidateAccum>,
    active_gen: Vec<u32>,
    nbr_gen: Vec<u32>,
    nbr_score: Vec<f64>,
    touched_nbrs: Vec<u32>,
    rank_scratch: Scratch,
    path_lower: String,
}

impl Default for QueryScratch {
    fn default() -> Self {
        Self {
            generation: 1,
            cand_gen: Vec::new(),
            cand_slot: Vec::new(),
            candidates: Vec::new(),
            active_gen: Vec::new(),
            nbr_gen: Vec::new(),
            nbr_score: Vec::new(),
            touched_nbrs: Vec::new(),
            rank_scratch: Scratch::default(),
            path_lower: String::with_capacity(128),
        }
    }
}

#[derive(Clone, Copy)]
struct CandidateAccum {
    doc_id: u32,
    named_kind: u8, // 0 = none, 1 = NAMED_BY_FILE_NAME, 2 = NAMED
    path_mask: u32,
    def_any_mask: u32,
    def_exact_mask: u32,
    freqs: [u32; MAX_TERMS],
}

impl CandidateAccum {
    #[inline]
    fn new(doc_id: u32) -> Self {
        Self {
            doc_id,
            named_kind: 0,
            path_mask: 0,
            def_any_mask: 0,
            def_exact_mask: 0,
            freqs: [0; MAX_TERMS],
        }
    }
}

impl QueryScratch {
    fn begin(&mut self, doc_count: usize) -> u32 {
        if self.cand_gen.len() < doc_count {
            self.cand_gen.resize(doc_count, 0);
            self.cand_slot.resize(doc_count, 0);
            self.active_gen.resize(doc_count, 0);
            self.nbr_gen.resize(doc_count, 0);
            self.nbr_score.resize(doc_count, 0.0);
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.cand_gen.fill(0);
            self.active_gen.fill(0);
            self.nbr_gen.fill(0);
            self.generation = 1;
        }
        self.candidates.clear();
        self.touched_nbrs.clear();
        self.generation
    }

    #[inline(always)]
    fn candidate_mut(&mut self, epoch: u32, doc_id: u32) -> &mut CandidateAccum {
        let idx = doc_id as usize;
        if self.cand_gen[idx] != epoch {
            let slot = self.candidates.len() as u32;
            self.cand_gen[idx] = epoch;
            self.cand_slot[idx] = slot;
            self.candidates.push(CandidateAccum::new(doc_id));
            &mut self.candidates[slot as usize]
        } else {
            let slot = self.cand_slot[idx] as usize;
            &mut self.candidates[slot]
        }
    }

    #[inline(always)]
    fn add_nbr(&mut self, epoch: u32, doc_id: u32, delta: f64) {
        let idx = doc_id as usize;
        if self.nbr_gen[idx] != epoch {
            self.nbr_gen[idx] = epoch;
            self.nbr_score[idx] = delta;
            self.touched_nbrs.push(doc_id);
        } else if self.nbr_score[idx] < 100.0 {
            self.nbr_score[idx] += delta;
        }
    }

    #[inline(always)]
    fn set_nbr(&mut self, epoch: u32, doc_id: u32, score: f64) {
        let idx = doc_id as usize;
        if self.nbr_gen[idx] != epoch {
            self.nbr_gen[idx] = epoch;
            self.touched_nbrs.push(doc_id);
        }
        self.nbr_score[idx] = score;
    }
}

/// Result of scoring a query against an [`InvertedIndex`].
pub(crate) struct ScoredDoc {
    pub(crate) doc_id: u32,
    pub(crate) delta_idx: Option<u32>,
    pub(crate) score: f64,
    pub(crate) reason: Option<Reason>,
}

/// Mutable overlay entry for a file added or edited since the [`BaseIndex`] was built.
pub(crate) struct DeltaEntry {
    pub(crate) path: String,
    pub(crate) stamp: FileStamp,
    /// `Some(base_doc_id)` if this entry replaces a base doc; `None` if newly added.
    pub(crate) replaces_base: Option<u32>,
    pub(crate) kind: ScannedKind,
}

/// Complete live index: compact immutable [`BaseIndex`] + small mutable delta overlay + tombstones.
pub(crate) struct InvertedIndex {
    pub(crate) base: BaseIndex,
    /// Dead base doc IDs (deleted or superseded by a delta entry).
    dead_base: FxHashSet<u32>,
    /// Mutable delta files keyed by project-relative path.
    delta: FxHashMap<String, DeltaEntry>,
    /// True if any delta edit changed symbol definitions in a way that could affect cross-file
    /// link edges with untouched base docs.
    pub(crate) defs_changed: bool,
}

impl BaseIndex {
    /// Empty base index.
    pub(crate) fn empty() -> Self {
        Self {
            doc_count: 0,
            text_doc_count: 0,
            total_token_len: 0,
            paths_bytes: Vec::new(),
            path_ends: Vec::new(),
            stamps: Vec::new(),
            sizes: Vec::new(),
            lengths: Vec::new(),
            def_hashes: Vec::new(),
            def_names_bytes: Vec::new(),
            def_name_ends: Vec::new(),
            doc_def_starts: vec![0],
            readme_docs: Vec::new(),
            root_docs: Vec::new(),
            special_basename_docs: Vec::new(),
            basename_hashes: Vec::new(),
            basename_radix: Box::new([0; RADIX_BUCKETS + 1]),
            basename_starts: vec![0],
            basename_docs: Vec::new(),
            field_keys_bytes: Vec::new(),
            field_key_ends: Vec::new(),
            field_first_byte: [0; 257],
            field_path_starts: vec![0],
            field_path_postings: Vec::new(),
            field_def_starts: vec![0],
            field_def_postings: Vec::new(),
            content_hashes: Vec::new(),
            content_radix: Box::new([0; RADIX_BUCKETS + 1]),
            content_starts: vec![0],
            content_postings: Vec::new(),
            adj_starts: vec![0],
            adj_neighbors: Vec::new(),
            used_by_starts: vec![0],
            used_by_neighbors: Vec::new(),
            def_owner_hashes: Vec::new(),
            def_owner_radix: Box::new([0; RADIX_BUCKETS + 1]),
            def_owner_counts: Vec::new(),
            def_owner_docs: Vec::new(),
            binary_paths: Vec::new(),
            binary_stamps: Vec::new(),
            cached_ask_map: std::sync::OnceLock::new(),
        }
    }

    /// Approximate heap bytes retained by this base index (sum of allocated Vec capacities and
    /// fixed radix tables).
    pub(crate) fn heap_bytes(&self) -> usize {
        let mut total = size_of::<Self>();
        total += self.paths_bytes.capacity();
        total += self.path_ends.capacity() * size_of::<u64>();
        total += self.stamps.capacity() * size_of::<FileStamp>();
        total += self.sizes.capacity() * size_of::<u64>();
        total += self.lengths.capacity() * size_of::<u32>();
        total += self.def_hashes.capacity() * size_of::<u64>();
        total += self.def_names_bytes.capacity();
        total += self.def_name_ends.capacity() * size_of::<u32>();
        total += self.doc_def_starts.capacity() * size_of::<u32>();
        total += self.readme_docs.capacity() * size_of::<u32>();
        total += self.root_docs.capacity() * size_of::<u32>();
        total += self.special_basename_docs.capacity() * size_of::<u32>();
        total += self.basename_hashes.capacity() * size_of::<u64>();
        total += (RADIX_BUCKETS + 1) * size_of::<u32>() * 3;
        total += self.basename_starts.capacity() * size_of::<u32>();
        total += self.basename_docs.capacity() * size_of::<u32>();
        total += self.field_keys_bytes.capacity();
        total += self.field_key_ends.capacity() * size_of::<u32>();
        total += self.field_path_starts.capacity() * size_of::<u64>();
        total += self.field_path_postings.capacity();
        total += self.field_def_starts.capacity() * size_of::<u64>();
        total += self.field_def_postings.capacity();
        total += self.content_hashes.capacity() * size_of::<u64>();
        total += self.content_starts.capacity() * size_of::<u64>();
        total += self.content_postings.capacity();
        total += self.adj_starts.capacity() * size_of::<u64>();
        total += self.adj_neighbors.capacity() * size_of::<u32>();
        total += self.used_by_starts.capacity() * size_of::<u64>();
        total += self.used_by_neighbors.capacity() * size_of::<u32>();
        total += self.def_owner_hashes.capacity() * size_of::<u64>();
        total += self.def_owner_counts.capacity();
        total += self.def_owner_docs.capacity() * size_of::<[u32; MAX_OWNERS]>();
        total += self.binary_paths.capacity() * size_of::<String>();
        for p in &self.binary_paths {
            total += p.capacity();
        }
        total += self.binary_stamps.capacity() * size_of::<FileStamp>();
        if let Some(m) = self.cached_ask_map.get() {
            total += m.capacity();
        }
        total
    }

    #[inline]
    pub(crate) fn def_hash(&self, doc_id: u32) -> u64 {
        self.def_hashes.get(doc_id as usize).copied().unwrap_or(0)
    }

    #[inline]
    pub(crate) fn binary_count(&self) -> usize {
        self.binary_paths.len()
    }

    #[inline]
    pub(crate) fn path(&self, doc_id: u32) -> &str {
        let idx = doc_id as usize;
        let start = if idx == 0 {
            0
        } else {
            self.path_ends[idx - 1] as usize
        };
        let end = self.path_ends[idx] as usize;
        // Paths were validated UTF-8 `String`s when inserted.
        std::str::from_utf8(&self.paths_bytes[start..end]).unwrap_or("")
    }

    #[inline]
    pub(crate) fn stamp(&self, doc_id: u32) -> &FileStamp {
        &self.stamps[doc_id as usize]
    }

    #[inline]
    pub(crate) fn size(&self, doc_id: u32) -> u64 {
        self.sizes[doc_id as usize]
    }

    #[inline]
    pub(crate) fn is_oversized(&self, doc_id: u32) -> bool {
        self.lengths[doc_id as usize] == u32::MAX
    }

    /// Binary search for `path` in the sorted base doc table.
    pub(crate) fn find_doc(&self, path: &str) -> Option<u32> {
        let mut lo = 0usize;
        let mut hi = self.doc_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.path(mid as u32).cmp(path) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid as u32),
            }
        }
        None
    }

    /// Binary search for a binary file stamp.
    pub(crate) fn find_binary(&self, path: &str) -> Option<&FileStamp> {
        self.binary_paths
            .binary_search_by(|p| p.as_str().cmp(path))
            .ok()
            .map(|idx| &self.binary_stamps[idx])
    }

    /// Collects the definition name byte slices of `doc_id` into `out`.
    fn fill_def_names<'a>(&'a self, doc_id: u32, out: &mut Vec<&'a [u8]>) {
        out.clear();
        let idx = doc_id as usize;
        let start_def = self.doc_def_starts[idx] as usize;
        let end_def = self.doc_def_starts[idx + 1] as usize;
        for def_i in start_def..end_def {
            let b_start = if def_i == 0 {
                0
            } else {
                self.def_name_ends[def_i - 1] as usize
            };
            let b_end = self.def_name_ends[def_i] as usize;
            out.push(&self.def_names_bytes[b_start..b_end]);
        }
    }

    #[inline]
    fn field_key(&self, key_idx: usize) -> &[u8] {
        let start = if key_idx == 0 {
            0
        } else {
            self.field_key_ends[key_idx - 1] as usize
        };
        let end = self.field_key_ends[key_idx] as usize;
        &self.field_keys_bytes[start..end]
    }

    #[inline]
    fn lookup_content_hash(&self, hash: u64) -> Option<usize> {
        let b = radix_bucket(hash);
        let lo = self.content_radix[b] as usize;
        let hi = self.content_radix[b + 1] as usize;
        if lo == hi {
            return None;
        }
        self.content_hashes[lo..hi]
            .binary_search(&hash)
            .ok()
            .map(|rel| lo + rel)
    }

    #[inline]
    fn lookup_basename_hash(&self, hash: u64) -> Option<&[u32]> {
        let b = radix_bucket(hash);
        let lo = self.basename_radix[b] as usize;
        let hi = self.basename_radix[b + 1] as usize;
        if lo == hi {
            return None;
        }
        let rel = self.basename_hashes[lo..hi].binary_search(&hash).ok()?;
        let idx = lo + rel;
        let s = self.basename_starts[idx] as usize;
        let e = self.basename_starts[idx + 1] as usize;
        Some(&self.basename_docs[s..e])
    }

    #[inline]
    fn lookup_def_owners(&self, print: u64) -> Option<(u8, &[u32])> {
        let b = radix_bucket(print);
        let lo = self.def_owner_radix[b] as usize;
        let hi = self.def_owner_radix[b + 1] as usize;
        if lo == hi {
            return None;
        }
        let rel = self.def_owner_hashes[lo..hi].binary_search(&print).ok()?;
        let idx = lo + rel;
        let count = self.def_owner_counts[idx];
        let slice = &self.def_owner_docs[idx][..usize::from(count).min(MAX_OWNERS)];
        Some((count, slice))
    }
}

impl InvertedIndex {
    /// Wraps a freshly built [`BaseIndex`].
    pub(crate) fn from_base(base: BaseIndex) -> Self {
        Self {
            base,
            dead_base: FxHashSet::default(),
            delta: FxHashMap::default(),
            defs_changed: false,
        }
    }

    /// Approximate heap bytes retained by this index (base segment + delta overlay).
    pub(crate) fn heap_bytes(&self) -> usize {
        let mut total = self.base.heap_bytes();
        total += self.dead_base.capacity() * size_of::<u32>();
        total += self.delta.capacity() * (size_of::<String>() + size_of::<DeltaEntry>());
        for (k, v) in &self.delta {
            total += k.capacity() + v.path.capacity();
            if let ScannedKind::Text {
                defines,
                names,
                scan,
                ..
            } = &v.kind
            {
                total += defines.len() * size_of::<u64>();
                total += names.bytes.len() + names.ends.len() * size_of::<u32>();
                total += scan.identifiers.len() * size_of::<u64>();
                total += scan.term_counts.len() * size_of::<(u64, u32)>();
            }
        }
        total
    }

    /// Total number of currently live visible (Text + Oversized) files.
    pub(crate) fn live_doc_count(&self) -> usize {
        let live_base = self.base.doc_count.saturating_sub(self.dead_base.len());
        let live_delta = self
            .delta
            .values()
            .filter(|e| !matches!(e.kind, ScannedKind::Binary))
            .count();
        live_base + live_delta
    }

    /// Total number of cached file entries (visible + binary + delta).
    pub(crate) fn cached_file_count(&self) -> usize {
        let live_base = self.base.doc_count.saturating_sub(self.dead_base.len());
        live_base + self.base.binary_count() + self.delta.len()
    }

    /// Returns whether `path` is already tracked anywhere in this index (base, binary, or delta).
    #[cfg(all(feature = "cli", unix))]
    pub(crate) fn contains_known_path(&self, path: &str) -> bool {
        self.base.find_doc(path).is_some()
            || self.base.find_binary(path).is_some()
            || self.delta.contains_key(path)
    }
}
