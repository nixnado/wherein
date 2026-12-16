// SPDX-License-Identifier: Apache-2.0

//! Raw-byte file scanning (`scan` / `scan_for_cache`), L1-resident generation-stamped
//! deduplication (`SeenTable`), and per-file path/definition hit matching (`hits`, `defines`).

use std::sync::Arc;

use rustc_hash::FxHashMap;

use super::{
    query::{MAX_TERMS, Query},
    stem::{
        IDENT_CLASS, bloom_may_contain, bloom_set, each_raw_bytes, fingerprint, normalized_stem,
        stem_eq, term_fingerprint, tokens_bytes,
    },
};

/// Fixed-capacity inline frequency array for up to [`MAX_TERMS`] query terms, avoiding a heap
/// allocation per indexed file.
#[derive(Clone, Copy)]
pub(crate) struct Frequencies {
    values: [u32; MAX_TERMS],
    len: u8,
}

impl Frequencies {
    #[inline]
    pub(crate) fn zeros(len: usize) -> Self {
        debug_assert!(len <= MAX_TERMS);
        Self {
            values: [0; MAX_TERMS],
            len: len as u8,
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u32] {
        &self.values[..usize::from(self.len)]
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u32] {
        &mut self.values[..usize::from(self.len)]
    }

    #[inline]
    pub(crate) fn iter_nonzero(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        self.as_slice()
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, freq)| freq > 0)
    }
}

/// What one file's text says about a question: how often each question term appears, how many
/// identifiers it has, and the identifiers it uses that may name another file's definition. The
/// text itself is not kept, so the index of a large project stays small.
pub(crate) struct Scan {
    pub(crate) frequencies: Frequencies,
    pub(crate) length: u32,
    /// Fingerprints of its distinct identifiers of four or more characters.
    pub(crate) identifiers: Arc<[u64]>,
}

/// Query-independent scan data cached per file by [`crate::Workspace`]: no raw text, only token
/// counts, identifier fingerprints and sorted `(normalized_term_hash, frequency)` pairs.
pub(crate) struct CachedScan {
    pub(crate) length: u32,
    pub(crate) identifiers: Arc<[u64]>,
    pub(crate) term_counts: Box<[(u64, u32)]>,
    term_bloom: [u64; 4],
}

impl CachedScan {
    /// Materializes a [`Scan`] for `query` without re-reading or re-scanning the file.
    pub(crate) fn to_scan(&self, query: &Query) -> Scan {
        let mut frequencies = Frequencies::zeros(query.terms.len());
        let out = frequencies.as_mut_slice();
        for (dst, &hash) in out.iter_mut().zip(&query.term_hashes[..query.terms.len()]) {
            if !bloom_may_contain(&self.term_bloom, hash) {
                continue;
            }
            if let Ok(index) = self
                .term_counts
                .binary_search_by_key(&hash, |&(key, _)| key)
            {
                *dst = self.term_counts[index].1;
            }
        }
        Scan {
            frequencies,
            length: self.length,
            identifiers: Arc::clone(&self.identifiers),
        }
    }
}

/// Which question terms a file's path and definitions match, worked out per file so it can be
/// done on the thread that reads the file.
pub(crate) struct Hits {
    /// Bitmask of query terms matched by the file's path.
    pub(crate) path: u32,
    /// Sparse list of `(term_index, definition_name, is_exact)` for matched definitions.
    /// Empty (zero heap allocations) for the vast majority of files.
    pub(crate) definition: Vec<(u8, String, bool)>,
}

#[derive(Clone, Copy)]
struct SeenSlot {
    key: u64,
    generation: u32,
    hit: bool,
}

enum SeenState {
    New(usize),
    Seen(bool),
}

/// Open-addressed, generation-stamped set for deduplicating 64-bit fingerprints per file in L1
/// cache without clearing memory between files. Also caches whether each distinct token matched
/// any query term, so repeat occurrences (typically >93% of tokens) skip term matching entirely.
struct SeenTable {
    slots: Vec<SeenSlot>,
    generation: u32,
    count: usize,
    limit: usize,
}

impl Default for SeenTable {
    fn default() -> Self {
        Self {
            slots: vec![
                SeenSlot {
                    key: 0,
                    generation: 0,
                    hit: false,
                };
                1024
            ],
            generation: 1,
            count: 0,
            limit: 512,
        }
    }
}

impl SeenTable {
    #[inline]
    fn clear(&mut self) {
        self.count = 0;
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill(SeenSlot {
                key: 0,
                generation: 0,
                hit: false,
            });
            self.generation = 1;
        }
    }

    #[inline(always)]
    fn probe_or_insert(&mut self, key: u64) -> SeenState {
        let len = self.slots.len();
        if len == 0 {
            return SeenState::New(self.grow_and_insert(key));
        }
        let mask = len - 1;
        let generation = self.generation;
        let mut index = (key as usize) & mask;
        loop {
            let slot = &mut self.slots[index];
            if slot.generation != generation {
                if self.count >= self.limit {
                    return SeenState::New(self.grow_and_insert(key));
                }
                *slot = SeenSlot {
                    key,
                    generation,
                    hit: false,
                };
                self.count += 1;
                return SeenState::New(index);
            }
            if slot.key == key {
                return SeenState::Seen(slot.hit);
            }
            index = (index + 1) & mask;
        }
    }

    #[inline(always)]
    fn mark_hit(&mut self, index: usize) {
        self.slots[index].hit = true;
    }

    #[cold]
    fn grow_and_insert(&mut self, key: u64) -> usize {
        let new_len = self.slots.len() * 2;
        let mask = new_len - 1;
        let generation = self.generation;
        let mut new_slots = vec![
            SeenSlot {
                key: 0,
                generation: 0,
                hit: false,
            };
            new_len
        ];
        for &slot in &self.slots {
            if slot.generation == generation {
                let mut index = (slot.key as usize) & mask;
                while new_slots[index].generation == generation {
                    index = (index + 1) & mask;
                }
                new_slots[index] = slot;
            }
        }
        let mut index = (key as usize) & mask;
        while new_slots[index].generation == generation {
            index = (index + 1) & mask;
        }
        new_slots[index] = SeenSlot {
            key,
            generation,
            hit: false,
        };
        self.count += 1;
        self.limit = new_len / 2;
        self.slots = new_slots;
        index
    }
}

/// Buffers one thread reuses from file to file.
#[derive(Default)]
pub(crate) struct Scratch {
    seen: SeenTable,
    idents: Vec<u64>,
    def_prints: Vec<u64>,
    path_lower: Vec<u8>,
}

/// Whether `query_term` (already lowercase, len >= 3) matches `raw` (exact or prefix when len >= 4).
#[inline(always)]
fn matches_term_bytes(query_term: &[u8], raw: &[u8]) -> bool {
    let (prefix_len, add_y) = normalized_stem(raw);
    let stem_len = prefix_len + usize::from(add_y);
    let qlen = query_term.len();
    if stem_len == qlen {
        stem_eq(raw, prefix_len, add_y, query_term)
    } else {
        qlen >= 4 && stem_len > qlen && raw[..qlen].eq_ignore_ascii_case(query_term)
    }
}

pub(crate) fn hits(path: &str, names: &[&[u8]], query: &Query, scratch: &mut Scratch) -> Hits {
    let terms = &query.terms;
    if terms.is_empty() {
        return Hits {
            path: 0,
            definition: Vec::new(),
        };
    }
    let all_mask: u32 = if terms.len() == 32 {
        u32::MAX
    } else {
        (1u32 << terms.len()) - 1
    };

    let path_lower = &mut scratch.path_lower;
    path_lower.clear();
    path_lower.extend_from_slice(path.as_bytes());
    path_lower.make_ascii_lowercase();
    let mut path_mask = 0u32;
    for token in tokens_bytes(path_lower) {
        if path_mask == all_mask {
            break;
        }
        each_raw_bytes(token, |raw| {
            if raw.len() < 3 {
                return;
            }
            let mut candidates = query.prefix_mask(raw) & !path_mask;
            while candidates != 0 {
                let term_index = candidates.trailing_zeros() as usize;
                candidates &= candidates - 1;
                if matches_term_bytes(terms[term_index].as_bytes(), raw) {
                    path_mask |= 1u32 << term_index;
                }
            }
        });
    }

    let mut exact_mask = 0u32;
    let mut any_mask = 0u32;
    let mut def_slots: [Option<(usize, bool)>; MAX_TERMS] = [None; MAX_TERMS];
    for (index, &name) in names.iter().enumerate() {
        if exact_mask == all_mask {
            break;
        }
        if name.len() < 3 {
            continue;
        }
        let mut prev = query.first_mask[usize::from(name[0])];
        let mut pair_hit = 0u32;
        for &byte in &name[1..name.len() - 1] {
            pair_hit |= prev & query.second_mask[usize::from(byte)];
            prev = query.first_mask[usize::from(byte)];
        }
        if (pair_hit & !exact_mask) == 0 {
            continue;
        }
        let mut exact_candidates = query.prefix_mask(name) & !exact_mask;
        if exact_candidates != 0 {
            let (prefix_len, add_y) = normalized_stem(name);
            while exact_candidates != 0 {
                let term_index = exact_candidates.trailing_zeros() as usize;
                exact_candidates &= exact_candidates - 1;
                let term = terms[term_index].as_bytes();
                if stem_eq(name, prefix_len, add_y, term) {
                    def_slots[term_index] = Some((index, true));
                    exact_mask |= 1u32 << term_index;
                    any_mask |= 1u32 << term_index;
                }
            }
        }
        let needed_partly = all_mask & !any_mask & pair_hit;
        if needed_partly != 0 {
            let mut found_partly = 0u32;
            each_raw_bytes(name, |raw| {
                if raw.len() < 3 {
                    return;
                }
                let mut candidates = query.prefix_mask(raw) & needed_partly & !found_partly;
                while candidates != 0 {
                    let term_index = candidates.trailing_zeros() as usize;
                    candidates &= candidates - 1;
                    if matches_term_bytes(terms[term_index].as_bytes(), raw) {
                        found_partly |= 1u32 << term_index;
                    }
                }
            });
            let mut bits = found_partly;
            while bits != 0 {
                let term_index = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                def_slots[term_index] = Some((index, false));
                any_mask |= 1u32 << term_index;
            }
        }
    }

    let mut definition = Vec::new();
    let mut bits = any_mask;
    while bits != 0 {
        let term_index = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        if let Some((index, exact)) = def_slots[term_index] {
            definition.push((
                term_index as u8,
                String::from_utf8_lossy(names[index]).into_owned(),
                exact,
            ));
        }
    }
    Hits {
        path: path_mask,
        definition,
    }
}

/// Fingerprints of the names a file defines that can link it to the files that use them.
pub(crate) fn defines(names: &[&[u8]], scratch: &mut Scratch) -> Arc<[u64]> {
    let prints = &mut scratch.def_prints;
    prints.clear();
    for &name in names {
        if name.len() >= 4 {
            prints.push(fingerprint(name));
        }
    }
    prints.sort_unstable();
    prints.dedup();
    Arc::from(prints.as_slice())
}

/// Skip the separator already found at the end of the previous identifier.
#[inline]
fn identifier_ranges(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> {
    let mut start = 0;
    std::iter::from_fn(move || {
        while start < bytes.len() && IDENT_CLASS[usize::from(bytes[start])] < 2 {
            start += 1;
        }
        if start >= bytes.len() {
            return None;
        }
        let end = ident_end(bytes, start + 1);
        let range = (start, end);
        start = end + 1;
        Some(range)
    })
}

const SWAR_HI: u64 = 0x8080_8080_8080_8080;

/// Bit `8 * i + 7` set exactly when byte `i` of `word` (read little-endian) is an identifier byte
/// (`A-Z`, `a-z`, `0-9`, `_`), the bytes [`IDENT_CLASS`] marks. Each test works on all 8 bytes at
/// once without carries between them: for a byte `b < 0x80`, `(b | 0x80) - c` keeps its high bit
/// exactly when `b >= c`.
#[inline(always)]
fn ident_mask_8(word: u64) -> u64 {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let at_least = |value: u64, low: u8| (value | SWAR_HI).wrapping_sub(ONES * u64::from(low));
    let digit = at_least(word, b'0') & !at_least(word, b'9' + 1);
    // Setting bit 5 folds `A-Z` onto `a-z` and moves no other byte into that range.
    let folded = word | (ONES * 0x20);
    let letter = at_least(folded, b'a') & !at_least(folded, b'z' + 1);
    let underscore = !at_least(word ^ (ONES * u64::from(b'_')), 1);
    // A byte with its high bit set is never part of an identifier.
    (digit | letter | underscore) & !word & SWAR_HI
}

/// The end of the identifier run starting at `at` in `bytes`: the first byte at or after `at`
/// that [`IDENT_CLASS`] does not mark, 8 bytes at a time.
#[inline(always)]
fn ident_end(bytes: &[u8], mut at: usize) -> usize {
    let len = bytes.len();
    while at + 8 <= len {
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let mask = ident_mask_8(word);
        if mask != SWAR_HI {
            return at + ((!mask & SWAR_HI).trailing_zeros() / 8) as usize;
        }
        at += 8;
    }
    while at < len && IDENT_CLASS[usize::from(bytes[at])] != 0 {
        at += 1;
    }
    at
}

#[inline(always)]
fn all_lowercase_ident(bytes: &[u8]) -> bool {
    // Every byte in `bytes` already satisfies `IDENT_CLASS[b] != 0` (`A-Z`, `a-z`, `0-9`, `_`),
    // so `b >= b'a'` holds iff every byte is lowercase ASCII `a-z` (no split trigger).
    bytes.iter().all(|&byte| byte >= b'a')
}

/// Keep first occurrences and identifier order file-wide, even when scanning one line at a time.
#[inline(always)]
fn scan_tokens(
    bytes: &[u8],
    ranges: impl Iterator<Item = (usize, usize)>,
    query: &Query,
    scratch: &mut Scratch,
    freqs: &mut [u32],
) -> u32 {
    let has_terms = !query.terms.is_empty();
    let has_len3 = query.len3_mask != 0;
    let mut length = 0u32;
    let Scratch { seen, idents, .. } = scratch;
    for (start, end) in ranges {
        length += 1;
        let len = end - start;
        if len >= 4 {
            let tok = &bytes[start..end];
            let print = fingerprint(tok);
            match seen.probe_or_insert(print) {
                SeenState::New(slot_index) => {
                    idents.push(print);
                    if has_terms {
                        let hit = if all_lowercase_ident(tok) {
                            if let Some(index) = query.position_bytes(tok) {
                                freqs[index] = freqs[index].saturating_add(1);
                                true
                            } else {
                                false
                            }
                        } else {
                            query.count_token(tok, freqs)
                        };
                        if hit {
                            seen.mark_hit(slot_index);
                        }
                    }
                }
                SeenState::Seen(true) => {
                    if all_lowercase_ident(tok) {
                        if let Some(index) = query.position_bytes(tok) {
                            freqs[index] = freqs[index].saturating_add(1);
                        }
                    } else {
                        query.count_token(tok, freqs);
                    }
                }
                SeenState::Seen(false) => {}
            }
        } else if len == 3 && has_len3 {
            query.count_three(&bytes[start..end], freqs);
        }
    }
    length
}

const LINE_SLOTS: usize = 32;

/// Mix length with a byte past typical indentation. Collisions just evict
/// the previous entry because hits always require full byte equality.
fn line_slot(line: &[u8]) -> usize {
    (line.len() ^ usize::from(line.get(4).copied().unwrap_or(0))) % LINE_SLOTS
}

/// Only pay for line-by-line scanning on files with substantial repetition.
/// Sample at most 1 KiB, even if the file has no line breaks.
#[inline(never)]
fn has_repeated_lines(bytes: &[u8]) -> bool {
    if bytes.len() < 4096 {
        return false;
    }
    let sample = &bytes[bytes.len() - 1024..];
    let mut previous = [&[][..]; LINE_SLOTS];
    let mut repeated = 0;
    let mut start = 0;
    for end in memchr::memchr_iter(b'\n', sample) {
        let line = &sample[start..end];
        start = end + 1;
        if line.len() >= 16 {
            let slot = &mut previous[line_slot(line)];
            if *slot == line {
                repeated += line.len();
                if repeated >= 192 {
                    return true;
                }
            }
            *slot = line;
        }
    }
    false
}

/// Identical lines contribute the same token count and frequencies. The
/// first occurrence already registered all its identifiers in the file.
#[inline(never)]
fn scan_lines(bytes: &[u8], query: &Query, scratch: &mut Scratch, freqs: &mut [u32]) -> u32 {
    let mut previous = [(&[][..], 0, Frequencies::zeros(freqs.len())); LINE_SLOTS];
    let mut length = 0;
    let mut start = 0;
    for end in memchr::memchr_iter(b'\n', bytes).chain([bytes.len()]) {
        let line = &bytes[start..end];
        start = end + 1;
        if line.is_empty() {
            continue;
        }
        let (saved, tokens, hits) = &mut previous[line_slot(line)];
        if *saved != line {
            *saved = line;
            hits.as_mut_slice().fill(0);
            *tokens = scan_tokens(
                line,
                super::stem::token_ranges(line),
                query,
                scratch,
                hits.as_mut_slice(),
            );
        }
        length += *tokens;
        for (total, count) in freqs.iter_mut().zip(hits.as_slice()) {
            *total = total.saturating_add(*count);
        }
    }
    length
}

pub(crate) fn scan(bytes: &[u8], query: &Query, scratch: &mut Scratch) -> Scan {
    let mut frequencies = Frequencies::zeros(query.terms.len());
    scratch.seen.clear();
    scratch.idents.clear();
    let length = if has_repeated_lines(bytes) {
        scan_lines(bytes, query, scratch, frequencies.as_mut_slice())
    } else {
        scan_tokens(
            bytes,
            identifier_ranges(bytes),
            query,
            scratch,
            frequencies.as_mut_slice(),
        )
    };
    Scan {
        frequencies,
        length,
        identifiers: Arc::from(scratch.idents.as_slice()),
    }
}

/// Buffers one thread reuses across files when populating [`crate::Workspace`].
#[derive(Default)]
pub(crate) struct CacheScratch {
    pub(crate) rank: Scratch,
    seen_tokens: FxHashMap<u64, (usize, usize, u32)>,
    term_map: FxHashMap<u64, u32>,
}

/// Scans `bytes` once into a query-independent [`CachedScan`], counting each unique token's
/// occurrences and splitting each distinct token only once into hashed normalized terms.
pub(crate) fn scan_for_cache(bytes: &[u8], scratch: &mut CacheScratch) -> CachedScan {
    let mut length = 0u32;
    let CacheScratch {
        rank:
            Scratch {
                idents,
                path_lower: norm_buf,
                ..
            },
        seen_tokens,
        term_map,
    } = scratch;
    idents.clear();
    seen_tokens.clear();
    term_map.clear();
    for (start, at) in identifier_ranges(bytes) {
        length += 1;
        let tok_len = at - start;
        if tok_len >= 4 {
            let tok = &bytes[start..at];
            let print = fingerprint(tok);
            seen_tokens
                .entry(print)
                .and_modify(|entry| entry.2 = entry.2.saturating_add(1))
                .or_insert_with(|| {
                    idents.push(print);
                    (start, at, 1)
                });
        } else if tok_len == 3 && bytes[start] != b'_' && bytes[start + 2] != b'_' {
            let norm = [
                bytes[start].to_ascii_lowercase(),
                bytes[start + 1].to_ascii_lowercase(),
                bytes[start + 2].to_ascii_lowercase(),
            ];
            let hash = term_fingerprint(&norm);
            term_map
                .entry(hash)
                .and_modify(|count| *count = count.saturating_add(1))
                .or_insert(1);
        }
    }
    for &(start, end, occ) in seen_tokens.values() {
        each_raw_bytes(&bytes[start..end], |raw| {
            if raw.len() < 3 {
                return;
            }
            let (prefix_len, add_y) = normalized_stem(raw);
            let stem_len = prefix_len + usize::from(add_y);
            if stem_len < 3 {
                return;
            }
            norm_buf.clear();
            norm_buf.extend_from_slice(&raw[..prefix_len]);
            norm_buf.make_ascii_lowercase();
            if add_y {
                norm_buf.push(b'y');
            }
            let hash = term_fingerprint(norm_buf);
            term_map
                .entry(hash)
                .and_modify(|count| *count = count.saturating_add(occ))
                .or_insert(occ);
        });
    }
    let mut term_bloom = [0u64; 4];
    let mut term_counts: Vec<(u64, u32)> = term_map
        .iter()
        .map(|(&hash, &count)| {
            bloom_set(&mut term_bloom, hash);
            (hash, count)
        })
        .collect();
    term_counts.sort_unstable_by_key(|&(hash, _)| hash);
    CachedScan {
        length,
        identifiers: Arc::from(idents.as_slice()),
        term_counts: term_counts.into_boxed_slice(),
        term_bloom,
    }
}

#[cfg(test)]
mod tests {
    use super::{IDENT_CLASS, SWAR_HI, ident_end, ident_mask_8, identifier_ranges};

    #[test]
    fn repeated_lines_preserve_counts_and_first_occurrence_order() {
        use super::{
            CacheScratch, Frequencies, Query, Scratch, has_repeated_lines, scan, scan_for_cache,
            scan_tokens,
        };

        // Equal length and same indentation force these different lines into
        // the same slot. Include repeats with hits, misses and invalid UTF-8.
        let mut bytes =
            b"    refund_total(tax);\n    refund_total(tax);\n    retry_status(tax);\n".repeat(80);
        bytes.extend_from_slice(&b"123refund_total\xffretryBackoff tax\r\n".repeat(80));
        bytes.extend_from_slice(b"\n_\nrefund_total"); // No final newline.
        assert!(has_repeated_lines(&bytes));
        let mut scratch = Scratch::default();
        let cached = scan_for_cache(&bytes, &mut CacheScratch::default());
        for prompt in ["refund retry tax", "absent", "", "status backoff"] {
            let query = Query::new(prompt, &Default::default());
            let mut reference = Scratch::default();
            let mut hits = Frequencies::zeros(query.terms.len());
            let length = scan_tokens(
                &bytes,
                identifier_ranges(&bytes),
                &query,
                &mut reference,
                hits.as_mut_slice(),
            );
            for actual in [scan(&bytes, &query, &mut scratch), cached.to_scan(&query)] {
                assert_eq!(actual.length, length);
                assert_eq!(actual.frequencies.as_slice(), hits.as_slice());
                assert_eq!(&*actual.identifiers, reference.idents.as_slice());
            }
        }
    }

    #[test]
    fn repetition_probe_skips_small_files_and_long_unbroken_lines() {
        use super::has_repeated_lines;
        assert!(!has_repeated_lines(&b"short repeated line\n".repeat(10)));
        let unbroken = vec![b'a'; crate::read::MAX_FILE_BYTES as usize];
        assert!(!has_repeated_lines(&unbroken));
    }

    #[test]
    fn identifier_ranges_match_reference_regex() {
        let reference = regex::bytes::Regex::new(r"(?-u:[A-Za-z_][A-Za-z0-9_]*)").unwrap();
        let check = |bytes: &[u8]| {
            let expected: Vec<_> = reference
                .find_iter(bytes)
                .map(|m| (m.start(), m.end()))
                .collect();
            assert_eq!(identifier_ranges(bytes).collect::<Vec<_>>(), expected);
            assert_eq!(
                super::tokens_bytes(bytes).collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|&(start, end)| &bytes[start..end])
                    .collect::<Vec<_>>()
            );
        };
        check(b"");
        check(b"007alpha9..__1\xffA\xc3\xa9x\0trailing");
        for len in 0..=24 {
            let mut bytes = vec![b'a'; len];
            bytes.extend_from_slice(b" a1234567._9");
            for byte in 0..=255 {
                bytes[len] = byte;
                check(&bytes);
            }
        }
    }

    #[test]
    fn identifier_ranges_handle_file_limit_and_final_start_byte() {
        let mut bytes = vec![b'a'; crate::read::MAX_FILE_BYTES as usize];
        let len = bytes.len();
        assert_eq!(identifier_ranges(&bytes).collect::<Vec<_>>(), [(0, len)]);
        bytes.fill(b'9');
        assert_eq!(identifier_ranges(&bytes).next(), None);
        bytes[len - 1] = b'_';
        assert_eq!(
            identifier_ranges(&bytes).collect::<Vec<_>>(),
            [(len - 1, len)]
        );
    }

    #[test]
    fn repeated_hits_survive_seen_table_growth_and_reset_between_files() {
        use super::{CacheScratch, Query, Scratch, scan, scan_for_cache};
        use std::fmt::Write;

        // Force multiple table expansions between occurrences of a matching
        // identifier, then reuse the same worker buffers for shorter files.
        let mut text = String::from("refund_total ");
        for i in 0..2048 {
            write!(text, "item_{i} ").unwrap();
        }
        text.push_str("refund_total refund_total");
        let query = Query::new("refund", &Default::default());
        let mut cold = Scratch::default();
        let mut warm = CacheScratch::default();
        for (input, length, distinct, hits) in [
            (text.as_bytes(), 2051, 2049, 3),
            (b"123refund_total\xffrefund_total", 2, 1, 2),
            (b"1234", 0, 0, 0),
            (b"refund_total", 1, 1, 1),
        ] {
            let direct = scan(input, &query, &mut cold);
            let cached = scan_for_cache(input, &mut warm).to_scan(&query);
            for result in [&direct, &cached] {
                assert_eq!(result.length, length);
                assert_eq!(result.identifiers.len(), distinct);
                assert_eq!(result.frequencies.as_slice(), [hits]);
            }
            assert_eq!(direct.identifiers, cached.identifiers);
        }
    }

    #[test]
    fn fuzz_scan_matches_direct_and_cache_across_random_and_repetitive_buffers() {
        use super::{CacheScratch, Frequencies, Query, Scratch, scan, scan_for_cache, scan_tokens};

        let mut state = 0x5EED_5CA4_9E37_79B9_u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let fragments: &[&[u8]] = &[
            b"    refund_total(tax_cents, retryBackoff);\n",
            b"    retry_status(tax_cents, refund_total);\n",
            b"    let api = foo + bar + tax;\r\n",
            b"    // \xff\xfe\x00 invalid utf8 with refund_total and Tax\n",
            b"    CamelCaseToken snake_case_token _lead9 a12\n",
            b"\n",
            b"1234567890...___\t\r\n",
            b"    short_3_tok(tax, pay, key, cfg);\n",
        ];
        let queries = [
            Query::new("refund retry tax backoff", &Default::default()),
            Query::new("camel snake pay key", &Default::default()),
            Query::new("", &Default::default()),
        ];
        let mut scratch = Scratch::default();
        let mut cache_scratch = CacheScratch::default();

        for case in 0..48 {
            let mut bytes = Vec::with_capacity(8192);
            // Alternate between repetitive >4 KiB files (triggering `scan_lines`),
            // mixed random-byte buffers, and short files.
            if case % 3 == 0 {
                let pool_len = 2 + (next_u64() as usize % (fragments.len() - 1));
                let target_len = 4200 + (next_u64() as usize % 2048);
                while bytes.len() < target_len {
                    let frag = fragments[next_u64() as usize % pool_len];
                    bytes.extend_from_slice(frag);
                }
                if case % 2 == 0 {
                    // Drop trailing newline to test non-newline-terminated EOF.
                    bytes.pop();
                }
            } else if case % 3 == 1 {
                let len = next_u64() as usize % 5000;
                bytes.resize_with(len, || next_u64() as u8);
            } else {
                // Deliberately craft equal-length lines that collide in `line_slot`.
                for i in 0..220 {
                    let line = match i % 4 {
                        0 => b"    refund_alpha(tax, foo_001);\n",
                        1 => b"    refund_bravo(tax, foo_002);\n",
                        2 => b"    refund_alpha(tax, foo_001);\n",
                        _ => b"    refund_charl(pay, foo_003);\n",
                    };
                    bytes.extend_from_slice(line);
                }
            }

            let cached = scan_for_cache(&bytes, &mut cache_scratch);
            for query in &queries {
                let mut ref_scratch = Scratch::default();
                let mut ref_freqs = Frequencies::zeros(query.terms.len());
                let ref_len = scan_tokens(
                    &bytes,
                    identifier_ranges(&bytes),
                    query,
                    &mut ref_scratch,
                    ref_freqs.as_mut_slice(),
                );
                let actual = scan(&bytes, query, &mut scratch);
                let from_cache = cached.to_scan(query);
                for result in [&actual, &from_cache] {
                    assert_eq!(result.length, ref_len, "case={case}");
                    assert_eq!(
                        result.frequencies.as_slice(),
                        ref_freqs.as_slice(),
                        "case={case}"
                    );
                    assert_eq!(
                        &*result.identifiers,
                        ref_scratch.idents.as_slice(),
                        "case={case}"
                    );
                }
            }
        }
    }

    /// Every byte value in every one of the 8 positions, next to bytes of every kind, is marked
    /// exactly as `IDENT_CLASS` marks it.
    #[test]
    fn ident_mask_matches_the_byte_table_for_every_byte_and_position() {
        for fill in [0x00u8, b'a', b'_', b'Z', b'9', b' ', 0x7f, 0x80, 0xff] {
            for position in 0..8 {
                for byte in 0..=255u8 {
                    let mut lanes = [fill; 8];
                    lanes[position] = byte;
                    let mask = ident_mask_8(u64::from_le_bytes(lanes));
                    assert_eq!(mask & !SWAR_HI, 0);
                    for (lane, &value) in lanes.iter().enumerate() {
                        assert_eq!(
                            mask >> (8 * lane + 7) & 1 == 1,
                            IDENT_CLASS[usize::from(value)] != 0,
                            "byte {value:#04x} in lane {lane}, next to {fill:#04x}"
                        );
                    }
                }
            }
        }
    }

    /// `ident_end` finds the same end as a byte-at-a-time loop, from every start, in text with
    /// ASCII, UTF-8 and control bytes and runs that cross the 8-byte steps and the end.
    #[test]
    fn ident_end_matches_a_byte_at_a_time_loop() {
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = b"abcXYZ_09 \t\n.-()\xc3\xa9\x80\xff";
        for _ in 0..2_000 {
            let len = (next() % 40) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            for start in 0..=len {
                let mut expected = start;
                while expected < len && IDENT_CLASS[usize::from(bytes[expected])] != 0 {
                    expected += 1;
                }
                assert_eq!(ident_end(&bytes, start), expected, "{bytes:?} from {start}");
            }
        }
    }
}
