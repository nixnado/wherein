// SPDX-License-Identifier: Apache-2.0

//! Which files a question is about. Every file gets a score from four kinds of evidence: being
//! named in the question, a path or a definition that matches a word of it, and its text, scored
//! with BM25 so that a word found in every file says little and one found in a few says much.
//! Files linked to well matching ones by the names they define and use then gain a little.
//!
//! Words are whole identifiers and their parts (`tax_cents`, `tax`, `cents`), so a fragment such
//! as `com` from a link never matches `commercial`. Links in the question are left out entirely:
//! the model cannot open them, and their pieces say nothing about the project.

use std::{collections::HashSet, ops::RangeInclusive, sync::Arc, sync::LazyLock};

use regex::Regex;
use rustc_hash::FxHashMap;

use crate::{definitions::regex, index::Source};

const MAX_QUERY_CHARS: usize = 16_000;
const MAX_TERMS: usize = 32;
const NAMED: f64 = 30.0;
const NAMED_BY_FILE_NAME: f64 = 25.0;
/// The most a path or a definition adds for one word, when only one file has it. A word that many
/// files have adds less, in proportion to how rare it is, as in BM25.
const PATH_MATCH: f64 = 6.0;
const DEFINITION_MATCH: f64 = 5.0;
/// A definition whose whole name is a word of the question, as `route_request` in "fix
/// route_request", is nearly as good as naming its file.
const EXACT_DEFINITION: f64 = 12.0;
/// Boost given to files inside caller-supplied focus paths so scoped files and their linked
/// neighbours rank ahead of unrelated files.
const FOCUS_BOOST: f64 = 15.0;
/// What a path or definition match must add to count as evidence on its own.
const FIELD_EVIDENCE: f64 = 2.0;
const CONTENT_WEIGHT: f64 = 2.0;
/// Text alone must score this well, with BM25, to count as evidence. A rare word found once in a
/// project of hundreds of files passes; a common word, or any word in a project of a few files,
/// does not.
const CONTENT_EVIDENCE: f64 = 2.0;
const K1: f64 = 1.2;
const B: f64 = 0.75;

static LINK: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.)\S+"));

/// Necessary prefilter for [`LINK`]: avoids compiling the URL regex when a prompt contains no link
/// marker at all.
#[inline]
fn may_have_link(text: &str) -> bool {
    let bytes = text.as_bytes();
    if memchr::memmem::find(bytes, b"://").is_some() {
        return true;
    }
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let Some(offset) = memchr::memchr2(b'w', b'W', &bytes[at..bytes.len() - 3]) else {
            return false;
        };
        let pos = at + offset;
        if bytes[pos..pos + 4].eq_ignore_ascii_case(b"www.") {
            return true;
        }
        at = pos + 1;
    }
    false
}

/// Yields hyphenated ASCII phrases matching `[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+` without
/// compiling a regex.
fn each_hyphenated<'a>(text: &'a str, mut each: impl FnMut(&'a str)) {
    let bytes = text.as_bytes();
    if memchr::memchr(b'-', bytes).is_none() {
        return;
    }
    let mut at = 0;
    while at < bytes.len() {
        if !bytes[at].is_ascii_alphabetic() {
            at += 1;
            continue;
        }
        let start = at;
        at += 1;
        while at < bytes.len() && bytes[at].is_ascii_alphanumeric() {
            at += 1;
        }
        let mut segments = 0usize;
        while at + 1 < bytes.len() && bytes[at] == b'-' && bytes[at + 1].is_ascii_alphanumeric() {
            segments += 1;
            at += 2;
            while at < bytes.len() && bytes[at].is_ascii_alphanumeric() {
                at += 1;
            }
        }
        if segments > 0 {
            each(&text[start..at]);
        }
    }
}

/// Byte classes for ASCII identifier scanning:
/// `0` = separator (including non-ASCII bytes), `1` = ASCII digit, `3` = ASCII letter or `_`.
/// Bit 0 marks any identifier byte (so bitwise AND across bytes checks all continue at once);
/// bit 1 marks an identifier start byte (`>= 2`).
const IDENT_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let ch = byte as u8;
        if ch.is_ascii_alphabetic() || ch == b'_' {
            table[byte] = 3;
        } else if ch.is_ascii_digit() {
            table[byte] = 1;
        }
        byte += 1;
    }
    table
};

/// Words that say what a person wants rather than what the project holds.
const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "new", "add", "want", "please",
    "make", "can", "you", "how", "what", "where", "should", "would", "could", "have", "has", "are",
    "was", "any", "all", "not", "use", "using", "change", "file", "code", "need", "like", "also",
    "there", "then", "them", "its", "our", "your", "some", "tell", "more", "about", "doe", "did",
    "why", "which", "when", "here", "show", "explain", "dont", "don", "know", "see", "look",
    "just", "get", "give", "thank", "help", "good", "bad", "better", "best", "quality", "really",
    "still", "only", "other", "than", "these", "those", "they", "their", "been", "being", "will",
    "might", "must", "may", "let", "out", "very", "much", "many", "each", "every", "both", "now",
    "yet", "again", "same", "whether", "while", "without", "because", "since", "after", "before",
    "between", "through", "per", "via", "etc", "thing", "way", "work", "one", "isn", "doesn",
    "fine", "okay", "sure", "yes",
];

/// Language syntax, standard-library types, and stack-trace filler words that are deprioritized
/// ONLY when a long or code-heavy prompt produces more than [`MAX_TERMS`] candidate terms. Short
/// prompts (`<= 32` terms) keep these words normally so queries like `"where do we use unwrap"`
/// still work as expected.
const CODE_BOILERPLATE: &[&str] = &[
    "alloc",
    "assert",
    "async",
    "await",
    "backtrace",
    "begin",
    "bool",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "clone",
    "col",
    "collect",
    "const",
    "continue",
    "core",
    "crate",
    "def",
    "default",
    "elif",
    "else",
    "end",
    "enum",
    "eprintln",
    "err",
    "error",
    "expect",
    "export",
    "false",
    "filter",
    "finally",
    "float",
    "format",
    "func",
    "function",
    "help",
    "i32",
    "i64",
    "impl",
    "import",
    "int",
    "interface",
    "isize",
    "iter",
    "len",
    "lib",
    "line",
    "main",
    "map",
    "match",
    "mod",
    "mut",
    "nil",
    "none",
    "note",
    "null",
    "option",
    "package",
    "panic",
    "panicked",
    "pass",
    "pop",
    "println",
    "private",
    "protected",
    "pub",
    "public",
    "push",
    "raise",
    "ref",
    "result",
    "return",
    "self",
    "set",
    "some",
    "src",
    "stack",
    "static",
    "std",
    "str",
    "string",
    "struct",
    "super",
    "switch",
    "test",
    "thread",
    "throw",
    "todo",
    "trait",
    "true",
    "try",
    "type",
    "u32",
    "u64",
    "uint",
    "unwrap",
    "usize",
    "var",
    "vec",
    "void",
    "warning",
    "yield",
];

/// Bounds very large prompts (such as pasted build logs or source files) to at most
/// [`MAX_QUERY_CHARS`] characters while preserving both the start and the end of the prompt,
/// where the user's actual question usually sits.
fn bound_query_text(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= MAX_QUERY_CHARS {
        return std::borrow::Cow::Borrowed(text);
    }
    let half = MAX_QUERY_CHARS / 2;
    let total_chars = text.chars().count();
    if total_chars <= MAX_QUERY_CHARS {
        return std::borrow::Cow::Borrowed(text);
    }
    let head_end = text
        .char_indices()
        .nth(half)
        .map_or(text.len(), |(idx, _)| idx);
    let tail_start = text
        .char_indices()
        .nth(total_chars - half)
        .map_or(0, |(idx, _)| idx);
    let mut bounded = String::with_capacity(head_end + (text.len() - tail_start) + 1);
    bounded.push_str(&text[..head_end]);
    bounded.push('\n');
    bounded.push_str(&text[tail_start..]);
    std::borrow::Cow::Owned(bounded)
}

/// The forms one word is compared in: lower case, with a plural `s` dropped, so `casks` matches
/// `cask` and `Tests` matches `test`.
pub(crate) fn normalized(word: &str) -> String {
    let mut lower = String::with_capacity(word.len());
    normalize_into(word, &mut lower);
    lower
}

#[inline]
fn normalize_into(word: &str, into: &mut String) {
    into.clear();
    into.push_str(word);
    into.make_ascii_lowercase();
    if into.len() > 3 && into.ends_with('s') && !into.ends_with("ss") {
        into.pop();
    }
}

/// The length of `raw` after dropping a trailing plural `s` (when longer than 3 and not ending in
/// `ss`). Because normalization only lowercases and optionally drops the final byte, `&raw[..len]`
/// compared ASCII case-insensitively equals `normalized(raw)` without copying.
#[inline(always)]
pub(crate) fn normalized_len(raw: &[u8]) -> usize {
    let len = raw.len();
    let plural = len > 3
        && raw[len - 1].eq_ignore_ascii_case(&b's')
        && !raw[len - 2].eq_ignore_ascii_case(&b's');
    len - usize::from(plural)
}

/// The terms of one identifier: itself and its parts split at underscores and at changes of
/// case, each at least three characters long.
pub(crate) fn terms_of(token: &str, mut each: impl FnMut(String)) {
    let mut buffer = String::new();
    each_raw_bytes(token.as_bytes(), |raw| {
        if let Ok(slice) = std::str::from_utf8(raw) {
            normalize_into(slice, &mut buffer);
            each(buffer.clone());
        }
    });
}

/// Byte classes for splitting camelCase / snake_case identifiers in one pass:
/// `0` = `_`, `1` = lowercase ASCII, `2` = uppercase ASCII, `3` = ASCII digit or other.
const PART_CLASS: [u8; 256] = {
    let mut table = [3u8; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let ch = byte as u8;
        if ch == b'_' {
            table[byte] = 0;
        } else if ch.is_ascii_lowercase() {
            table[byte] = 1;
        } else if ch.is_ascii_uppercase() {
            table[byte] = 2;
        }
        byte += 1;
    }
    table
};

/// Calls `each` with the raw terms of `token` (before [`normalized`]) without allocating.
#[inline]
pub(crate) fn each_raw_bytes<'a>(token: &'a [u8], mut each: impl FnMut(&'a [u8])) {
    let len = token.len();
    if len >= 3 {
        let mut from = 0;
        let mut to = len;
        while from < to && token[from] == b'_' {
            from += 1;
        }
        while to > from && token[to - 1] == b'_' {
            to -= 1;
        }
        if to - from >= 3 {
            each(&token[from..to]);
        }
    }
    let mut first_part: Option<(usize, usize)> = None;
    let mut multiple = false;
    let mut emit_part = |from: usize, to: usize| {
        if multiple {
            if to - from >= 3 {
                each(&token[from..to]);
            }
        } else if let Some((f0, t0)) = first_part {
            multiple = true;
            if t0 - f0 >= 3 {
                each(&token[f0..t0]);
            }
            if to - from >= 3 {
                each(&token[from..to]);
            }
        } else {
            first_part = Some((from, to));
        }
    };

    let mut at = 0usize;
    while at < len {
        // Skip underscores.
        if PART_CLASS[usize::from(token[at])] == 0 {
            at += 1;
            continue;
        }
        let from = at;
        let mut prev_class = PART_CLASS[usize::from(token[at])];
        at += 1;
        while at < len {
            let cur_class = PART_CLASS[usize::from(token[at])];
            if cur_class == 0 {
                break;
            }
            // Boundary on: lower->upper (1->2), upper->upper followed by lower (2->2 + next 1),
            // or alpha<->digit (prev_class == 3 != (cur_class == 3)).
            let boundary = (prev_class == 1 && cur_class == 2)
                || ((prev_class == 3) != (cur_class == 3))
                || (prev_class == 2
                    && cur_class == 2
                    && at + 1 < len
                    && PART_CLASS[usize::from(token[at + 1])] == 1);
            if boundary {
                break;
            }
            prev_class = cur_class;
            at += 1;
        }
        // Fast exit: the whole token was one single part (most identifiers).
        if from == 0 && at == len {
            return;
        }
        emit_part(from, at);
    }
}

/// What a question asks for.
pub(crate) struct Query {
    /// The question in lower case, with its links taken out.
    pub lower: String,
    pub terms: Vec<String>,
    /// Bitmasks of query term indices (0..32) matching byte 0, byte 1 and byte 2
    /// case-insensitively. Every query term is at least 3 ASCII bytes long, so ANDing these three
    /// L1-resident tables rejects >99.99% of non-matching words in three instructions.
    first_mask: [u32; 256],
    second_mask: [u32; 256],
    third_mask: [u32; 256],
    /// Bitmask of query terms whose length is exactly 3.
    len3_mask: u32,
    /// Precomputed 64-bit hashes of each normalized query term, for O(log N) lookup in
    /// [`crate::Workspace`]'s cached term-frequency tables.
    term_hashes: [u64; MAX_TERMS],
    /// 256-bit bloom filter of query terms' 3-byte lowercase prefixes, letting [`crate::Workspace`]
    /// skip scanning a cached file's definitions in four bitwise ops when no definition can match.
    pub(crate) prefix_bloom: [u64; 4],
    lengths: RangeInclusive<usize>,
}

impl Query {
    pub fn new(text: &str, extensions: &HashSet<String>) -> Self {
        let bounded = bound_query_text(text);
        let no_links = if may_have_link(&bounded) {
            LINK.replace_all(&bounded, " ")
        } else {
            std::borrow::Cow::Borrowed(bounded.as_ref())
        };
        let lower = no_links.to_lowercase();

        struct Candidate {
            term: String,
            count: u16,
            is_compound: bool,
            first_pos: usize,
            last_pos: usize,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut index_of: FxHashMap<String, usize> = FxHashMap::default();
        let mut seen_pos = 0usize;
        let mut record = |term: String, is_compound: bool| {
            let pos = seen_pos;
            seen_pos += 1;
            if let Some(&idx) = index_of.get(&term) {
                let entry = &mut candidates[idx];
                entry.count = entry.count.saturating_add(1);
                entry.is_compound |= is_compound;
                entry.last_pos = pos;
            } else {
                let idx = candidates.len();
                index_of.insert(term.clone(), idx);
                candidates.push(Candidate {
                    term,
                    count: 1,
                    is_compound,
                    first_pos: pos,
                    last_pos: pos,
                });
            }
        };

        // "read-only" in a question is most likely `read_only` in the code.
        each_hyphenated(&lower, |phrase| {
            let joined = normalized(&phrase.replace('-', "_"));
            if joined.len() >= 3 {
                record(joined, true);
            }
        });
        // Scan `no_links` (preserving original case) so camelCase identifiers pasted into a
        // prompt (for example `DirCursor` or `stripControls`) split into their constituent terms
        // in addition to the full normalized identifier.
        for token in tokens(&no_links) {
            let whole_is_compound = token.contains('_')
                || (token.bytes().any(|b| b.is_ascii_lowercase())
                    && token.bytes().any(|b| b.is_ascii_uppercase()));
            let mut is_first_emission = true;
            terms_of(token, |term| {
                let compound = is_first_emission && whole_is_compound;
                is_first_emission = false;
                // Naming a file type, as in "configuration.nix", says nothing about which file is
                // meant.
                if term.len() >= 3
                    && !STOP_WORDS.contains(&term.as_str())
                    && !extensions.contains(&term)
                {
                    record(term, compound);
                }
            });
        }

        let terms: Vec<String> = if candidates.len() <= MAX_TERMS {
            candidates.into_iter().map(|c| c.term).collect()
        } else {
            // Long multi-line prompts, stack traces, or pasted code can easily exceed 32 unique
            // terms. Prioritize domain-specific and compound identifiers over syntax boilerplate
            // so symbols at the bottom of a pasted snippet are not dropped.
            let tail_cutoff = seen_pos.saturating_sub(seen_pos / 5).max(1);
            let head_cutoff = (seen_pos / 5).max(1);
            candidates.sort_by(|a, b| {
                let key = |c: &Candidate| -> (u8, u8, u8, u16, usize) {
                    let is_boiler = CODE_BOILERPLATE.contains(&c.term.as_str());
                    let tier = if is_boiler {
                        0
                    } else if c.is_compound && c.term.len() >= 5 {
                        3
                    } else if c.term.len() >= 4 {
                        2
                    } else {
                        1
                    };
                    let near_edge =
                        u8::from(c.first_pos < head_cutoff || c.last_pos >= tail_cutoff);
                    let repeated = u8::from(c.count >= 2);
                    (tier, near_edge, repeated, c.count, c.term.len())
                };
                key(b)
                    .cmp(&key(a))
                    .then_with(|| a.first_pos.cmp(&b.first_pos))
            });
            candidates
                .into_iter()
                .take(MAX_TERMS)
                .map(|c| c.term)
                .collect()
        };
        let mut first_mask = [0u32; 256];
        let mut second_mask = [0u32; 256];
        let mut third_mask = [0u32; 256];
        let mut len3_mask = 0u32;
        let mut term_hashes = [0u64; MAX_TERMS];
        let mut prefix_bloom = [0u64; 4];
        let (mut shortest, mut longest) = (usize::MAX, 0);
        for (index, term) in terms.iter().enumerate() {
            let bit = 1u32 << index;
            let bytes = term.as_bytes();
            let b0 = bytes[0];
            let b1 = bytes[1];
            let b2 = bytes[2];
            first_mask[usize::from(b0)] |= bit;
            first_mask[usize::from(b0.to_ascii_uppercase())] |= bit;
            second_mask[usize::from(b1)] |= bit;
            second_mask[usize::from(b1.to_ascii_uppercase())] |= bit;
            third_mask[usize::from(b2)] |= bit;
            third_mask[usize::from(b2.to_ascii_uppercase())] |= bit;
            if bytes.len() == 3 {
                len3_mask |= bit;
            }
            term_hashes[index] = term_fingerprint(bytes);
            bloom_set(&mut prefix_bloom, prefix3_hash(b0, b1, b2));
            shortest = shortest.min(bytes.len());
            longest = longest.max(bytes.len());
        }
        Self {
            lower,
            terms,
            first_mask,
            second_mask,
            third_mask,
            len3_mask,
            term_hashes,
            prefix_bloom,
            lengths: shortest..=longest,
        }
    }

    #[inline(always)]
    fn prefix_mask(&self, raw: &[u8]) -> u32 {
        self.first_mask[usize::from(raw[0])]
            & self.second_mask[usize::from(raw[1])]
            & self.third_mask[usize::from(raw[2])]
    }

    /// Counts a 3-byte token directly using the 3-byte prefix masks and `len3_mask`.
    #[inline(always)]
    fn count_three(&self, tok: &[u8], frequencies: &mut [u32]) {
        let mut bits = self.prefix_mask(tok) & self.len3_mask;
        while bits != 0 {
            let index = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            frequencies[index] = frequencies[index].saturating_add(1);
        }
    }

    /// Counts any query terms matched by `tok` (or its split parts), returning whether at least
    /// one term matched.
    #[inline]
    fn count_token(&self, tok: &[u8], frequencies: &mut [u32]) -> bool {
        if tok.len() < 3 {
            return false;
        }
        // Branchless 2-byte adjacent prefilter: every matching term (len >= 3) must have its first
        // two bytes consecutively inside `tok[..tok.len() - 1]`. Rejects ~98% of snake_case and
        // camelCase identifiers without running the case/underscore splitter.
        let mut prev = self.first_mask[usize::from(tok[0])];
        let mut pair_hit = 0u32;
        for &byte in &tok[1..tok.len() - 1] {
            pair_hit |= prev & self.second_mask[usize::from(byte)];
            prev = self.first_mask[usize::from(byte)];
        }
        if pair_hit == 0 {
            return false;
        }
        let mut matched = false;
        each_raw_bytes(tok, |raw| {
            if let Some(index) = self.position_bytes(raw) {
                frequencies[index] = frequencies[index].saturating_add(1);
                matched = true;
            }
        });
        matched
    }

    /// Where a raw ASCII term is among the question's terms.
    #[inline(always)]
    fn position_bytes(&self, raw: &[u8]) -> Option<usize> {
        if raw.len() < 3 {
            return None;
        }
        let mut candidates = self.prefix_mask(raw);
        if candidates == 0 {
            return None;
        }
        let length = normalized_len(raw);
        if !self.lengths.contains(&length) {
            return None;
        }
        while candidates != 0 {
            let index = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            let term = self.terms[index].as_bytes();
            if term.len() == length && raw[..length].eq_ignore_ascii_case(term) {
                return Some(index);
            }
        }
        None
    }
}

/// The identifiers in `bytes`: ASCII letters, digits and underscores, not starting with a digit.
/// Any other byte, including every byte of a non-ASCII character, separates them.
#[inline]
fn tokens_bytes(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < bytes.len() && IDENT_CLASS[usize::from(bytes[at])] < 2 {
            at += 1;
        }
        if at == bytes.len() {
            return None;
        }
        let start = at;
        at += 1;
        while at < bytes.len() && IDENT_CLASS[usize::from(bytes[at])] != 0 {
            at += 1;
        }
        Some(&bytes[start..at])
    })
}

/// The identifiers in `text`: ASCII letters, digits and underscores, not starting with a digit.
/// Any other byte, including every byte of a non-ASCII character, separates them.
pub(crate) fn tokens(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < bytes.len() && IDENT_CLASS[usize::from(bytes[at])] < 2 {
            at += 1;
        }
        if at == bytes.len() {
            return None;
        }
        let start = at;
        at += 1;
        while at < bytes.len() && IDENT_CLASS[usize::from(bytes[at])] != 0 {
            at += 1;
        }
        Some(&text[start..at])
    })
}

/// A fast 64-bit fingerprint of an identifier of at least 4 bytes, for linking files without
/// keeping their text. Uses an unrolled word mixer with length and high-bit avalanche so low bits
/// are directly suitable for open-addressed table indexing.
#[inline(always)]
fn fingerprint(bytes: &[u8]) -> u64 {
    const K: u64 = 0xf135_7aea_2e62_a9c5;
    let len = bytes.len();
    debug_assert!(len >= 4);
    let mut hash = len as u64;
    if len <= 8 {
        let lo = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
        let hi = u32::from_ne_bytes([
            bytes[len - 4],
            bytes[len - 3],
            bytes[len - 2],
            bytes[len - 1],
        ]) as u64;
        hash = (hash ^ lo ^ (hi << 32)).wrapping_mul(K);
        return hash ^ (hash >> 32);
    }
    let (chunks, _) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_ne_bytes(chunk);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    let tail = &bytes[len - 8..];
    let word = u64::from_ne_bytes([
        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
    ]);
    hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    hash ^ (hash >> 32)
}

/// 64-bit hash of an already-normalized lowercase ASCII term of at least 3 bytes.
#[inline(always)]
pub(crate) fn term_fingerprint(bytes: &[u8]) -> u64 {
    const K: u64 = 0xf135_7aea_2e62_a9c5;
    let len = bytes.len();
    debug_assert!(len >= 3);
    if len == 3 {
        let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], 0]) as u64;
        let hash = (3u64 ^ word).wrapping_mul(K);
        return hash ^ (hash >> 32);
    }
    fingerprint(bytes)
}

/// Whether a question holds a link, which a reply cannot open.
pub fn has_link(text: &str) -> bool {
    may_have_link(text) && LINK.is_match(text)
}

/// Why a file matches, in the words an agent is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reason {
    Named,
    Defines(String),
    Path(String),
    Mentions(String),
}

impl Reason {
    pub fn describe_with(&self, config: &crate::Config) -> String {
        match self {
            Self::Named => "named in the task".to_owned(),
            Self::Defines(name) => {
                format!(
                    "defines {}",
                    crate::context::clean_inline_with(name, config)
                )
            }
            Self::Path(term) => format!("its path matches \"{term}\""),
            Self::Mentions(term) => format!("mentions \"{term}\""),
        }
    }
}

/// How well each file matches, in the order of `sources`.
pub(crate) struct Ranking {
    /// A file's own evidence plus what linked files and well known names add. Orders the map.
    pub rank: Vec<f64>,
    /// The strongest reason a file is evidence on its own, or none when it is not.
    pub reason: Vec<Option<Reason>>,
}

impl Ranking {
    /// The files best first, and files that score the same in path order.
    pub fn order(&self, sources: &[Source]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..sources.len()).collect();
        order.sort_by(|&a, &b| {
            self.rank[b]
                .total_cmp(&self.rank[a])
                .then_with(|| sources[a].path.cmp(&sources[b].path))
        });
        order
    }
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

/// Sets one bit in a 256-bit bloom filter from a well-mixed 64-bit hash.
#[inline(always)]
pub(crate) fn bloom_set(bloom: &mut [u64; 4], hash: u64) {
    bloom[(hash as usize) & 3] |= 1u64 << ((hash >> 2) & 63);
}

/// Tests one bit in a 256-bit bloom filter from a well-mixed 64-bit hash.
#[inline(always)]
fn bloom_may_contain(bloom: &[u64; 4], hash: u64) -> bool {
    (bloom[(hash as usize) & 3] & (1u64 << ((hash >> 2) & 63))) != 0
}

/// Well-mixed hash of a 3-byte ASCII lowercase prefix.
#[inline(always)]
pub(crate) fn prefix3_hash(b0: u8, b1: u8, b2: u8) -> u64 {
    const K: u64 = 0xf135_7aea_2e62_a9c5;
    let word = u32::from_ne_bytes([
        b0.to_ascii_lowercase(),
        b1.to_ascii_lowercase(),
        b2.to_ascii_lowercase(),
        0,
    ]) as u64;
    let hash = word.wrapping_mul(K);
    hash ^ (hash >> 32)
}

/// Builds a 256-bit bloom filter of 3-byte lowercase prefixes across all definition names and
/// their identifier split parts, for fast rejection in [`crate::Workspace`].
pub(crate) fn definition_bloom(names: &[&[u8]]) -> [u64; 4] {
    let mut bloom = [0u64; 4];
    for &name in names {
        if name.len() >= 3 {
            bloom_set(&mut bloom, prefix3_hash(name[0], name[1], name[2]));
        }
        each_raw_bytes(name, |raw| {
            if raw.len() >= 3 {
                bloom_set(&mut bloom, prefix3_hash(raw[0], raw[1], raw[2]));
            }
        });
    }
    bloom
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
    path: u32,
    /// Sparse list of `(term_index, definition_name, is_exact)` for matched definitions.
    /// Empty (zero heap allocations) for the vast majority of files.
    definition: Vec<(u8, String, bool)>,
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
    let len = normalized_len(raw);
    let qlen = query_term.len();
    (len == qlen || (qlen >= 4 && len > qlen)) && raw[..qlen].eq_ignore_ascii_case(query_term)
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

    // Lowercase path into `scratch.path_lower` first (matching `tokens(&path.to_ascii_lowercase())`).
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
        // Branchless 2-byte adjacent prefilter: every matching term (exact or split part) has
        // length >= 3, so its first two bytes must occur consecutively inside `name[..len - 1]`.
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
            let nlen = normalized_len(name);
            while exact_candidates != 0 {
                let term_index = exact_candidates.trailing_zeros() as usize;
                exact_candidates &= exact_candidates - 1;
                let term = terms[term_index].as_bytes();
                if term.len() == nlen && name[..nlen].eq_ignore_ascii_case(term) {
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

const SWAR_HI: u64 = 0x8080_8080_8080_8080;

/// True when all 8 bytes are ASCII `<= 0x40` (whitespace, control, punctuation, digits), so none
/// can start an identifier (`A-Z`, `_`, `a-z` are all `>= 0x41`).
#[inline(always)]
fn all_non_ident_start_8(word: u64) -> bool {
    (word & SWAR_HI) == 0 && ((word + 0x3f3f_3f3f_3f3f_3f3f) & SWAR_HI) == 0
}

#[inline(always)]
fn all_lowercase_ident(bytes: &[u8]) -> bool {
    // Every byte in `bytes` already satisfies `IDENT_CLASS[b] != 0` (`A-Z`, `a-z`, `0-9`, `_`),
    // so `b >= b'a'` holds iff every byte is lowercase ASCII `a-z` (no split trigger).
    bytes.iter().all(|&byte| byte >= b'a')
}

pub(crate) fn scan(bytes: &[u8], query: &Query, scratch: &mut Scratch) -> Scan {
    let has_terms = !query.terms.is_empty();
    let has_len3 = query.len3_mask != 0;
    let mut frequencies = Frequencies::zeros(query.terms.len());
    let freqs = frequencies.as_mut_slice();
    let mut length = 0u32;
    let Scratch { seen, idents, .. } = scratch;
    seen.clear();
    idents.clear();
    let len = bytes.len();
    let mut at = 0;
    while at < len {
        if IDENT_CLASS[usize::from(bytes[at])] < 2 {
            at += 1;
            if at < len && IDENT_CLASS[usize::from(bytes[at])] < 2 {
                at += 1;
                while at + 8 <= len {
                    let word = u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
                    if !all_non_ident_start_8(word) {
                        break;
                    }
                    at += 8;
                }
                while at < len && IDENT_CLASS[usize::from(bytes[at])] < 2 {
                    at += 1;
                }
            }
            if at == len {
                break;
            }
        }
        let start = at;
        at += 1;
        while at + 4 <= len
            && (IDENT_CLASS[usize::from(bytes[at])]
                & IDENT_CLASS[usize::from(bytes[at + 1])]
                & IDENT_CLASS[usize::from(bytes[at + 2])]
                & IDENT_CLASS[usize::from(bytes[at + 3])])
                != 0
        {
            at += 4;
        }
        while at < len && IDENT_CLASS[usize::from(bytes[at])] != 0 {
            at += 1;
        }
        length += 1;
        let tok_len = at - start;
        if tok_len >= 4 {
            let tok = &bytes[start..at];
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
        } else if tok_len == 3 && has_len3 {
            query.count_three(&bytes[start..at], freqs);
        }
    }
    let identifiers = Arc::from(idents.as_slice());
    Scan {
        frequencies,
        length,
        identifiers,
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
    let len = bytes.len();
    let mut at = 0;
    while at < len {
        if IDENT_CLASS[usize::from(bytes[at])] < 2 {
            at += 1;
            if at < len && IDENT_CLASS[usize::from(bytes[at])] < 2 {
                at += 1;
                while at + 8 <= len {
                    let word = u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
                    if !all_non_ident_start_8(word) {
                        break;
                    }
                    at += 8;
                }
                while at < len && IDENT_CLASS[usize::from(bytes[at])] < 2 {
                    at += 1;
                }
            }
            if at == len {
                break;
            }
        }
        let start = at;
        at += 1;
        while at + 4 <= len
            && (IDENT_CLASS[usize::from(bytes[at])]
                & IDENT_CLASS[usize::from(bytes[at + 1])]
                & IDENT_CLASS[usize::from(bytes[at + 2])]
                & IDENT_CLASS[usize::from(bytes[at + 3])])
                != 0
        {
            at += 4;
        }
        while at < len && IDENT_CLASS[usize::from(bytes[at])] != 0 {
            at += 1;
        }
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
            let nlen = normalized_len(raw);
            if nlen < 3 {
                return;
            }
            norm_buf.clear();
            norm_buf.extend_from_slice(&raw[..nlen]);
            norm_buf.make_ascii_lowercase();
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

/// For each file, the scores of the files linked to it summed, each linked file once whether it
/// uses the file, is used by it or both. `uses` holds each file's sorted list of the files it uses.
fn neighbour_scores(uses: &[Vec<u32>], scores: &[f64]) -> Vec<f64> {
    // Who uses each file, as one flat list cut at `starts`. Filled in file order, so each part
    // is sorted.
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
            // A merge of the two sorted lists, taking a file found in both once.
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

/// Full link-graph neighbour scores when many files have non-zero direct scores.
fn full_neighbour_scores(sources: &[Source], direct: &[f64]) -> Vec<f64> {
    // A name defined in many files says little about which one is meant, so it links nothing.
    let mut defined: FxHashMap<u64, Owners> = FxHashMap::default();
    for (index, source) in sources.iter().enumerate() {
        for &print in source.defines.iter() {
            defined.entry(print).or_default().add(index);
        }
    }
    defined.retain(|_, owners| owners.count <= Owners::MOST);
    let uses: Vec<Vec<u32>> = crate::read::parallel(
        sources,
        || (),
        |(), source| {
            let mut files: Vec<u32> = source
                .scan
                .iter()
                .flat_map(|scan| scan.identifiers.iter())
                .filter_map(|print| defined.get(print))
                .flat_map(Owners::files)
                .copied()
                .collect();
            files.sort_unstable();
            files.dedup();
            files
        },
    );
    neighbour_scores(&uses, direct)
}

/// Exact neighbour scores computed using only the active set `S = { j | direct[j] > 0 }`.
/// Because files with `direct == 0` contribute 0 to every neighbour sum, only edges incident to
/// `S` can affect any file's neighbour score.
fn active_neighbour_scores(sources: &[Source], direct: &[f64], active: &[usize]) -> Vec<f64> {
    #[derive(Default)]
    struct Candidate {
        owners: Owners,
        defined_by_active: bool,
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

    // Count total owners across the entire project only for names touching `active`.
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

    // Direction 1: `active[slot]` uses a name defined by `owner`.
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

    // Direction 2: any file `i` uses a name defined by `active[slot]`.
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

    let mut neighbours = vec![0.0; count];
    if defined_by_active.is_empty() {
        for &(owner, slot) in &active_edges {
            neighbours[owner as usize] += direct[active[slot as usize]];
        }
        return neighbours;
    }

    let mut stamp = vec![u32::MAX; active.len()];
    let mut matched: Vec<u32> = Vec::new();
    let mut edge_at = 0usize;
    for (index, source) in sources.iter().enumerate() {
        let index_u32 = index as u32;
        matched.clear();
        while edge_at < active_edges.len() && active_edges[edge_at].0 == index_u32 {
            let slot = active_edges[edge_at].1;
            stamp[slot as usize] = index_u32;
            matched.push(slot);
            edge_at += 1;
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
        if !matched.is_empty() {
            if matched.len() > 1 {
                matched.sort_unstable();
            }
            let mut sum = 0.0;
            for &slot in &matched {
                sum += direct[active[slot as usize]];
            }
            neighbours[index] = sum;
        }
    }
    neighbours
}

/// Whether `name` appears in `text` as a whole word, so `a.rs` is not found inside `data.rs`.
pub(crate) fn mentions(text: &str, name: &str) -> bool {
    let word = |character: char| character.is_alphanumeric() || matches!(character, '_' | '-');
    text.match_indices(name).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|before| !word(before))
            && text[at + name.len()..]
                .chars()
                .next()
                .is_none_or(|after| !word(after))
    })
}

fn in_focus(path: &str, focus: &[String]) -> bool {
    focus.iter().any(|entry| {
        let trimmed = entry.trim_matches('/');
        !trimmed.is_empty()
            && (path == trimmed
                || path
                    .strip_prefix(trimmed)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

pub(crate) fn rank_with_focus(sources: &[Source], question: &Query, focus: &[String]) -> Ranking {
    let count = sources.len();
    let terms = question.terms.len();

    let mut docs = 0usize;
    let mut total_len = 0u64;
    let mut frequency_in = [0u32; MAX_TERMS];
    let mut path_count = [0usize; MAX_TERMS];
    let mut def_count = [0usize; MAX_TERMS];
    for source in sources {
        let mut pmask = source.hits.path;
        while pmask != 0 {
            let term = pmask.trailing_zeros() as usize;
            pmask &= pmask - 1;
            path_count[term] += 1;
        }
        for &(term, _, _) in &source.hits.definition {
            def_count[usize::from(term)] += 1;
        }
        if let Some(scan) = &source.scan {
            docs += 1;
            total_len += u64::from(scan.length);
            for (term, &freq) in scan.frequencies.as_slice().iter().enumerate() {
                if freq > 0 {
                    frequency_in[term] += 1;
                }
            }
        }
    }
    let documents = docs.max(1) as f64;
    let average = (total_len as f64 / documents).max(1.0);
    let mut idf = [0.0f64; MAX_TERMS];
    for term in 0..terms {
        let with = f64::from(frequency_in[term]);
        idf[term] = (1.0 + (documents - with + 0.5) / (with + 0.5)).ln();
    }

    // Which words each file's path and definitions match, and how many files match each word, so
    // a word every test name contains counts for little.
    let files = count as f64;
    let most = (1.0 + (files - 1.0 + 0.5) / 1.5).ln();
    let rarity = |files_with: usize| {
        let with = files_with as f64;
        ((1.0 + (files - with + 0.5) / (with + 0.5)).ln() / most).clamp(0.0, 1.0)
    };
    let mut path_rarity = [0.0f64; MAX_TERMS];
    let mut definition_rarity = [0.0f64; MAX_TERMS];
    for term in 0..terms {
        path_rarity[term] = rarity(path_count[term]);
        definition_rarity[term] = rarity(def_count[term]);
    }

    let mut direct = vec![0.0; count];
    let mut reason = vec![None; count];
    let mut path_lower = String::new();
    let mut active = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        path_lower.clear();
        if source.path.is_ascii() {
            path_lower.push_str(&source.path);
            path_lower.make_ascii_lowercase();
        } else {
            path_lower.push_str(&source.path.to_lowercase());
        }
        let file_name = path_lower.rsplit('/').next().unwrap_or_default();
        let mut score = 0.0;
        let mut best: Option<(f64, Reason)> = None;
        let mut consider = |weight: f64, why: Reason| {
            if best.as_ref().is_none_or(|(known, _)| weight > *known) {
                best = Some((weight, why));
            }
        };
        if question.lower.contains(path_lower.as_str()) {
            score += NAMED;
            consider(NAMED, Reason::Named);
        } else if mentions(&question.lower, file_name) {
            score += NAMED_BY_FILE_NAME;
            consider(NAMED_BY_FILE_NAME, Reason::Named);
        }
        let mut pmask = source.hits.path;
        while pmask != 0 {
            let term_index = pmask.trailing_zeros() as usize;
            pmask &= pmask - 1;
            let weight = PATH_MATCH * path_rarity[term_index];
            score += weight;
            if weight >= FIELD_EVIDENCE {
                consider(weight, Reason::Path(question.terms[term_index].clone()));
            }
        }
        for (term_index, name, exact) in &source.hits.definition {
            let term_index = usize::from(*term_index);
            let base = if *exact {
                EXACT_DEFINITION
            } else {
                DEFINITION_MATCH
            };
            let weight = base * definition_rarity[term_index];
            score += weight;
            if weight >= FIELD_EVIDENCE {
                consider(weight + 0.5, Reason::Defines(name.clone()));
            }
        }
        if let Some(scan) = &source.scan {
            let length = f64::from(scan.length);
            let mut content = 0.0;
            let mut strongest: Option<(f64, usize)> = None;
            for (term, &frequency) in scan.frequencies.as_slice().iter().enumerate() {
                if frequency == 0 {
                    continue;
                }
                let frequency = f64::from(frequency);
                let part = idf[term] * frequency * (K1 + 1.0)
                    / (frequency + K1 * (1.0 - B + B * length / average));
                content += part;
                if strongest.is_none_or(|(known, _)| part > known) {
                    strongest = Some((part, term));
                }
            }
            score += CONTENT_WEIGHT * content;
            if content >= CONTENT_EVIDENCE
                && let Some((_, term)) = strongest
            {
                consider(
                    content.min(PATH_MATCH - 0.5),
                    Reason::Mentions(question.terms[term].clone()),
                );
            }
        }
        if !focus.is_empty() && in_focus(&source.path, focus) {
            score += FOCUS_BOOST;
        }
        direct[index] = score;
        if score > 0.0 {
            active.push(index);
        }
        reason[index] = best.map(|(_, why)| why);
    }

    let neighbours = if active.is_empty() {
        vec![0.0; count]
    } else if active.len() * 2 < count || count < 1024 {
        active_neighbour_scores(sources, &direct, &active)
    } else {
        full_neighbour_scores(sources, &direct)
    };
    let mut rank = direct;
    for (index, source) in sources.iter().enumerate() {
        rank[index] += 0.1 * neighbours[index].min(100.0);
        if matches!(
            source.path.as_str(),
            "README.md" | "AGENTS.md" | "CLAUDE.md"
        ) {
            rank[index] += 0.5;
        }
    }
    Ranking { rank, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(token: &str) -> Vec<String> {
        let mut all = Vec::new();
        terms_of(token, |term| all.push(term));
        all
    }

    #[test]
    fn an_identifier_is_one_term_and_its_parts() {
        assert_eq!(collect("tax_cents"), ["tax_cent", "tax", "cent"]);
        assert_eq!(
            collect("billingTotal"),
            ["billingtotal", "billing", "total"]
        );
        assert_eq!(collect("HTTPServer"), ["httpserver", "http", "server"]);
        assert_eq!(collect("casks"), ["cask"]);
        assert_eq!(collect("class"), ["class"]);
        assert_eq!(collect("ab"), Vec::<String>::new());
        assert_eq!(collect("___"), Vec::<String>::new());
        assert_eq!(collect("_a_"), Vec::<String>::new());
    }

    #[test]
    fn a_link_and_the_words_of_a_request_are_not_terms() {
        let query = Query::new(
            "tell me more if https://github.com/PhonePe/Tempest/pull/20 is of good quality and mergeable? dont make any changes",
            &HashSet::new(),
        );
        assert_eq!(query.terms, ["mergeable"]);
        assert!(!query.lower.contains("github"));
        assert!(has_link("see www.example.com/x"));
        assert!(!has_link("see example.rs"));
    }

    #[test]
    fn multiline_pasted_code_prioritizes_domain_symbols_over_boilerplate() {
        let pasted = "\
I hit a bug while refactoring this handler:
```rust
use std::collections::HashMap;
use std::path::Path;
pub struct HandlerState {
    pub items: Vec<String>,
    pub count: usize,
    pub enabled: bool,
}
impl HandlerState {
    pub fn process_default(&mut self, input: Option<String>) -> Result<Vec<u64>, String> {
        let mut out = Vec::new();
        for line in self.items.iter() {
            if line.is_empty() {
                continue;
            }
            out.push(line.len() as u64);
        }
        if out.is_empty() {
            return Err(String::from(\"empty\"));
        }
        assert!(self.enabled);
        println!(\"{:?}\", out.clone());
        Ok(out)
    }
}
```
Why does DirCursor fail when round_refund_cents runs under retry_backoff?
";
        let exts: HashSet<String> = ["rs"].into_iter().map(str::to_owned).collect();
        let query = Query::new(pasted, &exts);
        assert!(query.terms.len() <= MAX_TERMS);
        assert!(
            query.terms.iter().any(|t| t == "round_refund_cent"),
            "missing snake_case symbol at bottom: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "retry_backoff"),
            "missing retry_backoff at bottom: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "dircursor"),
            "missing camelCase symbol DirCursor: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "cursor"),
            "camelCase DirCursor should split into cursor: {:?}",
            query.terms
        );

        // Short prompt still keeps code keywords like `unwrap`.
        let short = Query::new("where do we use unwrap", &exts);
        assert!(
            short.terms.iter().any(|t| t == "unwrap"),
            "{:?}",
            short.terms
        );

        // Oversized > 16 KiB prompt preserves both the opening error and final question.
        let huge = format!(
            "top_error_origin: parse_git_index failed\n{}\nfinal question about round_refund_cents",
            "noise line 1234567890\n".repeat(1_200)
        );
        let huge_query = Query::new(&huge, &exts);
        assert!(
            huge_query.terms.iter().any(|t| t == "parse_git_index"),
            "missing head symbol: {:?}",
            huge_query.terms
        );
        assert!(
            huge_query.terms.iter().any(|t| t == "round_refund_cent"),
            "missing tail symbol: {:?}",
            huge_query.terms
        );
    }

    #[test]
    fn whole_word_mentions_do_not_match_inside_longer_names() {
        assert!(mentions("edit a.rs now", "a.rs"));
        assert!(!mentions("edit data.rs now", "a.rs"));
        assert!(mentions("edit configuration.nix.", "configuration.nix"));
    }

    #[test]
    fn a_link_counts_once_in_either_direction() {
        // 0 uses 1 and 1 uses 0; 2 uses 0; 3 uses itself only.
        let uses = vec![vec![1], vec![0], vec![0], vec![3]];
        let scores = [1.0, 10.0, 100.0, 1000.0];
        assert_eq!(neighbour_scores(&uses, &scores), [110.0, 1.0, 1.0, 0.0]);
    }

    #[test]
    fn active_neighbour_scores_matches_full_graph() {
        let query = Query::new("alpha beta", &HashSet::new());
        let files = [
            (
                "a.rs",
                &["alpha_fn", "shared_fn"][..],
                "alpha_fn beta_fn common_fn",
            ),
            (
                "b.rs",
                &["beta_fn", "common_fn"][..],
                "alpha_fn gamma_fn common_fn",
            ),
            (
                "c.rs",
                &["gamma_fn", "common_fn"][..],
                "shared_fn common_fn",
            ),
            ("d.rs", &["delta_fn", "common_fn"][..], "alpha_fn shared_fn"),
            ("e.rs", &["common_fn"][..], "delta_fn"),
            ("f.rs", &["common_fn"][..], "common_fn"),
        ];
        let mut scratch = Scratch::default();
        let sources: Vec<Source> = files
            .iter()
            .map(|(path, defs, body)| {
                let names: Vec<&[u8]> = defs.iter().map(|d| d.as_bytes()).collect();
                Source {
                    path: (*path).to_owned(),
                    size: body.len() as u64,
                    defines: defines(&names, &mut scratch),
                    hits: hits(path, &names, &query, &mut scratch),
                    scan: Some(scan(body.as_bytes(), &query, &mut scratch)),
                }
            })
            .collect();
        let direct = [12.5, 0.0, 0.0, 4.25, 0.0, 0.0];
        let active = [0, 3];
        assert_eq!(
            active_neighbour_scores(&sources, &direct, &active),
            full_neighbour_scores(&sources, &direct)
        );
    }

    #[test]
    fn single_pass_scan_matches_repeated_and_three_letter_terms() {
        let query = Query::new("tax refund retry", &HashSet::new());
        let text =
            "tax Tax TAX tax_cents round_refund_cents round_refund_cents retryBackoff retryBackoff";
        let mut scratch = Scratch::default();
        let scanned = scan(text.as_bytes(), &query, &mut scratch);
        // tax appears 4 times (tax, Tax, TAX, and inside tax_cents); refund 2 times; retry 2 times.
        assert_eq!(scanned.frequencies.as_slice(), [4, 2, 2]);
        assert_eq!(scanned.length, 8);
    }

    #[test]
    fn cached_scan_matches_direct_scan_for_all_queries() {
        let corpus = concat!(
            "tax Tax TAX _tax_ ___ _a_ casks class classes HTTPServer billingTotal ",
            "round_refund_cents round_refund_cents retryBackoff café_helper read_only ",
            "ab x y z 12345 foo_bar_baz foo_bar_baz"
        );
        let mut cache_scratch = CacheScratch::default();
        let cached = scan_for_cache(corpus.as_bytes(), &mut cache_scratch);
        let mut direct_scratch = Scratch::default();
        for prompt in [
            "tax refund retry",
            "read-only http server class cask",
            "billing total baz",
            "absent_term",
            "please show me the",
        ] {
            let query = Query::new(prompt, &HashSet::new());
            let direct = scan(corpus.as_bytes(), &query, &mut direct_scratch);
            let from_cache = cached.to_scan(&query);
            assert_eq!(
                from_cache.frequencies.as_slice(),
                direct.frequencies.as_slice(),
                "{prompt}"
            );
            assert_eq!(from_cache.length, direct.length, "{prompt}");
            assert_eq!(from_cache.identifiers, direct.identifiers, "{prompt}");
        }
    }

    #[test]
    fn a_file_type_named_in_the_question_is_not_a_term() {
        let extensions = HashSet::from(["nix".to_owned()]);
        let query = Query::new("add btop to configuration.nix", &extensions);
        assert_eq!(query.terms, ["btop", "configuration"]);
    }

    #[test]
    fn hyphenated_scanner_matches_reference_regex() {
        let reference = regex(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+");
        for sample in [
            "read-only and end-to-end-test with a-1-b2",
            "-leading - -double--dash trailing- 123-abc",
            "HTTP-2-client foo-bar-baz x-y",
            "no hyphens here at all",
            "café-bar a-b_c-d",
        ] {
            let expected: Vec<&str> = reference.find_iter(sample).map(|m| m.as_str()).collect();
            let mut actual = Vec::new();
            each_hyphenated(sample, |phrase| actual.push(phrase));
            assert_eq!(actual, expected, "{sample:?}");
        }
    }
}
