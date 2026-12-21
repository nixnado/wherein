// SPDX-License-Identifier: Apache-2.0

//! Prompt term extraction, boilerplate deprioritization for long/code prompts, and L1-resident
//! prefix bitmasks for fast matching during file scanning.

use std::{collections::HashSet, ops::RangeInclusive};

use rustc_hash::FxHashMap;

use super::stem::{
    LINK, bloom_set, each_hyphenated, each_raw_bytes, may_have_link, normalized, normalized_stem,
    prefix3_hash, stem_eq, term_fingerprint, terms_of, tokens,
};

const MAX_QUERY_CHARS: usize = 16_000;
pub(crate) const MAX_TERMS: usize = 32;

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

/// What a question asks for.
pub(crate) struct Query {
    /// The question in lower case, with its links taken out.
    pub lower: String,
    pub terms: Vec<String>,
    /// Terms used as a receiver in a qualified identifier such as inventory.reserve.
    receivers: u32,
    /// Bitmasks of query term indices (0..32) matching byte 0, byte 1 and byte 2
    /// case-insensitively. Every query term is at least 3 ASCII bytes long, so ANDing these three
    /// L1-resident tables rejects >99.99% of non-matching words in three instructions.
    pub(super) first_mask: [u32; 256],
    pub(super) second_mask: [u32; 256],
    third_mask: [u32; 256],
    /// Bitmask of query terms whose length is exactly 3.
    pub(super) len3_mask: u32,
    /// Precomputed 64-bit hashes of each normalized query term, for O(log N) lookup in
    /// [`crate::Workspace`]'s cached term-frequency tables.
    pub(crate) term_hashes: [u64; MAX_TERMS],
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

        let receivers: HashSet<_> = lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
            .filter_map(|word| word.trim_matches('.').split_once('.'))
            .filter(|(left, right)| {
                left.len() >= 3
                    && left.as_bytes()[0].is_ascii_alphabetic()
                    && right.starts_with(|c: char| c.is_ascii_alphabetic())
                    && !extensions.contains(*right)
            })
            .map(|(left, _)| normalized(left))
            .collect();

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
            let tail_cutoff = seen_pos.saturating_sub(seen_pos / 5).max(1);
            let head_cutoff = (seen_pos / 5).max(1);
            candidates.sort_by(|a, b| {
                let key = |c: &Candidate| -> (u8, u8, u8, u16, usize) {
                    let is_boiler = CODE_BOILERPLATE.contains(&c.term.as_str());
                    let tier = if receivers.contains(&c.term) {
                        4
                    } else if is_boiler {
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
        let receivers = terms.iter().enumerate().fold(0u32, |mask, (i, term)| {
            mask | (u32::from(receivers.contains(term)) << i)
        });
        Self {
            receivers,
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

    /// Give an explicit namespace in a path comparable weight to a named file.
    pub(crate) fn path_weight(&self, term: usize, rarity: f64) -> f64 {
        let base = if self.receivers & (1 << term) != 0 {
            // A named namespace identifies a group of files, like a focus path.
            super::NAMED + super::FOCUS_BOOST
        } else {
            super::PATH_MATCH
        };
        base * rarity
    }

    /// Limit the accumulated influence of incidental prose around an API name.
    pub(crate) fn content_weight(&self) -> f64 {
        if self.receivers == 0 {
            return super::CONTENT_WEIGHT;
        }
        super::CONTENT_WEIGHT / (self.terms.len() as f64 / 4.0).max(1.0).sqrt()
    }

    #[inline(always)]
    pub(super) fn prefix_mask(&self, raw: &[u8]) -> u32 {
        self.first_mask[usize::from(raw[0])]
            & self.second_mask[usize::from(raw[1])]
            & self.third_mask[usize::from(raw[2])]
    }

    /// Counts a 3-byte token directly using the 3-byte prefix masks and `len3_mask`.
    #[inline(always)]
    pub(super) fn count_three(&self, tok: &[u8], frequencies: &mut [u32]) {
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
    pub(super) fn count_token(&self, tok: &[u8], frequencies: &mut [u32]) -> bool {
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
    pub(super) fn position_bytes(&self, raw: &[u8]) -> Option<usize> {
        if raw.len() < 3 {
            return None;
        }
        let mut candidates = self.prefix_mask(raw);
        if candidates == 0 {
            return None;
        }
        let (prefix_len, add_y) = normalized_stem(raw);
        let length = prefix_len + usize::from(add_y);
        if !self.lengths.contains(&length) {
            return None;
        }
        while candidates != 0 {
            let index = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            let term = self.terms[index].as_bytes();
            if stem_eq(raw, prefix_len, add_y, term) {
                return Some(index);
            }
        }
        None
    }
}
