// SPDX-License-Identifier: Apache-2.0

//! ASCII identifier tokenization, camelCase/snake_case splitting, plural stemming, URL detection,
//! 64-bit fingerprints, and 256-bit prefix bloom helpers.

use std::sync::LazyLock;

use regex::Regex;

use crate::definitions::regex;

pub(super) static LINK: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.)\S+"));

/// Necessary prefilter for [`LINK`]: avoids compiling the URL regex when a prompt contains no link
/// marker at all.
#[inline]
pub(super) fn may_have_link(text: &str) -> bool {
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

/// Whether a question holds a link, which a reply cannot open.
pub fn has_link(text: &str) -> bool {
    may_have_link(text) && LINK.is_match(text)
}

/// Yields hyphenated ASCII phrases matching `[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+` without
/// compiling a regex.
pub(super) fn each_hyphenated<'a>(text: &'a str, mut each: impl FnMut(&'a str)) {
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
pub(super) const IDENT_CLASS: [u8; 256] = {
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

/// The forms one word is compared in: lower case, with common English/code plurals stemmed so
/// `retries` matches `retry`, `statuses` matches `status`, `aliases` matches `alias`, `classes`
/// matches `class`, and `casks` matches `cask`.
pub(crate) fn normalized(word: &str) -> String {
    let mut lower = String::with_capacity(word.len());
    normalize_into(word, &mut lower);
    lower
}

#[inline]
fn is_ascii_vowel(b: u8) -> bool {
    matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u')
}

/// Computes the normalized stem of an ASCII word without allocating: returns `(prefix_len, add_y)`
/// such that `&raw[..prefix_len]` lowercased plus an optional `'y'` equals `normalized(raw)`.
/// Always preserves the first 3 bytes (`raw[0..3]`) for every word of length >= 3, so 3-byte
/// prefix bitmasks and bloom filters stay exact.
#[inline]
pub(crate) fn normalized_stem(raw: &[u8]) -> (usize, bool) {
    let len = raw.len();
    if len <= 3 || !raw[len - 1].eq_ignore_ascii_case(&b's') {
        return (len, false);
    }
    let prev = raw[len - 2].to_ascii_lowercase();
    if prev == b's' {
        return (len, false);
    }
    // Keep singular nouns ending in `-tus`, `-cus`, `-lus`, `-rus`, `-pus`, `-ias`, `-vas`,
    // `-sis`, `-xis` intact so `status`/`statuses`, `alias`/`aliases`, and `basis` match.
    if matches!(prev, b'u' | b'a' | b'i') {
        let p2 = raw[len - 3].to_ascii_lowercase();
        let keep_singular = (prev == b'u' && matches!(p2, b't' | b'c' | b'l' | b'r' | b'p'))
            || (prev == b'a' && matches!(p2, b'i' | b'v'))
            || (prev == b'i' && matches!(p2, b's' | b'x'));
        if keep_singular {
            return (len, false);
        }
    }
    if prev == b'e' && len >= 5 {
        let p2 = raw[len - 3].to_ascii_lowercase();
        // Consonant + `ies` -> `y` when `len >= 6` (`retries` -> `retry`, `entries` -> `entry`,
        // `policies` -> `policy`, `queries` -> `query`), preserving `-ie`/`-ies` exceptions.
        if p2 == b'i' && len >= 6 {
            let p3 = raw[len - 4].to_ascii_lowercase();
            let is_ie_exception = raw.eq_ignore_ascii_case(b"series")
                || raw.eq_ignore_ascii_case(b"species")
                || raw.eq_ignore_ascii_case(b"cookies")
                || raw.eq_ignore_ascii_case(b"movies")
                || raw.eq_ignore_ascii_case(b"zombies");
            if !is_ascii_vowel(p3) && !is_ie_exception {
                return (len - 3, true);
            }
        }
        // `-sses`, `-shes`, `-tches`, `-nches`, `-rches`, `-xes`, `-zes`, `-tuses`, `-cuses`,
        // `-luses`, `-ruses`, `-puses`, `-buses`, `-iases`, `-vases` -> drop `es`.
        let drop_es = matches!(p2, b'x' | b'z')
            || (p2 == b's' && {
                let p3 = raw[len - 4].to_ascii_lowercase();
                p3 == b's'
                    || (matches!(p3, b'u' | b'a') && {
                        let p4 = raw[len - 5].to_ascii_lowercase();
                        (p3 == b'u' && matches!(p4, b't' | b'c' | b'l' | b'r' | b'p' | b'b'))
                            || (p3 == b'a' && matches!(p4, b'i' | b'v'))
                    })
            })
            || (p2 == b'h' && {
                let p3 = raw[len - 4].to_ascii_lowercase();
                p3 == b's'
                    || (p3 == b'c'
                        && len >= 6
                        && matches!(raw[len - 5].to_ascii_lowercase(), b't' | b'n' | b'r'))
            });
        if drop_es {
            return (len - 2, false);
        }
    }
    (len - 1, false)
}

/// Whether the normalized stem `(prefix_len, add_y)` of `raw` equals `term` (already lowercase).
#[inline(always)]
pub(crate) fn stem_eq(raw: &[u8], prefix_len: usize, add_y: bool, term: &[u8]) -> bool {
    let stem_len = prefix_len + usize::from(add_y);
    if term.len() != stem_len {
        return false;
    }
    if add_y {
        term[prefix_len] == b'y' && raw[..prefix_len].eq_ignore_ascii_case(&term[..prefix_len])
    } else {
        raw[..prefix_len].eq_ignore_ascii_case(term)
    }
}

#[inline]
fn normalize_into(word: &str, into: &mut String) {
    into.clear();
    let (prefix_len, add_y) = normalized_stem(word.as_bytes());
    into.push_str(&word[..prefix_len]);
    into.make_ascii_lowercase();
    if add_y {
        into.push('y');
    }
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
        if from == 0 && at == len {
            return;
        }
        emit_part(from, at);
    }
}

/// The identifiers in `bytes`: ASCII letters, digits and underscores, not starting with a digit.
/// Any other byte, including every byte of a non-ASCII character, separates them.
#[inline]
pub(crate) fn tokens_bytes(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    token_ranges(bytes).map(|(start, end)| &bytes[start..end])
}

/// Scalar scanner for short inputs such as individual source lines.
#[inline]
pub(super) fn token_ranges(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> {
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
        Some((start, at))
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
pub(super) fn fingerprint(bytes: &[u8]) -> u64 {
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

/// Sets one bit in a 256-bit bloom filter from a well-mixed 64-bit hash.
#[inline(always)]
pub(crate) fn bloom_set(bloom: &mut [u64; 4], hash: u64) {
    bloom[(hash as usize) & 3] |= 1u64 << ((hash >> 2) & 63);
}

/// Tests one bit in a 256-bit bloom filter from a well-mixed 64-bit hash.
#[inline(always)]
pub(super) fn bloom_may_contain(bloom: &[u64; 4], hash: u64) -> bool {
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
