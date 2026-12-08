// SPDX-License-Identifier: Apache-2.0

//! Values that look like credentials, replaced before text leaves the machine or is stored.
//!
//! This is pattern matching, not a guarantee: a secret in a shape these rules do not know passes
//! through. The rules favour precision, because redacting ordinary text would make it harder to
//! read for little gain.

use std::{
    borrow::Cow,
    sync::{LazyLock, OnceLock},
};

use aho_corasick::AhoCorasick;
use memchr::memmem;
use regex::Regex;

pub(crate) const MARK: &str = "[redacted]";
const MARK_KEEP_1: &str = "${1}[redacted]";
const MARK_KEEP_2: &str = "${1}[redacted]${2}";

const PATTERNS: &[&str] = &[
    // 0: A private key, through its end line or, for output that was cut off, to the end.
    // Non-greedy `*?` ensures two private keys in one file do not swallow code between them.
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    // 1..10: Cloud, source-host, AI, and package tokens with fixed prefixes (greedy token bodies
    // so the entire secret is replaced rather than leaving a trailing suffix exposed).
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}\b",
    // 10: A signed web token: three long base64url parts, the first starting with a JSON brace.
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    // 11: The credential of an Authorization header, keeping the header and its scheme.
    r#"(?i)((?-u:\b)authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+"#,
    // 12: A password in a URL, keeping the user and host.
    r"(?i)((?-u:\b[a-z][a-z0-9+.-]*)://[^\s/:@]+:)[^\s/@]+(@)",
    // 13..21: Additional high-signal provider tokens and webhook URLs.
    r"\bpypi-[A-Za-z0-9_-]{50,}\b",
    r"\bhf_[A-Za-z0-9]{20,}\b",
    r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
    r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}\b",
    r"\bdo[por]_v1_[a-f0-9]{64}\b",
    r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b",
    r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b",
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}",
    // 22: A value assigned to a name that ends in a sensitive word, as in an environment dump or
    // a config file. `max_tokens: 4096` does not end in one, so it is left alone.
    r#"((?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|token|password|passwd|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|credentials?))["']?\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)"#,
];

const REPLACEMENTS: &[&str] = &[
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK_KEEP_1,
    MARK_KEEP_2,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK_KEEP_1,
];

const FIXED_RULE_COUNT: usize = PATTERNS.len() - 1;
const AUTH_HEADER_RULE: usize = 11;
const URL_PASSWORD_RULE: usize = 12;

/// Each rule compiles on first match of its mandatory literal prefilter so cold CLI runs pay zero
/// regex compilation cost when clean source files contain no credential-like markers.
static LAZY_RULES: [OnceLock<Regex>; PATTERNS.len()] = [const { OnceLock::new() }; PATTERNS.len()];

static FIXED_RULES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    (0..FIXED_RULE_COUNT)
        .map(|index| rule(index).clone())
        .collect()
});

/// Mandatory case-sensitive literal prefixes for fixed-shape rules (excluding rules 11 and 12,
/// which have dedicated prefilters). Compiled into one Teddy SIMD `AhoCorasick` automaton so all
/// 33 provider prefixes are checked in a single pass.
const PREFILTER_NEEDLES: &[(&[u8], usize)] = &[
    (b"-----BEGIN ", 0),
    (b"AKIA", 1),
    (b"ASIA", 1),
    (b"ghp_", 2),
    (b"gho_", 2),
    (b"ghu_", 2),
    (b"ghs_", 2),
    (b"ghr_", 2),
    (b"github_pat_", 3),
    (b"glpat-", 4),
    (b"sk-", 5),
    (b"xox", 6),
    (b"AIza", 7),
    (b"npm_", 8),
    (b"k_live_", 9),
    (b"k_test_", 9),
    (b"eyJ", 10),
    (b"pypi-", 13),
    (b"hf_", 14),
    (b"SG.", 15),
    (b"hvs.", 16),
    (b"hvb.", 16),
    (b"hvr.", 16),
    (b"dop_v1_", 17),
    (b"doo_v1_", 17),
    (b"dor_v1_", 17),
    (b"shpat_", 18),
    (b"shpca_", 18),
    (b"shppa_", 18),
    (b"shpss_", 18),
    (b"PMAK-", 19),
    (b"hooks.slack.com/services/", 20),
    (b"/api/webhooks/", 21),
];

static PREFILTER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new(PREFILTER_NEEDLES.iter().map(|&(needle, _)| needle))
        .expect("fixed literal prefilter needles")
});

#[inline]
fn rule(index: usize) -> &'static Regex {
    LAZY_RULES[index].get_or_init(|| Regex::new(PATTERNS[index]).expect("a fixed pattern"))
}

/// Returns a bitmask of fixed-shape rules (`0..FIXED_RULE_COUNT`) whose mandatory literal marker
/// appears in `bytes`. If bit `i` is `0`, `PATTERNS[i]` is guaranteed not to match `bytes`.
fn candidate_rules(bytes: &[u8]) -> u32 {
    let mut mask = 0u32;
    for found in PREFILTER.find_iter(bytes) {
        mask |= 1u32 << PREFILTER_NEEDLES[found.pattern().as_usize()].1;
    }
    // Refine short prefixes that can appear inside ordinary words (e.g. `task-runner`, `SG.foo`)
    // so false-positive hits never trigger lazy regex compilation.
    if (mask & (1u32 << 5)) != 0 && !may_match_word_prefix(bytes, b"sk-", 20) {
        mask &= !(1u32 << 5);
    }
    if (mask & (1u32 << 6)) != 0 && !may_match_xox(bytes) {
        mask &= !(1u32 << 6);
    }
    if (mask & (1u32 << 10)) != 0 && !may_match_word_prefix(bytes, b"eyJ", 26) {
        mask &= !(1u32 << 10);
    }
    if (mask & (1u32 << 14)) != 0 && !may_match_word_prefix(bytes, b"hf_", 20) {
        mask &= !(1u32 << 14);
    }
    if (mask & (1u32 << 15)) != 0 && !may_match_word_prefix(bytes, b"SG.", 66) {
        mask &= !(1u32 << 15);
    }
    if may_match_auth_header(bytes) {
        mask |= 1u32 << AUTH_HEADER_RULE;
    }
    if may_match_url_password(bytes) {
        mask |= 1u32 << URL_PASSWORD_RULE;
    }
    mask
}

/// Necessary prefilter for `\b<prefix><tail>` where `<prefix>` starts with an ASCII word byte and
/// `<tail>` requires at least `min_tail` ASCII bytes. Avoids compiling the regex on common words
/// like `task-runner` that merely end in `sk-`.
fn may_match_word_prefix(bytes: &[u8], prefix: &[u8], min_tail: usize) -> bool {
    let mut at = 0;
    while let Some(offset) = memmem::find(&bytes[at..], prefix) {
        let pos = at + offset;
        let boundary_ok = pos == 0 || bytes[pos - 1] >= 0x80 || !is_ascii_word_u(bytes[pos - 1]);
        if boundary_ok && pos + prefix.len() + min_tail <= bytes.len() {
            return true;
        }
        at = pos + 1;
    }
    false
}

/// Necessary prefilter for `\bxox[abprs]-[A-Za-z0-9-]{10,}\b`.
fn may_match_xox(bytes: &[u8]) -> bool {
    let mut at = 0;
    while let Some(offset) = memmem::find(&bytes[at..], b"xox") {
        let pos = at + offset;
        let boundary_ok = pos == 0 || bytes[pos - 1] >= 0x80 || !is_ascii_word_u(bytes[pos - 1]);
        if boundary_ok
            && pos + 15 <= bytes.len()
            && matches!(bytes[pos + 3], b'a' | b'b' | b'p' | b'r' | b's')
            && bytes[pos + 4] == b'-'
        {
            return true;
        }
        at = pos + 1;
    }
    false
}

/// Necessary prefilter for rule 11 (`authorization["']?\s*[:=]...`).
fn may_match_auth_header(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"authorization";
    if bytes.len() < NEEDLE.len() + 2 {
        return false;
    }
    let mut at = 0;
    let end = bytes.len() - NEEDLE.len();
    while at < end {
        let Some(offset) = memchr::memchr2(b'a', b'A', &bytes[at..end]) else {
            return false;
        };
        let pos = at + offset;
        if bytes[pos..pos + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE) {
            let mut next = pos + NEEDLE.len();
            if matches!(bytes.get(next), Some(b'"' | b'\'')) {
                next += 1;
            }
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(bytes.get(next), Some(b':' | b'=')) {
                return true;
            }
        }
        at = pos + 1;
    }
    false
}

/// Necessary prefilter for rule 12 (`://[^\s/:@]+:[^\s/@]+@`).
fn may_match_url_password(bytes: &[u8]) -> bool {
    let mut at = 0;
    while let Some(offset) = memmem::find(&bytes[at..], b"://") {
        let mut cursor = at + offset + 3;
        let mut saw_colon = false;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b == b'/' || b.is_ascii_whitespace() {
                break;
            }
            if b == b'@' && saw_colon {
                return true;
            }
            if b == b':' {
                saw_colon = true;
            }
            cursor += 1;
        }
        at += offset + 3;
    }
    false
}

/// Calls `each(val_start, val_end)` for every sensitive-assignment value matching `PATTERNS[last]`,
/// scanning via SIMD `memchr2(b'=', b':')` without compiling a regex.
fn each_sensitive_assignment(text: &str, mut each: impl FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;

    while let Some(offset) = memchr::memchr2(b'=', b':', &bytes[search_from..]) {
        let sep = search_from + offset;
        search_from = sep + 1;

        // Walk backward over Unicode/ASCII `\s*` before `=` or `:`.
        let mut key_end = skip_ws_back(text, sep);
        if key_end == 0 {
            continue;
        }
        // Optional closing quote `["']?`.
        if matches!(bytes[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
        }
        // Must end with one of the sensitive suffixes, preceded by `(?:[a-z0-9]+[_.-])*` and an
        // ASCII word boundary `(?-u:\b)` at a position >= `floor` (matches cannot overlap).
        if match_sensitive_key_back(bytes, key_end, floor).is_none() {
            continue;
        }

        // Walk forward over `\s*` after `=` or `:`.
        let val_start = skip_ws_fwd(text, sep + 1);
        if val_start >= bytes.len() {
            continue;
        }
        let Some(val_end) = scan_assigned_value(text, val_start) else {
            continue;
        };

        each(val_start, val_end);
        floor = val_end;
        search_from = val_end;
    }
}

/// Byte-for-byte equivalent of `PATTERNS[last]`:
/// `((?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|token|password|passwd|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|credentials?))["']?\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)`
/// Scans via SIMD `memchr2(b'=', b':')` without compiling a regex.
fn redact_sensitive_assignments(text: &str) -> Cow<'_, str> {
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    each_sensitive_assignment(text, |val_start, val_end| {
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..val_start]);
        buf.push_str(MARK);
        copied = val_end;
    });
    match out {
        Some(mut buf) => {
            buf.push_str(&text[copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

/// Collects `(start, end)` byte spans within `text` that built-in redaction rules would replace
/// with `[redacted]`. Used by [`crate::Config::redact`] to combine built-in rules, custom rules,
/// and exact-span `allow_redact` exclusions without unforgeable sentinel tricks.
pub(crate) fn collect_secret_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let mut mask = candidate_rules(text.as_bytes());
    while mask != 0 {
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let compiled = rule(index);
        match index {
            AUTH_HEADER_RULE => {
                for captures in compiled.captures_iter(text) {
                    if let (Some(whole), Some(prefix)) = (captures.get(0), captures.get(1)) {
                        spans.push((prefix.end(), whole.end()));
                    }
                }
            }
            URL_PASSWORD_RULE => {
                for captures in compiled.captures_iter(text) {
                    if let (Some(prefix), Some(suffix)) = (captures.get(1), captures.get(2)) {
                        spans.push((prefix.end(), suffix.start()));
                    }
                }
            }
            _ => {
                for found in compiled.find_iter(text) {
                    spans.push((found.start(), found.end()));
                }
            }
        }
    }
    each_sensitive_assignment(text, |val_start, val_end| {
        spans.push((val_start, val_end));
    });
}

#[inline]
fn is_ascii_word_u(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[inline]
fn skip_ws_back(text: &str, mut at: usize) -> usize {
    let bytes = text.as_bytes();
    while at > 0 {
        let b = bytes[at - 1];
        if b < 0x80 {
            if b.is_ascii_whitespace() {
                at -= 1;
            } else {
                break;
            }
        } else if let Some(ch) = text[..at].chars().next_back()
            && ch.is_whitespace()
        {
            at -= ch.len_utf8();
        } else {
            break;
        }
    }
    at
}

#[inline]
fn skip_ws_fwd(text: &str, mut at: usize) -> usize {
    let bytes = text.as_bytes();
    while at < bytes.len() {
        let b = bytes[at];
        if b < 0x80 {
            if b.is_ascii_whitespace() {
                at += 1;
            } else {
                break;
            }
        } else if let Some(ch) = text[at..].chars().next()
            && ch.is_whitespace()
        {
            at += ch.len_utf8();
        } else {
            break;
        }
    }
    at
}

/// Checks whether `bytes[..end]` ends with `(?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|...))` starting
/// at or after `floor`. Returns the earliest valid match start `>= floor`.
fn match_sensitive_key_back(bytes: &[u8], end: usize, floor: usize) -> Option<usize> {
    if end < floor + 5 {
        return None;
    }
    // Quick dispatch on the last ASCII letter (lowercased) of the key.
    let last = bytes[end - 1].to_ascii_lowercase();
    let suffix_len = match last {
        b't' => match_suffix(bytes, end, b"secret")?,
        b'n' => match_suffix(bytes, end, b"token")?,
        b'd' => {
            match_suffix(bytes, end, b"password").or_else(|| match_suffix(bytes, end, b"passwd"))?
        }
        b'e' => match_suffix(bytes, end, b"passphrase")?,
        b'y' => match_suffix(bytes, end, b"api_key")
            .or_else(|| match_suffix(bytes, end, b"api-key"))
            .or_else(|| match_suffix(bytes, end, b"apikey"))
            .or_else(|| match_suffix(bytes, end, b"access_key"))
            .or_else(|| match_suffix(bytes, end, b"access-key"))
            .or_else(|| match_suffix(bytes, end, b"accesskey"))
            .or_else(|| match_suffix(bytes, end, b"private_key"))
            .or_else(|| match_suffix(bytes, end, b"private-key"))
            .or_else(|| match_suffix(bytes, end, b"privatekey"))?,
        b'l' => match_suffix(bytes, end, b"credential")?,
        b's' => match_suffix(bytes, end, b"credentials")?,
        _ => return None,
    };

    let mut start = end - suffix_len;
    if start < floor {
        return None;
    }

    // Extend left over `(?:[a-z0-9]+[_.-])*` as far as possible within `floor`, remembering the
    // leftmost position that satisfies the ASCII word boundary `(?-u:\b)`.
    let mut best = (start == 0 || !is_ascii_word_u(bytes[start - 1])).then_some(start);
    let mut pos = start;
    while pos > floor && matches!(bytes[pos - 1], b'_' | b'.' | b'-') {
        let sep_pos = pos - 1;
        let mut seg_start = sep_pos;
        while seg_start > floor && bytes[seg_start - 1].is_ascii_alphanumeric() {
            seg_start -= 1;
        }
        if seg_start == sep_pos {
            break;
        }
        pos = seg_start;
        if pos == 0 || !is_ascii_word_u(bytes[pos - 1]) {
            best = Some(pos);
        }
    }
    let _ = &mut start;
    best
}

#[inline]
fn match_suffix(bytes: &[u8], end: usize, suffix_lower: &[u8]) -> Option<usize> {
    let len = suffix_lower.len();
    (end >= len && bytes[end - len..end].eq_ignore_ascii_case(suffix_lower)).then_some(len)
}

/// Scans `(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)` starting at `at`.
fn scan_assigned_value(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let first = *bytes.get(at)?;
    if first == b'"' || first == b'\'' {
        let rest = &bytes[at + 1..];
        if let Some(pos) = memchr::memchr2(first, b'\n', rest)
            && rest[pos] == first
        {
            return Some(at + 1 + pos + 1);
        }
        return None;
    }
    // `[^\s"']+`
    let mut end = at;
    while end < bytes.len() {
        let b = bytes[end];
        if b < 0x80 {
            if b.is_ascii_whitespace() || b == b'"' || b == b'\'' {
                break;
            }
            end += 1;
        } else if let Some(ch) = text[end..].chars().next() {
            if ch.is_whitespace() {
                break;
            }
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    (end > at).then_some(end)
}

/// The text with credential-like values replaced by `[redacted]`. Text without any is returned
/// as it is, and redacting twice changes nothing more.
pub fn secrets(text: &str) -> Cow<'_, str> {
    let mut current = Cow::Borrowed(text);
    let mut mask = candidate_rules(current.as_bytes());
    while mask != 0 {
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if let Cow::Owned(changed) = rule(index).replace_all(&current, REPLACEMENTS[index]) {
            current = Cow::Owned(changed);
        }
    }
    if let Cow::Owned(changed) = redact_sensitive_assignments(&current) {
        current = Cow::Owned(changed);
    }
    current
}

/// The rules for credentials with a fixed shape, such as cloud and source-host tokens and private
/// keys, without the broad rule for a value assigned to a sensitive name. A caller that flags
/// lines for a person to look at uses these, as `password = ask()` is not a credential.
pub fn fixed_shapes() -> &'static [Regex] {
    &FIXED_RULES
}

#[cfg(test)]
mod tests {
    use super::*;

    // These are shaped like real credentials and are not any person's.
    const AWS_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const GITHUB: &str = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
    const OPENAI: &str = "sk-proj-abcdefghijklmnopqrstuvwxyz012345";
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";

    #[test]
    fn credential_shaped_values_are_replaced_and_their_surroundings_kept() {
        for secret in [
            AWS_ID,
            GITHUB,
            OPENAI,
            JWT,
            "xoxb-1234567890-abcdef",
            "glpat-abcdefghij0123456789",
            "pypi-AgEIcHlwaS5vcmcCJDAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NQ",
            "hf_abcdefghijklmnopqrstuvwxyz123456",
            "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
            "hvs.CAESIJ0123456789abcdefghijklmnop",
            "dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "shpat_0123456789abcdef0123456789abcdef",
            "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
            "https://hooks.slack.com/services/T01234567/B01234567/abcdefghijklmnopqrstuvwx",
            "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-",
        ] {
            let text = format!("before {secret} after");
            assert_eq!(secrets(&text), "before [redacted] after", "{secret}");
        }
        assert_eq!(
            secrets("curl -H 'Authorization: Bearer abc.def-123' https://x.test"),
            "curl -H 'Authorization: Bearer [redacted]' https://x.test"
        );
        assert_eq!(
            secrets("git clone https://user:hunter2@example.test/repo.git"),
            "git clone https://user:[redacted]@example.test/repo.git"
        );
        // Short or non-matching prefixes must stay untouched.
        for benign in [
            "task-runner-configuration-name",
            "SG.short",
            "hf_short",
            "https://hooks.slack.com/services/example",
            "https://example.com/api/webhooks/123",
        ] {
            assert_eq!(secrets(benign), benign, "{benign}");
        }
    }

    #[test]
    fn values_assigned_to_a_sensitive_name_are_replaced_whatever_the_format() {
        let dump = "HOME=/Users/x\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG\nDB_PASSWORD='p w'\n\
                    {\"api_key\": \"abc123\", \"user\": \"me\"}\nGITHUB_TOKEN: abc\nsecret = \"x y\"";
        assert_eq!(
            secrets(dump),
            "HOME=/Users/x\nAWS_SECRET_ACCESS_KEY=[redacted]\nDB_PASSWORD=[redacted]\n\
             {\"api_key\": [redacted], \"user\": \"me\"}\nGITHUB_TOKEN: [redacted]\nsecret = [redacted]"
        );
    }

    #[test]
    fn a_private_key_is_replaced_whole_even_when_the_output_was_cut_off() {
        let whole = "x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\ny";
        assert_eq!(secrets(whole), "x\n[redacted]\ny");
        let cut = "x\n-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB";
        assert_eq!(secrets(cut), "x\n[redacted]");
    }

    #[test]
    fn ordinary_output_is_untouched() {
        for text in [
            "max_tokens: 4096\ninput_tokens=12 output_tokens=3",
            "commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            "the password field is required",
            "token count: 3, secretary: Ann",
            "see https://example.test/path?x=1 and sk-short",
            "ls: src: No such file\nPASS tests/a.rs",
            "fn main() { let key = 1; }",
            "",
        ] {
            assert!(matches!(secrets(text), Cow::Borrowed(_)), "{text}");
        }
    }

    #[test]
    fn redacting_twice_changes_nothing_more() {
        let text = format!("TOKEN={GITHUB} and {AWS_ID} Authorization: Bearer zzz");
        let once = secrets(&text).into_owned();
        assert_eq!(secrets(&once), once);
        assert!(!once.contains(GITHUB) && !once.contains(AWS_ID) && !once.contains("zzz"));
    }

    #[test]
    fn large_and_multibyte_text_is_handled() {
        let long = format!("{} {GITHUB} {}", "é".repeat(10_000), "漢".repeat(10_000));
        let redacted = secrets(&long);
        assert!(!redacted.contains(GITHUB) && redacted.contains(MARK));
        assert_eq!(redacted.chars().filter(|c| *c == 'é').count(), 10_000);
        // A prefix inside a longer word is not a token: `task-...` must not lose its tail.
        let name = "task-runner-configuration-name";
        assert_eq!(secrets(name), name);
    }

    #[test]
    fn sensitive_assignment_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(PATTERNS[PATTERNS.len() - 1]).expect("reference regex");
        let prefixes = [
            "",
            "my_",
            "AWS_",
            "db.prod-",
            "a1_b2.c3-",
            "_",
            "x-",
            "foo__bar_",
            "max_",
            "user",
            "é_",
            "123.",
        ];
        let stems = [
            "secret",
            "SECRET",
            "token",
            "tokens",
            "password",
            "passwd",
            "passphrase",
            "api_key",
            "api-key",
            "APIKEY",
            "access_key",
            "access-key",
            "accesskey",
            "private_key",
            "private-key",
            "privatekey",
            "credential",
            "credentials",
            "key",
            "other",
        ];
        let quotes = ["", "\"", "'"];
        let seps = ["=", ":", " = ", ": ", "\t=\t", "\n=", " "];
        let values = [
            "abc123",
            "\"quoted val\"",
            "'single val'",
            "\"unterminated\nnext=1",
            "'unterminated",
            "\"\"",
            "''",
            "val\"rest",
            "val\u{a0}after",
            "a=b",
            "",
            "  leading",
        ];
        let mut seed = 0x5eed_cafe_1234_5678u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize
        };
        for _ in 0..20_000 {
            let mut input = String::new();
            let count = 1 + (next() % 3);
            for i in 0..count {
                if i > 0 {
                    input.push(if next() % 2 == 0 { '\n' } else { ' ' });
                }
                input.push_str(prefixes[next() % prefixes.len()]);
                input.push_str(stems[next() % stems.len()]);
                input.push_str(quotes[next() % quotes.len()]);
                input.push_str(seps[next() % seps.len()]);
                input.push_str(values[next() % values.len()]);
            }
            let expected = reference.replace_all(&input, MARK_KEEP_1);
            let actual = redact_sensitive_assignments(&input);
            assert_eq!(actual, expected, "mismatch on {input:?}");
        }
    }

    #[test]
    fn prefilter_matches_direct_fixed_shape_rules_and_keeps_code_between_keys() {
        let two_keys = "a\n-----BEGIN RSA PRIVATE KEY-----\nK1\n-----END RSA PRIVATE KEY-----\n\
                        fn keep_me() {}\n\
                        -----BEGIN EC PRIVATE KEY-----\nK2\n-----END EC PRIVATE KEY-----\nb";
        assert_eq!(
            secrets(two_keys),
            "a\n[redacted]\nfn keep_me() {}\n[redacted]\nb"
        );
        let samples = [
            "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----",
            "ASIAIOSFODNN7EXAMPLE",
            "gho_0123456789abcdefghijABCDEFGHIJ012345",
            "github_pat_0123456789abcdefghijAB",
            "glpat-abcdefghij0123456789",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "xoxp-1234567890-abcdef",
            "AIzaSyA0123456789abcdefghijklmnopqrstuv",
            "npm_0123456789abcdefghijABCDEFGHIJ012345",
            "rk_test_0123456789abcdefghij",
            JWT,
            "Authorization: Basic dXNlcjpwYXNz",
            "postgres://alice:s3cr3t@db.internal:5432/app",
            "pypi-AgEIcHlwaS5vcmcCJDAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NQ",
            "hf_0123456789abcdefghij",
            "SG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
            "hvb.0123456789abcdefghij",
            "dor_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "shpss_0123456789abcdef0123456789abcdef",
            "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
            "https://hooks.slack.com/services/T12345678/B12345678/abcdefghijklmnopqrstuv",
            "https://canary.discord.com/api/webhooks/123456789012345678/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-",
        ];
        assert_eq!(samples.len(), FIXED_RULE_COUNT);
        for (rule_index, sample) in samples.iter().enumerate() {
            let input = format!("prefix {sample} suffix");
            let mask = candidate_rules(input.as_bytes());
            assert_ne!(
                mask & (1u32 << rule_index),
                0,
                "prefilter missed rule {rule_index} on {sample}"
            );
            let mut direct = Cow::Borrowed(input.as_str());
            for (i, regex) in fixed_shapes().iter().enumerate() {
                if let Cow::Owned(changed) = regex.replace_all(&direct, REPLACEMENTS[i]) {
                    direct = Cow::Owned(changed);
                }
            }
            assert_eq!(secrets(&input), direct, "mismatch on rule {rule_index}");
        }
    }
}
