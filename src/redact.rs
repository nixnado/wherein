// SPDX-License-Identifier: MIT

//! Values that look like credentials, replaced before text leaves the machine or is stored.
//!
//! This is pattern matching, not a guarantee: a secret in a shape these rules do not know passes
//! through. The rules favour precision, because redacting ordinary text would make it harder to
//! read for little gain.

use std::{
    borrow::Cow,
    sync::{LazyLock, OnceLock},
};

use memchr::memmem;
use regex::Regex;

const MARK: &str = "[redacted]";
const MARK_KEEP_1: &str = "${1}[redacted]";
const MARK_KEEP_2: &str = "${1}[redacted]${2}";

const PATTERNS: &[&str] = &[
    // A private key, through its end line or, for output that was cut off, to the end.
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    // Cloud and source-host tokens with a fixed prefix and length.
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}\b",
    // A signed web token: three long base64url parts, the first starting with a JSON brace.
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    // The credential of an Authorization header, keeping the header and its scheme.
    r#"(?i)((?-u:\b)authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+"#,
    // A password in a URL, keeping the user and host.
    r"(?i)((?-u:\b[a-z][a-z0-9+.-]*)://[^\s/:@]+:)[^\s/@]+(@)",
    // A value assigned to a name that ends in a sensitive word, as in an environment dump or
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
    MARK_KEEP_1,
];

/// Each rule compiles on first match of its mandatory literal prefilter so cold CLI runs pay zero
/// regex compilation cost when clean source files contain no credential-like markers.
static LAZY_RULES: [OnceLock<Regex>; 14] = [const { OnceLock::new() }; 14];

static FIXED_RULES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    (0..PATTERNS.len() - 1)
        .map(|index| rule(index).clone())
        .collect()
});

#[inline]
fn rule(index: usize) -> &'static Regex {
    LAZY_RULES[index].get_or_init(|| Regex::new(PATTERNS[index]).expect("a fixed pattern"))
}

/// Necessary (never false-negative) literal check for fixed-shape rules `0..13`. If this returns
/// `false`, `PATTERNS[index]` is mathematically guaranteed not to match `bytes`.
fn may_match(index: usize, bytes: &[u8]) -> bool {
    match index {
        0 => memmem::find(bytes, b"-----BEGIN ").is_some(),
        1 => memmem::find(bytes, b"AKIA").is_some() || memmem::find(bytes, b"ASIA").is_some(),
        2 => {
            memmem::find(bytes, b"ghp_").is_some()
                || memmem::find(bytes, b"gho_").is_some()
                || memmem::find(bytes, b"ghu_").is_some()
                || memmem::find(bytes, b"ghs_").is_some()
                || memmem::find(bytes, b"ghr_").is_some()
        }
        3 => memmem::find(bytes, b"github_pat_").is_some(),
        4 => memmem::find(bytes, b"glpat-").is_some(),
        5 => memmem::find(bytes, b"sk-").is_some(),
        6 => memmem::find(bytes, b"xox").is_some(),
        7 => memmem::find(bytes, b"AIza").is_some(),
        8 => memmem::find(bytes, b"npm_").is_some(),
        9 => memmem::find(bytes, b"k_live_").is_some() || memmem::find(bytes, b"k_test_").is_some(),
        10 => memmem::find(bytes, b"eyJ").is_some(),
        11 => may_match_auth_header(bytes),
        12 => may_match_url_password(bytes),
        _ => true,
    }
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

/// Byte-for-byte equivalent of `PATTERNS[13]`:
/// `((?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|token|password|passwd|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|credentials?))["']?\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)`
/// Scans via SIMD `memchr2(b'=', b':')` without compiling a regex.
fn redact_sensitive_assignments(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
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
        // ASCII word boundary `(?-u:\b)` at a position >= `copied` (matches cannot overlap).
        let Some(match_start) = match_sensitive_key_back(bytes, key_end, copied) else {
            continue;
        };

        // Walk forward over `\s*` after `=` or `:`.
        let val_start = skip_ws_fwd(text, sep + 1);
        if val_start >= bytes.len() {
            continue;
        }
        let Some(val_end) = scan_assigned_value(text, val_start) else {
            continue;
        };

        // `match_start` is guaranteed `>= copied`, so emit `copied..val_start` + `[redacted]`.
        let _ = match_start;
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..val_start]);
        buf.push_str(MARK);
        copied = val_end;
        search_from = val_end;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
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
    for (index, &replacement) in REPLACEMENTS[..PATTERNS.len() - 1].iter().enumerate() {
        if !may_match(index, current.as_bytes()) {
            continue;
        }
        if let Cow::Owned(changed) = rule(index).replace_all(&current, replacement) {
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
        let reference = Regex::new(PATTERNS[13]).expect("reference regex");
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
}
