// SPDX-License-Identifier: Apache-2.0

//! Zero-regex prefilters and byte scanners for secret redaction: fast rejection of short token
//! prefixes, bare `Bearer <token>` scanning, and code-aware sensitive key-assignment scanning.

use std::borrow::Cow;

use memchr::memmem;

use super::MARK;

#[inline]
pub(super) fn is_ascii_word_u(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Exact prefilter for `\bSK[0-9a-fA-F]{32}\b` (Twilio API Key SID) so uppercase words like
/// `TASK` or `ASK` never trigger lazy regex compilation.
pub(super) fn may_match_twilio_sk(bytes: &[u8]) -> bool {
    let mut at = 0;
    while let Some(offset) = memmem::find(&bytes[at..], b"SK") {
        let pos = at + offset;
        let before_ok = pos == 0 || bytes[pos - 1] >= 0x80 || !is_ascii_word_u(bytes[pos - 1]);
        if before_ok && pos + 34 <= bytes.len() {
            let tail = &bytes[pos + 2..pos + 34];
            let after_ok = pos + 34 == bytes.len()
                || bytes[pos + 34] >= 0x80
                || !is_ascii_word_u(bytes[pos + 34]);
            if after_ok && tail.iter().all(u8::is_ascii_hexdigit) {
                return true;
            }
        }
        at = pos + 2;
    }
    false
}

/// Zero-regex scanner for bare `Bearer <token>` outside an `Authorization:` header. Requires a
/// token of at least 16 bytes from `[A-Za-z0-9._~+/=-]` containing at least one digit, uppercase
/// letter, or token punctuation so ordinary English phrases (`bearer responsibilities`) and code
/// templates (`Bearer <token>`, `Bearer {}`) are left untouched.
pub(super) fn each_bare_bearer(text: &str, mut each: impl FnMut(usize, usize)) {
    const NEEDLE: &[u8] = b"bearer";
    let bytes = text.as_bytes();
    if bytes.len() < NEEDLE.len() + 17 {
        return;
    }
    let mut at = 0usize;
    let limit = bytes.len() - NEEDLE.len();
    while at < limit {
        let Some(offset) = memchr::memchr2(b'b', b'B', &bytes[at..limit]) else {
            return;
        };
        let pos = at + offset;
        let before_ok = pos == 0 || !is_ascii_word_u(bytes[pos - 1]);
        if before_ok && bytes[pos..pos + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE) {
            let mut ws = pos + NEEDLE.len();
            while ws < bytes.len() && matches!(bytes[ws], b' ' | b'\t') {
                ws += 1;
            }
            if ws > pos + NEEDLE.len() && ws < bytes.len() {
                let mut end = ws;
                let mut has_non_lower = false;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_lowercase() {
                        end += 1;
                    } else if b.is_ascii_uppercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
                    {
                        has_non_lower = true;
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end - ws >= 16 && has_non_lower {
                    each(ws, end);
                    at = end;
                    continue;
                }
            }
        }
        at = pos + 1;
    }
}

pub(super) fn redact_bare_bearer(text: &str) -> Cow<'_, str> {
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    each_bare_bearer(text, |val_start, val_end| {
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

/// Necessary prefilter for `\b<prefix><tail>` where `<prefix>` starts with an ASCII word byte and
/// `<tail>` requires at least `min_tail` ASCII bytes. Avoids compiling the regex on common words
/// like `task-runner` that merely end in `sk-`.
pub(super) fn may_match_word_prefix(bytes: &[u8], prefix: &[u8], min_tail: usize) -> bool {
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
pub(super) fn may_match_xox(bytes: &[u8]) -> bool {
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
pub(super) fn may_match_auth_header(bytes: &[u8]) -> bool {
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
pub(super) fn may_match_url_password(bytes: &[u8]) -> bool {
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
/// scanning via SIMD `memchr2(b'=', b':')` without compiling a regex. When `filter_code` is true,
/// skips obvious code syntax (type annotations, function calls, comparison operators, and inline
/// prose) so ordinary source code stays readable.
pub(super) fn each_sensitive_assignment_inner(
    text: &str,
    filter_code: bool,
    mut each: impl FnMut(usize, usize),
) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;

    while let Some(offset) = memchr::memchr2(b'=', b':', &bytes[search_from..]) {
        let sep = search_from + offset;
        search_from = sep + 1;

        let sep_byte = bytes[sep];
        // Where the assignment operator starts, and whether only a quoted literal counts as a
        // value: Go `token := "..."` and Ruby `token ||= "..."` are code, where an unquoted value
        // is almost always another variable.
        let mut op_start = sep;
        let mut quoted_only = false;
        if filter_code {
            if sep_byte == b'=' {
                let before = |back: usize| sep.checked_sub(back).map(|at| bytes[at]);
                if matches!(bytes.get(sep + 1), Some(b'=' | b'>')) {
                    continue;
                } else if before(1) == Some(b':') && before(2) != Some(b':') {
                    op_start = sep - 1;
                    quoted_only = true;
                } else if before(1) == Some(b'|') && before(2) == Some(b'|') {
                    op_start = sep - 2;
                    quoted_only = true;
                } else if matches!(before(1), Some(b'!' | b'=' | b'<' | b'>' | b':' | b'|')) {
                    continue;
                }
            } else if matches!(bytes.get(sep + 1), Some(b':' | b'='))
                || (sep > 0 && bytes[sep - 1] == b':')
            {
                continue;
            }
        }

        let mut key_end = skip_ws_back(text, op_start);
        if key_end == 0 {
            continue;
        }
        let key_quoted = matches!(bytes[key_end - 1], b'"' | b'\'');
        if key_quoted {
            key_end -= 1;
        }
        let Some(key_start) = match_sensitive_key_back(bytes, key_end, floor) else {
            continue;
        };

        let val_start = skip_ws_fwd(text, sep + 1);
        if val_start >= bytes.len() {
            continue;
        }
        let Some(val_end) = scan_assigned_value(text, val_start) else {
            continue;
        };

        let is_quoted = matches!(bytes[val_start], b'"' | b'\'');
        if filter_code && !is_quoted {
            // `let api_token = String::from("...")`: the literal inside is the secret.
            if let Some(literal_end) = constructed_literal(text, val_start, val_end) {
                each(val_end, literal_end);
                floor = literal_end;
                search_from = literal_end;
                continue;
            }
            if quoted_only {
                continue;
            }
        }
        if filter_code
            && !is_quoted
            && is_code_or_prose_value(
                &bytes[key_start..key_end],
                key_quoted,
                sep_byte,
                &bytes[val_start..val_end],
                &bytes[val_end..],
            )
        {
            continue;
        }

        each(val_start, val_end);
        floor = val_end;
        search_from = val_end;
    }
}

pub(super) fn each_sensitive_assignment(text: &str, each: impl FnMut(usize, usize)) {
    each_sensitive_assignment_inner(text, true, each);
}

pub(super) fn redact_sensitive_assignments(text: &str) -> Cow<'_, str> {
    replace_spans(text, |text, each| each_sensitive_assignment(text, each))
}

/// When `text[val_start..val_end]` is a constructor call that wraps a string literal, as in
/// `String::from("...")`, `SecretString::new("...")` or `Some("...")`, the end of that literal,
/// which starts at `val_end` and is followed by `)`. Lookups such as `env::var("NAME")` or
/// `getenv("NAME")` are not constructors, so the name of a variable is left readable.
fn constructed_literal(text: &str, val_start: usize, val_end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let call = bytes[val_start..val_end].strip_suffix(b"(")?;
    if !call
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
    {
        return None;
    }
    let name = match call.iter().rposition(|&b| b == b':') {
        Some(colon) => &call[colon + 1..],
        None => call,
    };
    if !matches!(name, b"from" | b"new" | b"Some") || name.len() == call.len() && name != b"Some" {
        return None;
    }
    if !matches!(bytes.get(val_end), Some(b'"' | b'\'')) {
        return None;
    }
    let literal_end = scan_assigned_value(text, val_end)?;
    (bytes.get(literal_end) == Some(&b')')).then_some(literal_end)
}

/// Returns `true` when an unquoted RHS after `=` or `:` is clearly code syntax (type annotation,
/// function call, variable reference, env expansion) or inline English prose rather than a
/// hardcoded secret literal.
fn is_code_or_prose_value(
    key: &[u8],
    key_quoted: bool,
    sep_byte: u8,
    val: &[u8],
    after: &[u8],
) -> bool {
    if val.is_empty() {
        return true;
    }
    if matches!(
        val[0],
        b'&' | b'*'
            | b'('
            | b'['
            | b'{'
            | b'<'
            | b'!'
            | b'~'
            | b'|'
            | b'?'
            | b'$'
            | b'@'
            | b','
            | b';'
            | b')'
    ) {
        return true;
    }
    if val
        .iter()
        .any(|&b| matches!(b, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}'))
        || val.windows(2).any(|w| matches!(w, b"::" | b"->" | b"=>"))
    {
        return true;
    }
    // Variable or field-access statement followed by `;` (`let token = req.token;`), not a
    // semicolon-delimited connection string (`Server=db;Pwd=SuperSecret123;Encrypt=true`).
    if after.first() == Some(&b';')
        && after.get(1).is_none_or(|&b| b.is_ascii_whitespace())
        && (val[0].is_ascii_alphabetic() || val[0] == b'_')
        && val
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && (val.contains(&b'.') || val.iter().all(|&b| b.is_ascii_lowercase() || b == b'_'))
    {
        return true;
    }

    let core = trim_trailing_code_punct(val);
    if core.is_empty() || is_type_or_literal_keyword(core) {
        return true;
    }
    // Another camelCase variable with a sensitive name (`this.accessToken = accessToken;`), not
    // the secret itself. A literal such as `supersecret` has no camelCase word break.
    if core[0].is_ascii_lowercase()
        && core
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && sensitive_word_len(core, core.len()).is_some_and(|word| {
            let start = core.len() - word;
            start > 0
                && core[start].is_ascii_uppercase()
                && (core[start - 1].is_ascii_lowercase() || core[start - 1].is_ascii_digit())
        })
    {
        return true;
    }

    if sep_byte == b':' && !key_quoted {
        let key_has_lower = key.iter().any(u8::is_ascii_lowercase);
        if key_has_lower
            && core[0].is_ascii_uppercase()
            && core.iter().any(u8::is_ascii_lowercase)
            && core.iter().all(u8::is_ascii_alphabetic)
        {
            return true;
        }
        if key_has_lower
            && !key.iter().any(u8::is_ascii_uppercase)
            && core.iter().all(u8::is_ascii_lowercase)
            && followed_by_inline_prose(after)
        {
            return true;
        }
    }

    false
}

#[inline]
fn trim_trailing_code_punct(mut val: &[u8]) -> &[u8] {
    while let Some(&last) = val.last() {
        if matches!(last, b',' | b';' | b')' | b'}' | b']') {
            val = &val[..val.len() - 1];
        } else {
            break;
        }
    }
    val
}

fn is_type_or_literal_keyword(core: &[u8]) -> bool {
    if core.len() > 12 || !core.is_ascii() {
        return false;
    }
    let mut lower = [0u8; 12];
    for (dst, &src) in lower.iter_mut().zip(core) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &lower[..core.len()],
        b"true"
            | b"false"
            | b"null"
            | b"nil"
            | b"none"
            | b"undefined"
            | b"void"
            | b"self"
            | b"this"
            | b"str"
            | b"string"
            | b"int"
            | b"uint"
            | b"float"
            | b"bool"
            | b"boolean"
            | b"number"
            | b"bytes"
            | b"byte"
            | b"char"
            | b"any"
            | b"unknown"
            | b"never"
            | b"object"
            | b"usize"
            | b"isize"
            | b"u8"
            | b"u16"
            | b"u32"
            | b"u64"
            | b"u128"
            | b"i8"
            | b"i16"
            | b"i32"
            | b"i64"
            | b"i128"
            | b"f32"
            | b"f64"
            | b"vec"
            | b"option"
            | b"result"
            | b"box"
            | b"arc"
            | b"rc"
            | b"cow"
            | b"path"
            | b"pathbuf"
            | b"slice"
            | b"static"
            | b"mut"
            | b"ref"
            | b"dyn"
            | b"impl"
            | b"await"
            | b"async"
            | b"new"
            | b"yield"
            | b"typeof"
            | b"move"
            | b"try"
    )
}

fn followed_by_inline_prose(after: &[u8]) -> bool {
    let mut i = 0;
    while i < after.len() && matches!(after[i], b' ' | b'\t') {
        i += 1;
    }
    i > 0 && i < after.len() && after[i].is_ascii_alphabetic()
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

/// The sensitive words a key may end in, as parts joined by an optional `_` or `-`
/// (`api_key`, `api-key`, `apikey`). No word is a suffix of another, so at most one matches at a
/// given end. Kept in step with `KEY` in the reference patterns.
const SENSITIVE_WORDS: &[&[&[u8]]] = &[
    &[b"secret"],
    &[b"token"],
    &[b"password"],
    &[b"passwd"],
    &[b"passphrase"],
    &[b"pwd"],
    &[b"db", b"pass"],
    &[b"credential"],
    &[b"credentials"],
    &[b"api", b"key"],
    &[b"access", b"key"],
    &[b"account", b"key"],
    &[b"private", b"key"],
    &[b"secret", b"key"],
    &[b"signing", b"key"],
    &[b"encryption", b"key"],
    &[b"master", b"key"],
    &[b"session", b"key"],
    &[b"auth", b"key"],
    &[b"client", b"key"],
    &[b"hmac", b"key"],
    &[b"webhook", b"key"],
    &[b"app", b"key"],
    &[b"secret", b"key", b"base"],
];

/// The length of the sensitive word that `bytes[..end]` ends with, compared without case.
fn sensitive_word_len(bytes: &[u8], end: usize) -> Option<usize> {
    let last = bytes.get(end.checked_sub(1)?)?.to_ascii_lowercase();
    'words: for parts in SENSITIVE_WORDS {
        let final_part = parts[parts.len() - 1];
        if final_part[final_part.len() - 1] != last {
            continue;
        }
        let mut pos = end;
        for (index, part) in parts.iter().enumerate().rev() {
            if pos < part.len() || !bytes[pos - part.len()..pos].eq_ignore_ascii_case(part) {
                continue 'words;
            }
            pos -= part.len();
            if index > 0 && pos > 0 && matches!(bytes[pos - 1], b'_' | b'-') {
                pos -= 1;
            }
        }
        return Some(end - pos);
    }
    None
}

/// Checks whether `bytes[..end]` ends with a sensitive key, `KEY` in the reference patterns:
/// either `(?i-u:\b(?:[a-z0-9]+[_.-])*WORD)` or, for camelCase and PascalCase names such as
/// `dbPassword` or `stripeApiKey`, an ASCII letter or digit followed by `WORD` with its first
/// letter in upper case. The key, including that letter or digit, starts at or after `floor`.
/// Returns where the key starts.
pub(super) fn match_sensitive_key_back(bytes: &[u8], end: usize, floor: usize) -> Option<usize> {
    if end < floor + 3 {
        return None;
    }
    let start = end - sensitive_word_len(bytes, end)?;
    if start < floor {
        return None;
    }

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
    if best.is_none()
        && start > floor
        && bytes[start].is_ascii_uppercase()
        && bytes[start - 1].is_ascii_alphanumeric()
    {
        best = Some(start - 1);
    }
    best
}

/// Scans `(?:"[^"\n]*"|'[^'\n]*'|[^\s"';]+)` starting at `at`.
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
    let mut end = at;
    while end < bytes.len() {
        let b = bytes[end];
        if b < 0x80 {
            if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b';') {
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

/// Whether `byte` may appear in a key written as a string literal or a markup tag name.
#[inline]
fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

/// Calls `each(val_start, val_end)` for the quoted value given with a quoted sensitive key, in the
/// forms an assignment scanner cannot see: an argument list (`define('DB_PASSWORD', '...')`,
/// `setenv("API_TOKEN", "...")`), a hash entry (`'password' => '...'`), or an indexed assignment
/// (`os.environ["API_KEY"] = "..."`, `ENV['SECRET'] ||= '...'`). Equivalent to the reference
/// pattern `["'][A-Za-z0-9_.-]*KEY["']\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))\s*("[^"\n]*"|'[^'\n]*')`.
/// Only a quoted value counts, so `getenv("PASSWORD", fallback)` stays readable.
pub(super) fn each_quoted_key_value(text: &str, mut each: impl FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'"', b'\'', &bytes[search_from..]) {
        let close = search_from + offset;
        search_from = close + 1;

        let mut open = close;
        while open > floor && is_key_byte(bytes[open - 1]) {
            open -= 1;
        }
        if open == close || open == floor || !matches!(bytes[open - 1], b'"' | b'\'') {
            continue;
        }

        let mut at = skip_ws_fwd(text, close + 1);
        match bytes.get(at) {
            Some(b',') => at += 1,
            Some(b'=') if bytes.get(at + 1) == Some(&b'>') => at += 2,
            Some(b']') => {
                at = skip_ws_fwd(text, at + 1);
                let rest = &bytes[at..];
                at += if rest.starts_with(b"||=") {
                    3
                } else if rest.starts_with(b":=") {
                    2
                } else if rest.starts_with(b"=") {
                    1
                } else {
                    continue;
                };
            }
            _ => continue,
        }
        let val_start = skip_ws_fwd(text, at);
        if !matches!(bytes.get(val_start), Some(b'"' | b'\'')) {
            continue;
        }
        let Some(val_end) = scan_assigned_value(text, val_start) else {
            continue;
        };
        if match_sensitive_key_back(bytes, close, open).is_none() {
            continue;
        }
        each(val_start, val_end);
        floor = val_end;
        search_from = val_end;
    }
}

/// Calls `each(val_start, val_end)` for the text of a markup element named by a sensitive key, as
/// in Maven's `<password>...</password>` or `<clientSecret>...</clientSecret>`. Equivalent to the
/// reference pattern `<[A-Za-z0-9_.-]*KEY>([^<\n]+)</`: the text runs to the next `</` on the line.
pub(super) fn each_markup_secret(text: &str, mut each: impl FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr(b'>', &bytes[search_from..]) {
        let close = search_from + offset;
        search_from = close + 1;

        let mut open = close;
        while open > floor && is_key_byte(bytes[open - 1]) {
            open -= 1;
        }
        if open == close || open == floor || bytes[open - 1] != b'<' {
            continue;
        }
        let val_start = close + 1;
        let Some(length) = memchr::memchr2(b'<', b'\n', &bytes[val_start..]) else {
            continue;
        };
        let val_end = val_start + length;
        if length == 0 || bytes[val_end] != b'<' || bytes.get(val_end + 1) != Some(&b'/') {
            continue;
        }
        if match_sensitive_key_back(bytes, close, open).is_none() {
            continue;
        }
        each(val_start, val_end);
        floor = val_end + 2;
        search_from = val_end + 2;
    }
}

/// `text` with every span `each_span` reports replaced by [`MARK`], borrowed when there is none.
/// Spans must come in order and must not overlap.
pub(super) fn replace_spans<'a>(
    text: &'a str,
    each_span: impl FnOnce(&str, &mut dyn FnMut(usize, usize)),
) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    each_span(text, &mut |start, end| {
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..start]);
        buf.push_str(MARK);
        copied = end;
    });
    match out {
        Some(mut buf) => {
            buf.push_str(&text[copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}
