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
        if filter_code {
            if sep_byte == b'=' {
                if matches!(bytes.get(sep + 1), Some(b'=' | b'>'))
                    || (sep > 0 && matches!(bytes[sep - 1], b'!' | b'=' | b'<' | b'>' | b':'))
                {
                    continue;
                }
            } else if matches!(bytes.get(sep + 1), Some(b':' | b'='))
                || (sep > 0 && bytes[sep - 1] == b':')
            {
                continue;
            }
        }

        let mut key_end = skip_ws_back(text, sep);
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

/// Checks whether `bytes[..end]` ends with `(?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|...))` starting
/// at or after `floor`. Returns the earliest valid match start `>= floor`.
fn match_sensitive_key_back(bytes: &[u8], end: usize, floor: usize) -> Option<usize> {
    if end < floor + 3 {
        return None;
    }
    let last = bytes[end - 1].to_ascii_lowercase();
    let suffix_len = match last {
        b't' => match_suffix(bytes, end, b"secret")?,
        b'n' => match_suffix(bytes, end, b"token")?,
        b'd' => match_suffix(bytes, end, b"password")
            .or_else(|| match_suffix(bytes, end, b"passwd"))
            .or_else(|| match_suffix(bytes, end, b"pwd"))?,
        b'e' => match_suffix(bytes, end, b"passphrase")?,
        b'y' => match_suffix(bytes, end, b"api_key")
            .or_else(|| match_suffix(bytes, end, b"api-key"))
            .or_else(|| match_suffix(bytes, end, b"apikey"))
            .or_else(|| match_suffix(bytes, end, b"access_key"))
            .or_else(|| match_suffix(bytes, end, b"access-key"))
            .or_else(|| match_suffix(bytes, end, b"accesskey"))
            .or_else(|| match_suffix(bytes, end, b"account_key"))
            .or_else(|| match_suffix(bytes, end, b"account-key"))
            .or_else(|| match_suffix(bytes, end, b"accountkey"))
            .or_else(|| match_suffix(bytes, end, b"private_key"))
            .or_else(|| match_suffix(bytes, end, b"private-key"))
            .or_else(|| match_suffix(bytes, end, b"privatekey"))
            .or_else(|| match_suffix(bytes, end, b"secret_key"))
            .or_else(|| match_suffix(bytes, end, b"secret-key"))
            .or_else(|| match_suffix(bytes, end, b"secretkey"))
            .or_else(|| match_suffix(bytes, end, b"signing_key"))
            .or_else(|| match_suffix(bytes, end, b"signing-key"))
            .or_else(|| match_suffix(bytes, end, b"signingkey"))
            .or_else(|| match_suffix(bytes, end, b"encryption_key"))
            .or_else(|| match_suffix(bytes, end, b"encryption-key"))
            .or_else(|| match_suffix(bytes, end, b"encryptionkey"))
            .or_else(|| match_suffix(bytes, end, b"master_key"))
            .or_else(|| match_suffix(bytes, end, b"master-key"))
            .or_else(|| match_suffix(bytes, end, b"masterkey"))
            .or_else(|| match_suffix(bytes, end, b"session_key"))
            .or_else(|| match_suffix(bytes, end, b"session-key"))
            .or_else(|| match_suffix(bytes, end, b"sessionkey"))
            .or_else(|| match_suffix(bytes, end, b"auth_key"))
            .or_else(|| match_suffix(bytes, end, b"auth-key"))
            .or_else(|| match_suffix(bytes, end, b"authkey"))
            .or_else(|| match_suffix(bytes, end, b"client_key"))
            .or_else(|| match_suffix(bytes, end, b"client-key"))
            .or_else(|| match_suffix(bytes, end, b"clientkey"))
            .or_else(|| match_suffix(bytes, end, b"hmac_key"))
            .or_else(|| match_suffix(bytes, end, b"hmac-key"))
            .or_else(|| match_suffix(bytes, end, b"hmackey"))
            .or_else(|| match_suffix(bytes, end, b"webhook_key"))
            .or_else(|| match_suffix(bytes, end, b"webhook-key"))
            .or_else(|| match_suffix(bytes, end, b"webhookkey"))
            .or_else(|| match_suffix(bytes, end, b"app_key"))
            .or_else(|| match_suffix(bytes, end, b"app-key"))
            .or_else(|| match_suffix(bytes, end, b"appkey"))?,
        b'l' => match_suffix(bytes, end, b"credential")?,
        b's' => match_suffix(bytes, end, b"credentials")
            .or_else(|| match_suffix(bytes, end, b"db_pass"))
            .or_else(|| match_suffix(bytes, end, b"db-pass"))
            .or_else(|| match_suffix(bytes, end, b"dbpass"))?,
        _ => return None,
    };

    let start = end - suffix_len;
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
    best
}

#[inline]
fn match_suffix(bytes: &[u8], end: usize, suffix_lower: &[u8]) -> Option<usize> {
    let len = suffix_lower.len();
    (end >= len && bytes[end - len..end].eq_ignore_ascii_case(suffix_lower)).then_some(len)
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
