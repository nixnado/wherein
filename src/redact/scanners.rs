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
pub(super) fn each_bare_bearer(text: &str, each: &mut dyn FnMut(usize, usize)) {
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
    let mut open_triples = OpenTriples::default();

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
            // `\"password\":\"...\"`, JSON held in a string.
            if key_end > 0 && bytes[key_end - 1] == b'\\' {
                key_end -= 1;
            }
        }
        let Some(key_start) = match_sensitive_key_back(bytes, key_end, floor) else {
            continue;
        };

        let val_start = skip_ws_fwd(text, sep + 1);
        if val_start >= bytes.len() {
            continue;
        }
        let Some(AssignedValue {
            end: val_end,
            is_literal,
        }) = scan_assigned_value(text, val_start)
        else {
            continue;
        };
        if filter_code
            && is_literal
            && (open_triples.closes_docstring(bytes, floor, sep, val_start)
                || is_template(&bytes[val_start..val_end]))
        {
            continue;
        }

        if filter_code && !is_literal {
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
            && !is_literal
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

pub(super) fn each_sensitive_assignment(text: &str, each: &mut dyn FnMut(usize, usize)) {
    each_sensitive_assignment_inner(text, true, each);
}

/// Which triple-quoted strings are open at a point of the current line, followed forward through
/// the text so that asking about every triple quote of a text stays linear.
#[derive(Default)]
struct OpenTriples {
    at: usize,
    double: bool,
    single: bool,
}

impl OpenTriples {
    /// Whether the triple quote at `val_start` ends a docstring (`"""Ask for the token: """`)
    /// rather than starting a value: a value starts on the line of its separator, where no string
    /// with the same quotes is open. `floor` is the end of the last value, where none is open.
    fn closes_docstring(
        &mut self,
        bytes: &[u8],
        floor: usize,
        sep: usize,
        val_start: usize,
    ) -> bool {
        let quote = bytes[val_start];
        if !matches!(quote, b'"' | b'\'') || !bytes[val_start..].starts_with(&[quote; 3]) {
            return false;
        }
        if memchr::memchr(b'\n', &bytes[sep..val_start]).is_some() {
            return true;
        }
        if floor > self.at {
            *self = Self {
                at: floor,
                ..Self::default()
            };
        }
        while self.at < sep
            && let Some(offset) = memchr::memchr3(b'"', b'\'', b'\n', &bytes[self.at..sep])
        {
            let found = self.at + offset;
            let byte = bytes[found];
            self.at = found + 1;
            if byte == b'\n' {
                (self.double, self.single) = (false, false);
            } else if bytes[found..sep].starts_with(&[byte; 3]) {
                self.at = found + 3;
                if byte == b'"' {
                    self.double = !self.double;
                } else {
                    self.single = !self.single;
                }
            }
        }
        self.at = self.at.max(sep);
        if quote == b'"' {
            self.double
        } else {
            self.single
        }
    }
}

/// Whether a literal is a JavaScript template built from other values, which is code.
fn is_template(literal: &[u8]) -> bool {
    literal.first() == Some(&b'`') && memmem::find(literal, b"${").is_some()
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
    let literal_end = single_literal_end(bytes, val_end)?;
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
        && sensitive_word_lens(core, core.len()).any(|word| {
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
/// (`api_key`, `api-key`, `apikey`). More than one can match at an end, as `mail_pass` and
/// `email_pass` do. Kept in step with `KEY` in the reference patterns.
const SENSITIVE_WORDS: &[&[&[u8]]] = &[
    &[b"secret"],
    &[b"token"],
    &[b"password"],
    &[b"passwd"],
    &[b"passphrase"],
    &[b"pwd"],
    &[b"db", b"pass"],
    &[b"smtp", b"pass"],
    &[b"email", b"pass"],
    &[b"mail", b"pass"],
    &[b"mysql", b"pass"],
    &[b"postgres", b"pass"],
    &[b"redis", b"pass"],
    &[b"ftp", b"pass"],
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

/// The lengths of the sensitive words that `bytes[..end]` ends with, compared without case.
fn sensitive_word_lens(bytes: &[u8], end: usize) -> impl Iterator<Item = usize> {
    let last = end
        .checked_sub(1)
        .and_then(|at| bytes.get(at))
        .map(u8::to_ascii_lowercase);
    SENSITIVE_WORDS.iter().filter_map(move |parts| {
        if parts[parts.len() - 1].last().copied() != last {
            return None;
        }
        let mut pos = end;
        for (index, part) in parts.iter().enumerate().rev() {
            if pos < part.len() || !bytes[pos - part.len()..pos].eq_ignore_ascii_case(part) {
                return None;
            }
            pos -= part.len();
            if index > 0 && pos > 0 && matches!(bytes[pos - 1], b'_' | b'-') {
                pos -= 1;
            }
        }
        Some(end - pos)
    })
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
    sensitive_word_lens(bytes, end)
        .find_map(|length| sensitive_key_start(bytes, end - length, floor))
}

/// Where the key that ends in the sensitive word at `start` starts, if the word is a whole part of
/// it.
fn sensitive_key_start(bytes: &[u8], start: usize, floor: usize) -> Option<usize> {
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

/// The value given to a sensitive name.
struct AssignedValue {
    end: usize,
    /// Whether it is a string literal, so certainly a value and not code.
    is_literal: bool,
}

/// The end of the first `quote` on the line, after it.
fn close_on_line(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let close = from + memchr::memchr2(quote, b'\n', &bytes[from..])?;
    (bytes[close] == quote).then_some(close + 1)
}

/// The end of the string opened by `quote` just before `from`, on the same line. An escaped or a
/// doubled quote does not close it, unless nothing else does (a Windows path such as `"C:\"`).
fn close_unescaped(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut at = from;
    let mut last_doubled = None;
    while let Some(offset) = memchr::memchr3(quote, b'\\', b'\n', &bytes[at..]) {
        let found = at + offset;
        let next = bytes.get(found + 1).copied();
        match bytes[found] {
            b'\n' => break,
            b'\\' if matches!(next, None | Some(b'\n')) => break,
            b'\\' => {}
            _ if next == Some(quote) => last_doubled = Some(found + 1),
            _ => return Some(found + 1),
        }
        at = found + 2;
    }
    last_doubled.or_else(|| close_on_line(bytes, from, quote))
}

/// The end of a string that may span lines, through `close` or, for text that was cut off, to the
/// end.
fn close_multiline(bytes: &[u8], from: usize, close: &[u8]) -> usize {
    memmem::find(&bytes[from..], close).map_or(bytes.len(), |offset| from + offset + close.len())
}

/// How many bytes before the opening quote of the literal at the start of `bytes` say what kind
/// of string it is, as in Python `b"..."`, C# `$@"..."`, C++ `u8"..."` or SQL `N'...'`.
fn literal_prefix_len(bytes: &[u8]) -> Option<usize> {
    let length = bytes
        .iter()
        .take(3)
        .position(|byte| matches!(byte, b'"' | b'\''))?;
    let known = match bytes[..length] {
        [] => true,
        [kind] => matches!(
            kind.to_ascii_lowercase(),
            b'b' | b'c' | b'f' | b'l' | b'n' | b'r' | b'u' | b'@' | b'$' | b'#'
        ),
        [first, second] => matches!(
            [first.to_ascii_lowercase(), second.to_ascii_lowercase()],
            [b'b' | b'c' | b'f', b'r']
                | [b'r', b'b' | b'f']
                | [b'u', b'8']
                | [b'$', b'@']
                | [b'@', b'$']
        ),
        _ => false,
    };
    known.then_some(length)
}

/// The end of the Rust raw string at `at`: `r#"..."#`, also `br` and `cr`, with any number of `#`.
fn raw_literal_end(bytes: &[u8], at: usize) -> Option<usize> {
    let kind = usize::from(matches!(bytes[at], b'b' | b'B' | b'c' | b'C'));
    let hashes_start = at + kind + 1;
    if !matches!(bytes.get(at + kind), Some(b'r' | b'R')) {
        return None;
    }
    let hashes = bytes[hashes_start..]
        .iter()
        .take_while(|&&byte| byte == b'#')
        .count();
    let open = hashes_start + hashes;
    if hashes == 0 || bytes.get(open) != Some(&b'"') {
        return None;
    }
    let mut from = open + 1;
    while let Some(offset) = memchr::memchr(b'"', &bytes[from..]) {
        let after = from + offset + 1;
        let closing = bytes[after..]
            .iter()
            .take(hashes)
            .take_while(|&&byte| byte == b'#')
            .count();
        if closing == hashes {
            return Some(after + hashes);
        }
        from = after;
    }
    Some(bytes.len())
}

/// The end of the string literal at `at` and of the literals joined to it with `+`.
fn string_literal_end(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut end = single_literal_end(bytes, at)?;
    loop {
        let plus = skip_ws_fwd(text, end);
        if bytes.get(plus) != Some(&b'+') {
            return Some(end);
        }
        let Some(next) = single_literal_end(bytes, skip_ws_fwd(text, plus + 1)) else {
            return Some(end);
        };
        end = next;
    }
}

/// The end of the string literal at `at`, equivalent to `string_literal!` in the reference
/// patterns, or none when there is no complete literal there.
fn single_literal_end(bytes: &[u8], at: usize) -> Option<usize> {
    if *bytes.get(at)? == b'\\' {
        let quote = *bytes.get(at + 1)?;
        return matches!(quote, b'"' | b'\'')
            .then(|| close_on_line(bytes, at + 2, quote))
            .flatten();
    }
    if let Some(end) = raw_literal_end(bytes, at) {
        return Some(end);
    }
    let open = at + literal_prefix_len(&bytes[at..])?;
    let quote = bytes[open];
    let triple = [quote; 3];
    if bytes[open..].starts_with(&triple) {
        return Some(close_multiline(bytes, open + 3, &triple));
    }
    close_unescaped(bytes, open + 1, quote)
}

/// Scans the value at `at`: a string literal, a backtick literal, or a bare word,
/// `[^\s"';]+`.
fn scan_assigned_value(text: &str, at: usize) -> Option<AssignedValue> {
    let bytes = text.as_bytes();
    let first = *bytes.get(at)?;
    let literal = if first == b'`' {
        close_on_line(bytes, at + 1, b'`')
    } else {
        string_literal_end(text, at)
    };
    if let Some(end) = literal {
        return Some(AssignedValue {
            end,
            is_literal: true,
        });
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
    (end > at).then_some(AssignedValue {
        end,
        is_literal: false,
    })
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
/// pattern `["'][A-Za-z0-9_.-]*KEY["']\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))\s*(LITERAL)` with
/// `string_literal!` as `LITERAL`. Only a string literal counts, so `getenv("PASSWORD", fallback)`
/// stays readable.
pub(super) fn each_quoted_key_value(text: &str, each: &mut dyn FnMut(usize, usize)) {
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
        if val_start >= bytes.len() {
            continue;
        }
        let Some(val_end) = string_literal_end(text, val_start) else {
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
pub(super) fn each_markup_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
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

/// Calls `each(start, end)` for the text of a YAML block scalar given to a sensitive key, as in
/// `password: |` followed by more indented lines. The indentation and the end of the block are
/// kept, so the keys after it stay where they are.
pub(super) fn each_yaml_block_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let is_blank = |byte: &u8| matches!(byte, b' ' | b'\t');
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'|', b'>', &bytes[search_from..]) {
        let marker = search_from + offset;
        search_from = marker + 1;

        let head = bytes[floor..marker].trim_ascii_end();
        let Some(mut key) = head.strip_suffix(b":") else {
            continue;
        };
        if head.len() == marker - floor || !bytes[floor + head.len()..marker].iter().all(is_blank) {
            continue;
        }
        let Some(body) = yaml_block_body(bytes, marker + 1) else {
            continue;
        };
        // The rest of the header is at most a comment.
        search_from = body;
        if let Some(b'"' | b'\'') = key.last() {
            key = &key[..key.len() - 1];
        }
        if match_sensitive_key_back(bytes, floor + key.len(), floor).is_none() {
            continue;
        }
        // A list item's keys line up after its dash.
        let line = memchr::memrchr(b'\n', key).map_or(key, |newline| &key[newline + 1..]);
        let indent = line
            .iter()
            .take_while(|&&byte| matches!(byte, b' ' | b'-'))
            .count();
        let Some((start, end)) = more_indented_lines(bytes, body, indent) else {
            continue;
        };
        each(start, end);
        floor = end;
        search_from = end;
    }
}

/// Where the lines of a YAML block scalar start, given the rest of its header after `|` or `>`:
/// up to two indentation and chomping indicators, then nothing but a comment.
fn yaml_block_body(bytes: &[u8], at: usize) -> Option<usize> {
    let indicators = bytes[at..]
        .iter()
        .take(2)
        .take_while(|&&byte| matches!(byte, b'+' | b'-' | b'1'..=b'9'))
        .count();
    let rest = &bytes[at + indicators..];
    let blanks = rest
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t' | b'\r'))
        .count();
    let end = at + indicators + blanks;
    match rest.get(blanks)? {
        b'\n' => Some(end + 1),
        b'#' if blanks > 0 => Some(
            memchr::memchr(b'\n', &bytes[end..]).map_or(bytes.len(), |newline| end + newline + 1),
        ),
        _ => None,
    }
}

/// The text of the lines from `at` that are indented by more than `indent` spaces, without the
/// first line's indentation and without blank lines at the end.
fn more_indented_lines(bytes: &[u8], at: usize, indent: usize) -> Option<(usize, usize)> {
    let mut span = None;
    let mut line_start = at;
    for line in bytes[at..].split_inclusive(|&byte| byte == b'\n') {
        let content = line.trim_ascii_end();
        if !content.is_empty() {
            let spaces = content.iter().take_while(|&&byte| byte == b' ').count();
            if spaces <= indent {
                break;
            }
            let (start, _) = span.unwrap_or((line_start + spaces, 0));
            span = Some((start, line_start + content.len()));
        }
        line_start += line.len();
    }
    span
}

/// Whether `value` looks generated rather than written: at least `shortest` bytes, starting with a
/// letter or digit and holding both.
fn looks_generated(value: &[u8], shortest: usize) -> bool {
    value.len() >= shortest
        && value[0].is_ascii_alphanumeric()
        && value.iter().any(u8::is_ascii_digit)
        && value.iter().any(u8::is_ascii_alphabetic)
}

/// The end of the run of token bytes at `at`.
fn token_run_end(bytes: &[u8], at: usize) -> usize {
    at + bytes[at..]
        .iter()
        .take_while(|&&byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-' | b'%')
        })
        .count()
}

fn skip_blanks(bytes: &[u8], at: usize) -> usize {
    at + bytes[at..]
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
        .count()
}

/// Calls `each(start, end)` for a generated value given directly to an `Authorization` header, with
/// no scheme before it, and for generated values in a `Cookie` or `Set-Cookie` header.
pub(super) fn each_header_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    const AUTHORIZATION: &[u8] = b"authorization";
    const COOKIE: &[u8] = b"cookie";
    let bytes = text.as_bytes();
    let named = |key: &[u8], name: &[u8]| {
        key.len()
            .checked_sub(name.len())
            .is_some_and(|start| key[start..].eq_ignore_ascii_case(name))
    };
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b':', b'=', &bytes[search_from..]) {
        let sep = search_from + offset;
        let mut key = &bytes[search_from..sep];
        search_from = sep + 1;
        // `Authorization:`, `"Authorization":`, `\"Authorization\":` and `["Authorization"] =`.
        while let Some(b' ' | b'\t' | b'"' | b'\'' | b'\\' | b']') = key.last() {
            key = &key[..key.len() - 1];
        }
        let is_cookie = named(key, COOKIE);
        if !is_cookie && !named(key, AUTHORIZATION) {
            continue;
        }
        let mut start = skip_blanks(bytes, sep + 1);
        if bytes.get(start) == Some(&b'\\') {
            start += 1;
        }
        if let Some(b'"' | b'\'') = bytes.get(start) {
            start += 1;
        }
        if start >= bytes.len() {
            return;
        }
        if !is_cookie {
            let end = token_run_end(bytes, start);
            if looks_generated(&bytes[start..end], 20) && bytes.get(end) != Some(&b'(') {
                each(start, end);
                search_from = end;
            }
            continue;
        }
        let line_end = start
            + bytes[start..]
                .iter()
                .take_while(|&&byte| !matches!(byte, b'\n' | b'"' | b'\''))
                .count();
        for pair in bytes[start..line_end].split(|&byte| byte == b';') {
            let pair_start = start;
            start += pair.len() + 1;
            let Some(equals) = memchr::memchr(b'=', pair) else {
                continue;
            };
            let name = pair[..equals].trim_ascii();
            if name.eq_ignore_ascii_case(b"domain") || name.eq_ignore_ascii_case(b"path") {
                continue;
            }
            let from = pair_start + equals + 1;
            let end = token_run_end(&bytes[..line_end], from);
            if looks_generated(&bytes[from..end], 16) && bytes.get(end) != Some(&b'(') {
                each(from, end);
            }
        }
        search_from = line_end;
    }
}

/// Calls `each(start, end)` for the value given to a sensitive command-line flag after a space, as
/// in `--password hunter2`. A bare value counts only when it looks generated, so usage text such as
/// `--token TOKEN` stays readable. `--password=...` is an assignment.
pub(super) fn each_flag_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = memmem::find(&bytes[search_from..], b"--") {
        let flag = search_from + offset;
        let name = flag + 2;
        let name_end = name
            + bytes[name..]
                .iter()
                .take_while(|&&byte| is_key_byte(byte))
                .count();
        search_from = name_end;
        let start = skip_blanks(bytes, name_end);
        if start == name_end
            || start >= bytes.len()
            || (flag > 0 && is_key_byte(bytes[flag - 1]))
            || match_sensitive_key_back(bytes, name_end, name).is_none()
        {
            continue;
        }
        let (end, is_secret) = if let Some(end) = single_literal_end(bytes, start) {
            // Not the end of a string that holds the command: `"--token " + token`.
            let inside = bytes[start..end]
                .iter()
                .find(|byte| !matches!(byte, b'\\' | b'"' | b'\''));
            (end, inside.is_some_and(u8::is_ascii_alphanumeric))
        } else {
            let end = start
                + bytes[start..]
                    .iter()
                    .take_while(|&&byte| {
                        !byte.is_ascii_whitespace()
                            && !matches!(byte, b'"' | b'\'' | b'`' | b';' | b'|' | b'&' | b'\\')
                    })
                    .count();
            let value = &bytes[start..end];
            let is_code = value
                .iter()
                .any(|byte| matches!(byte, b'$' | b'<' | b'>' | b'{' | b'}' | b'(' | b')'));
            (end, looks_generated(value, 6) && !is_code)
        };
        if is_secret {
            each(start, end);
            search_from = end;
        }
    }
}

/// The end of the command that `at` is in: its line and the lines it continues on after `\`.
fn command_end(bytes: &[u8], at: usize) -> usize {
    memchr::memchr_iter(b'\n', &bytes[at..])
        .map(|offset| at + offset)
        .find(|&newline| {
            let line = &bytes[at..newline];
            !line.strip_suffix(b"\r").unwrap_or(line).ends_with(b"\\")
        })
        .unwrap_or(bytes.len())
}

/// Calls `each(start, end)` for the password in `curl -u user:password` or `--user`.
pub(super) fn each_curl_password(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = memmem::find(&bytes[search_from..], b"curl") {
        let curl = search_from + offset;
        let mut at = curl + 4;
        search_from = at;
        if (curl > 0 && is_key_byte(bytes[curl - 1]))
            || !matches!(bytes.get(at), Some(b' ' | b'\t'))
        {
            continue;
        }
        let end = command_end(bytes, at);
        let command = &bytes[..end];
        while let Some(offset) = memmem::find(&command[at..], b"-u") {
            let flag = at + offset;
            at = flag + 2;
            let is_long = command[at..].starts_with(b"ser") && command[flag - 1] == b'-';
            let before = command[flag - usize::from(is_long) - 1];
            if is_long {
                at += 3;
            }
            if !before.is_ascii_whitespace()
                || !matches!(command.get(at), Some(b' ' | b'\t' | b'='))
            {
                continue;
            }
            let mut value = skip_blanks(command, at + 1);
            let quote = command
                .get(value)
                .copied()
                .filter(|byte| matches!(byte, b'"' | b'\''));
            value += usize::from(quote.is_some());
            let value_end = value
                + command[value..]
                    .iter()
                    .take_while(|&&byte| match quote {
                        Some(quote) => byte != quote && byte != b'\n',
                        None => !byte.is_ascii_whitespace() && !matches!(byte, b'"' | b'\''),
                    })
                    .count();
            at = value_end;
            let Some(colon) = memchr::memchr(b':', &command[value..value_end]) else {
                continue;
            };
            let password = value + colon + 1;
            if password < value_end && !matches!(command[password], b'$' | b'<' | b'{') {
                each(password, value_end);
            }
        }
        search_from = end;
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
