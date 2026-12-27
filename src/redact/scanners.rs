// SPDX-License-Identifier: Apache-2.0

//! Zero-regex prefilters and byte scanners for secret redaction: fast rejection of short token
//! prefixes, bare `Bearer <token>` scanning, and code-aware sensitive key-assignment scanning.

use std::{borrow::Cow, sync::LazyLock};

use aho_corasick::{AhoCorasick, Input, MatchKind};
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

/// Necessary prefilter for `\bxox[a-eprs]-[A-Za-z0-9%-]{10,}\b`.
pub(super) fn may_match_xox(bytes: &[u8]) -> bool {
    let mut at = 0;
    while let Some(offset) = memmem::find(&bytes[at..], b"xox") {
        let pos = at + offset;
        let boundary_ok = pos == 0 || bytes[pos - 1] >= 0x80 || !is_ascii_word_u(bytes[pos - 1]);
        if boundary_ok
            && pos + 15 <= bytes.len()
            && matches!(bytes[pos + 3], b'a'..=b'e' | b'p' | b'r' | b's')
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
    // Search for the rarer 'z' so ordinary source words containing 'a' need no comparison.
    const Z: usize = b"authori".len();
    let end = bytes.len() - NEEDLE.len();
    for pos in memchr::memchr2_iter(b'z', b'Z', &bytes[Z..Z + end]) {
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
    let mut bare_run = BareRun::default();
    let mut ends = LiteralEnds::default();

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
                } else if before(1) == Some(b'?') {
                    // `DB_PASSWORD ?= ...` in a makefile, and `password ??= "..."` in C# and
                    // JavaScript, where an unquoted value is code.
                    quoted_only = before(2) == Some(b'?');
                    op_start = sep - 1 - usize::from(quoted_only);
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
        let literal = if filter_code {
            ends.any(text, val_start)
        } else if bytes[val_start] == b'`' {
            ends.backtick(bytes, val_start)
        } else {
            string_literal_end(text, val_start)
        };
        let Some(AssignedValue {
            end: val_end,
            is_literal,
        }) = scan_assigned_value(text, val_start, &mut bare_run, literal)
        else {
            continue;
        };
        // The closing backtick of inline code: `` `token: ` ``.
        if filter_code
            && !is_literal
            && bytes[val_start] == b'`'
            && bytes[val_start..val_end]
                .iter()
                .all(u8::is_ascii_punctuation)
        {
            continue;
        }
        if filter_code
            && is_literal
            && (is_empty_literal(&bytes[val_start..val_end])
                || open_triples.closes_docstring(bytes, floor, sep, val_start)
                || is_template(&bytes[val_start..val_end]))
        {
            continue;
        }

        if filter_code && !is_literal {
            // `let api_token = String::from("...")`: the literal inside is the secret.
            if let Some(literal_end) =
                constructed_literal(text, val_start, val_end, Some(&mut ends))
            {
                each(val_end, literal_end);
                floor = literal_end;
                search_from = literal_end;
                continue;
            }
            if quoted_only
                || (bytes[sep..val_start].contains(&b'\n')
                    && !is_lone_value(bytes, sep_byte, val_start, val_end))
            {
                continue;
            }
        }
        if filter_code
            && !is_literal
            && (bare_run.has_code(bytes, val_start)
                || is_code_or_prose_value(
                    &bytes[key_start..key_end],
                    key_quoted,
                    sep_byte,
                    &bytes[val_start..val_end],
                    &bytes[val_end..],
                ))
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

/// Whether a bare word on a line after its separator is still the value: in YAML it may be, alone on
/// its line. After `=` it is the next setting (`DB_PASSWORD=` left blank in a template), and after
/// `if not token:` it is a statement.
fn is_lone_value(bytes: &[u8], separator: u8, start: usize, end: usize) -> bool {
    const STATEMENTS: [&[u8]; 5] = [b"return", b"raise", b"pass", b"break", b"continue"];
    let value = &bytes[start..end];
    separator == b':'
        && matches!(
            bytes.get(skip_blanks(bytes, end)),
            None | Some(b'\n' | b'\r')
        )
        && !value.ends_with(b":")
        && !STATEMENTS.contains(&value)
}

/// Whether a string literal holds nothing, so that there is no secret to hide.
fn is_empty_literal(literal: &[u8]) -> bool {
    literal == b"``" || matches!(literal_text(literal), [] | [b'\\']) && literal[0] != b'`'
}

/// Whether `value` only names another variable or field with a sensitive name: `self._token`,
/// `user_input.password`, or `token` in `connect(token=token)`. A single name counts only when it is
/// followed by `,` or `)`: `password: my_password` in a settings file may be a weak password. Any
/// name is a reference when it is given to a field (`self._password = password`).
fn is_sensitive_reference(key: &[u8], value: &[u8]) -> bool {
    let name = trim_trailing_code_punct(value);
    let mut parts = name.split(|&byte| byte == b'.');
    let first = parts.clone().next().unwrap_or_default();
    let is_path = parts.all(|part| {
        part.first().is_some_and(|byte| !byte.is_ascii_digit())
            && part.iter().all(|&byte| is_ascii_word_u(byte))
    });
    let is_field = [&b"self."[..], b"this.", b"cls."]
        .iter()
        .any(|object| key.starts_with(object));
    is_path
        && if is_field {
            true
        } else if first.len() < name.len() {
            matches!(first, b"self" | b"this" | b"cls")
                || match_sensitive_key_back(name, name.len(), 0).is_some()
        } else {
            matches!(value.get(name.len()), Some(b',' | b')'))
                && match_sensitive_key_back(name, name.len(), 0).is_some()
        }
}

/// How many templates inside the expressions of another are followed.
const MAX_TEMPLATE_DEPTH: usize = 4;

/// Why the end of a template was not found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenTemplate {
    /// It runs to the end of the text.
    Unclosed,
    /// It holds more templates in each other than are followed.
    TooDeep,
}

/// The end of the template whose text starts at `at`, after its closing backtick.
fn template_end(bytes: &[u8], mut at: usize, depth: usize) -> Result<usize, OpenTemplate> {
    while let Some(offset) = memchr::memchr3(b'`', b'\\', b'$', &bytes[at..]) {
        let found = at + offset;
        at = match bytes[found..] {
            [b'`', ..] => return Ok(found + 1),
            [b'$', b'{', ..] => expression_end(bytes, found + 2, depth)?,
            [b'\\', _, ..] => found + 2,
            _ => found + 1,
        };
    }
    Err(OpenTemplate::Unclosed)
}

/// The end of the expression in a template that starts at `at`, after the `}` that closes it.
fn expression_end(bytes: &[u8], mut at: usize, depth: usize) -> Result<usize, OpenTemplate> {
    let mut braces = 0usize;
    while let Some(offset) = memchr::memchr3(b'`', b'{', b'}', &bytes[at..]) {
        at += offset + 1;
        match bytes[at - 1] {
            b'{' => braces += 1,
            b'}' if braces == 0 => return Ok(at),
            b'}' => braces -= 1,
            _ if depth == MAX_TEMPLATE_DEPTH => return Err(OpenTemplate::TooDeep),
            _ => at = template_end(bytes, at, depth + 1)?,
        }
    }
    Err(OpenTemplate::Unclosed)
}

/// How far the closing quote is looked for of a string that does not end on its line.
const MAX_OPEN_STRING: usize = 4096;

/// Finds where the literals of a text end that may go on over lines or be cut off. The literals must
/// be asked for in the order in which they are in the text.
#[derive(Default)]
struct LiteralEnds {
    /// Whether an expression in a template was left open to the end of the text. Expressions are not
    /// followed after that, so that the text is not walked to its end from every backtick.
    has_unclosed: bool,
    /// Up to where quotes are counted.
    counted_to: usize,
    /// Whether an odd number of `"`, `'` and backticks was counted on the line.
    is_odd: [bool; 3],
}

impl LiteralEnds {
    /// The end of the literal whose opening backtick is at `at`: a JavaScript template or a Go raw
    /// string, which may span lines.
    fn backtick(&mut self, bytes: &[u8], at: usize) -> Option<usize> {
        if !self.has_unclosed {
            match template_end(bytes, at + 1, 0) {
                Ok(end) => return Some(end),
                Err(reason) => self.has_unclosed = reason == OpenTemplate::Unclosed,
            }
        }
        let mut from = at + 1;
        while let Some(offset) = memchr::memchr2(b'`', b'\\', &bytes[from..]) {
            let found = from + offset;
            if bytes[found] == b'`' {
                return Some(found + 1);
            }
            from = (found + 2).min(bytes.len());
        }
        close_on_line(bytes, at + 1, b'`')
    }

    /// The end of the literal at `at`, closed or not. A quote that nothing closes on its line starts
    /// a literal only if it does not close another one: it does in `` `token: ` `` and in
    /// `"token: " + x`.
    fn any(&mut self, text: &str, at: usize) -> Option<usize> {
        let bytes = text.as_bytes();
        if bytes.get(at) != Some(&b'`') {
            return string_literal_end(text, at).or_else(|| self.open(bytes, at));
        }
        let end = self.backtick(bytes, at);
        let is_on_line = |end: &usize| memchr::memchr(b'\n', &bytes[at..*end]).is_none();
        if end.as_ref().is_some_and(is_on_line) {
            return end;
        }
        if self.opens(bytes, at) {
            end.or_else(|| self.open(bytes, at))
        } else {
            close_on_line(bytes, at + 1, b'`')
        }
    }

    /// The end of the literal at `at` that does not end on its line: the next such quote if it is
    /// near, or the end of the line.
    fn open(&mut self, bytes: &[u8], at: usize) -> Option<usize> {
        let quote_at = match *bytes.get(at)? {
            b'`' => at,
            _ => at + literal_prefix_len(&bytes[at..])?,
        };
        let has_text = bytes.get(quote_at + 1).is_some_and(|&next| {
            next > b' ' && !matches!(next, b',' | b';' | b')' | b'+' | b'.' | b']' | b'}')
        });
        if !has_text || !self.opens(bytes, quote_at) {
            return None;
        }
        let near = &bytes[..bytes.len().min(quote_at + MAX_OPEN_STRING)];
        let mut from = quote_at + 1;
        while let Some(offset) = memchr::memchr2(bytes[quote_at], b'\\', &near[from..]) {
            let found = from + offset;
            if near[found] != b'\\' {
                return Some(found + 1);
            }
            from = (found + 2).min(near.len());
        }
        let line = memchr::memchr(b'\n', &bytes[quote_at..]).map_or(bytes.len(), |n| quote_at + n);
        Some(line - usize::from(bytes[line - 1] == b'\r'))
    }

    /// Whether the quote at `at` opens a literal: the line has an even number of them before it.
    fn opens(&mut self, bytes: &[u8], at: usize) -> bool {
        const QUOTES: [u8; 3] = *b"\"'`";
        while self.counted_to < at {
            let byte = bytes[self.counted_to];
            self.counted_to += 1;
            if byte == b'\n' {
                self.is_odd = [false; 3];
            } else if byte == b'\\' && bytes[self.counted_to] != b'\n' {
                self.counted_to += 1;
            } else if let Some(kind) = QUOTES.iter().position(|&quote| quote == byte) {
                self.is_odd[kind] ^= true;
            }
        }
        QUOTES
            .iter()
            .position(|&quote| quote == bytes[at])
            .is_some_and(|kind| !self.is_odd[kind])
    }
}

/// Whether a literal is a JavaScript template that only joins other values, as in
/// `` `${header}.${body}` ``, which is code. With a letter or digit of its own it may hold a secret.
fn is_template(literal: &[u8]) -> bool {
    let Some(text) = literal.strip_prefix(b"`") else {
        return false;
    };
    let mut at = 0;
    let mut has_expression = false;
    while at < text.len() {
        at = match text[at..] {
            [b'$', b'{', ..] => {
                has_expression = true;
                expression_end(text, at + 2, 0).unwrap_or(text.len())
            }
            [byte, ..] if byte.is_ascii_alphanumeric() || byte >= 0x80 => return false,
            _ => at + 1,
        };
    }
    has_expression
}

/// When `text[val_start..val_end]` is a constructor call that wraps a string literal, as in
/// `String::from("...")`, `SecretString::new("...")` or `Some("...")`, the end of that literal,
/// which starts at `val_end` and is followed by `)`. Lookups such as `env::var("NAME")` or
/// `getenv("NAME")` are not constructors, so the name of a variable is left readable.
fn constructed_literal(
    text: &str,
    val_start: usize,
    val_end: usize,
    ends: Option<&mut LiteralEnds>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let call = bytes[val_start..val_end].strip_suffix(b"(")?;
    if call.len() > MAX_TYPE
        || !call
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
    let Some(literal_end) = single_literal_end(bytes, val_end) else {
        return ends?.open(bytes, val_end);
    };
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
    // The password that this cmdlet is given is found by `each_secure_string`.
    if val.is_empty() || val == SECURE_STRING {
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
    if core.is_empty() || is_type_or_literal_keyword(core) || is_sensitive_reference(key, val) {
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
        // `CONF_TOKEN: Final = "..."`: a type, since the value comes after it.
        let assigned = skip_blanks(after, 0);
        if core[0].is_ascii_uppercase()
            && core.iter().all(u8::is_ascii_alphabetic)
            && assigned > 0
            && after[assigned..].starts_with(b"= ")
        {
            return true;
        }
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
    // `String?` in Kotlin, Swift and C#.
    let core = core.strip_suffix(b"?").unwrap_or(core);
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
    &[b"ssh", b"pass"],
    &[b"sudo", b"pass"],
    &[b"become", b"pass"],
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

/// Which letters a sensitive word can end in, one bit for each letter, so that most names are ruled
/// out by their last byte.
const LAST_LETTERS: u32 = {
    let mut letters = 0;
    let mut word = 0;
    while word < SENSITIVE_WORDS.len() {
        let parts = SENSITIVE_WORDS[word];
        let part = parts[parts.len() - 1];
        letters |= 1 << (part[part.len() - 1] - b'a');
        word += 1;
    }
    letters
};

/// The lengths of the sensitive words that `bytes[..end]` ends with, compared without case.
fn sensitive_word_lens(bytes: &[u8], end: usize) -> impl Iterator<Item = usize> {
    let last = end
        .checked_sub(1)
        .and_then(|at| bytes.get(at))
        .map(u8::to_ascii_lowercase)
        .filter(|byte| byte.is_ascii_lowercase() && LAST_LETTERS & (1 << (byte - b'a')) != 0);
    let words = if last.is_some() { SENSITIVE_WORDS } else { &[] };
    words.iter().filter_map(move |parts| {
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
/// either `(?i-u:\b(?:[a-z0-9]*[_.-])*WORD)` or, for camelCase and PascalCase names such as
/// `dbPassword` or `stripeApiKey`, an ASCII letter or digit followed by `WORD` with its first
/// letter in upper case. Either may have a number or an environment after it. The key, including
/// that letter or digit, starts at or after `floor`. Returns where the key starts.
pub(super) fn match_sensitive_key_back(bytes: &[u8], end: usize, floor: usize) -> Option<usize> {
    let ends_at = |end: usize| {
        if end < floor + 3 {
            return None;
        }
        sensitive_word_lens(bytes, end)
            .find_map(|length| sensitive_key_start(bytes, end - length, floor))
    };
    ends_at(end).or_else(|| ends_at(end - key_suffix_len(bytes.get(floor..end)?)?))
}

/// The names of environments that `DB_PASSWORD_PROD` and the like end in.
const ENVIRONMENTS: &[&[u8]] = &[
    b"prod",
    b"production",
    b"staging",
    b"stage",
    b"dev",
    b"test",
    b"live",
];

/// The length of what may follow the sensitive word of a key: `PASSWORD2`, `API_KEY_2` or
/// `DB_PASSWORD_PROD`.
fn key_suffix_len(key: &[u8]) -> Option<usize> {
    let digits = key
        .iter()
        .rev()
        .take(3)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits > 0 {
        let has_separator = matches!(key[..key.len() - digits].last(), Some(b'_' | b'-'));
        return (digits < 3).then_some(digits + usize::from(has_separator));
    }
    ENVIRONMENTS.iter().find_map(|name| {
        let start = key.len().checked_sub(name.len() + 1)?;
        (matches!(key[start], b'_' | b'-') && key[start + 1..].eq_ignore_ascii_case(name))
            .then_some(name.len() + 1)
    })
}

/// Where the key that ends in the sensitive word at `start` starts, if the word is a whole part of
/// it.
fn sensitive_key_start(bytes: &[u8], start: usize, floor: usize) -> Option<usize> {
    if start < floor {
        return None;
    }

    let is_boundary =
        |at: usize| (at > 0 && is_ascii_word_u(bytes[at - 1])) != is_ascii_word_u(bytes[at]);
    let mut best = is_boundary(start).then_some(start);
    let mut pos = start;
    while pos > floor && matches!(bytes[pos - 1], b'_' | b'.' | b'-') {
        // A part may be empty, as in `_password` or `SMTP__PASSWORD`.
        pos -= 1;
        while pos > floor && bytes[pos - 1].is_ascii_alphanumeric() {
            pos -= 1;
        }
        if is_boundary(pos) {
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

/// What is known of the last bare word. A word that starts inside it, after another `:` or `=`, ends
/// where it ends, so that `${token:-${token:-...` is not walked to its end from every one of them.
#[derive(Default)]
struct BareRun {
    end: usize,
    /// The first sign of code found, or `end` when there is none. Every word that starts before a
    /// sign has it too, and a word in a run without any has none.
    code_at: usize,
}

impl BareRun {
    /// Whether the word at `start` has a bracket or `::` in it, as only code does.
    fn has_code(&mut self, bytes: &[u8], start: usize) -> bool {
        if self.code_at < start {
            let word = &bytes[start..self.end];
            self.code_at = (0..word.len())
                .find(|&at| {
                    b"()<>[]{}".contains(&word[at]) || matches!(word[at..], [b':', b':', ..])
                })
                .map_or(self.end, |at| start + at);
        }
        self.code_at < self.end
    }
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

/// The value at `at`: the literal there, which ends at `literal`, or a bare word, `[^\s"';]+`.
fn scan_assigned_value(
    text: &str,
    at: usize,
    bare_run: &mut BareRun,
    literal: Option<usize>,
) -> Option<AssignedValue> {
    let bytes = text.as_bytes();
    if let Some(end) = literal {
        return Some(AssignedValue {
            end,
            is_literal: true,
        });
    }
    if at >= bare_run.end {
        // A new run, not searched yet.
        *bare_run = BareRun {
            end: at,
            code_at: 0,
        };
    }
    let mut end = bare_run.end;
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
    bare_run.end = end;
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
/// (`os.environ["API_KEY"] = "..."`, `ENV['SECRET'] ||= '...'`), or a settings element
/// (`<add key="ApiKey" value="..."/>`). Equivalent to the reference pattern
/// `["'][A-Za-z0-9_.-]*KEY["'](?:\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))|\s+(?i-u:value)=)\s*(LITERAL)` with
/// `string_literal!` as `LITERAL`. Only a string literal that is not empty counts, so
/// `getenv("PASSWORD", fallback)` stays readable, and not one before a `:`, which is the next key of a
/// JSON object (`"name": "PASSWORD", "value": ...`).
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
            Some(b'v' | b'V')
                if at > close + 1
                    && bytes
                        .get(at..at + 6)
                        .is_some_and(|name| name.eq_ignore_ascii_case(b"value=")) =>
            {
                at += 6;
            }
            _ => continue,
        }
        let val_start = skip_ws_fwd(text, at);
        if val_start >= bytes.len() {
            continue;
        }
        // The name first: an unclosed raw string runs to the end of the text, so it must not be
        // followed for every quote.
        if match_sensitive_key_back(bytes, close, open).is_none() {
            continue;
        }
        let Some(val_end) = string_literal_end(text, val_start) else {
            continue;
        };
        let is_next_key = bytes.get(skip_blanks(bytes, val_end)) == Some(&b':');
        if !is_next_key && !is_empty_literal(&bytes[val_start..val_end]) {
            each(val_start, val_end);
        }
        floor = val_end;
        search_from = val_end;
    }
}

/// The start of the key whose text ends at `end`.
fn key_run_start(bytes: &[u8], end: usize, floor: usize) -> usize {
    end - bytes[floor..end]
        .iter()
        .rev()
        .take_while(|&&byte| is_key_byte(byte))
        .count()
}

/// Whether the tag that closes at `close` holds the value of a setting named in an attribute, as in
/// `<property name="password">`, or in the element before it, as in `<key>Password</key><string>`.
fn is_named_element(bytes: &[u8], close: usize, floor: usize) -> bool {
    let head = &bytes[floor..close];
    let (name_end, is_opening): (usize, fn(u8) -> bool) = if let Some(b'"' | b'\'') = head.last() {
        (close - 1, |byte| matches!(byte, b'"' | b'\''))
    } else if let Some(before) = head.strip_suffix(b"<string")
        && let Some(name) = before.trim_ascii_end().strip_suffix(b"</key>")
    {
        (floor + name.len(), |byte| byte == b'>')
    } else {
        return false;
    };
    let name = key_run_start(bytes, name_end, floor);
    name > floor
        && is_opening(bytes[name - 1])
        && match_sensitive_key_back(bytes, name_end, name).is_some()
}

/// What text in an XML element may start with to hold `<` and `&` as they are, up to `]]>`.
const CDATA: &[u8] = b"<![CDATA[";

/// Whether `value` is one word that [`looks_generated`].
fn is_generated_word(value: &[u8]) -> bool {
    looks_generated(value, 8) && !value.iter().any(u8::is_ascii_whitespace)
}

/// Calls `each(val_start, val_end)` for the text of a markup element named by a sensitive key, as
/// in Maven's `<password>...</password>` or `<clientSecret>...</clientSecret>`. The text runs to the
/// next `</` on the line, or is a CDATA section, which may span lines. In an element that [`is_named_element`], only text that looks generated
/// counts, since the labels of a user interface are written the same way
/// (`<string name="password">Password</string>`). Before that condition, equivalent to the
/// reference pattern in its test.
pub(super) fn each_markup_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr(b'>', &bytes[search_from..]) {
        let close = search_from + offset;
        search_from = close + 1;

        let open = key_run_start(bytes, close, floor);
        let is_key_tag = open < close
            && open > floor
            && bytes[open - 1] == b'<'
            && match_sensitive_key_back(bytes, close, open).is_some();
        if !is_key_tag && !is_named_element(bytes, close, floor) {
            continue;
        }
        let val_start = close + 1;
        if bytes[val_start..].starts_with(CDATA) {
            let inside = val_start + CDATA.len();
            let val_end = close_multiline(bytes, inside, b"]]>");
            let value = &bytes[inside..val_end];
            let value = value.strip_suffix(b"]]>").unwrap_or(value);
            if !value.is_empty() && (is_key_tag || is_generated_word(value)) {
                each(val_start, val_end);
            }
            floor = val_end;
            search_from = val_end;
            continue;
        }
        let Some(length) = memchr::memchr2(b'<', b'\n', &bytes[val_start..]) else {
            continue;
        };
        let val_end = val_start + length;
        if length == 0 || bytes[val_end] != b'<' || bytes.get(val_end + 1) != Some(&b'/') {
            continue;
        }
        let value = &bytes[val_start..val_end];
        if is_key_tag || is_generated_word(value) {
            each(val_start, val_end);
        }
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
            if !bytes[start].is_ascii_alphanumeric() {
                continue;
            }
            let end = token_run_end(bytes, start);
            if looks_generated(&bytes[start..end], 20) && bytes.get(end) != Some(&b'(') {
                each(start, end);
            }
            // The rest of a run that does not look generated does not either.
            search_from = end;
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
            || (&bytes[name..name_end] != b"pass"
                && match_sensitive_key_back(bytes, name_end, name).is_none())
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

/// Where the arguments of a command start whose name ends at `at`. The name may end in `.exe` and
/// be the end of a quoted path, as in `& "C:\bin\curl.exe" -u ...`; a blank follows it.
fn arguments_start(bytes: &[u8], mut at: usize) -> Option<usize> {
    const WINDOWS_ENDING: &[u8] = b".exe";
    if bytes
        .get(at..at + WINDOWS_ENDING.len())
        .is_some_and(|ending| ending.eq_ignore_ascii_case(WINDOWS_ENDING))
    {
        at += WINDOWS_ENDING.len();
    }
    if let Some(b'"' | b'\'') = bytes.get(at) {
        at += 1;
    }
    matches!(bytes.get(at), Some(b' ' | b'\t')).then_some(at)
}

/// Whether a command goes on after this line of it: `\` in a Unix shell, a backtick in PowerShell
/// and `^` in a batch file.
fn continues(line: &[u8]) -> bool {
    matches!(
        line.strip_suffix(b"\r").unwrap_or(line).last(),
        Some(b'\\' | b'`' | b'^')
    )
}

/// The end of the command that `at` is in: its line and the lines it continues on.
fn command_end(bytes: &[u8], at: usize) -> usize {
    memchr::memchr_iter(b'\n', &bytes[at..])
        .map(|offset| at + offset)
        .find(|&newline| !continues(&bytes[at..newline]))
        .unwrap_or(bytes.len())
}

/// Calls `each(start, end)` for the password in `curl -u user:password` or `--user`.
pub(super) fn each_curl_password(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'c', b'C', &bytes[search_from..]) {
        let curl = search_from + offset;
        search_from = curl + 1;
        if !bytes[curl..]
            .get(..4)
            .is_some_and(|name| name.eq_ignore_ascii_case(b"curl"))
            || (curl > 0 && is_key_byte(bytes[curl - 1]))
        {
            continue;
        }
        let Some(mut at) = arguments_start(bytes, curl + 4) else {
            continue;
        };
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
            if !before.is_ascii_whitespace() {
                continue;
            }
            let mut value = match command.get(at) {
                Some(b' ' | b'\t' | b'=') => skip_blanks(command, at + 1),
                // `-ubob:hunter2`.
                Some(_) if !is_long => at,
                _ => continue,
            };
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

/// The most bytes between a name and the `=` of its value that are taken for its type or size.
const MAX_TYPE: usize = 64;

/// Whether `byte` may appear in the type of a string. A comma or `;` may not: it ends a parameter
/// or a field, so what follows is another name.
fn is_type_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_&'.?*|<>[]: \t".contains(&byte)
}

/// Where the blanks before `at` start, but not before `floor`.
fn skip_blanks_back(bytes: &[u8], at: usize, floor: usize) -> usize {
    let blanks = bytes[floor..at]
        .iter()
        .rev()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
        .count();
    at - blanks
}

/// Whether a sensitive name that starts at or after `floor` is declared with a type or a size
/// right before the `=` at `equals`.
fn is_sensitive_declaration(bytes: &[u8], floor: usize, equals: usize) -> bool {
    const GO_STRING: &[u8] = b"string";
    let sensitive = |end: usize| match_sensitive_key_back(bytes, end, floor).is_some();
    let end = skip_blanks_back(bytes, equals, floor);

    // C: `char password[64] = "..."`.
    if let Some(sized) = bytes[floor..end].strip_suffix(b"]") {
        let size = sized
            .iter()
            .rev()
            .take(MAX_TYPE)
            .take_while(|&&byte| is_ascii_word_u(byte))
            .count();
        if let Some(name) = sized[..sized.len() - size].strip_suffix(b"[")
            && sensitive(floor + name.len())
        {
            return true;
        }
    }
    // Go: `var password string = "..."`.
    if let Some(start) = end.checked_sub(GO_STRING.len())
        && start >= floor
        && bytes[start..end].eq_ignore_ascii_case(GO_STRING)
    {
        let name_end = skip_blanks_back(bytes, start, floor);
        if name_end < start && sensitive(name_end) {
            return true;
        }
    }
    // `password: Type = "..."`, or `password?: Type = "..."` in TypeScript.
    let type_length = bytes[floor..equals]
        .iter()
        .rev()
        .take(MAX_TYPE)
        .take_while(|&&byte| is_type_byte(byte))
        .count();
    let from = equals - type_length;
    memchr::memchr_iter(b':', &bytes[from..equals]).any(|offset| {
        let colon = from + offset;
        let first = bytes[skip_blanks(bytes, colon + 1)];
        let name_end = skip_blanks_back(bytes, colon, floor);
        let optional = bytes[floor..name_end].ends_with(b"?");
        (first.is_ascii_alphabetic() || b"&*[?".contains(&first))
            && sensitive(name_end - usize::from(optional))
    })
}

/// Where the argument of the call at `at` starts, when it is a quoted string.
fn constructor_argument(bytes: &[u8], at: usize) -> Option<usize> {
    let name = bytes[at..]
        .iter()
        .take(MAX_TYPE)
        .take_while(|&&byte| is_ascii_word_u(byte) || byte == b':')
        .count();
    let argument = at + name + 1;
    (bytes.get(at + name) == Some(&b'(') && matches!(bytes.get(argument), Some(b'"' | b'\'')))
        .then_some(argument)
}

/// The text between the first and the last quote of a literal, or after the only one if it is cut
/// off.
fn literal_text(literal: &[u8]) -> &[u8] {
    let is_quote = |byte: &u8| matches!(byte, b'"' | b'\'' | b'`');
    let start = literal.iter().position(is_quote).map_or(0, |at| at + 1);
    let inside = &literal[start..];
    &inside[..inside.iter().rposition(is_quote).unwrap_or(inside.len())]
}

/// Calls `each(val_start, val_end)` for a string literal given to a sensitive name that is not
/// right before a single `=`, which [`each_sensitive_assignment`] needs:
///
/// - with a type or size between them: `API_KEY: &str = "..."`, `var token string = "..."` or
///   `char password[] = "..."`, for a literal that holds at least two bytes, also in a constructor
///   (`TOKEN: Option<&str> = Some("...")`);
/// - in a hash entry or a comparison: `password => "..."` or `token == "..."`, for a literal that
///   looks generated, since token kinds are often written like this (`Token => "token"`).
///
/// Before those two conditions, equivalent to the reference pattern in its test.
pub(super) fn each_declared_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    each_declared_secret_inner(text, true, each);
}

/// The scanner itself. Without `with_open`, a literal has to be closed on its line or be one that may
/// span lines, which is what the reference pattern can express.
pub(super) fn each_declared_secret_inner(
    text: &str,
    with_open: bool,
    each: &mut dyn FnMut(usize, usize),
) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    let mut ends = LiteralEnds::default();
    while let Some(offset) = memchr::memchr(b'=', &bytes[search_from..]) {
        let equals = search_from + offset;
        let negated = bytes[floor..equals].ends_with(b"!");
        let operator = match (&bytes[equals + 1..], negated) {
            ([b'=', b'=', ..], false) => 3,
            ([b'=', ..], _) | ([b'>', ..], false) => 2,
            _ => 1,
        };
        let is_compared = negated || operator > 1;
        search_from = equals + operator;

        let value = skip_blanks(bytes, search_from);
        if value >= bytes.len() {
            return;
        }
        let start = if is_compared {
            value
        } else {
            constructor_argument(bytes, value).unwrap_or(value)
        };
        // Every literal has one of these among its first three bytes, and most values are none.
        if !bytes[start..]
            .iter()
            .take(3)
            .any(|byte| b"\"'#\\`".contains(byte))
        {
            continue;
        }
        let is_sensitive = if is_compared {
            let name_end = skip_blanks_back(bytes, equals - usize::from(negated), floor);
            match_sensitive_key_back(bytes, name_end, floor).is_some()
        } else {
            is_sensitive_declaration(bytes, floor, equals)
        };
        if !is_sensitive {
            continue;
        }
        let literal = if start > value {
            constructed_literal(text, value, start, with_open.then_some(&mut ends))
        } else {
            let end = if with_open {
                ends.any(text, start)
            } else {
                string_literal_end(text, start)
            };
            end.filter(|&end| !is_template(&bytes[start..end]))
        };
        let Some(end) = literal else {
            continue;
        };
        let inside = literal_text(&bytes[start..end]);
        if (is_compared && looks_generated(inside, 8)) || (!is_compared && inside.len() >= 2) {
            each(start, end);
        }
        floor = end;
        search_from = end;
    }
}

/// The words that set a name to the value after it. The first one follows a `#`.
const DIRECTIVES: [&[u8]; 4] = [b"define", b"ENV", b"setx", b"setenv"];

/// Calls `each(start, end)` for the value of a sensitive name in a line of the form
/// `#define DB_PASSWORD "..."` in C, `ENV DB_PASSWORD ...` in a Dockerfile, `setx DB_PASSWORD ...` in
/// a Windows script or `setenv DB_PASSWORD ...` in a C shell. A literal must hold at least two
/// bytes; before that condition, equivalent to the reference pattern in its test.
pub(super) fn each_directive_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    if DIRECTIVES
        .iter()
        .all(|word| memmem::find(bytes, word).is_none())
    {
        return;
    }
    let mut line = 0usize;
    while line < bytes.len() {
        let mut next = line;
        if let Some((start, end)) = directive_value(bytes, line) {
            if !matches!(bytes[start], b'"' | b'\'') || literal_text(&bytes[start..end]).len() >= 2
            {
                each(start, end);
            }
            next = end;
        }
        match memchr::memchr(b'\n', &bytes[next..]) {
            Some(offset) => line = next + offset + 1,
            None => return,
        }
    }
}

/// The value of the sensitive name that the directive on the line at `line` sets.
fn directive_value(bytes: &[u8], line: usize) -> Option<(usize, usize)> {
    // Where the word after at least one blank starts.
    let next_word =
        |at: usize| Some(skip_blanks(bytes, at)).filter(|&word| word > at && word < bytes.len());
    let first = skip_blanks(bytes, line);
    let is_define = bytes.get(first) == Some(&b'#');
    let (keyword, words) = if is_define {
        (skip_blanks(bytes, first + 1), &DIRECTIVES[..1])
    } else {
        (first, &DIRECTIVES[1..])
    };
    let word = words
        .iter()
        .find(|word| bytes[keyword..].starts_with(word))?;
    let name = next_word(keyword + word.len())?;
    let name_length = bytes[name..]
        .iter()
        .take_while(|&&byte| is_key_byte(byte))
        .count();
    let name_end = name + name_length;
    let start = next_word(name_end)?;
    match_sensitive_key_back(bytes, name_end, name)?;
    if let Some(end) = single_literal_end(bytes, start) {
        return Some((start, end));
    }
    // A bracket starts a value that is already redacted.
    if is_define || b"$<{[".contains(&bytes[start]) {
        return None;
    }
    let length = bytes[start..]
        .iter()
        .take_while(|&&byte| !byte.is_ascii_whitespace() && !b"\"'`".contains(&byte))
        .count();
    let end = start + length;
    // One word: `ENV PASSWORD must be set` is a sentence.
    let rest = &bytes[skip_blanks(bytes, end)..];
    let ends_line = matches!(rest, [] | [b'\n', ..] | [b'\r'] | [b'\r', b'\n', ..]);
    (length > 0 && ends_line).then_some((start, end))
}

/// How a client takes its password, with the letter of the flag.
#[derive(Clone, Copy)]
enum ClientFlag {
    /// `mysql -u root -phunter2`: `-p` with a space after it asks for the password.
    Glued(u8),
    /// `redis-cli -h cache -a hunter2`.
    Spaced(u8),
    /// `sshpass -p hunter2 ssh host`: later flags belong to the command it runs.
    First(u8),
}

/// The commands that take a password with a short flag. A longer name comes before its start.
const CLIENTS: &[(&str, ClientFlag)] = &[
    ("mysqldump", ClientFlag::Glued(b'p')),
    ("mysqladmin", ClientFlag::Glued(b'p')),
    ("mysql", ClientFlag::Glued(b'p')),
    ("mariadb-dump", ClientFlag::Glued(b'p')),
    ("mariadb-admin", ClientFlag::Glued(b'p')),
    ("mariadb", ClientFlag::Glued(b'p')),
    ("sshpass", ClientFlag::First(b'p')),
    ("redis-cli", ClientFlag::Spaced(b'a')),
    ("mongosh", ClientFlag::Spaced(b'p')),
    ("mongodump", ClientFlag::Spaced(b'p')),
    ("mongorestore", ClientFlag::Spaced(b'p')),
    ("mongo", ClientFlag::Spaced(b'p')),
    ("docker login", ClientFlag::Spaced(b'p')),
    ("podman login", ClientFlag::Spaced(b'p')),
    ("docker.exe login", ClientFlag::Spaced(b'p')),
    ("podman.exe login", ClientFlag::Spaced(b'p')),
    ("sqlcmd", ClientFlag::Spaced(b'P')),
];

static CLIENT_NAMES: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .ascii_case_insensitive(true)
        .build(CLIENTS.iter().map(|&(name, _)| name))
        .expect("fixed literal client names")
});

/// Calls `each(start, end)` for the password given to a database, registry or SSH client with a
/// short flag, as in `mysql -phunter2`, `sshpass -p hunter2` or `docker login -p hunter2`. As with
/// the values of long flags, a bare one counts only when it looks generated, so
/// `find . -name mysql -print` and `docker run --name mysql -p3306:3306` stay readable. Before that
/// condition, equivalent to the reference pattern in its test.
pub(super) fn each_client_password(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    // How far the text is known to hold no further value for each kind of flag, so that a command
    // repeated on one line is not searched to its end every time.
    let mut searched = [0usize; CLIENTS.len()];
    while let Some(found) = CLIENT_NAMES.find(Input::new(text).range(search_from..)) {
        let at = found.end();
        search_from = at;
        if found.start() > 0 && is_key_byte(bytes[found.start() - 1]) {
            continue;
        }
        let Some(at) = arguments_start(bytes, at) else {
            continue;
        };
        let client = found.pattern().as_usize();
        let searched = &mut searched[client];
        let value = match CLIENTS[client].1 {
            ClientFlag::First(letter) => {
                let flag = skip_blanks(bytes, at);
                if bytes[flag..].starts_with(&[b'-', letter]) {
                    client_value(bytes, skip_blanks(bytes, flag + 2))
                } else {
                    None
                }
            }
            ClientFlag::Glued(letter) => flag_value(bytes, at, searched, letter, false),
            ClientFlag::Spaced(letter) => flag_value(bytes, at, searched, letter, true),
        };
        let Some((start, end)) = value else {
            continue;
        };
        let value = &bytes[start..end];
        let is_code = value.iter().any(|byte| b"$<>{}(".contains(byte));
        if matches!(value[0], b'"' | b'\'') || (looks_generated(value, 6) && !is_code) {
            each(start, end);
        }
        search_from = end;
    }
}

/// The value of the first `-letter` flag that has one in the command at `at`, which runs to `;`,
/// `|`, `&` or the end of its line, or of the lines it continues on. `searched` is how
/// far earlier calls looked without finding one.
fn flag_value(
    bytes: &[u8],
    at: usize,
    searched: &mut usize,
    letter: u8,
    is_spaced: bool,
) -> Option<(usize, usize)> {
    if at < *searched {
        return None;
    }
    let mut next = at;
    while let Some(offset) = bytes[next..]
        .iter()
        .position(|byte| b"-\n;|&".contains(byte))
    {
        let found = next + offset;
        let before = &bytes[at..found];
        next = found + 1;
        if bytes[found] == b'-' {
            let follows_blank = matches!(before.last(), Some(b' ' | b'\t' | b'\n'));
            if !follows_blank || bytes.get(next) != Some(&letter) {
                continue;
            }
            let glued = next + 1;
            let start = if is_spaced {
                skip_blanks(bytes, glued)
            } else {
                glued
            };
            if (start > glued) == is_spaced
                && let Some(value) = client_value(bytes, start)
            {
                return Some(value);
            }
        } else if bytes[found] != b'\n' || !continues(before) {
            *searched = found;
            return None;
        }
    }
    *searched = bytes.len();
    None
}

/// The quoted or bare value at `start`, unless it is a variable or a placeholder such as
/// `<password>`.
fn client_value(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let is_reference = |byte: u8| b"$<{".contains(&byte);
    let first = *bytes.get(start)?;
    if matches!(first, b'"' | b'\'') {
        let inside = *bytes.get(start + 1)?;
        let end = close_on_line(bytes, start + 1, first)?;
        return (inside != first && !is_reference(inside)).then_some((start, end));
    }
    let length = bytes[start..]
        .iter()
        .take_while(|&&byte| !byte.is_ascii_whitespace() && !b"\"'`;|&)\\".contains(&byte))
        .count();
    (length > 0 && !is_reference(first)).then_some((start, start + length))
}

/// Calls `each(start, end)` for the default of a sensitive setting in a shell or Spring expansion, as
/// in `${DB_PASSWORD:-hunter2}` or `${db.password:hunter2}`. After a lone `:` it must start with a
/// letter or digit and hold more than digits, since `${TOKEN:0:8}` cuts a string and `${token:>8}`
/// formats one. Before those conditions, equivalent to the reference pattern in its test.
pub(super) fn each_expansion_default(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = memmem::find(&bytes[search_from..], b"${") {
        let name = search_from + offset + 2;
        let name_end = name
            + bytes[name..]
                .iter()
                .take_while(|&&byte| is_key_byte(byte))
                .count();
        search_from = name_end;
        if bytes.get(name_end) != Some(&b':')
            || match_sensitive_key_back(bytes, name_end, name).is_none()
        {
            continue;
        }
        let is_shell = matches!(bytes.get(name_end + 1), Some(b'-' | b'='));
        let start = name_end + 1 + usize::from(is_shell);
        let end = start
            + bytes[start..]
                .iter()
                .take_while(|&&byte| !byte.is_ascii_whitespace() && !b"\"'`${}<".contains(&byte))
                .count();
        search_from = end;
        if start == end || bytes.get(end) != Some(&b'}') {
            continue;
        }
        let value = &bytes[start..end];
        let is_value = value[0].is_ascii_alphanumeric()
            && !value
                .iter()
                .all(|byte| byte.is_ascii_digit() || *byte == b':');
        if is_shell || is_value {
            each(start, end);
        }
    }
}

/// Calls `each(start, end)` for a generated string literal that a sensitive setting falls back to:
/// `process.env.DB_PASSWORD || "..."`, `env["API_KEY"] ?? "..."`, or `getenv("TOKEN") ?: "..."`.
/// Before that condition, equivalent to the reference pattern in its test.
pub(super) fn each_operator_default(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'|', b'?', &bytes[search_from..]) {
        let operator = search_from + offset;
        search_from = operator + 1;
        if !matches!(
            bytes[operator..],
            [b'|', b'|', ..] | [b'?', b'?' | b':', ..]
        ) {
            continue;
        }
        search_from = operator + 2;
        let start = skip_ws_fwd(text, operator + 2);
        if let Some(end) = default_literal(bytes, floor, operator, start, each) {
            floor = end;
            search_from = end;
        }
    }
}

/// [`each_operator_default`] for Python and Ruby: `os.environ.get("DB_PASSWORD") or "..."`.
pub(super) fn each_or_default(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memmem::find(&bytes[search_from..], b" or ") {
        let operator = search_from + offset;
        search_from = operator + 3;
        let start = skip_blanks(bytes, operator + 4);
        if let Some(end) = default_literal(bytes, floor, operator, start, each) {
            floor = end;
            search_from = end;
        }
    }
}

/// Reports the literal at `start` if it looks generated and a sensitive name, or the lookup of one,
/// ends at `operator`. Returns the end of the literal after such a name.
fn default_literal(
    bytes: &[u8],
    floor: usize,
    operator: usize,
    start: usize,
    each: &mut dyn FnMut(usize, usize),
) -> Option<usize> {
    // Most values are no literal, which is quicker to see than a name.
    if !matches!(bytes.get(start), Some(b'"' | b'\'')) {
        return None;
    }
    let mut name_end = skip_blanks_back(bytes, operator, floor);
    for closing in [&b")]"[..], &b"\"'"[..]] {
        if name_end > floor && closing.contains(&bytes[name_end - 1]) {
            name_end -= 1;
        }
    }
    match_sensitive_key_back(bytes, name_end, floor)?;
    let end = single_literal_end(bytes, start)?;
    if looks_generated(literal_text(&bytes[start..end]), 8) {
        each(start, end);
    }
    Some(end)
}

/// Calls `each(start, end)` for a generated string literal that is the first argument of a call or
/// constructor with a sensitive name: `setPassword("...")` or `std::string password{"..."}`. Text for
/// people (`ask_password("Your password: ")`) stays readable. Before that condition, equivalent to
/// the reference pattern in its test.
pub(super) fn each_call_secret(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'(', b'{', &bytes[search_from..]) {
        let open = search_from + offset;
        let start = open + 1;
        search_from = start;
        if !matches!(bytes.get(start), Some(b'"' | b'\''))
            || match_sensitive_key_back(bytes, open, floor).is_none()
        {
            continue;
        }
        let Some(end) = string_literal_end(text, start) else {
            continue;
        };
        if looks_generated(literal_text(&bytes[start..end]), 8) {
            each(start, end);
        }
        floor = end;
        search_from = end;
    }
}

/// Calls `each(start, end)` for the value of a setting that is given as a name and a value: a
/// container's environment in Kubernetes (`- name: DB_PASSWORD` and `value: ...` on the next line)
/// or `{"name": "DB_PASSWORD", "value": "..."}` in a task definition, also with `key`. A quoted
/// `value` needs a string literal; an empty one does not count. Before that condition, equivalent to
/// the reference pattern in its test.
pub(super) fn each_named_value(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let is_quote = |at: usize| matches!(bytes.get(at), Some(b'"' | b'\''));
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr(b':', &bytes[search_from..]) {
        let colon = search_from + offset;
        search_from = colon + 1;
        let label_end = skip_blanks_back(bytes, colon, floor);
        let label_end = label_end - usize::from(label_end > floor && is_quote(label_end - 1));
        let is_name = [&b"name"[..], b"key"].iter().any(|label| {
            label_end
                .checked_sub(label.len())
                .filter(|&start| start >= floor)
                .is_some_and(|start| {
                    bytes[start..label_end].eq_ignore_ascii_case(label)
                        && (start == 0 || !is_ascii_word_u(bytes[start - 1]))
                })
        });
        if !is_name {
            continue;
        }
        let name = skip_blanks(bytes, colon + 1);
        let name = name + usize::from(is_quote(name));
        let name_end = name
            + bytes[name..]
                .iter()
                .take_while(|&&byte| is_key_byte(byte))
                .count();
        search_from = name_end;
        if match_sensitive_key_back(bytes, name_end, name).is_none() {
            continue;
        }
        let Some((start, end)) = value_after_name(text, name_end) else {
            continue;
        };
        if !is_quote(start) || !is_empty_literal(&bytes[start..end]) {
            each(start, end);
        }
        floor = end;
        search_from = end;
    }
}

/// The value of the `value` entry that follows a name ending at `name_end`.
fn value_after_name(text: &str, name_end: usize) -> Option<(usize, usize)> {
    const VALUE: &[u8] = b"value";
    let bytes = text.as_bytes();
    let is_quote = |at: usize| matches!(bytes.get(at), Some(b'"' | b'\''));
    let closed = name_end + usize::from(is_quote(name_end));
    let mut label = skip_ws_fwd(text, closed);
    if bytes.get(label) == Some(&b',') {
        label = skip_ws_fwd(text, label + 1);
    } else if label == closed {
        return None;
    }
    let is_quoted = is_quote(label);
    let label_end = label + usize::from(is_quoted) + VALUE.len();
    if !bytes
        .get(label_end - VALUE.len()..label_end)?
        .eq_ignore_ascii_case(VALUE)
        || (is_quoted && !is_quote(label_end))
    {
        return None;
    }
    let colon = skip_blanks(bytes, label_end + usize::from(is_quoted));
    if bytes.get(colon) != Some(&b':') {
        return None;
    }
    let start = skip_blanks(bytes, colon + 1);
    let first = *bytes.get(start)?;
    if is_quote(start) {
        return close_unescaped(bytes, start + 1, first).map(|end| (start, end));
    }
    // A reference (`$(OTHER)`, `{{ .Values.x }}`, `*anchor`), a block or a comment.
    if is_quoted || first.is_ascii_whitespace() || b"$<{[&*|>#!`".contains(&first) {
        return None;
    }
    // The rest of the line up to a comment.
    let line = memchr::memchr(b'\n', &bytes[start..]).map_or(bytes.len(), |at| start + at);
    let comment = memchr::memchr_iter(b'#', &bytes[start..line])
        .map(|at| start + at)
        .find(|&at| matches!(bytes[at - 1], b' ' | b'\t'))
        .unwrap_or(line);
    Some((start, start + bytes[start..comment].trim_ascii_end().len()))
}

/// Calls `each(start, end)` for the password in an SQL statement: `IDENTIFIED BY '...'`,
/// `PASSWORD '...'` in upper case, or `password '...'` after `with`, `encrypted` or `login`. Prose has
/// other words there (`the password 'abc' is too short`). Oracle puts the password after
/// `IDENTIFIED BY` in double quotes; there it must start with a letter or digit, since the quote may
/// also end a string of the language around it (`"... IDENTIFIED BY " + password`). A placeholder such as `'%s'` or
/// `'{password}'` does not count. Before that condition, equivalent to the reference pattern in its
/// test.
pub(super) fn each_sql_password(text: &str, each: &mut dyn FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let mut floor = 0usize;
    let mut search_from = 0usize;
    while let Some(offset) = memchr::memchr2(b'\'', b'"', &bytes[search_from..]) {
        let start = search_from + offset;
        search_from = start + 1;
        let quote = bytes[start];
        let Some(&first) = bytes.get(start + 1) else {
            return;
        };
        let is_value = if quote == b'"' {
            first.is_ascii_alphanumeric()
        } else {
            !first.is_ascii_whitespace() && !b"'$%:{?<@".contains(&first)
        };
        if !is_value || !names_sql_password(bytes, floor, start) {
            continue;
        }
        let Some(end) = close_unescaped(bytes, start + 1, quote) else {
            continue;
        };
        each(start, end);
        floor = end;
        search_from = end;
    }
}

/// Whether the words before `at`, on its line and after `floor`, introduce a password in SQL.
fn names_sql_password(bytes: &[u8], floor: usize, at: usize) -> bool {
    // Enough for `identified with <plugin> by`.
    const MAX_WORDS: usize = 96;
    let end = skip_blanks_back(bytes, at, floor);
    // Nearly every quote follows something else.
    if end == at || end == floor || !matches!(bytes[end - 1], b'y' | b'Y' | b'd' | b'D') {
        return false;
    }
    let from = floor.max(end.saturating_sub(MAX_WORDS));
    let line = memchr::memrchr(b'\n', &bytes[from..end]).map_or(from, |newline| from + newline + 1);
    let mut words = bytes[line..end]
        .rsplit(|byte| matches!(byte, b' ' | b'\t'))
        .filter(|word| !word.is_empty());
    let last = words.next().unwrap_or_default();
    if last.eq_ignore_ascii_case(b"by") {
        return words
            .take(3)
            .any(|word| word.eq_ignore_ascii_case(b"identified"));
    }
    if bytes[at] == b'"' {
        return false;
    }
    last == b"PASSWORD"
        || (last.eq_ignore_ascii_case(b"password")
            && words.next().is_some_and(|word| {
                [&b"with"[..], b"encrypted", b"login"]
                    .iter()
                    .any(|known| word.eq_ignore_ascii_case(known))
            }))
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

/// The PowerShell cmdlet that takes a password as text.
const SECURE_STRING: &[u8] = b"ConvertTo-SecureString";

/// Calls `each(start, end)` for the quoted text given to PowerShell's
/// `ConvertTo-SecureString "..." -AsPlainText`, also after up to four flags. Text that starts with a
/// variable does not count. Before that condition, equivalent to the reference pattern in its test.
pub(super) fn each_secure_string(text: &str, each: &mut dyn FnMut(usize, usize)) {
    const MAX_FLAGS: usize = 4;
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = memmem::find(&bytes[search_from..], SECURE_STRING) {
        let name_end = search_from + offset + SECURE_STRING.len();
        search_from = name_end;
        let mut start = skip_blanks(bytes, name_end);
        if start == name_end {
            continue;
        }
        for _ in 0..MAX_FLAGS {
            if bytes.get(start) != Some(&b'-') {
                break;
            }
            let flag = bytes[start + 1..]
                .iter()
                .take_while(|byte| byte.is_ascii_alphabetic())
                .count();
            let flag_end = start + 1 + flag;
            let next = skip_blanks(bytes, flag_end);
            if flag == 0 || next == flag_end {
                break;
            }
            start = next;
        }
        let Some(&quote @ (b'"' | b'\'')) = bytes.get(start) else {
            continue;
        };
        let Some(end) = close_on_line(bytes, start + 1, quote) else {
            continue;
        };
        if !matches!(bytes[start + 1], b'$' | b'"' | b'\'') {
            each(start, end);
        }
        search_from = end;
    }
}
