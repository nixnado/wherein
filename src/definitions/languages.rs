// SPDX-License-Identifier: Apache-2.0

//! Line scanners for additional programming, schema, query and infrastructure languages.
//!
//! Each scanner operates directly on one raw line slice (`&[u8]`) with zero allocations and zero
//! regular expressions, favouring precision so control-flow statements and ordinary calls are not
//! misread as definitions.

use super::{
    eat_keyword_boundary, eat_keyword_ws, is_ascii_ident_continue, is_ascii_ident_start,
    read_ascii_ident, read_word_tail, skip_ws,
};

/// Consumes an ASCII keyword case-insensitively followed by at least one horizontal whitespace
/// character. `word_lower` must be lowercase ASCII.
#[inline(always)]
fn eat_keyword_ws_ci(line: &[u8], at: usize, word_lower: &[u8]) -> Option<usize> {
    let slice = line.get(at..at + word_lower.len())?;
    if !slice.eq_ignore_ascii_case(word_lower) {
        return None;
    }
    let after = at + word_lower.len();
    let next = skip_ws(line, after);
    (next > after).then_some(next)
}

/// Skips balanced `<...>` generic brackets starting at `at`, returning the index after the closing
/// `>` or `None` if unbalanced.
fn skip_angles(line: &[u8], at: usize) -> Option<usize> {
    if line.get(at) != Some(&b'<') {
        return None;
    }
    let mut depth = 0u32;
    for (offset, &byte) in line[at..].iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Reads an ASCII identifier starting at `at`, optionally followed by extra allowed characters
/// (such as `?` or `!` in Ruby/Elixir), returning `(slice, end)`.
#[inline]
fn read_ident_span(line: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let ident = read_ascii_ident(line, at)?;
    Some((ident, at + ident.len()))
}

/// Reads an identifier quoted with `"` starting at `at` (e.g. `"bucket_name"` in HCL).
fn read_quoted(line: &[u8], at: usize) -> Option<(&[u8], usize)> {
    if line.get(at) != Some(&b'"') {
        return None;
    }
    let close = memchr::memchr(b'"', &line[at + 1..])?;
    if close == 0 {
        return None;
    }
    let end = at + 1 + close;
    Some((&line[at + 1..end], end + 1))
}

/// Words that look like `word(` in C-family languages but are control flow or operators, never
/// function or method names.
fn is_c_family_control(word: &[u8]) -> bool {
    matches!(
        word,
        b"if"
            | b"else"
            | b"for"
            | b"foreach"
            | b"while"
            | b"do"
            | b"switch"
            | b"case"
            | b"catch"
            | b"try"
            | b"finally"
            | b"return"
            | b"throw"
            | b"new"
            | b"delete"
            | b"sizeof"
            | b"alignof"
            | b"typeof"
            | b"nameof"
            | b"decltype"
            | b"static_assert"
            | b"synchronized"
            | b"lock"
            | b"using"
            | b"fixed"
            | b"checked"
            | b"unchecked"
            | b"super"
            | b"this"
            | b"co_await"
            | b"co_return"
            | b"co_yield"
    )
}

/// Extracts `Name` from a method/function header `ReturnType Name(` starting at `at`.
/// Rejects assignments, member calls, string literals and control-flow keywords before `(`.
fn scan_method_before_paren(line: &[u8], at: usize, allow_no_return_type: bool) -> Option<&[u8]> {
    let paren = memchr::memchr(b'(', &line[at..])?;
    if paren == 0 {
        return None;
    }
    let before = &line[at..at + paren];
    // Trim trailing whitespace before `(` and optional generic method params `<T>` (C#/C++).
    let mut end = before.len();
    while end > 0 && matches!(before[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    if before[end - 1] == b'>' {
        // Walk back past balanced `<...>` attached to the method name (e.g. `Foo<T>(`).
        let mut depth = 0u32;
        let mut pos = end;
        while pos > 0 {
            pos -= 1;
            match before[pos] {
                b'>' => depth += 1,
                b'<' => {
                    depth -= 1;
                    if depth == 0 {
                        end = pos;
                        break;
                    }
                }
                _ => {}
            }
        }
        while end > 0 && matches!(before[end - 1], b' ' | b'\t') {
            end -= 1;
        }
        if end == 0 {
            return None;
        }
    }
    // Walk back across the identifier name right before `(`.
    let mut name_start = end;
    while name_start > 0 && is_ascii_ident_continue(before[name_start - 1]) {
        name_start -= 1;
    }
    let name = &before[name_start..end];
    if name.is_empty() || !is_ascii_ident_start(name[0]) || is_c_family_control(name) {
        return None;
    }
    // Check everything before the name: reject expressions/calls/assignments/comments.
    let prefix = &before[..name_start];
    let mut prefix_end = prefix.len();
    while prefix_end > 0 && matches!(prefix[prefix_end - 1], b' ' | b'\t') {
        prefix_end -= 1;
    }
    // Allow C++ `Class::method(` qualifier immediately before the name.
    if prefix_end >= 2 && &prefix[prefix_end - 2..prefix_end] == b"::" {
        let mut qual = prefix_end - 2;
        while qual > 0
            && (is_ascii_ident_continue(prefix[qual - 1])
                || matches!(prefix[qual - 1], b':' | b'<' | b'>' | b',' | b' '))
        {
            // Stop at a space outside `<...>` once we passed the qualifier type.
            if prefix[qual - 1] == b' ' {
                break;
            }
            qual -= 1;
        }
        prefix_end = qual;
        while prefix_end > 0 && matches!(prefix[prefix_end - 1], b' ' | b'\t') {
            prefix_end -= 1;
        }
    }
    let prefix = &prefix[..prefix_end];
    if prefix.is_empty() {
        return allow_no_return_type.then_some(name);
    }
    // Reject operators and punctuation that indicate a call or assignment rather than a return
    // type (e.g. `x = foo(`, `obj.bar(`, `a + foo(`, `ptr->baz(`, `"str" foo(`).
    for &byte in prefix {
        if matches!(
            byte,
            b'=' | b';'
                | b'"'
                | b'\''
                | b'+'
                | b'-'
                | b'/'
                | b'!'
                | b'|'
                | b'^'
                | b'%'
                | b'{'
                | b'}'
                | b'('
                | b')'
        ) {
            return None;
        }
    }
    // Require the prefix to start with a word or generic `<...>` (a real return type or modifier),
    // not `.` or a digit.
    let first = prefix[0];
    if !(is_ascii_ident_start(first) || first == b'<') {
        return None;
    }
    // A bare `return foo(` or `throw Foo(` or `else foo(` is not a definition.
    let first_word_end = prefix
        .iter()
        .position(|&b| !is_ascii_ident_continue(b))
        .unwrap_or(prefix.len());
    let first_word = &prefix[..first_word_end];
    if is_c_family_control(first_word) {
        return None;
    }
    Some(name)
}

/// Java (`.java`): types (`class`, `interface`, `enum`, `record`, `@interface`), constructors and
/// methods with at least one declaration modifier.
pub(super) fn scan_java(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if matches!(first, b'/' | b'*' | b'{' | b'}' | b';') {
        return None;
    }
    // Consume zero or more Java modifiers.
    let mut had_modifier = false;
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'p' => eat_keyword_ws(line, at, b"public")
                .or_else(|| eat_keyword_ws(line, at, b"protected"))
                .or_else(|| eat_keyword_ws(line, at, b"private")),
            b's' => eat_keyword_ws(line, at, b"static")
                .or_else(|| eat_keyword_ws(line, at, b"sealed"))
                .or_else(|| eat_keyword_ws(line, at, b"synchronized"))
                .or_else(|| eat_keyword_ws(line, at, b"strictfp")),
            b'a' => eat_keyword_ws(line, at, b"abstract"),
            b'f' => eat_keyword_ws(line, at, b"final"),
            b'n' => eat_keyword_ws(line, at, b"non-sealed")
                .or_else(|| eat_keyword_ws(line, at, b"native")),
            b'd' => eat_keyword_ws(line, at, b"default"),
            _ => None,
        };
        if let Some(after) = next {
            had_modifier = true;
            at = after;
        } else {
            break;
        }
    }
    // Type definitions: `class`, `interface`, `enum`, `record`, `@interface`.
    let after_type = match line.get(at).copied() {
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b'i') => eat_keyword_ws(line, at, b"interface"),
        Some(b'e') => eat_keyword_ws(line, at, b"enum"),
        Some(b'r') => eat_keyword_ws(line, at, b"record"),
        Some(b'@') => eat_keyword_ws(line, at, b"@interface"),
        _ => None,
    };
    if let Some(after) = after_type {
        return read_ascii_ident(line, after);
    }
    // Methods and constructors: require at least one modifier so ordinary calls are never matched.
    if !had_modifier {
        return None;
    }
    if line.get(at) == Some(&b'<')
        && let Some(after) = skip_angles(line, at)
    {
        at = skip_ws(line, after);
    }
    scan_method_before_paren(line, at, true)
}

/// Kotlin (`.kt`, `.kts`): `fun` (including extension functions `Type.name`), `class`, `interface`,
/// `object`, `typealias`, and `const val`.
pub(super) fn scan_kotlin(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(
        first,
        b'p' | b'i' | b'o' | b'f' | b'a' | b's' | b'd' | b'v' | b'e' | b'c' | b't' | b'n' | b'l'
    ) {
        return None;
    }
    let mut is_const = false;
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'p' => eat_keyword_ws(line, at, b"public")
                .or_else(|| eat_keyword_ws(line, at, b"private"))
                .or_else(|| eat_keyword_ws(line, at, b"protected")),
            b'i' => eat_keyword_ws(line, at, b"internal")
                .or_else(|| eat_keyword_ws(line, at, b"inline"))
                .or_else(|| eat_keyword_ws(line, at, b"inner"))
                .or_else(|| eat_keyword_ws(line, at, b"infix")),
            b'o' => eat_keyword_ws(line, at, b"override")
                .or_else(|| eat_keyword_ws(line, at, b"open"))
                .or_else(|| eat_keyword_ws(line, at, b"operator")),
            b'f' => eat_keyword_ws(line, at, b"final"),
            b'a' => eat_keyword_ws(line, at, b"abstract")
                .or_else(|| eat_keyword_ws(line, at, b"annotation"))
                .or_else(|| eat_keyword_ws(line, at, b"actual")),
            b's' => {
                eat_keyword_ws(line, at, b"sealed").or_else(|| eat_keyword_ws(line, at, b"suspend"))
            }
            b'd' => eat_keyword_ws(line, at, b"data"),
            b'v' => eat_keyword_ws(line, at, b"value"),
            b'e' => eat_keyword_ws(line, at, b"enum")
                .or_else(|| eat_keyword_ws(line, at, b"external"))
                .or_else(|| eat_keyword_ws(line, at, b"expect")),
            b'c' => {
                if let Some(after) = eat_keyword_ws(line, at, b"const") {
                    is_const = true;
                    Some(after)
                } else {
                    eat_keyword_ws(line, at, b"companion")
                        .or_else(|| eat_keyword_ws(line, at, b"crossinline"))
                }
            }
            b't' => eat_keyword_ws(line, at, b"tailrec"),
            b'n' => eat_keyword_ws(line, at, b"noinline"),
            b'l' => eat_keyword_ws(line, at, b"lateinit"),
            _ => None,
        };
        if let Some(after) = next {
            at = after;
        } else {
            break;
        }
    }
    if let Some(after) = eat_keyword_ws(line, at, b"fun") {
        let mut pos = after;
        if line.get(pos) == Some(&b'<')
            && let Some(end) = skip_angles(line, pos)
        {
            pos = skip_ws(line, end);
        }
        // Handle extension receivers such as `List<T>.secondOrNull(`.
        let header_end =
            memchr::memchr(b'(', &line[pos..]).map_or(line.len(), |offset| pos + offset);
        let header = &line[pos..header_end];
        let name_at = memchr::memrchr(b'.', header).map_or(pos, |dot| pos + dot + 1);
        return read_ascii_ident(line, name_at);
    }
    let after_kw = match line.get(at).copied() {
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b'i') => eat_keyword_ws(line, at, b"interface"),
        Some(b'o') => eat_keyword_ws(line, at, b"object"),
        Some(b't') => eat_keyword_ws(line, at, b"typealias"),
        Some(b'v') if is_const => eat_keyword_ws(line, at, b"val"),
        _ => None,
    }?;
    read_ascii_ident(line, after_kw)
}

/// C# (`.cs`): namespaces, types (`class`, `struct`, `interface`, `enum`, `record`, `delegate`),
/// and methods with a declaration modifier.
pub(super) fn scan_csharp(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if matches!(first, b'/' | b'*' | b'[' | b'{' | b'}' | b';' | b'#') {
        return None;
    }
    if let Some(after) = eat_keyword_ws(line, at, b"namespace") {
        return read_ascii_ident(line, after);
    }
    let mut had_modifier = false;
    while let Some(&byte) = line.get(at) {
        let next =
            match byte {
                b'p' => eat_keyword_ws(line, at, b"public")
                    .or_else(|| eat_keyword_ws(line, at, b"private"))
                    .or_else(|| eat_keyword_ws(line, at, b"protected"))
                    .or_else(|| eat_keyword_ws(line, at, b"partial")),
                b'i' => eat_keyword_ws(line, at, b"internal"),
                b's' => eat_keyword_ws(line, at, b"static")
                    .or_else(|| eat_keyword_ws(line, at, b"sealed")),
                b'r' => eat_keyword_ws(line, at, b"readonly")
                    .or_else(|| eat_keyword_ws(line, at, b"ref"))
                    .or_else(|| eat_keyword_ws(line, at, b"required")),
                b'a' => eat_keyword_ws(line, at, b"abstract")
                    .or_else(|| eat_keyword_ws(line, at, b"async")),
                b'v' => eat_keyword_ws(line, at, b"virtual")
                    .or_else(|| eat_keyword_ws(line, at, b"volatile")),
                b'o' => eat_keyword_ws(line, at, b"override"),
                b'e' => eat_keyword_ws(line, at, b"extern"),
                b'u' => eat_keyword_ws(line, at, b"unsafe"),
                b'n' => eat_keyword_ws(line, at, b"new"),
                b'f' => eat_keyword_ws(line, at, b"file"),
                _ => None,
            };
        if let Some(after) = next {
            had_modifier = true;
            at = after;
        } else {
            break;
        }
    }
    if let Some(after) = eat_keyword_ws(line, at, b"record") {
        let after = eat_keyword_ws(line, after, b"class")
            .or_else(|| eat_keyword_ws(line, after, b"struct"))
            .unwrap_or(after);
        return read_ascii_ident(line, after);
    }
    let after_type = match line.get(at).copied() {
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b's') => eat_keyword_ws(line, at, b"struct"),
        Some(b'i') => eat_keyword_ws(line, at, b"interface"),
        Some(b'e') => eat_keyword_ws(line, at, b"enum"),
        _ => None,
    };
    if let Some(after) = after_type {
        return read_ascii_ident(line, after);
    }
    if let Some(after) = eat_keyword_ws(line, at, b"delegate") {
        return scan_method_before_paren(line, after, false);
    }
    if !had_modifier {
        return None;
    }
    scan_method_before_paren(line, at, true)
}

/// C and C++ (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`): `#define`, `struct`,
/// `union`, `enum`, `class`, `namespace`, `concept`, `using Name =`, and function headers.
pub(super) fn scan_ccpp(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if first == b'#' {
        let after_hash = skip_ws(line, at + 1);
        let after_define = eat_keyword_ws(line, after_hash, b"define")?;
        return read_ascii_ident(line, after_define);
    }
    if matches!(first, b'/' | b'*' | b'{' | b'}' | b';' | b')' | b']') {
        return None;
    }
    // Optional single-line `template<...>` prefix.
    if first == b't'
        && let Some(after_tpl) = eat_keyword_boundary(line, at, b"template")
    {
        let ws = skip_ws(line, after_tpl);
        if let Some(after_angles) = skip_angles(line, ws) {
            at = skip_ws(line, after_angles);
        }
    }
    // `using Alias = ...;` (excludes `using namespace ...`).
    if let Some(after) = eat_keyword_ws(line, at, b"using") {
        if eat_keyword_ws(line, after, b"namespace").is_some() {
            return None;
        }
        let (name, end) = read_ident_span(line, after)?;
        let eq = skip_ws(line, end);
        if line.get(eq) == Some(&b'=') {
            return Some(name);
        }
        return None;
    }
    // `typedef struct/union/enum Name {` or plain `struct/class/union/enum/namespace/concept Name`.
    let typedef_at = eat_keyword_ws(line, at, b"typedef");
    let check_at = typedef_at.unwrap_or(at);
    let after_type = match line.get(check_at).copied() {
        Some(b's') => eat_keyword_ws(line, check_at, b"struct"),
        Some(b'c') => eat_keyword_ws(line, check_at, b"class")
            .or_else(|| eat_keyword_ws(line, check_at, b"concept")),
        Some(b'u') => eat_keyword_ws(line, check_at, b"union"),
        Some(b'n') => eat_keyword_ws(line, check_at, b"namespace"),
        Some(b'e') => eat_keyword_ws(line, check_at, b"enum").map(|after| {
            eat_keyword_ws(line, after, b"class")
                .or_else(|| eat_keyword_ws(line, after, b"struct"))
                .unwrap_or(after)
        }),
        _ => None,
    };
    if let Some(after) = after_type {
        // Distinguish type definitions (`struct Foo {`, `class Foo : Base`, `namespace foo {`)
        // from local variable declarations (`struct stat st;`, `enum Color c = RED;`).
        if let Some((name, end)) = read_ident_span(line, after) {
            let rest = skip_ws(line, end);
            let is_def = typedef_at.is_some()
                || rest == line.len()
                || matches!(line[rest], b'{' | b':' | b'=' | b'f');
            if is_def {
                return Some(name);
            }
        }
    }
    // Function definitions and prototypes: `ReturnType [Class::]name(...)`.
    scan_method_before_paren(line, at, false)
}

/// Swift (`.swift`): `func`, `class`, `struct`, `enum`, `protocol`, `actor`, `extension`,
/// `typealias` and `macro`.
pub(super) fn scan_swift(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if matches!(first, b'/' | b'*' | b'{' | b'}' | b'@' | b'#') {
        return None;
    }
    // `class` and `actor` can be either modifiers (`class func`) or defining keywords (`class Foo`).
    let mut fallback = None;
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'p' => eat_keyword_ws(line, at, b"public")
                .or_else(|| eat_keyword_ws(line, at, b"private"))
                .or_else(|| eat_keyword_ws(line, at, b"package")),
            b'f' => eat_keyword_ws(line, at, b"fileprivate")
                .or_else(|| eat_keyword_ws(line, at, b"final")),
            b'i' => eat_keyword_ws(line, at, b"internal")
                .or_else(|| eat_keyword_ws(line, at, b"indirect"))
                .or_else(|| eat_keyword_ws(line, at, b"isolated")),
            b'o' => {
                eat_keyword_ws(line, at, b"open").or_else(|| eat_keyword_ws(line, at, b"override"))
            }
            b's' => eat_keyword_ws(line, at, b"static"),
            b'm' => eat_keyword_ws(line, at, b"mutating"),
            b'n' => eat_keyword_ws(line, at, b"nonmutating")
                .or_else(|| eat_keyword_ws(line, at, b"nonisolated")),
            b'c' => {
                if let Some(after) = eat_keyword_ws(line, at, b"class") {
                    fallback = Some(after);
                    Some(after)
                } else {
                    eat_keyword_ws(line, at, b"convenience")
                        .or_else(|| eat_keyword_ws(line, at, b"consuming"))
                }
            }
            b'a' => {
                if let Some(after) = eat_keyword_ws(line, at, b"actor") {
                    fallback = Some(after);
                    Some(after)
                } else {
                    eat_keyword_ws(line, at, b"async")
                }
            }
            b'r' => eat_keyword_ws(line, at, b"required"),
            b'd' => eat_keyword_ws(line, at, b"distributed"),
            b'b' => eat_keyword_ws(line, at, b"borrowing"),
            _ => None,
        };
        if let Some(after) = next {
            at = after;
        } else {
            break;
        }
    }
    let after_kw = match line.get(at).copied() {
        Some(b'f') => eat_keyword_ws(line, at, b"func"),
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b's') => eat_keyword_ws(line, at, b"struct"),
        Some(b'e') => {
            eat_keyword_ws(line, at, b"enum").or_else(|| eat_keyword_ws(line, at, b"extension"))
        }
        Some(b'p') => eat_keyword_ws(line, at, b"protocol"),
        Some(b'a') => eat_keyword_ws(line, at, b"actor"),
        Some(b't') => eat_keyword_ws(line, at, b"typealias"),
        Some(b'm') => eat_keyword_ws(line, at, b"macro"),
        _ => None,
    }
    .or(fallback)?;
    read_ascii_ident(line, after_kw)
}

/// Ruby (`.rb`, `.rake`): `def [self.]name[?|!|=]`, `class Name`, `module Name`.
pub(super) fn scan_ruby(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    match *line.get(at)? {
        b'd' => {
            let mut pos = eat_keyword_ws(line, at, b"def")?;
            if line[pos..].starts_with(b"self.") {
                pos += 5;
            }
            if !line.get(pos).copied().is_some_and(is_ascii_ident_start) {
                return None;
            }
            let mut end = read_word_tail(line, pos + 1, |_| false);
            if matches!(line.get(end), Some(b'?' | b'!' | b'=')) {
                end += 1;
            }
            Some(&line[pos..end])
        }
        b'c' => {
            let pos = eat_keyword_ws(line, at, b"class")?;
            // Skip singleton `class << self`.
            if line.get(pos) == Some(&b'<') {
                return None;
            }
            if !line.get(pos).copied().is_some_and(is_ascii_ident_start) {
                return None;
            }
            let end = read_word_tail(line, pos + 1, |byte| byte == b':');
            Some(&line[pos..end])
        }
        b'm' => {
            let pos = eat_keyword_ws(line, at, b"module")?;
            if !line.get(pos).copied().is_some_and(is_ascii_ident_start) {
                return None;
            }
            let end = read_word_tail(line, pos + 1, |byte| byte == b':');
            Some(&line[pos..end])
        }
        _ => None,
    }
}

/// PHP (`.php`): `function [&]name`, `class`, `interface`, `trait`, `enum`.
pub(super) fn scan_php(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(
        first,
        b'p' | b's' | b'a' | b'f' | b'r' | b'c' | b'i' | b't' | b'e'
    ) {
        return None;
    }
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'p' => eat_keyword_ws(line, at, b"public")
                .or_else(|| eat_keyword_ws(line, at, b"protected"))
                .or_else(|| eat_keyword_ws(line, at, b"private")),
            b's' => eat_keyword_ws(line, at, b"static"),
            b'a' => eat_keyword_ws(line, at, b"abstract"),
            b'f' => eat_keyword_ws(line, at, b"final"),
            b'r' => eat_keyword_ws(line, at, b"readonly"),
            _ => None,
        };
        if let Some(after) = next {
            at = after;
        } else {
            break;
        }
    }
    if let Some(mut after) = eat_keyword_ws(line, at, b"function") {
        if line.get(after) == Some(&b'&') {
            after = skip_ws(line, after + 1);
        }
        return read_ascii_ident(line, after);
    }
    let after_kw = match line.get(at).copied() {
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b'i') => eat_keyword_ws(line, at, b"interface"),
        Some(b't') => eat_keyword_ws(line, at, b"trait"),
        Some(b'e') => eat_keyword_ws(line, at, b"enum"),
        _ => None,
    }?;
    read_ascii_ident(line, after_kw)
}

/// Zig (`.zig`): `fn Name` and `(pub) const/var Name = struct|enum|union|error|opaque`.
pub(super) fn scan_zig(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(first, b'p' | b'e' | b'i' | b'n' | b'c' | b'f' | b'v') {
        return None;
    }
    let is_pub = if let Some(after) = eat_keyword_ws(line, at, b"pub") {
        at = after;
        true
    } else {
        false
    };
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'e' => {
                if let Some(after) = eat_keyword_ws(line, at, b"export") {
                    Some(after)
                } else if line[at..].starts_with(b"extern") {
                    let after_extern = at + 6;
                    let ws1 = skip_ws(line, after_extern);
                    if ws1 > after_extern {
                        if line.get(ws1) == Some(&b'"') {
                            read_quoted(line, ws1).and_then(|(_, after_q)| {
                                let ws2 = skip_ws(line, after_q);
                                (ws2 > after_q).then_some(ws2)
                            })
                        } else {
                            Some(ws1)
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            b'i' => eat_keyword_ws(line, at, b"inline"),
            b'n' => eat_keyword_ws(line, at, b"noinline"),
            b'c' => eat_keyword_ws(line, at, b"comptime"),
            _ => None,
        };
        if let Some(after) = next {
            at = after;
        } else {
            break;
        }
    }
    if let Some(after) = eat_keyword_ws(line, at, b"fn") {
        return read_ascii_ident(line, after);
    }
    let after_decl = eat_keyword_ws(line, at, b"const")
        .or_else(|| is_pub.then(|| eat_keyword_ws(line, at, b"var")).flatten())?;
    let (name, end) = read_ident_span(line, after_decl)?;
    let eq_offset = memchr::memchr(b'=', &line[end..])?;
    let rhs = skip_ws(line, end + eq_offset + 1);
    let is_type = eat_keyword_boundary(line, rhs, b"struct").is_some()
        || eat_keyword_boundary(line, rhs, b"enum").is_some()
        || eat_keyword_boundary(line, rhs, b"union").is_some()
        || eat_keyword_boundary(line, rhs, b"error").is_some()
        || eat_keyword_boundary(line, rhs, b"opaque").is_some()
        || eat_keyword_ws(line, rhs, b"packed").is_some()
        || eat_keyword_ws(line, rhs, b"extern").is_some();
    (is_pub || is_type).then_some(name)
}

/// Scala (`.scala`, `.sc`): `def`, `class`, `trait`, `object`, `enum`, `type`.
pub(super) fn scan_scala(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(
        first,
        b'p' | b'o' | b'f' | b's' | b'a' | b'i' | b'l' | b't' | b'c' | b'd' | b'e'
    ) {
        return None;
    }
    while let Some(&byte) = line.get(at) {
        let next = match byte {
            b'p' => {
                let vis = if line[at..].starts_with(b"private") {
                    Some(at + 7)
                } else if line[at..].starts_with(b"protected") {
                    Some(at + 9)
                } else {
                    None
                };
                vis.and_then(|mut after| {
                    if line.get(after) == Some(&b'[') {
                        let close = memchr::memchr(b']', &line[after + 1..])?;
                        after = after + 1 + close + 1;
                    }
                    let next = skip_ws(line, after);
                    (next > after).then_some(next)
                })
            }
            b'o' => eat_keyword_ws(line, at, b"override")
                .or_else(|| eat_keyword_ws(line, at, b"open"))
                .or_else(|| eat_keyword_ws(line, at, b"opaque")),
            b'f' => eat_keyword_ws(line, at, b"final"),
            b's' => eat_keyword_ws(line, at, b"sealed"),
            b'a' => eat_keyword_ws(line, at, b"abstract"),
            b'i' => eat_keyword_ws(line, at, b"implicit")
                .or_else(|| eat_keyword_ws(line, at, b"inline")),
            b'l' => eat_keyword_ws(line, at, b"lazy"),
            b't' => eat_keyword_ws(line, at, b"transparent"),
            b'c' => eat_keyword_ws(line, at, b"case"),
            b'e' => eat_keyword_ws(line, at, b"erased"),
            _ => None,
        };
        if let Some(after) = next {
            at = after;
        } else {
            break;
        }
    }
    let after_kw = match line.get(at).copied() {
        Some(b'd') => eat_keyword_ws(line, at, b"def"),
        Some(b'c') => eat_keyword_ws(line, at, b"class"),
        Some(b't') => {
            eat_keyword_ws(line, at, b"trait").or_else(|| eat_keyword_ws(line, at, b"type"))
        }
        Some(b'o') => eat_keyword_ws(line, at, b"object"),
        Some(b'e') => eat_keyword_ws(line, at, b"enum"),
        _ => None,
    }?;
    read_ascii_ident(line, after_kw)
}

/// Elixir (`.ex`, `.exs`): `defmodule`, `defprotocol`, `defimpl`, `def`, `defp`, `defmacro`,
/// `defmacrop`, `defguard`, `defguardp`, `defdelegate`.
pub(super) fn scan_elixir(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    if !line.get(at..)?.starts_with(b"def") {
        return None;
    }
    let is_module = eat_keyword_ws(line, at, b"defmodule")
        .or_else(|| eat_keyword_ws(line, at, b"defprotocol"))
        .or_else(|| eat_keyword_ws(line, at, b"defimpl"));
    if let Some(pos) = is_module {
        if !line.get(pos).copied().is_some_and(is_ascii_ident_start) {
            return None;
        }
        let end = read_word_tail(line, pos + 1, |byte| byte == b'.');
        return Some(&line[pos..end]);
    }
    let pos = eat_keyword_ws(line, at, b"def")
        .or_else(|| eat_keyword_ws(line, at, b"defp"))
        .or_else(|| eat_keyword_ws(line, at, b"defmacro"))
        .or_else(|| eat_keyword_ws(line, at, b"defmacrop"))
        .or_else(|| eat_keyword_ws(line, at, b"defguard"))
        .or_else(|| eat_keyword_ws(line, at, b"defguardp"))
        .or_else(|| eat_keyword_ws(line, at, b"defdelegate"))?;
    if !line.get(pos).copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let mut end = read_word_tail(line, pos + 1, |_| false);
    if matches!(line.get(end), Some(b'?' | b'!')) {
        end += 1;
    }
    Some(&line[pos..end])
}

/// Lua (`.lua`): `(local) function [M.|M:]name(`.
pub(super) fn scan_lua(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(first, b'l' | b'f') {
        return None;
    }
    if let Some(after) = eat_keyword_ws(line, at, b"local") {
        at = after;
    }
    let pos = eat_keyword_ws(line, at, b"function")?;
    let header_end = memchr::memchr(b'(', &line[pos..]).map_or(line.len(), |offset| pos + offset);
    let header = &line[pos..header_end];
    // For `M.foo` or `Server:handle`, take the final segment after `.` or `:`.
    let name_at = header
        .iter()
        .rposition(|&byte| byte == b'.' || byte == b':')
        .map_or(pos, |sep| pos + sep + 1);
    read_ascii_ident(line, name_at)
}

/// SQL (`.sql`): `CREATE [OR REPLACE] [TEMP|TEMPORARY|MATERIALIZED|UNIQUE]
/// (TABLE|VIEW|FUNCTION|PROCEDURE|TRIGGER|INDEX|TYPE|SCHEMA|DOMAIN) [IF NOT EXISTS] [schema.]name`.
pub(super) fn scan_sql(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(first, b'c' | b'C') {
        return None;
    }
    let mut pos = eat_keyword_ws_ci(line, at, b"create")?;
    if let Some(after_or) = eat_keyword_ws_ci(line, pos, b"or")
        && let Some(after_rep) = eat_keyword_ws_ci(line, after_or, b"replace")
    {
        pos = after_rep;
    }
    loop {
        let next = eat_keyword_ws_ci(line, pos, b"temp")
            .or_else(|| eat_keyword_ws_ci(line, pos, b"temporary"))
            .or_else(|| eat_keyword_ws_ci(line, pos, b"materialized"))
            .or_else(|| eat_keyword_ws_ci(line, pos, b"unique"))
            .or_else(|| eat_keyword_ws_ci(line, pos, b"unlogged"));
        if let Some(after) = next {
            pos = after;
        } else {
            break;
        }
    }
    pos = eat_keyword_ws_ci(line, pos, b"table")
        .or_else(|| eat_keyword_ws_ci(line, pos, b"view"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"function"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"procedure"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"trigger"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"index"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"type"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"schema"))
        .or_else(|| eat_keyword_ws_ci(line, pos, b"domain"))?;
    if let Some(after_if) = eat_keyword_ws_ci(line, pos, b"if")
        && let Some(after_not) = eat_keyword_ws_ci(line, after_if, b"not")
        && let Some(after_exists) = eat_keyword_ws_ci(line, after_not, b"exists")
    {
        pos = after_exists;
    }
    if let Some(after_conc) = eat_keyword_ws_ci(line, pos, b"concurrently") {
        pos = after_conc;
    }
    // Strip optional quotes/backticks and optional `schema.` prefix.
    let mut name_pos = pos;
    if matches!(line.get(name_pos), Some(b'"' | b'`')) {
        name_pos += 1;
    }
    let (first_ident, mut end) = read_ident_span(line, name_pos)?;
    if matches!(line.get(end), Some(b'"' | b'`')) {
        end += 1;
    }
    if line.get(end) == Some(&b'.') {
        let mut after_dot = end + 1;
        if matches!(line.get(after_dot), Some(b'"' | b'`')) {
            after_dot += 1;
        }
        return read_ascii_ident(line, after_dot);
    }
    Some(first_ident)
}

/// Protocol Buffers (`.proto`): `message`, `enum`, `service`, `rpc`.
pub(super) fn scan_proto(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    let after = match *line.get(at)? {
        b'm' => eat_keyword_ws(line, at, b"message"),
        b'e' => eat_keyword_ws(line, at, b"enum"),
        b's' => eat_keyword_ws(line, at, b"service"),
        b'r' => eat_keyword_ws(line, at, b"rpc"),
        _ => None,
    }?;
    read_ascii_ident(line, after)
}

/// GraphQL (`.graphql`, `.gql`): `type`, `interface`, `input`, `enum`, `union`, `scalar`,
/// `fragment`, `query`, `mutation`, `subscription`.
pub(super) fn scan_graphql(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    if let Some(after) = eat_keyword_ws(line, at, b"extend") {
        at = after;
    }
    let after = match *line.get(at)? {
        b't' => eat_keyword_ws(line, at, b"type"),
        b'i' => {
            eat_keyword_ws(line, at, b"interface").or_else(|| eat_keyword_ws(line, at, b"input"))
        }
        b'e' => eat_keyword_ws(line, at, b"enum"),
        b'u' => eat_keyword_ws(line, at, b"union"),
        b's' => eat_keyword_ws(line, at, b"scalar")
            .or_else(|| eat_keyword_ws(line, at, b"subscription")),
        b'f' => eat_keyword_ws(line, at, b"fragment"),
        b'q' => eat_keyword_ws(line, at, b"query"),
        b'm' => eat_keyword_ws(line, at, b"mutation"),
        _ => None,
    }?;
    read_ascii_ident(line, after)
}

/// Terraform / HCL (`.tf`, `.hcl`): `resource "type" "name"`, `data "type" "name"`,
/// `module "name"`, `variable "name"`, `output "name"`, `provider "name"`.
pub(super) fn scan_hcl(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if let Some(after) = match first {
        b'r' => eat_keyword_ws(line, at, b"resource"),
        b'd' => eat_keyword_ws(line, at, b"data"),
        _ => None,
    } {
        let (_, after_type) = read_quoted(line, after)?;
        let next = skip_ws(line, after_type);
        let (name, _) = read_quoted(line, next)?;
        return Some(name);
    }
    let after = match first {
        b'm' => eat_keyword_ws(line, at, b"module"),
        b'v' => eat_keyword_ws(line, at, b"variable"),
        b'o' => eat_keyword_ws(line, at, b"output"),
        b'p' => eat_keyword_ws(line, at, b"provider"),
        _ => None,
    }?;
    let (name, _) = read_quoted(line, after)?;
    Some(name)
}

#[cfg(test)]
mod tests {
    use crate::definitions::definitions;

    fn found(path: &str, text: &str) -> Vec<(usize, String)> {
        definitions(path, text)
            .into_iter()
            .map(|definition| (definition.line, definition.name))
            .collect()
    }

    fn owned(expected: &[(usize, &str)]) -> Vec<(usize, String)> {
        expected
            .iter()
            .map(|&(line, name)| (line, name.to_owned()))
            .collect()
    }

    #[test]
    fn java_definitions_and_false_positives() {
        let code = "\
package billing;
import java.util.List;
@Deprecated
public sealed class OrderService {
    public record Money(long cents) {}
    public @interface Audited {}
    public OrderService(Repo repo) {}
    public static <T> List<T> paginate(int page) {
        if (page > 0) {
            return helper(page);
        }
        int x = compute(page);
        obj.run(x);
        return List.of();
    }
}
";
        assert_eq!(
            found("OrderService.java", code),
            owned(&[
                (4, "OrderService"),
                (5, "Money"),
                (6, "Audited"),
                (7, "OrderService"),
                (8, "paginate"),
            ])
        );
    }

    #[test]
    fn kotlin_definitions_including_extension_functions() {
        let code = "\
sealed interface Result<out T>
data class Invoice(val id: String)
object Registry {
    companion object Factory
    const val MAX_RETRIES = 3
    suspend fun <T> List<T>.retryWithBackoff(limit: Int): T? {
        if (limit == 0) return null
    }
}
typealias Handler = () -> Unit
";
        assert_eq!(
            found("Retry.kt", code),
            owned(&[
                (1, "Result"),
                (2, "Invoice"),
                (3, "Registry"),
                (4, "Factory"),
                (5, "MAX_RETRIES"),
                (6, "retryWithBackoff"),
                (10, "Handler"),
            ])
        );
    }

    #[test]
    fn csharp_definitions_and_records() {
        let code = "\
namespace Billing.Core;
public sealed record class RefundPolicy(int Limit);
public record struct Money(long Cents);
public interface IStore {
    public async Task<Money> ProcessAsync(int id) {
        if (id < 0) throw new ArgumentException();
        var x = Compute(id);
    }
}
public delegate void OnRetry(int attempt);
";
        assert_eq!(
            found("Billing.cs", code),
            owned(&[
                (1, "Billing"),
                (2, "RefundPolicy"),
                (3, "Money"),
                (4, "IStore"),
                (5, "ProcessAsync"),
                (10, "OnRetry"),
            ])
        );
    }

    #[test]
    fn c_and_cpp_definitions_ignore_calls_and_locals() {
        let code = "\
#define MAX_RETRIES 5
namespace billing {
enum class Status { Ok, Err };
struct RetryPolicy {
    int limit;
};
using Millis = uint64_t;
using namespace std;
static inline int round_cents(int x) {
    struct stat st;
    if (x < 0) return fail(x);
    int y = helper(x);
    ptr->notify(y);
    return x;
}
std::string Billing::format_total(int x) const {
    return \"\";
}
void *alloc_buf(size_t n);
}
";
        assert_eq!(
            found("billing.cpp", code),
            owned(&[
                (1, "MAX_RETRIES"),
                (2, "billing"),
                (3, "Status"),
                (4, "RetryPolicy"),
                (7, "Millis"),
                (9, "round_cents"),
                (16, "format_total"),
                (19, "alloc_buf"),
            ])
        );
    }

    #[test]
    fn swift_definitions() {
        let code = "\
public final class Client {}
struct RetryConfig {}
protocol Transport {}
actor Ledger {}
extension URLSession {
    public mutating func retryBackoff() {}
    class func shared() -> Client {}
}
typealias Cents = Int64
";
        assert_eq!(
            found("Client.swift", code),
            owned(&[
                (1, "Client"),
                (2, "RetryConfig"),
                (3, "Transport"),
                (4, "Ledger"),
                (5, "URLSession"),
                (6, "retryBackoff"),
                (7, "shared"),
                (9, "Cents"),
            ])
        );
    }

    #[test]
    fn ruby_php_zig_scala_elixir_and_lua() {
        assert_eq!(
            found(
                "billing.rb",
                "module Billing\n  class Refund < Base\n    class << self\n    end\n    def self.from_env; end\n    def valid?; true; end\n  end\nend\n"
            ),
            owned(&[
                (1, "Billing"),
                (2, "Refund"),
                (5, "from_env"),
                (6, "valid?")
            ])
        );
        assert_eq!(
            found(
                "Invoice.php",
                "final class Invoice {\n    public static function roundCents(int $x): int {}\n    function &getRef() {}\n}\ntrait Retryable {}\n"
            ),
            owned(&[
                (1, "Invoice"),
                (2, "roundCents"),
                (3, "getRef"),
                (5, "Retryable")
            ])
        );
        assert_eq!(
            found(
                "retry.zig",
                "pub const RetryConfig = struct {};\nconst Status = enum {};\nconst local_x = 42;\npub fn roundCents(x: u64) u64 {}\nexport extern \"C\" fn c_round(x: i32) i32 {}\n"
            ),
            owned(&[
                (1, "RetryConfig"),
                (2, "Status"),
                (4, "roundCents"),
                (5, "c_round")
            ])
        );
        assert_eq!(
            found(
                "Ledger.scala",
                "sealed trait Payment\ncase class Refund(cents: Long)\nobject Ledger {\n  private[billing] override def roundCents(x: Long): Long = x\n}\nopaque type Cents = Long\n"
            ),
            owned(&[
                (1, "Payment"),
                (2, "Refund"),
                (3, "Ledger"),
                (4, "roundCents"),
                (6, "Cents")
            ])
        );
        assert_eq!(
            found(
                "refund.ex",
                "defmodule Billing.Refund do\n  def round_cents(x), do: x\n  defp valid?(x), do: x > 0\n  defmacro with_retry(block), do: block\nend\n"
            ),
            owned(&[
                (1, "Billing.Refund"),
                (2, "round_cents"),
                (3, "valid?"),
                (4, "with_retry"),
            ])
        );
        assert_eq!(
            found(
                "retry.lua",
                "local function retry_backoff(n)\nend\nfunction M.compute(a, b)\nend\nfunction Server:handle(req)\nend\n"
            ),
            owned(&[(1, "retry_backoff"), (3, "compute"), (5, "handle")])
        );
    }

    #[test]
    fn sql_proto_graphql_and_hcl() {
        assert_eq!(
            found(
                "001_init.sql",
                "CREATE TABLE IF NOT EXISTS public.refunds (id int);\nCREATE OR REPLACE FUNCTION round_cents(x int) RETURNS int;\nCREATE UNIQUE INDEX CONCURRENTLY idx_refunds_id ON refunds (id);\ncreate materialized view \"daily_totals\" as select 1;\n"
            ),
            owned(&[
                (1, "refunds"),
                (2, "round_cents"),
                (3, "idx_refunds_id"),
                (4, "daily_totals"),
            ])
        );
        assert_eq!(
            found(
                "billing.proto",
                "service BillingService {\n  rpc CreateRefund (RefundRequest) returns (RefundResponse);\n}\nmessage RefundRequest {}\nenum Status {}\n"
            ),
            owned(&[
                (1, "BillingService"),
                (2, "CreateRefund"),
                (4, "RefundRequest"),
                (5, "Status"),
            ])
        );
        assert_eq!(
            found(
                "schema.graphql",
                "type Refund {\n  id: ID!\n}\ninput CreateRefundInput {}\nextend interface Node {}\nscalar Money\nfragment RefundFields on Refund {}\n"
            ),
            owned(&[
                (1, "Refund"),
                (4, "CreateRefundInput"),
                (5, "Node"),
                (6, "Money"),
                (7, "RefundFields"),
            ])
        );
        assert_eq!(
            found(
                "main.tf",
                "resource \"aws_s3_bucket\" \"blobs\" {}\ndata \"aws_iam_policy\" \"read\" {}\nmodule \"network\" {}\nvariable \"retry_limit\" {}\noutput \"bucket_arn\" {}\n"
            ),
            owned(&[
                (1, "blobs"),
                (2, "read"),
                (3, "network"),
                (4, "retry_limit"),
                (5, "bucket_arn"),
            ])
        );
    }
}
