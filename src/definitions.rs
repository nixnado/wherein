// SPDX-License-Identifier: Apache-2.0

//! Which lines of a file define something, found with one line scanner per language rather than a
//! parser: approximate, the same for every language and fast.

mod languages;

use regex::Regex;

/// Definitions beyond this many in one file are not looked at.
const MAX_DEFINITIONS: usize = 200;
const MAX_LABEL_CHARS: usize = 90;

/// A line that defines something, as the map shows it.
pub(crate) struct Definition {
    pub line: usize,
    pub name: String,
    pub label: String,
}

/// Compiles a fixed pattern.
pub(crate) fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a fixed pattern")
}

/// Which language's definition scanner handles a file.
#[derive(Clone, Copy)]
enum Language {
    Rust,
    Script,
    Python,
    Go,
    Java,
    Kotlin,
    CSharp,
    CCpp,
    Swift,
    Ruby,
    Php,
    Zig,
    Scala,
    Elixir,
    Lua,
    Sql,
    Proto,
    Graphql,
    Hcl,
    Shell,
    Nix,
    Markdown,
    Toml,
    Yaml,
}

fn language(path: &str) -> Option<Language> {
    let (_, extension) = path.rsplit_once('.')?;
    // Extensions are short ASCII words; match case-insensitively without allocating.
    let bytes = extension.as_bytes();
    if bytes.len() > 8 {
        return None;
    }
    let mut lower = [0u8; 8];
    for (dst, &src) in lower.iter_mut().zip(bytes) {
        *dst = src.to_ascii_lowercase();
    }
    match &lower[..bytes.len()] {
        b"rs" => Some(Language::Rust),
        b"ts" | b"tsx" | b"mts" | b"cts" | b"js" | b"jsx" | b"mjs" | b"cjs" => {
            Some(Language::Script)
        }
        b"py" | b"pyi" => Some(Language::Python),
        b"go" => Some(Language::Go),
        b"java" => Some(Language::Java),
        b"kt" | b"kts" => Some(Language::Kotlin),
        b"cs" => Some(Language::CSharp),
        b"c" | b"h" | b"cc" | b"cpp" | b"cxx" | b"hh" | b"hpp" | b"hxx" => Some(Language::CCpp),
        b"swift" => Some(Language::Swift),
        b"rb" | b"rake" => Some(Language::Ruby),
        b"php" => Some(Language::Php),
        b"zig" => Some(Language::Zig),
        b"scala" | b"sc" => Some(Language::Scala),
        b"ex" | b"exs" => Some(Language::Elixir),
        b"lua" => Some(Language::Lua),
        b"sql" => Some(Language::Sql),
        b"proto" => Some(Language::Proto),
        b"graphql" | b"gql" => Some(Language::Graphql),
        b"tf" | b"hcl" => Some(Language::Hcl),
        b"sh" | b"bash" | b"zsh" => Some(Language::Shell),
        b"nix" => Some(Language::Nix),
        b"md" | b"mdx" => Some(Language::Markdown),
        b"toml" => Some(Language::Toml),
        b"yml" | b"yaml" => Some(Language::Yaml),
        _ => None,
    }
}

/// Skips horizontal whitespace (`[^\S\n]*`), handling rare non-ASCII Unicode whitespace as well.
#[inline(always)]
fn skip_ws(line: &[u8], mut at: usize) -> usize {
    while at < line.len() && (line[at] == b' ' || line[at] == b'\t') {
        at += 1;
    }
    // Control bytes (`< 0x20`, including `\r`, `\x0b`, `\x0c`) and non-ASCII (`>= 0x80`) map to
    // `>= 0x60` after subtracting `0x20`, handling ordinary printable ASCII in one branch.
    if at < line.len() && line[at].wrapping_sub(0x20) >= 0x60 {
        skip_ws_rare(line, at)
    } else {
        at
    }
}

#[cold]
fn skip_ws_rare(line: &[u8], mut at: usize) -> usize {
    while at < line.len() {
        let byte = line[at];
        if byte == b' ' || byte == b'\t' || matches!(byte, b'\r' | 0x0b | 0x0c) {
            at += 1;
            continue;
        }
        if byte < 0x80 {
            break;
        }
        let Ok(rest) = std::str::from_utf8(&line[at..]) else {
            break;
        };
        let Some(character) = rest.chars().next() else {
            break;
        };
        if character != '\n' && character.is_whitespace() {
            at += character.len_utf8();
        } else {
            break;
        }
    }
    at
}

/// Trims trailing horizontal whitespace (`[^\S\n]*$`).
#[inline(always)]
fn trim_end_ws(mut line: &[u8]) -> &[u8] {
    while let Some(&last) = line.last() {
        if last == b' ' || last == b'\t' || matches!(last, b'\r' | 0x0b | 0x0c) {
            line = &line[..line.len() - 1];
            continue;
        }
        if last >= 0x80
            && let Ok(text) = std::str::from_utf8(line)
            && let Some(character) = text.chars().next_back()
            && character != '\n'
            && character.is_whitespace()
        {
            line = &line[..line.len() - character.len_utf8()];
            continue;
        }
        break;
    }
    line
}

/// The length in bytes of the character at `at`, or 1 past the end.
fn first_char_len(line: &[u8], at: usize) -> usize {
    std::str::from_utf8(&line[at..])
        .ok()
        .and_then(|rest| rest.chars().next())
        .map_or(1, char::len_utf8)
}

#[inline(always)]
fn is_ascii_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

#[inline(always)]
fn is_ascii_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether the character at `at` is a regex `\w` character.
#[inline(always)]
fn is_word_char_at(line: &[u8], at: usize) -> bool {
    let Some(&byte) = line.get(at) else {
        return false;
    };
    if byte < 0x80 {
        return is_ascii_ident_continue(byte);
    }
    std::str::from_utf8(&line[at..])
        .ok()
        .and_then(|rest| rest.chars().next())
        .is_some_and(is_unicode_word)
}

#[inline]
fn is_unicode_word(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Consumes an exact keyword followed by at least one horizontal whitespace character.
#[inline(always)]
fn eat_keyword_ws(line: &[u8], at: usize, word: &[u8]) -> Option<usize> {
    if !line.get(at..)?.starts_with(word) {
        return None;
    }
    let after = at + word.len();
    let next = skip_ws(line, after);
    (next > after).then_some(next)
}

/// Consumes an exact keyword followed by a word boundary (`\b`).
#[inline(always)]
fn eat_keyword_boundary(line: &[u8], at: usize, word: &[u8]) -> Option<usize> {
    if !line.get(at..)?.starts_with(word) {
        return None;
    }
    let after = at + word.len();
    (!is_word_char_at(line, after)).then_some(after)
}

/// Reads `[A-Za-z_][A-Za-z0-9_]*`.
#[inline(always)]
fn read_ascii_ident(line: &[u8], at: usize) -> Option<&[u8]> {
    if !line.get(at).copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let mut end = at + 1;
    while end < line.len() && is_ascii_ident_continue(line[end]) {
        end += 1;
    }
    Some(&line[at..end])
}

/// Reads a word tail matching `(\w | extra)*` starting at `at`.
#[inline(always)]
fn read_word_tail(line: &[u8], mut end: usize, extra: fn(u8) -> bool) -> usize {
    while end < line.len() {
        let byte = line[end];
        if byte < 0x80 {
            if is_ascii_ident_continue(byte) || extra(byte) {
                end += 1;
            } else {
                break;
            }
        } else if let Ok(rest) = std::str::from_utf8(&line[end..])
            && let Some(character) = rest.chars().next()
            && is_unicode_word(character)
        {
            end += character.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn scan_rust(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(
        first,
        b'p' | b'f' | b's' | b'e' | b't' | b'm' | b'i' | b'c' | b'a' | b'u'
    ) {
        return None;
    }
    // Optional `pub(?:\([^)\n]*\))?[^\S\n]+`
    if first == b'p' && line[at..].starts_with(b"pub") {
        let mut next = at + 3;
        if line.get(next) == Some(&b'(') {
            let close = memchr::memchr(b')', &line[next + 1..])?;
            next = next + 1 + close + 1;
        }
        let after = skip_ws(line, next);
        if after > next {
            at = after;
        } else {
            return None;
        }
    }
    // Zero or more `(?:async|unsafe|const|extern(?:[^\S\n]+"[^"\n]*")?)[^\S\n]+`
    // `const` can be either a modifier (`const fn`) or the defining keyword (`const X`), so record
    // the position right after `const` in case what follows is not another keyword.
    let (mut const_fallback, mut earlier_const) = (None, None);
    while let Some(&byte) = line.get(at) {
        match byte {
            b'a' => {
                if let Some(next) = eat_keyword_ws(line, at, b"async") {
                    at = next;
                    continue;
                }
            }
            b'u' => {
                if let Some(next) = eat_keyword_ws(line, at, b"unsafe") {
                    at = next;
                    continue;
                }
            }
            b'c' => {
                if let Some(next) = eat_keyword_ws(line, at, b"const") {
                    earlier_const = const_fallback;
                    const_fallback = Some(at + 5);
                    at = next;
                    continue;
                }
            }
            b'e' if line[at..].starts_with(b"extern") => {
                let after_extern = at + 6;
                let ws1 = skip_ws(line, after_extern);
                if ws1 > after_extern {
                    if line.get(ws1) == Some(&b'"') {
                        if let Some(quote) = memchr::memchr(b'"', &line[ws1 + 1..]) {
                            let after_quote = ws1 + 1 + quote + 1;
                            let ws2 = skip_ws(line, after_quote);
                            if ws2 > after_quote {
                                at = ws2;
                                continue;
                            }
                        }
                    } else {
                        at = ws1;
                        continue;
                    }
                }
            }
            _ => {}
        }
        break;
    }
    let keyword = match line.get(at).copied() {
        Some(b'f') => eat_keyword_boundary(line, at, b"fn"),
        Some(b's') => eat_keyword_boundary(line, at, b"struct")
            .or_else(|| eat_keyword_boundary(line, at, b"static")),
        Some(b'e') => eat_keyword_boundary(line, at, b"enum"),
        Some(b't') => eat_keyword_boundary(line, at, b"trait")
            .or_else(|| eat_keyword_boundary(line, at, b"type")),
        Some(b'm') => eat_keyword_boundary(line, at, b"mod"),
        Some(b'i') => eat_keyword_boundary(line, at, b"impl"),
        Some(b'c') => eat_keyword_boundary(line, at, b"const"),
        _ => None,
    };
    // As the pattern would, take the last `const` as the keyword when nothing else names a thing,
    // and else the one before it, which is always followed by a word.
    keyword
        .and_then(|after| rust_name(line, after))
        .or_else(|| const_fallback.and_then(|after| rust_name(line, after)))
        .or_else(|| earlier_const.and_then(|after| rust_name(line, after)))
}

/// The name after a Rust keyword: `[^\S\n]*(?:<[^>\n]*>[^\S\n]*)?([A-Za-z_][A-Za-z0-9_]*)`.
fn rust_name(line: &[u8], after: usize) -> Option<&[u8]> {
    let mut at = skip_ws(line, after);
    if line.get(at) == Some(&b'<')
        && let Some(close) = memchr::memchr(b'>', &line[at + 1..])
    {
        at = skip_ws(line, at + 1 + close + 1);
    }
    read_ascii_ident(line, at)
}

fn scan_script(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(first, b'e' | b'd' | b'a' | b'f' | b'c' | b'i' | b't' | b'l') {
        return None;
    }
    if let Some(next) = eat_keyword_ws(line, at, b"export") {
        at = next;
    }
    if let Some(next) = eat_keyword_ws(line, at, b"default") {
        at = next;
    }
    if let Some(next) = eat_keyword_ws(line, at, b"declare") {
        at = next;
    }
    if let Some(next) = eat_keyword_ws(line, at, b"async") {
        at = next;
    }
    let after_kw = match *line.get(at)? {
        b'f' => {
            eat_keyword_ws(line, at, b"function*").or_else(|| eat_keyword_ws(line, at, b"function"))
        }
        b'c' => eat_keyword_ws(line, at, b"const").or_else(|| eat_keyword_ws(line, at, b"class")),
        b'i' => eat_keyword_ws(line, at, b"interface"),
        b't' => eat_keyword_ws(line, at, b"type"),
        b'e' => eat_keyword_ws(line, at, b"enum"),
        b'l' => eat_keyword_ws(line, at, b"let"),
        _ => return None,
    }?;
    let start_byte = *line.get(after_kw)?;
    if !(is_ascii_ident_start(start_byte) || start_byte == b'$') {
        return None;
    }
    let end = read_word_tail(line, after_kw + 1, |byte| byte == b'$');
    Some(&line[after_kw..end])
}

fn scan_python(line: &[u8]) -> Option<&[u8]> {
    let mut at = skip_ws(line, 0);
    let first = *line.get(at)?;
    if !matches!(first, b'a' | b'd' | b'c') {
        return None;
    }
    if let Some(next) = eat_keyword_ws(line, at, b"async") {
        at = next;
    }
    let after_kw = match *line.get(at)? {
        b'd' => eat_keyword_ws(line, at, b"def"),
        b'c' => eat_keyword_ws(line, at, b"class"),
        _ => return None,
    }?;
    if !line
        .get(after_kw)
        .copied()
        .is_some_and(is_ascii_ident_start)
    {
        return None;
    }
    let end = read_word_tail(line, after_kw + 1, |_| false);
    Some(&line[after_kw..end])
}

fn scan_go(line: &[u8]) -> Option<&[u8]> {
    let after_kw = match *line.first()? {
        b'f' => eat_keyword_ws(line, 0, b"func"),
        b't' => eat_keyword_ws(line, 0, b"type"),
        b'v' => eat_keyword_ws(line, 0, b"var"),
        b'c' => eat_keyword_ws(line, 0, b"const"),
        _ => return None,
    }?;
    let mut at = after_kw;
    if line.get(at) == Some(&b'(')
        && let Some(close) = memchr::memchr(b')', &line[at + 1..])
    {
        at = skip_ws(line, at + 1 + close + 1);
    }
    if !line.get(at).copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let end = read_word_tail(line, at + 1, |_| false);
    Some(&line[at..end])
}

fn scan_shell(line: &[u8]) -> Option<&[u8]> {
    let trimmed = trim_end_ws(line);
    if trimmed.last() != Some(&b'{') {
        return None;
    }
    let before_brace = &trimmed[..trimmed.len() - 1];
    let start = skip_ws(before_brace, 0);
    // `function name {` names `name`; as the pattern backtracks, `function {` names `function`.
    eat_keyword_ws(before_brace, start, b"function")
        .and_then(|after| shell_name(before_brace, after))
        .or_else(|| shell_name(before_brace, start))
}

/// `([A-Za-z_][\w-]*)[^\S\n]*(?:\(\))?[^\S\n]*` from `at` to the end of `line`.
fn shell_name(line: &[u8], at: usize) -> Option<&[u8]> {
    if !line.get(at).copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let name_end = read_word_tail(line, at + 1, |byte| byte == b'-');
    let mut rest = skip_ws(line, name_end);
    if line.get(rest..).is_some_and(|tail| tail.starts_with(b"()")) {
        rest = skip_ws(line, rest + 2);
    }
    (rest == line.len()).then_some(&line[at..name_end])
}

fn scan_nix(line: &[u8]) -> Option<&[u8]> {
    let at = skip_ws(line, 0);
    if !line.get(at).copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let mut name_end = at + 1;
    while name_end < line.len()
        && (is_ascii_ident_continue(line[name_end])
            || matches!(line[name_end], b'.' | b'\'' | b'-'))
    {
        name_end += 1;
    }
    let eq = skip_ws(line, name_end);
    if line.get(eq) != Some(&b'=') {
        return None;
    }
    let mut rest = skip_ws(line, eq + 1);
    // `with[^\S\n]+[^;\n]+;`: at least one space after `with`, then at least one more character
    // of any kind, which may be a space too, before the `;`.
    if eat_keyword_ws(line, rest, b"with").is_some() {
        let after = rest + 4;
        let first_space = skip_ws(line, after).min(after + first_char_len(line, after));
        if let Some(semi) = memchr::memchr(b';', &line[after..])
            && after + semi > first_space
        {
            rest = skip_ws(line, after + semi + 1);
        }
    }
    if !matches!(line.get(rest), Some(b'[' | b'{' | b'(')) {
        return None;
    }
    let tail = skip_ws(line, rest + 1);
    if tail == line.len() || line[tail] == b'#' {
        Some(&line[at..name_end])
    } else {
        None
    }
}

fn scan_markdown(line: &[u8]) -> Option<&[u8]> {
    if line.first() != Some(&b'#') {
        return None;
    }
    let mut hashes = 1;
    while hashes < 3 && line.get(hashes) == Some(&b'#') {
        hashes += 1;
    }
    let after_ws = skip_ws(line, hashes);
    if after_ws == hashes || after_ws >= line.len() {
        return None;
    }
    Some(&line[after_ws..])
}

fn scan_toml(line: &[u8]) -> Option<&[u8]> {
    if line.first() != Some(&b'[') {
        return None;
    }
    // `\[\[?`: a table array first, then, as the pattern backtracks, a table whose name starts
    // with `[`.
    let starts: &[usize] = if line.get(1) == Some(&b'[') {
        &[2, 1]
    } else {
        &[1]
    };
    starts.iter().find_map(|&start| {
        let close = memchr::memchr(b']', &line[start..])?;
        if close == 0 {
            return None;
        }
        let mut after = start + close + 1;
        if line.get(after) == Some(&b']') {
            after += 1;
        }
        (skip_ws(line, after) == line.len()).then_some(&line[start..start + close])
    })
}

fn scan_yaml(line: &[u8]) -> Option<&[u8]> {
    if !line.first().copied().is_some_and(is_ascii_ident_start) {
        return None;
    }
    let name_end = read_word_tail(line, 1, |byte| matches!(byte, b'.' | b'-'));
    if line.get(name_end) != Some(&b':') {
        return None;
    }
    let tail = skip_ws(line, name_end + 1);
    if tail == line.len() || line[tail] == b'#' {
        Some(&line[..name_end])
    } else {
        None
    }
}

/// Runs one language's line scanner over `bytes`, hoisting language dispatch out of the line loop.
/// A line ends at `\n`, `\r\n` or a lone `\r`, so a file with old Mac line endings is still read
/// line by line. (The patterns this replaces would also take a lone `\r` as a space.)
#[inline(always)]
fn scan_all_lines<'a>(
    bytes: &'a [u8],
    scanner: impl Fn(&'a [u8]) -> Option<&'a [u8]>,
    mut each: impl FnMut(usize, &'a [u8]),
) {
    let mut found = 0;
    let mut start = 0;
    for end in memchr::memchr2_iter(b'\n', b'\r', bytes).chain([bytes.len()]) {
        // The `\n` of a `\r\n` ends the line the `\r` already ended.
        if end < start {
            continue;
        }
        let at = start;
        let line = &bytes[start..end];
        start = end + 1;
        if bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n') {
            start += 1;
        }
        if let Some(name) = scanner(line) {
            each(at, name);
            found += 1;
            if found == MAX_DEFINITIONS {
                break;
            }
        }
    }
}

/// Each definition in raw file `bytes`, as where its line starts and its raw name slice, up to
/// [`MAX_DEFINITIONS`]. Avoids validating UTF-8 over the whole file during indexing.
pub(crate) fn each_definition_bytes<'a>(
    path: &str,
    bytes: &'a [u8],
    each: impl FnMut(usize, &'a [u8]),
) {
    let Some(language) = language(path) else {
        return;
    };
    match language {
        Language::Rust => scan_all_lines(bytes, scan_rust, each),
        Language::Script => scan_all_lines(bytes, scan_script, each),
        Language::Python => scan_all_lines(bytes, scan_python, each),
        Language::Go => scan_all_lines(bytes, scan_go, each),
        Language::Java => scan_all_lines(bytes, languages::scan_java, each),
        Language::Kotlin => scan_all_lines(bytes, languages::scan_kotlin, each),
        Language::CSharp => scan_all_lines(bytes, languages::scan_csharp, each),
        Language::CCpp => scan_all_lines(bytes, languages::scan_ccpp, each),
        Language::Swift => scan_all_lines(bytes, languages::scan_swift, each),
        Language::Ruby => scan_all_lines(bytes, languages::scan_ruby, each),
        Language::Php => scan_all_lines(bytes, languages::scan_php, each),
        Language::Zig => scan_all_lines(bytes, languages::scan_zig, each),
        Language::Scala => scan_all_lines(bytes, languages::scan_scala, each),
        Language::Elixir => scan_all_lines(bytes, languages::scan_elixir, each),
        Language::Lua => scan_all_lines(bytes, languages::scan_lua, each),
        Language::Sql => scan_all_lines(bytes, languages::scan_sql, each),
        Language::Proto => scan_all_lines(bytes, languages::scan_proto, each),
        Language::Graphql => scan_all_lines(bytes, languages::scan_graphql, each),
        Language::Hcl => scan_all_lines(bytes, languages::scan_hcl, each),
        Language::Shell => scan_all_lines(bytes, scan_shell, each),
        Language::Nix => scan_all_lines(bytes, scan_nix, each),
        Language::Markdown => scan_all_lines(bytes, scan_markdown, each),
        Language::Toml => scan_all_lines(bytes, scan_toml, each),
        Language::Yaml => scan_all_lines(bytes, scan_yaml, each),
    }
}

/// Each definition in `text`, as where its line starts and its name, up to [`MAX_DEFINITIONS`].
pub(crate) fn each_definition<'a>(path: &str, text: &'a str, mut each: impl FnMut(usize, &'a str)) {
    each_definition_bytes(path, text.as_bytes(), |at, name| {
        if let Ok(name) = std::str::from_utf8(name) {
            each(at, name);
        }
    });
}

/// The definitions in `text` with their line numbers and lines, for an outline or an excerpt.
pub(crate) fn definitions(path: &str, text: &str) -> Vec<Definition> {
    let mut found = Vec::new();
    let (mut line, mut counted) = (1, 0);
    each_definition(path, text, |start, name| {
        line += memchr::memchr_iter(b'\n', &text.as_bytes()[counted..start]).count();
        counted = start;
        let whole = text[start..].split('\n').next().unwrap_or_default();
        found.push(Definition {
            line,
            name: name.to_owned(),
            label: whole.trim().chars().take(MAX_LABEL_CHARS).collect(),
        });
    });
    found
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    // Reference patterns from the original implementation, kept in tests to prove byte-for-byte
    // equivalence with the hand-written scanners.
    static RUST: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r#"(?mR)^[^\S\n]*(?:pub(?:\([^)\n]*\))?[^\S\n]+)?(?:(?:async|unsafe|const|extern(?:[^\S\n]+"[^"\n]*")?)[^\S\n]+)*(?:fn|struct|enum|trait|mod|type|impl|static|const)\b[^\S\n]*(?:<[^>\n]*>[^\S\n]*)?([A-Za-z_][A-Za-z0-9_]*)"#,
        )
    });
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?mR)^[^\S\n]*(?:export[^\S\n]+)?(?:default[^\S\n]+)?(?:declare[^\S\n]+)?(?:async[^\S\n]+)?(?:function\*?|class|interface|type|enum|const|let)[^\S\n]+([A-Za-z_$][\w$]*)",
        )
    });
    static PYTHON: LazyLock<Regex> = LazyLock::new(|| {
        regex(r"(?mR)^[^\S\n]*(?:async[^\S\n]+)?(?:def|class)[^\S\n]+([A-Za-z_]\w*)")
    });
    static GO: LazyLock<Regex> = LazyLock::new(|| {
        regex(r"(?mR)^(?:func|type|var|const)[^\S\n]+(?:\([^)\n]*\)[^\S\n]*)?([A-Za-z_]\w*)")
    });
    static SHELL: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?mR)^[^\S\n]*(?:function[^\S\n]+)?([A-Za-z_][\w-]*)[^\S\n]*(?:\(\))?[^\S\n]*\{[^\S\n]*$",
        )
    });
    static NIX: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?mR)^[^\S\n]*([A-Za-z_][A-Za-z0-9_.'-]*)[^\S\n]*=[^\S\n]*(?:with[^\S\n]+[^;\n]+;[^\S\n]*)?[\[{(][^\S\n]*(?:#.*)?$",
        )
    });
    static MARKDOWN: LazyLock<Regex> = LazyLock::new(|| regex(r"(?mR)^#{1,3}[^\S\n]+(\S.*)$"));
    static TOML: LazyLock<Regex> = LazyLock::new(|| regex(r"(?mR)^\[\[?([^\]\n]+)\]\]?[^\S\n]*$"));
    static YAML: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?mR)^([A-Za-z_][\w.-]*):[^\S\n]*(?:#.*)?$"));

    #[test]
    fn definitions_are_found_by_name_and_line_in_each_language() {
        let names = |path: &str, text: &str| -> Vec<(usize, String)> {
            definitions(path, text)
                .into_iter()
                .map(|definition| (definition.line, definition.name))
                .collect()
        };
        let owned = |found: &[(usize, &str)]| -> Vec<(usize, String)> {
            found
                .iter()
                .map(|(line, name)| (*line, (*name).to_owned()))
                .collect()
        };
        assert_eq!(
            names(
                "a.rs",
                "pub(crate) async fn load() {}\nimpl<T> Store<T> {\n  pub const fn new() {}\n}\nimpl<T>Raw {}\nlet fn_name = 1;\r\nstruct Crlf;\r\n"
            ),
            owned(&[
                (1, "load"),
                (2, "Store"),
                (3, "new"),
                (5, "Raw"),
                (7, "Crlf")
            ])
        );
        assert_eq!(
            names(
                "a.ts",
                "export default async function $start() {}\n  const café = 1;\n"
            ),
            owned(&[(1, "$start"), (2, "café")])
        );
        assert_eq!(
            names(
                "a.go",
                "func (s *Server) Serve() {}\nfunc (s Server)Stop() {}\ntype Config struct {}\n"
            ),
            owned(&[(1, "Serve"), (2, "Stop"), (3, "Config")])
        );
        assert_eq!(
            names("a.py", "class Ledger:\n    async def total(self):\n"),
            owned(&[(1, "Ledger"), (2, "total")])
        );
        assert_eq!(
            names("a.md", "# Title\r\ntext\n## Next step\n"),
            owned(&[(1, "Title"), (3, "Next step")])
        );
        assert_eq!(
            names("a.sh", "deploy() {\n  echo\n}\n"),
            owned(&[(1, "deploy")])
        );
    }

    /// The reference patterns searched over a whole file in multi-line mode: what
    /// [`each_definition`] must find identically.
    fn every_match(path: &str, text: &str) -> Vec<(usize, String)> {
        let pattern: &Regex = match language(path).expect("a known language") {
            Language::Rust => &RUST,
            Language::Script => &SCRIPT,
            Language::Python => &PYTHON,
            Language::Go => &GO,
            Language::Shell => &SHELL,
            Language::Nix => &NIX,
            Language::Markdown => &MARKDOWN,
            Language::Toml => &TOML,
            Language::Yaml => &YAML,
            _ => unreachable!("reference regex test only runs on the original nine languages"),
        };
        pattern
            .captures_iter(text)
            .map(|captures| {
                let whole = captures.get(0).expect("the whole match");
                let name = captures.get(1).expect("a name").as_str();
                (whole.start(), name.to_owned())
            })
            .take(MAX_DEFINITIONS)
            .collect()
    }

    #[test]
    fn checking_each_line_first_finds_what_the_patterns_find_over_the_whole_file() {
        let lines = [
            "pub fn a() {}",
            "  pub(crate) async fn b()",
            "\u{a0}fn nbsp()",
            "impl<T> C<T> {",
            "let fn_name = 1;",
            "struct D;\r",
            "unsafe extern \"C\" fn e()",
            "type F = u8;",
            "pub const X: usize = 1;",
            "pub const unsafe fn y() {}",
            "extern fn z() {}",
            "export default async function $g() {}",
            "export function* gen() {}",
            "  const h = 1;",
            "let i = 2",
            "class J {",
            "  const café = 1;",
            "def k(self):",
            "    async def l():",
            "func (s *S) M() {}",
            "func (s S)M2() {}",
            "type N struct {}",
            "var o = 1",
            "deploy() {",
            "function p {  ",
            "q = [",
            "  r = with s; {",
            "# T",
            "## U\r",
            "#### TooDeep",
            "[v]",
            "[[w.x]]",
            "[]",
            "y_z:",
            "a.b: # note",
            "  not: here",
            "",
            "\r",
            "}",
            "// fn commented()",
            "pubfn x()",
            "constant = 1",
            "#nospace",
            "\t\tfn tabbed()",
            "const struct =x",
            "const const é",
            "function {",
            "[[]]",
            "q = with  ; [",
            "q = with ; [",
        ];
        let extensions = ["rs", "ts", "py", "go", "sh", "nix", "md", "toml", "yaml"];
        let mut texts: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
        texts.extend(lines.windows(2).map(|pair| pair.join("\n")));
        texts.push(lines.join("\n"));
        texts.push(lines.join("\r\n"));
        for extension in extensions {
            let path = format!("a.{extension}");
            for text in &texts {
                let mut found = Vec::new();
                each_definition(&path, text, |start, name| {
                    found.push((start, name.to_owned()))
                });
                assert_eq!(found, every_match(&path, text), "{path}: {text:?}");
                let mut found_bytes = Vec::new();
                each_definition_bytes(&path, text.as_bytes(), |start, name| {
                    found_bytes.push((start, String::from_utf8_lossy(name).into_owned()))
                });
                assert_eq!(found_bytes, found, "bytes {path}: {text:?}");
            }
        }
        // This crate's own source, as a larger real file.
        let source = include_str!("rank/mod.rs");
        let mut found = Vec::new();
        each_definition("rank.rs", source, |start, name| {
            found.push((start, name.to_owned()))
        });
        assert_eq!(found, every_match("rank.rs", source));
        assert!(found.len() > 20);
    }

    #[test]
    fn random_lines_give_what_the_patterns_give() {
        let pieces = [
            "pub",
            "pub(crate)",
            "pub(",
            "(",
            ")",
            "fn",
            "const",
            "async",
            "unsafe",
            "extern",
            "\"C\"",
            "\"",
            "struct",
            "static",
            "enum",
            "trait",
            "type",
            "mod",
            "impl",
            "<T>",
            "<",
            ">",
            "export",
            "default",
            "declare",
            "function",
            "function*",
            "*",
            "class",
            "interface",
            "let",
            "def",
            "func",
            "var",
            "with",
            ";",
            "=",
            "[",
            "]",
            "[[",
            "]]",
            "{",
            "}",
            "()",
            "#",
            "##",
            "###",
            "####",
            ":",
            "-",
            ".",
            "'",
            "$",
            "_",
            "x",
            "Name",
            "café",
            "é",
            "1",
            " ",
            "  ",
            "\t",
            "\u{a0}",
            "\u{2003}",
            "\n",
            "\r\n",
            "\x0b",
            "a_b",
            "q =",
            "with ",
            "with  ",
            " ; ",
        ];
        // A lone `\r` is left out: the patterns take it as a space as well as a line break, and
        // here it only ends a line (see `a_file_with_old_mac_line_endings_is_read_line_by_line`).
        let languages = ["rs", "ts", "py", "go", "sh", "nix", "md", "toml", "yaml"];
        // A fixed seed, so a failure is the same on every run.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        for _ in 0..50_000 {
            let mut text = String::new();
            for _ in 0..1 + next(8) {
                text.push_str(pieces[next(pieces.len())]);
                if next(3) == 0 {
                    text.push(' ');
                }
            }
            let path = format!("a.{}", languages[next(languages.len())]);
            let mut found = Vec::new();
            each_definition(&path, &text, |start, name| {
                found.push((start, name.to_owned()))
            });
            assert_eq!(found, every_match(&path, &text), "{path}: {text:?}");
        }
    }

    #[test]
    fn a_file_with_old_mac_line_endings_is_read_line_by_line() {
        let names = |path: &str, text: &str| -> Vec<String> {
            definitions(path, text)
                .into_iter()
                .map(|definition| definition.name)
                .collect()
        };
        assert_eq!(names("a.md", "# One\rtext\r## Two\r"), ["One", "Two"]);
        assert_eq!(
            names("a.rs", "fn one() {}\r\rpub struct Two;\r"),
            ["one", "Two"]
        );
    }
}
