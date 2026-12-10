// SPDX-License-Identifier: Apache-2.0

//! Explicit user-supplied configuration for path exclusions and custom redaction rules.
//!
//! Configuration is **never** loaded automatically from inside a scanned repository. Callers must
//! pass a config file path explicitly (via `--config <file>` or [`Config::from_file`]) or parse
//! config text directly with [`Config::from_toml`].
//!
//! All path exclusions and custom redaction rules are additive: a config can exclude additional
//! files and redact additional patterns, but can never un-exclude built-in credential files
//! (`.env`, `.pem`, `credentials.json`, etc.) or weaken symlink/FIFO confinement.

use std::{borrow::Cow, fmt, fs, io::Read, path::Path};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};

use crate::{read::open_read, redact};

/// Maximum config file size accepted by [`Config::from_file`].
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum number of entries allowed in any single config list.
const MAX_PATTERNS_PER_SECTION: usize = 64;
/// Maximum compiled NFA and DFA size (in bytes) per user-supplied regex.
const MAX_REGEX_BYTES: usize = 1024 * 1024;

/// Why a configuration file or text could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The config file could not be read.
    Io(String),
    /// The config file is a symlink, junction, directory, pipe, or device rather than a regular
    /// file.
    NotRegularFile,
    /// The config file exceeds the 64 KiB size limit.
    TooLarge,
    /// The config text is invalid UTF-8 or has a syntax or unknown-key error.
    Parse {
        /// 1-based line number where parsing failed.
        line: usize,
        /// Description of the syntax or validation problem.
        message: String,
    },
    /// A list in the config contains more than 64 entries.
    TooManyPatterns {
        /// Name of the config field.
        field: &'static str,
        /// Maximum entries allowed.
        max: usize,
    },
    /// A user-supplied regex or pattern failed validation or exceeded compiled size limits.
    InvalidPattern {
        /// Name of the config field.
        field: &'static str,
        /// Reason the pattern was rejected.
        message: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(formatter, "cannot read config file: {message}"),
            Self::NotRegularFile => {
                formatter.write_str("config path must be a regular file (not a link or pipe)")
            }
            Self::TooLarge => write!(
                formatter,
                "config file exceeds the {} byte limit",
                MAX_CONFIG_BYTES
            ),
            Self::Parse { line, message } => {
                write!(formatter, "config parse error on line {line}: {message}")
            }
            Self::TooManyPatterns { field, max } => {
                write!(formatter, "config field `{field}` exceeds {max} entries")
            }
            Self::InvalidPattern { field, message } => {
                write!(formatter, "invalid pattern in `{field}`: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Explicit user-controlled exclusions and redaction overrides.
///
/// The default [`Config::default`] adds no exclusions or redaction overrides and keeps the
/// zero-overhead built-in fast paths.
#[derive(Clone, Default)]
pub struct Config {
    ignore_paths: Vec<String>,
    ignore_regex: Vec<Regex>,
    redact_literals: Option<AhoCorasick>,
    redact_regex: Vec<Regex>,
    allow_redact: Option<AhoCorasick>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("ignore_paths", &self.ignore_paths.len())
            .field("ignore_regex", &self.ignore_regex.len())
            .field("has_redact_literals", &self.redact_literals.is_some())
            .field("redact_regex", &self.redact_regex.len())
            .field("has_allow_redact", &self.allow_redact.is_some())
            .finish()
    }
}

impl Config {
    /// Loads configuration from an explicit regular file path. Refuses symlinks, pipes, devices,
    /// directories, and files larger than 64 KiB.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = Self::read_file_text(path)?;
        Self::from_toml(&text)
    }

    /// Safely reads and validates the UTF-8 text of an explicit config file (refusing symlinks,
    /// pipes, devices, directories, and files larger than 64 KiB) without parsing it yet.
    pub fn read_file_text(path: &Path) -> Result<String, ConfigError> {
        let metadata =
            fs::symlink_metadata(path).map_err(|error| ConfigError::Io(error.to_string()))?;
        if !metadata.is_file() {
            return Err(ConfigError::NotRegularFile);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(ConfigError::NotRegularFile);
            }
        }
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let file = open_read(path).map_err(|error| match error.kind() {
            std::io::ErrorKind::PermissionDenied => ConfigError::NotRegularFile,
            _ => ConfigError::Io(error.to_string()),
        })?;
        let opened_meta = file
            .metadata()
            .map_err(|error| ConfigError::Io(error.to_string()))?;
        if !opened_meta.is_file() {
            return Err(ConfigError::NotRegularFile);
        }
        let mut bytes = Vec::with_capacity(opened_meta.len().min(MAX_CONFIG_BYTES) as usize);
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| ConfigError::Io(error.to_string()))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        String::from_utf8(bytes).map_err(|_| ConfigError::Parse {
            line: 1,
            message: "config file must be valid UTF-8".to_owned(),
        })
    }

    /// Parses configuration from a strict TOML-subset string.
    ///
    /// Supported keys (all optional arrays of strings):
    /// - `ignore_paths`: project-relative file or folder prefixes to exclude
    /// - `ignore_regex`: bounded regexes matched against project-relative paths to exclude
    /// - `redact_literals`: exact literal strings to replace with `[redacted]`
    /// - `redact_regex`: bounded regexes whose matches are replaced with `[redacted]`
    /// - `allow_redact`: exact literal strings preserved from redaction (never weakens file-level
    ///   credential blocking, and never suppresses a larger secret that merely contains the
    ///   literal)
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        if text.bytes().any(|byte| byte == 0) {
            return Err(ConfigError::Parse {
                line: 1,
                message: "NUL bytes are not allowed in config".to_owned(),
            });
        }
        let parsed = parse_config_toml(text)?;
        Self::build(
            parsed.ignore_paths,
            parsed.ignore_regex,
            parsed.redact_literals,
            parsed.redact_regex,
            parsed.allow_redact,
        )
    }

    fn build(
        raw_ignore_paths: Vec<String>,
        raw_ignore_regex: Vec<String>,
        raw_redact_literals: Vec<String>,
        raw_redact_regex: Vec<String>,
        raw_allow_redact: Vec<String>,
    ) -> Result<Self, ConfigError> {
        let mut ignore_paths = Vec::with_capacity(raw_ignore_paths.len());
        check_len("ignore_paths", raw_ignore_paths.len())?;
        for entry in raw_ignore_paths {
            let trimmed = entry.trim_matches('/');
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(ConfigError::InvalidPattern {
                    field: "ignore_paths",
                    message: "path entries must be non-empty and contain no control characters"
                        .to_owned(),
                });
            }
            ignore_paths.push(trimmed.to_owned());
        }

        let ignore_regex = compile_regexes("ignore_regex", raw_ignore_regex)?;
        let redact_literals = compile_literals("redact_literals", raw_redact_literals)?;
        let redact_regex = compile_regexes("redact_regex", raw_redact_regex)?;
        let allow_redact = compile_literals("allow_redact", raw_allow_redact)?;

        Ok(Self {
            ignore_paths,
            ignore_regex,
            redact_literals,
            redact_regex,
            allow_redact,
        })
    }

    /// Whether this config has no custom exclusions and no custom redaction rules.
    #[inline]
    pub fn is_default(&self) -> bool {
        !self.has_path_filters() && !self.has_redact_overrides()
    }

    #[inline]
    pub(crate) fn has_path_filters(&self) -> bool {
        !self.ignore_paths.is_empty() || !self.ignore_regex.is_empty()
    }

    #[inline]
    pub(crate) fn has_redact_overrides(&self) -> bool {
        self.redact_literals.is_some()
            || !self.redact_regex.is_empty()
            || self.allow_redact.is_some()
    }

    /// Whether `path` (project-relative, `/`-separated) is excluded by `ignore_paths` or
    /// `ignore_regex`.
    pub fn ignores_path(&self, path: &str) -> bool {
        if self.ignore_paths.iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return true;
        }
        self.ignore_regex.iter().any(|regex| regex.is_match(path))
    }

    /// Collects sorted, merged, non-overlapping `(start, end)` byte spans in `text` that built-in
    /// rules plus this config would replace with `[redacted]`.
    fn merged_redaction_spans(&self, text: &str) -> Vec<(usize, usize)> {
        let mut spans: Vec<(usize, usize)> = Vec::new();
        redact::collect_secret_spans(text, &mut spans);
        if let Some(ac) = &self.redact_literals {
            for found in ac.find_iter(text) {
                spans.push((found.start(), found.end()));
            }
        }
        for regex in &self.redact_regex {
            for found in regex.find_iter(text) {
                if found.start() < found.end() {
                    spans.push((found.start(), found.end()));
                }
            }
        }
        if spans.is_empty() {
            return spans;
        }

        // Exact-span allowlist: a candidate redaction `(s, e)` is skipped ONLY when an explicitly
        // allowed literal span `(a, b)` completely encloses it (`a <= s && e <= b`). A real secret
        // that merely contains an allowed word (for example `allow_redact = ["test"]` inside
        // `sk-test-0123456789abcdefghij`) is never enclosed and remains redacted.
        if let Some(allow_ac) = &self.allow_redact {
            let allowed: Vec<(usize, usize)> = allow_ac
                .find_iter(text)
                .map(|found| (found.start(), found.end()))
                .collect();
            if !allowed.is_empty() {
                spans.retain(|&(start, end)| {
                    !allowed
                        .iter()
                        .any(|&(allow_start, allow_end)| allow_start <= start && end <= allow_end)
                });
                if spans.is_empty() {
                    return spans;
                }
            }
        }

        spans.sort_unstable_by_key(|&(start, end)| (start, end));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    /// Applies built-in redaction plus any configured `redact_literals`, `redact_regex`, and
    /// exact-span `allow_redact` exclusions.
    pub fn redact<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if !self.has_redact_overrides() {
            return redact::secrets(text);
        }
        let merged = self.merged_redaction_spans(text);
        if merged.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut out = String::with_capacity(text.len());
        let mut copied = 0usize;
        for (start, end) in merged {
            out.push_str(&text[copied..start]);
            out.push_str(redact::MARK);
            copied = end;
        }
        out.push_str(&text[copied..]);
        Cow::Owned(out)
    }

    /// Like [`Self::redact`], and when any redacted span crosses a newline (such as a multi-line
    /// PEM private key), also returns a per-line mapping `(orig_start_line, orig_end_line)`
    /// (1-based inclusive) so excerpt omitted-line markers stay exact to the original file.
    pub(crate) fn redact_with_line_map<'a>(
        &self,
        text: &'a str,
    ) -> (Cow<'a, str>, Option<Vec<(usize, usize)>>) {
        let merged = self.merged_redaction_spans(text);
        if merged.is_empty() {
            return (Cow::Borrowed(text), None);
        }
        let has_multiline = merged
            .iter()
            .any(|&(start, end)| memchr::memchr(b'\n', &text.as_bytes()[start..end]).is_some());
        let mut out = String::with_capacity(text.len());
        if !has_multiline {
            let mut copied = 0usize;
            for (start, end) in merged {
                out.push_str(&text[copied..start]);
                out.push_str(redact::MARK);
                copied = end;
            }
            out.push_str(&text[copied..]);
            return (Cow::Owned(out), None);
        }

        // Track original 1-based line numbers for every output line as multi-line secrets collapse
        // into `[redacted]`.
        let mut line_map: Vec<(usize, usize)> = Vec::new();
        let mut copied = 0usize;
        let mut orig_line = 1usize;
        let mut cur_start = 1usize;
        let mut cur_has_content = false;

        let push_plain = |slice: &str,
                          out: &mut String,
                          line_map: &mut Vec<(usize, usize)>,
                          orig_line: &mut usize,
                          cur_start: &mut usize,
                          cur_has_content: &mut bool| {
            let mut pos = 0usize;
            for nl in memchr::memchr_iter(b'\n', slice.as_bytes()) {
                out.push_str(&slice[pos..=nl]);
                line_map.push((*cur_start, *orig_line));
                *orig_line += 1;
                *cur_start = *orig_line;
                *cur_has_content = false;
                pos = nl + 1;
            }
            if pos < slice.len() {
                out.push_str(&slice[pos..]);
                *cur_has_content = true;
            }
        };

        for (start, end) in merged {
            push_plain(
                &text[copied..start],
                &mut out,
                &mut line_map,
                &mut orig_line,
                &mut cur_start,
                &mut cur_has_content,
            );
            let span_newlines = memchr::memchr_iter(b'\n', &text.as_bytes()[start..end]).count();
            out.push_str(redact::MARK);
            orig_line += span_newlines;
            cur_has_content = true;
            copied = end;
        }
        push_plain(
            &text[copied..],
            &mut out,
            &mut line_map,
            &mut orig_line,
            &mut cur_start,
            &mut cur_has_content,
        );
        if cur_has_content {
            line_map.push((cur_start, orig_line));
        }
        (Cow::Owned(out), Some(line_map))
    }
}

fn check_len(field: &'static str, len: usize) -> Result<(), ConfigError> {
    if len > MAX_PATTERNS_PER_SECTION {
        return Err(ConfigError::TooManyPatterns {
            field,
            max: MAX_PATTERNS_PER_SECTION,
        });
    }
    Ok(())
}

fn compile_regexes(field: &'static str, patterns: Vec<String>) -> Result<Vec<Regex>, ConfigError> {
    check_len(field, patterns.len())?;
    let mut compiled = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        if pattern.is_empty() {
            return Err(ConfigError::InvalidPattern {
                field,
                message: "empty regex patterns are not allowed".to_owned(),
            });
        }
        let regex = RegexBuilder::new(&pattern)
            .size_limit(MAX_REGEX_BYTES)
            .dfa_size_limit(MAX_REGEX_BYTES)
            .build()
            .map_err(|error| ConfigError::InvalidPattern {
                field,
                message: error.to_string(),
            })?;
        compiled.push(regex);
    }
    Ok(compiled)
}

fn compile_literals(
    field: &'static str,
    literals: Vec<String>,
) -> Result<Option<AhoCorasick>, ConfigError> {
    check_len(field, literals.len())?;
    if literals.is_empty() {
        return Ok(None);
    }
    for literal in &literals {
        if literal.is_empty() {
            return Err(ConfigError::InvalidPattern {
                field,
                message: "empty literal strings are not allowed".to_owned(),
            });
        }
    }
    let ac = AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&literals)
        .map_err(|error| ConfigError::InvalidPattern {
            field,
            message: error.to_string(),
        })?;
    Ok(Some(ac))
}

#[derive(Default)]
struct RawConfig {
    ignore_paths: Vec<String>,
    ignore_regex: Vec<String>,
    redact_literals: Vec<String>,
    redact_regex: Vec<String>,
    allow_redact: Vec<String>,
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            at: 0,
            line: 1,
        }
    }

    fn err(&self, message: impl Into<String>) -> ConfigError {
        ConfigError::Parse {
            line: self.line,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(byte) = self.peek() {
            match byte {
                b' ' | b'\t' | b'\r' => self.at += 1,
                b'\n' => {
                    self.at += 1;
                    self.line += 1;
                }
                b'#' => {
                    while let Some(ch) = self.peek() {
                        self.at += 1;
                        if ch == b'\n' {
                            self.line += 1;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    fn read_key(&mut self) -> Result<&'a str, ConfigError> {
        let start = self.at;
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-')
        ) {
            self.at += 1;
        }
        if self.at == start {
            return Err(self.err("expected a config key"));
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .map_err(|_| self.err("invalid UTF-8 in key"))
    }

    fn read_string(&mut self) -> Result<String, ConfigError> {
        match self.peek() {
            Some(b'"') => self.read_basic_string(),
            Some(b'\'') => self.read_literal_string(),
            _ => Err(self.err("expected a quoted string (\"...\" or '...')")),
        }
    }

    fn read_literal_string(&mut self) -> Result<String, ConfigError> {
        self.at += 1; // opening '\''
        let start = self.at;
        while let Some(byte) = self.peek() {
            if byte == b'\'' {
                let value = std::str::from_utf8(&self.bytes[start..self.at])
                    .map_err(|_| self.err("invalid UTF-8 in string"))?
                    .to_owned();
                self.at += 1;
                return Ok(value);
            }
            if byte == b'\n' || byte == b'\r' {
                return Err(self.err("unterminated single-quoted string"));
            }
            self.at += 1;
        }
        Err(self.err("unterminated single-quoted string"))
    }

    fn read_basic_string(&mut self) -> Result<String, ConfigError> {
        self.at += 1; // opening '"'
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\n' | b'\r' => return Err(self.err("unterminated double-quoted string")),
                b'\\' => {
                    self.at += 1;
                    match self.peek() {
                        Some(b'"') => {
                            out.push('"');
                            self.at += 1;
                        }
                        Some(b'\\') => {
                            out.push('\\');
                            self.at += 1;
                        }
                        Some(b'n') => {
                            out.push('\n');
                            self.at += 1;
                        }
                        Some(b'r') => {
                            out.push('\r');
                            self.at += 1;
                        }
                        Some(b't') => {
                            out.push('\t');
                            self.at += 1;
                        }
                        _ => {
                            return Err(self.err(
                                "unsupported escape sequence (use single-quoted '...' strings for regexes)",
                            ));
                        }
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.at..])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected end"))?;
                    out.push(ch);
                    self.at += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated double-quoted string"))
    }

    fn read_string_array(&mut self) -> Result<Vec<String>, ConfigError> {
        if self.peek() != Some(b'[') {
            return Err(self.err("expected '[' to start an array of strings"));
        }
        self.at += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.at += 1;
                return Ok(items);
            }
            items.push(self.read_string()?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(items);
                }
                _ => return Err(self.err("expected ',' or ']' in string array")),
            }
        }
    }
}

fn parse_config_toml(text: &str) -> Result<RawConfig, ConfigError> {
    let mut parser = Parser::new(text);
    let mut raw = RawConfig::default();
    let mut seen_mask = 0u8;

    loop {
        parser.skip_ws_and_comments();
        if parser.peek().is_none() {
            break;
        }
        let key_line = parser.line;
        let key = parser.read_key()?;
        parser.skip_inline_ws();
        if parser.peek() != Some(b'=') {
            return Err(ConfigError::Parse {
                line: key_line,
                message: format!("expected '=' after `{key}`"),
            });
        }
        parser.at += 1;
        parser.skip_inline_ws();
        let values = parser.read_string_array()?;

        let (bit, target) = match key {
            "ignore_paths" => (1u8 << 0, &mut raw.ignore_paths),
            "ignore_regex" => (1u8 << 1, &mut raw.ignore_regex),
            "redact_literals" => (1u8 << 2, &mut raw.redact_literals),
            "redact_regex" => (1u8 << 3, &mut raw.redact_regex),
            "allow_redact" => (1u8 << 4, &mut raw.allow_redact),
            other => {
                return Err(ConfigError::Parse {
                    line: key_line,
                    message: format!(
                        "unknown key `{other}` (expected ignore_paths, ignore_regex, redact_literals, redact_regex, or allow_redact)"
                    ),
                });
            }
        };
        if (seen_mask & bit) != 0 {
            return Err(ConfigError::Parse {
                line: key_line,
                message: format!("duplicate key `{key}`"),
            });
        }
        seen_mask |= bit;
        *target = values;
    }

    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_escapes_and_multiline_arrays() {
        let cfg = Config::from_toml(
            r#"
            # Exclude generated folders and protobuf stubs
            ignore_paths = [
                "generated/",
                "fixtures/large.json", # trailing comma allowed
            ]
            ignore_regex = ['.*_pb2\.py$', '(^|/)snapshots/']
            redact_literals = ["ACME_INTERNAL_TOKEN"]
            redact_regex = [
                '\bCORP-[A-Z0-9]{12,}\b',
                '(?s)BEGIN_CUSTOM.*?END_CUSTOM',
            ]
            allow_redact = ["credential: key", "AKIAIOSFODNN7EXAMPLE"]
            "#,
        )
        .expect("valid config");

        assert!(!cfg.is_default());
        assert!(cfg.ignores_path("generated/foo.rs"));
        assert!(cfg.ignores_path("fixtures/large.json"));
        assert!(!cfg.ignores_path("src/generated_helper.rs"));
        assert!(cfg.ignores_path("api/order_pb2.py"));
        assert!(cfg.ignores_path("tests/snapshots/a.txt"));
        assert!(!cfg.ignores_path("src/refund.rs"));
    }

    #[test]
    fn rejects_unknown_keys_duplicate_keys_empty_patterns_and_oversized_regexes() {
        assert!(matches!(
            Config::from_toml(r#"ignore_path = ["dist"]"#),
            Err(ConfigError::Parse { line: 1, .. })
        ));
        assert!(matches!(
            Config::from_toml("ignore_paths = [\"a\"]\nignore_paths = [\"b\"]"),
            Err(ConfigError::Parse { line: 2, .. })
        ));
        assert!(matches!(
            Config::from_toml(r#"redact_literals = [""]"#),
            Err(ConfigError::InvalidPattern {
                field: "redact_literals",
                ..
            })
        ));
        assert!(matches!(
            Config::from_toml(r#"allow_redact = [""]"#),
            Err(ConfigError::InvalidPattern {
                field: "allow_redact",
                ..
            })
        ));
        assert!(matches!(
            Config::from_toml(r#"redact_regex = ["[unclosed"]"#),
            Err(ConfigError::InvalidPattern {
                field: "redact_regex",
                ..
            })
        ));
        // Huge repetition exceeds MAX_REGEX_BYTES cleanly without OOM.
        assert!(matches!(
            Config::from_toml(r#"redact_regex = ['a{10000000}']"#),
            Err(ConfigError::InvalidPattern {
                field: "redact_regex",
                ..
            })
        ));
        // Over-limit entry count rejected.
        let too_many = (0..=MAX_PATTERNS_PER_SECTION)
            .map(|i| format!("\"p{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(matches!(
            Config::from_toml(&format!("ignore_paths = [{too_many}]")),
            Err(ConfigError::TooManyPatterns {
                field: "ignore_paths",
                ..
            })
        ));
        // NUL byte rejected.
        assert!(matches!(
            Config::from_toml("ignore_paths = [\"a\0b\"]"),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn greedy_tokens_non_greedy_blocks_and_exact_span_allowlist_work_safely() {
        let cfg = Config::from_toml(
            r#"
            redact_literals = ["INTERNAL_STATIC_SECRET"]
            redact_regex = [
                '\bCORP-[A-Z0-9]{12,}\b',
                '(?s)BEGIN_CUSTOM.*?END_CUSTOM',
            ]
            allow_redact = ["credential: key", "AKIAIOSFODNN7EXAMPLE", "test"]
            "#,
        )
        .expect("valid config");

        // Greedy token rule replaces the ENTIRE 28-char token, not just 12 chars.
        assert_eq!(
            cfg.redact("call CORP-ABCDEF0123456789ABCDEF0123 done"),
            "call [redacted] done"
        );
        // Non-greedy block rule keeps legitimate code between two custom blocks.
        assert_eq!(
            cfg.redact(
                "a\nBEGIN_CUSTOM\ns1\nEND_CUSTOM\nfn ok() {}\nBEGIN_CUSTOM\ns2\nEND_CUSTOM\nb"
            ),
            "a\n[redacted]\nfn ok() {}\n[redacted]\nb"
        );
        // Custom literal is redacted alongside built-in secrets.
        assert_eq!(
            cfg.redact("INTERNAL_STATIC_SECRET and ghp_0123456789abcdefghijABCDEFGHIJ012345"),
            "[redacted] and [redacted]"
        );
        // Exact allowed literals are preserved while real adjacent secrets are still redacted.
        assert_eq!(
            cfg.redact("doc: credential: key\nAPI_KEY=real_secret_value\n"),
            "doc: credential: key\nAPI_KEY=[redacted]\n"
        );
        assert_eq!(
            cfg.redact("example AKIAIOSFODNN7EXAMPLE real AKIA1234567890ABCDEF"),
            "example AKIAIOSFODNN7EXAMPLE real [redacted]"
        );
        // Security anti-bypass: `allow_redact = ["test"]` MUST NOT exempt a larger secret token
        // that happens to contain `"test"`.
        assert_eq!(
            cfg.redact("key sk-test-0123456789abcdefghij end"),
            "key [redacted] end"
        );
        assert_eq!(
            cfg.redact("api_key = test_real_production_secret"),
            "api_key = [redacted]"
        );
    }

    #[test]
    fn from_file_refuses_symlinks_oversized_files_and_pipes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.toml");
        fs::write(&real, "ignore_paths = [\"tmp\"]\n").expect("write");
        assert!(Config::from_file(&real).is_ok());

        let big = dir.path().join("big.toml");
        fs::write(&big, vec![b'#'; (MAX_CONFIG_BYTES + 16) as usize]).expect("write big");
        assert_eq!(Config::from_file(&big).unwrap_err(), ConfigError::TooLarge);

        #[cfg(unix)]
        {
            let link = dir.path().join("link.toml");
            std::os::unix::fs::symlink(&real, &link).expect("symlink");
            assert_eq!(
                Config::from_file(&link).unwrap_err(),
                ConfigError::NotRegularFile
            );

            let pipe = dir.path().join("pipe.toml");
            let status = std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .expect("mkfifo");
            assert!(status.success());
            assert_eq!(
                Config::from_file(&pipe).unwrap_err(),
                ConfigError::NotRegularFile
            );
        }
    }
}
