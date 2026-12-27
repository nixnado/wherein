// SPDX-License-Identifier: Apache-2.0

//! Prompt term extraction, boilerplate deprioritization for long/code prompts, and L1-resident
//! prefix bitmasks for fast matching during file scanning.

use std::{borrow::Cow, collections::HashSet, hash::Hasher, ops::RangeInclusive};

use rustc_hash::{FxHashMap, FxHashSet, FxHasher};

use super::is_name_char;
use super::stem::{
    LINK, bloom_set, each_hyphenated, each_raw_bytes, may_have_link, normalized, normalized_stem,
    prefix3_hash, stem_eq, term_fingerprint, terms_of, tokens,
};

const MAX_QUERY_CHARS: usize = 16_000;
pub(crate) const MAX_TERMS: usize = 32;

/// Words that say what a person wants rather than what the project holds.
const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "new", "add", "want", "please",
    "make", "can", "you", "how", "what", "where", "should", "would", "could", "have", "has", "are",
    "was", "any", "all", "not", "use", "using", "change", "file", "code", "need", "like", "also",
    "there", "then", "them", "its", "our", "your", "some", "tell", "more", "about", "doe", "did",
    "why", "which", "when", "here", "show", "explain", "dont", "don", "know", "see", "look",
    "just", "get", "give", "thank", "help", "good", "bad", "better", "best", "quality", "really",
    "still", "only", "other", "than", "these", "those", "they", "their", "been", "being", "will",
    "might", "must", "may", "let", "out", "very", "much", "many", "each", "every", "both", "now",
    "yet", "again", "same", "whether", "while", "without", "because", "since", "after", "before",
    "between", "through", "per", "via", "etc", "thing", "way", "work", "one", "isn", "doesn",
    "fine", "okay", "sure", "yes",
];

/// Words of small talk. Each may also name something in a project, so they count as terms as soon as
/// the question has any other: "yes please go ahead" asks for no file, "look ahead in the lexer" does.
const SMALL_TALK: &[&str] = &[
    "ahead",
    "awesome",
    "continue",
    "cool",
    "discuss",
    "discussed",
    "far",
    "great",
    "hello",
    "hey",
    "idea",
    "nice",
    "next",
    "perfect",
    "proceed",
    "recap",
    "right",
    "said",
    "sound",
    "step",
    "summarise",
    "summarize",
    "summary",
    "talked",
    "understood",
    "welcome",
    "wonderful",
];

/// Language syntax, standard-library types, and stack-trace filler words that are deprioritized
/// ONLY when a long or code-heavy prompt produces more than [`MAX_TERMS`] candidate terms. Short
/// prompts (`<= 32` terms) keep these words normally so queries like `"where do we use unwrap"`
/// still work as expected.
const CODE_BOILERPLATE: &[&str] = &[
    "alloc",
    "assert",
    "async",
    "await",
    "backtrace",
    "begin",
    "bool",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "clone",
    "col",
    "collect",
    "const",
    "continue",
    "core",
    "crate",
    "def",
    "default",
    "elif",
    "else",
    "end",
    "enum",
    "eprintln",
    "err",
    "error",
    "expect",
    "export",
    "false",
    "filter",
    "finally",
    "float",
    "format",
    "func",
    "function",
    "help",
    "i32",
    "i64",
    "impl",
    "import",
    "int",
    "interface",
    "isize",
    "iter",
    "len",
    "lib",
    "line",
    "main",
    "map",
    "match",
    "mod",
    "mut",
    "nil",
    "none",
    "note",
    "null",
    "option",
    "package",
    "panic",
    "panicked",
    "pass",
    "pop",
    "println",
    "private",
    "protected",
    "pub",
    "public",
    "push",
    "raise",
    "ref",
    "result",
    "return",
    "self",
    "set",
    "some",
    "src",
    "stack",
    "static",
    "std",
    "str",
    "string",
    "struct",
    "super",
    "switch",
    "test",
    "thread",
    "throw",
    "todo",
    "trait",
    "true",
    "try",
    "type",
    "u32",
    "u64",
    "uint",
    "unwrap",
    "usize",
    "var",
    "vec",
    "void",
    "warning",
    "yield",
];

/// Bounds very large prompts (such as pasted build logs or source files) to at most
/// [`MAX_QUERY_CHARS`] characters while preserving both the start and the end of the prompt,
/// where the user's actual question usually sits.
fn bound_query_text(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= MAX_QUERY_CHARS {
        return std::borrow::Cow::Borrowed(text);
    }
    let half = MAX_QUERY_CHARS / 2;
    let total_chars = text.chars().count();
    if total_chars <= MAX_QUERY_CHARS {
        return std::borrow::Cow::Borrowed(text);
    }
    let head_end = text
        .char_indices()
        .nth(half)
        .map_or(text.len(), |(idx, _)| idx);
    let tail_start = text
        .char_indices()
        .nth(total_chars - half)
        .map_or(0, |(idx, _)| idx);
    let mut bounded = String::with_capacity(head_end + (text.len() - tail_start) + 1);
    bounded.push_str(&text[..head_end]);
    bounded.push('\n');
    bounded.push_str(&text[tail_start..]);
    std::borrow::Cow::Owned(bounded)
}

/// What a question asks for.
pub(crate) struct Query {
    /// The question in lower case, with its links taken out.
    pub lower: String,
    pub terms: Vec<String>,
    /// How many of `terms` are words of the question; the rest are [`joined_pairs`] of them.
    asked: usize,
    /// Terms used as a receiver in a qualified identifier such as inventory.reserve.
    receivers: u32,
    /// The term a commit-style question names first, such as `zha` in "zha: trigger not firing".
    /// Unlike a qualified name it may be any word (`KeyError: ...`), so it counts as a receiver only
    /// when the project has a path with it.
    subject: u32,
    /// The question's words, split at anything that is not a letter or digit, for matching whole
    /// folder names.
    words: FxHashSet<String>,
    /// Where each word of the question is, by the word's hash, so that finding the words of a file
    /// name in order does not walk a long question again for every file.
    positions: FxHashMap<u64, Vec<u32>>,
    /// The hashes of the longest runs of name characters in the question. A file that it names has
    /// all of its own runs among them, which rules out nearly every file without a text search.
    name_runs: FxHashSet<u64>,
    /// Hashes of every run of up to [`MAX_NAME_PARTS`] words of the question, for matching whole
    /// file names such as `device_trigger.py` in "device trigger" in constant time per file.
    phrases: FxHashSet<u64>,
    /// Whether the question is about tests, so test files keep their full weight.
    about_tests: bool,
    /// Bitmasks of query term indices (0..32) matching byte 0, byte 1 and byte 2
    /// case-insensitively. Every query term is at least 3 ASCII bytes long, so ANDing these three
    /// L1-resident tables rejects >99.99% of non-matching words in three instructions.
    pub(super) first_mask: [u32; 256],
    pub(super) second_mask: [u32; 256],
    third_mask: [u32; 256],
    /// Bitmask of query terms whose length is exactly 3.
    pub(super) len3_mask: u32,
    /// Precomputed 64-bit hashes of each normalized query term, for O(log N) lookup in
    /// [`crate::Workspace`]'s cached term-frequency tables.
    pub(crate) term_hashes: [u64; MAX_TERMS],
    /// 256-bit bloom filter of query terms' 3-byte lowercase prefixes, letting [`crate::Workspace`]
    /// skip scanning a cached file's definitions in four bitwise ops when no definition can match.
    pub(crate) prefix_bloom: [u64; 4],
    lengths: RangeInclusive<usize>,
}

/// The most words of a file name that are matched as a phrase of the question.
const MAX_NAME_PARTS: usize = 4;

/// Words that make a question about tests.
const TEST_WORDS: &[&str] = &[
    "test",
    "tests",
    "testing",
    "tested",
    "spec",
    "specs",
    "snapshot",
    "snapshots",
    "pytest",
    "unittest",
    "fixture",
    "fixtures",
    "conftest",
    "jest",
    "vitest",
];

/// Files that stand for the folder they are in.
const PACKAGE_STEMS: &[&str] = &["__init__", "index", "mod"];

/// File names too common to say which file a question means.
const GENERIC_STEMS: &[&str] = &[
    "init",
    "main",
    "index",
    "mod",
    "lib",
    "util",
    "utils",
    "helper",
    "helpers",
    "common",
    "const",
    "constants",
    "types",
    "base",
    "test",
    "tests",
    "conftest",
    "readme",
    "setup",
    "src",
    "source",
    "app",
    "apps",
    "pkg",
    "packages",
    "components",
    "internal",
    "crates",
    "spec",
    "specs",
];

/// Commit-style subjects that are not a part of the project.
const SUBJECT_KINDS: &[&str] = &[
    "fix", "fixes", "feat", "feature", "chore", "docs", "doc", "refactor", "perf", "test", "tests",
    "build", "style", "revert", "bug", "error", "warning", "note", "question", "todo", "issue",
    "task", "ci", "wip", "help", "why", "how", "what",
];

/// The part a commit-style question names first, as `zha` in "zha: trigger not firing" or
/// "fix(zha)!: trigger not firing". It narrows the question like a qualified name does.
fn subject_prefix(lower: &str) -> Option<&str> {
    let (head, rest) = lower.trim_start().split_once(':')?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    // `!` marks a breaking change.
    let head = head.strip_suffix('!').unwrap_or(head);
    let scope = match head.split_once('(') {
        Some((_, inner)) => inner.strip_suffix(')')?,
        None => head,
    };
    let ident = |word: &str| {
        word.len() >= 3
            && word.as_bytes()[0].is_ascii_alphabetic()
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    (ident(scope) && !SUBJECT_KINDS.contains(&scope)).then_some(scope)
}

/// `text` in lower case, borrowed when it already is.
fn lowercase(text: &str) -> Cow<'_, str> {
    if text
        .bytes()
        .any(|byte| byte.is_ascii_uppercase() || !byte.is_ascii())
    {
        Cow::Owned(text.to_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

/// Generated snapshot files: their text repeats what the code under test prints.
pub(crate) fn is_snapshot_path(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or_default();
    file_name.rsplit_once('.').is_some_and(|(_, ext)| {
        ext.eq_ignore_ascii_case("ambr") || ext.eq_ignore_ascii_case("snap")
    }) || path.split('/').any(|segment| {
        segment.eq_ignore_ascii_case("__snapshots__") || segment.eq_ignore_ascii_case("snapshots")
    })
}

/// Test files by the usual conventions: `tests/`, `test_x.py`, `x_test.go`, `x_spec.rb` and
/// `x.test.ts` in any case, and `XTest.java`, `XTests/`, `X.Tests/` or `XSpec.scala` by theirs.
pub(crate) fn is_test_path(path: &str) -> bool {
    const FOLDERS: &[&str] = &["test", "tests", "__tests__", "spec", "specs"];
    const CAMEL_ENDINGS: &[&str] = &["Test", "Tests", "Spec", "Specs"];
    let mut segments = path.rsplit('/');
    let file_name = segments.next().unwrap_or_default();
    let (stem, extensions) = file_name.split_once('.').unwrap_or((file_name, ""));
    let starts = |prefix: &str| {
        stem.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    let ends = |suffix: &str| {
        stem.len()
            .checked_sub(suffix.len())
            .and_then(|at| stem.get(at..))
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
    };
    let camel = |name: &str| CAMEL_ENDINGS.iter().any(|ending| name.ends_with(ending));
    starts("test_")
        || ends("_test")
        || ends("_spec")
        || stem.eq_ignore_ascii_case("conftest")
        || camel(stem)
        || extensions.rsplit_once('.').is_some_and(|(kinds, _)| {
            kinds
                .split('.')
                .any(|kind| kind.eq_ignore_ascii_case("test") || kind.eq_ignore_ascii_case("spec"))
        })
        || segments.any(|folder| {
            camel(folder) || FOLDERS.iter().any(|name| folder.eq_ignore_ascii_case(name))
        })
}

/// The words of a file name: split at `_`, `-` and changes of case.
fn name_parts(stem: &str) -> impl Iterator<Item = &str> {
    stem.split(['_', '-']).flat_map(|word| {
        let bytes = word.as_bytes();
        let mut from = 0;
        std::iter::from_fn(move || {
            if from >= bytes.len() {
                return None;
            }
            let starts_word = |at: usize| {
                bytes[at].is_ascii_uppercase()
                    && (!bytes[at - 1].is_ascii_uppercase()
                        || bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase))
            };
            let to = (from + 1..bytes.len())
                .find(|&at| starts_word(at))
                .unwrap_or(bytes.len());
            let part = &word[from..to];
            from = to;
            Some(part)
        })
    })
}

/// A hash of `words` in order, the same for a word and its plural.
fn phrase_hash<S: AsRef<str>>(words: &[S]) -> u64 {
    let mut hasher = FxHasher::default();
    for word in words {
        let word = word.as_ref().as_bytes();
        // The same stem as the question's terms, so `config_entries.py` is "config entry" too.
        let (length, add_y) = normalized_stem(word);
        for byte in word[..length].iter().chain(add_y.then_some(&b'y')) {
            hasher.write_u8(*byte);
        }
        hasher.write_u8(0);
    }
    hasher.finish()
}

/// `text` without the sentences that only say how to reply, as "Answer in two sentences with the
/// file path.": their words are about the answer and would match unrelated code. A sentence with
/// a name of the project in it is kept, and so is a question that is nothing else.
fn without_reply_form(text: &str) -> Cow<'_, str> {
    const VERBS: &[&str] = &["answer", "reply", "respond"];
    const FORMS: &[&str] = &[
        "as",
        "briefly",
        "concisely",
        "in",
        "only",
        "shortly",
        "using",
        "with",
    ];
    let is_reply_form = |sentence: &str| {
        let mut words = sentence
            .split_whitespace()
            .map(|word| word.trim_matches(|c: char| c.is_ascii_punctuation()));
        let mut next_is = |known: &[&str]| {
            words
                .next()
                .is_some_and(|word| known.iter().any(|entry| word.eq_ignore_ascii_case(entry)))
        };
        next_is(VERBS) && next_is(FORMS) && !sentence.contains(['_', '/', '`', ':', '('])
    };
    let sentences = || text.split_inclusive(['.', '?', '!', '\n']);
    if !sentences().any(is_reply_form)
        || sentences().all(|s| s.trim().is_empty() || is_reply_form(s))
    {
        return Cow::Borrowed(text);
    }
    Cow::Owned(sentences().filter(|s| !is_reply_form(s)).collect())
}

/// Two words in a row as the one name code gives them: "state machine" is `StateMachine` or
/// `state_machine`. Each word alone may be in thousands of files while the name is in a few.
/// Only plain words with nothing but a space between them are joined.
fn joined_pairs(text: &str, extensions: &HashSet<String>) -> Vec<String> {
    let mut joined = Vec::new();
    let mut previous: Option<String> = None;
    for word in text.split(' ') {
        // Punctuation after a word ends the phrase, but the word itself still closes a pair.
        let plain = word.trim_end_matches(|c: char| c.is_ascii_punctuation());
        let stem = (plain.len() >= 3 && plain.bytes().all(|b| b.is_ascii_alphabetic()))
            .then(|| normalized(plain))
            .filter(|stem| !STOP_WORDS.contains(&stem.as_str()) && !extensions.contains(stem));
        if let (Some(first), Some(second)) = (&previous, &stem) {
            joined.push(format!("{first}{second}"));
            joined.push(format!("{first}_{second}"));
        }
        previous = stem.filter(|_| plain.len() == word.len());
    }
    joined
}

/// The longest runs of characters in `text` that can continue a file name.
fn name_runs(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character| !is_name_char(character))
        .filter(|run| !run.is_empty())
}

fn name_run_hash(run: &str) -> u64 {
    let mut hasher = FxHasher::default();
    hasher.write(run.as_bytes());
    hasher.finish()
}

impl Query {
    pub fn new(text: &str, extensions: &HashSet<String>) -> Self {
        let bounded = bound_query_text(text);
        let no_links = if may_have_link(&bounded) {
            LINK.replace_all(&bounded, " ")
        } else {
            std::borrow::Cow::Borrowed(bounded.as_ref())
        };
        // Paths are kept with `/`, but a question may have them as Windows writes them, or with
        // the separator escaped, as in JSON.
        let lower = no_links
            .to_lowercase()
            .replace("\\\\", "/")
            .replace('\\', "/");

        let asked_text = without_reply_form(&no_links);

        let receivers: HashSet<_> = lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
            .filter_map(|word| word.trim_matches('.').split_once('.'))
            .filter(|(left, right)| {
                left.len() >= 3
                    && left.as_bytes()[0].is_ascii_alphabetic()
                    && right.starts_with(|c: char| c.is_ascii_alphabetic())
                    && !extensions.contains(*right)
            })
            .map(|(left, _)| normalized(left))
            .collect();
        let subject = subject_prefix(&lower).map(normalized);

        struct Candidate {
            term: String,
            count: u16,
            is_compound: bool,
            first_pos: usize,
            last_pos: usize,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut index_of: FxHashMap<String, usize> = FxHashMap::default();
        let mut seen_pos = 0usize;
        let mut record = |term: String, is_compound: bool| {
            let pos = seen_pos;
            seen_pos += 1;
            if let Some(&idx) = index_of.get(&term) {
                let entry = &mut candidates[idx];
                entry.count = entry.count.saturating_add(1);
                entry.is_compound |= is_compound;
                entry.last_pos = pos;
            } else {
                let idx = candidates.len();
                index_of.insert(term.clone(), idx);
                candidates.push(Candidate {
                    term,
                    count: 1,
                    is_compound,
                    first_pos: pos,
                    last_pos: pos,
                });
            }
        };

        // "read-only" in a question is most likely `read_only` in the code.
        each_hyphenated(&asked_text.to_lowercase(), |phrase| {
            let joined = normalized(&phrase.replace('-', "_"));
            if joined.len() >= 3 {
                record(joined, true);
            }
        });
        // Scan `no_links` (preserving original case) so camelCase identifiers pasted into a
        // prompt (for example `DirCursor` or `stripControls`) split into their constituent terms
        // in addition to the full normalized identifier.
        for token in tokens(&asked_text) {
            let whole_is_compound = token.contains('_')
                || (token.bytes().any(|b| b.is_ascii_lowercase())
                    && token.bytes().any(|b| b.is_ascii_uppercase()));
            let mut is_first_emission = true;
            terms_of(token, |term| {
                let compound = is_first_emission && whole_is_compound;
                is_first_emission = false;
                if term.len() >= 3
                    && !STOP_WORDS.contains(&term.as_str())
                    && !extensions.contains(&term)
                {
                    record(term, compound);
                }
            });
        }

        let small_talk = candidates
            .iter()
            .all(|c| SMALL_TALK.contains(&c.term.as_str()));
        if small_talk {
            candidates.clear();
        }

        let mut terms: Vec<String> = if candidates.len() <= MAX_TERMS {
            candidates.into_iter().map(|c| c.term).collect()
        } else {
            let tail_cutoff = seen_pos.saturating_sub(seen_pos / 5).max(1);
            let head_cutoff = (seen_pos / 5).max(1);
            candidates.sort_by(|a, b| {
                let key = |c: &Candidate| -> (u8, u8, u8, u16, usize) {
                    let is_boiler = CODE_BOILERPLATE.contains(&c.term.as_str());
                    let tier = if receivers.contains(&c.term) || subject.as_ref() == Some(&c.term) {
                        4
                    } else if is_boiler {
                        0
                    } else if c.is_compound && c.term.len() >= 5 {
                        3
                    } else if c.term.len() >= 4 {
                        2
                    } else {
                        1
                    };
                    let near_edge =
                        u8::from(c.first_pos < head_cutoff || c.last_pos >= tail_cutoff);
                    let repeated = u8::from(c.count >= 2);
                    (tier, near_edge, repeated, c.count, c.term.len())
                };
                key(b)
                    .cmp(&key(a))
                    .then_with(|| a.first_pos.cmp(&b.first_pos))
            });
            candidates
                .into_iter()
                .take(MAX_TERMS)
                .map(|c| c.term)
                .collect()
        };
        let asked = terms.len();
        for joined in joined_pairs(&asked_text, extensions) {
            if small_talk || terms.len() == MAX_TERMS {
                break;
            }
            if !terms.contains(&joined) {
                terms.push(joined);
            }
        }
        let mut first_mask = [0u32; 256];
        let mut second_mask = [0u32; 256];
        let mut third_mask = [0u32; 256];
        let mut len3_mask = 0u32;
        let mut term_hashes = [0u64; MAX_TERMS];
        let mut prefix_bloom = [0u64; 4];
        let (mut shortest, mut longest) = (usize::MAX, 0);
        for (index, term) in terms.iter().enumerate() {
            let bit = 1u32 << index;
            let bytes = term.as_bytes();
            let b0 = bytes[0];
            let b1 = bytes[1];
            let b2 = bytes[2];
            first_mask[usize::from(b0)] |= bit;
            first_mask[usize::from(b0.to_ascii_uppercase())] |= bit;
            second_mask[usize::from(b1)] |= bit;
            second_mask[usize::from(b1.to_ascii_uppercase())] |= bit;
            third_mask[usize::from(b2)] |= bit;
            third_mask[usize::from(b2.to_ascii_uppercase())] |= bit;
            if bytes.len() == 3 {
                len3_mask |= bit;
            }
            term_hashes[index] = term_fingerprint(bytes);
            bloom_set(&mut prefix_bloom, prefix3_hash(b0, b1, b2));
            shortest = shortest.min(bytes.len());
            longest = longest.max(bytes.len());
        }
        let receivers = terms.iter().enumerate().fold(0u32, |mask, (i, term)| {
            mask | (u32::from(receivers.contains(term)) << i)
        });
        // A term that is also used as a qualified name is a receiver either way.
        let subject = terms
            .iter()
            .position(|term| subject.as_ref() == Some(term))
            .map_or(0, |index| 1u32 << index)
            & !receivers;
        let in_order: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        let about_tests = in_order.iter().any(|word| TEST_WORDS.contains(word));
        let phrases = (1..=MAX_NAME_PARTS)
            .flat_map(|length| in_order.windows(length).map(phrase_hash))
            .collect();
        let mut positions: FxHashMap<u64, Vec<u32>> = FxHashMap::default();
        for (at, word) in (0u32..).zip(&in_order) {
            positions.entry(phrase_hash(&[word])).or_default().push(at);
        }
        let name_runs = name_runs(&lower).map(name_run_hash).collect();
        let words = in_order.into_iter().map(str::to_owned).collect();
        Self {
            receivers,
            subject,
            words,
            phrases,
            positions,
            name_runs,
            about_tests,
            lower,
            terms,
            asked,
            first_mask,
            second_mask,
            third_mask,
            len3_mask,
            term_hashes,
            prefix_bloom,
            lengths: shortest..=longest,
        }
    }

    /// Give an explicit namespace in a path comparable weight to a named file.
    pub(crate) fn path_weight(&self, term: usize, rarity: f64) -> f64 {
        let base = if (self.receivers | self.subject) & (1 << term) != 0 {
            // A named namespace identifies a group of files, like a focus path.
            super::NAMED + super::FOCUS_BOOST
        } else {
            super::PATH_MATCH
        };
        base * rarity
    }

    /// What a definition that matches `term` adds. Two joined words are a guess at a name, so only
    /// a definition with exactly that name counts, not a longer one that starts with it.
    pub(crate) fn definition_weight(&self, term: usize, exact: bool, rarity: f64) -> f64 {
        let base = match (exact, term < self.asked) {
            (true, true) => super::EXACT_DEFINITION,
            (false, true) => super::DEFINITION_MATCH,
            // Two words of the question in one name say as much as two names, but a question
            // about tests is not after the code that defines it.
            (true, false) if !self.about_tests => 2.0 * super::EXACT_DEFINITION,
            (_, false) => 0.0,
        };
        base * rarity
    }

    /// Leaves joined words out of the evidence from text and paths: files that only use a name
    /// must not push down the file that defines it, and paths have `name_words_named`.
    pub(crate) fn drop_joined(&self, weights: &mut [f64; MAX_TERMS]) {
        weights[self.asked..].fill(0.0);
    }

    /// Whether, and how, the question names the file at the lowercased `path`.
    pub(crate) fn named_by(&self, path: &str) -> Option<super::NamedBy> {
        let file_name = path.rsplit('/').next().unwrap_or_default();
        name_runs(file_name)
            .all(|run| self.name_runs.contains(&name_run_hash(run)))
            .then(|| super::named_by(&self.lower, path))
            .flatten()
    }

    /// Whether the question has all of `words`, in their order, with others between them.
    fn has_in_order(&self, words: &[Cow<'_, str>]) -> bool {
        let mut from = 0;
        words.iter().all(|word| {
            let next = self.positions.get(&phrase_hash(&[word])).and_then(|at| {
                at.get(at.partition_point(|&position| position < from))
                    .copied()
            });
            from = next.map_or(from, |position| position + 1);
            next.is_some()
        })
    }

    /// What a file's place in the project adds to or takes from `score`, its evidence so far:
    /// a file whose whole name is words of the question, as `purge.py` in "why does purge lock",
    /// gains as much as a rare path word; test files and generated snapshots weigh less unless
    /// the question is about tests or has `named` the file, so the code being asked about comes
    /// before its tests.
    pub(crate) fn path_prior(&self, path: &str, named: bool, score: f64) -> f64 {
        if score <= 0.0 {
            return score;
        }
        let matched = self.name_words_named(path) + self.folders_named(path);
        let adjusted = score + super::PATH_MATCH * matched as f64;
        if self.about_tests || named {
            adjusted
        } else if is_snapshot_path(path) {
            adjusted * super::SNAPSHOT_WEIGHT
        } else if is_test_path(path) {
            adjusted * super::TEST_WEIGHT
        } else {
            adjusted
        }
    }

    /// How many distinct words of the question name a folder on the path, as `hue` in
    /// `components/hue/light.py` for "hue light brightness", up to four.
    fn folders_named(&self, path: &str) -> usize {
        let mut seen = [""; 4];
        let mut named = 0;
        for folder in path.rsplit('/').skip(1) {
            if folder.len() < 3 {
                continue;
            }
            let Some(word) = self.words.get(lowercase(folder).as_ref()) else {
                continue;
            };
            if GENERIC_STEMS.contains(&word.as_str()) || seen.contains(&word.as_str()) {
                continue;
            }
            seen[named] = word;
            named += 1;
            if named == seen.len() {
                break;
            }
        }
        named
    }

    /// How many words the file name has, without those that mark a test, when the question has
    /// them all in a row, one less when it has them apart, else 0. A package's main file, as
    /// `light/__init__.py`, goes by the name of its folder: that is what people call it.
    fn name_words_named(&self, path: &str) -> usize {
        let mut segments = path.rsplit('/');
        let file_name = segments.next().unwrap_or_default();
        let mut stem = file_name.split('.').next().unwrap_or_default();
        if PACKAGE_STEMS.contains(&stem) {
            stem = segments.next().unwrap_or_default();
        }
        let is_marker = |part: &str| {
            ["test", "tests", "spec", "specs"]
                .iter()
                .any(|marker| part.eq_ignore_ascii_case(marker))
        };
        // One more part than can match, and a marker at each end.
        let mut parts = [""; MAX_NAME_PARTS + 3];
        let mut count = 0;
        for part in name_parts(stem) {
            if count == parts.len() {
                return 0;
            }
            parts[count] = part;
            count += 1;
        }
        let mut parts = &parts[..count];
        if let [first, rest @ ..] = parts
            && is_marker(first)
        {
            parts = rest;
        }
        if let [rest @ .., last] = parts
            && is_marker(last)
        {
            parts = rest;
        }
        if parts.is_empty()
            || parts.len() > MAX_NAME_PARTS
            || parts.iter().any(|part| part.len() < 3)
        {
            return 0;
        }
        let lower: [Cow<'_, str>; MAX_NAME_PARTS] =
            std::array::from_fn(|index| lowercase(parts.get(index).copied().unwrap_or_default()));
        let lower = &lower[..parts.len()];
        if lower
            .iter()
            .any(|part| GENERIC_STEMS.contains(&part.as_ref()))
        {
            0
        } else if self.phrases.contains(&phrase_hash(lower)) {
            parts.len()
        } else if parts.len() > 1 && self.has_in_order(lower) {
            // All there in that order but apart, as `entity_registry.py` in "entity ids in the
            // registry". This says a little less than the whole name.
            parts.len() - 1
        } else {
            0
        }
    }

    /// Limit the accumulated influence of incidental prose around an API name.
    /// `in_paths` holds how many paths of the project have each term.
    pub(crate) fn content_weight(&self, in_paths: &[usize; MAX_TERMS]) -> f64 {
        let subject_in_project =
            self.subject != 0 && in_paths[self.subject.trailing_zeros() as usize] > 0;
        if self.receivers == 0 && !subject_in_project {
            return super::CONTENT_WEIGHT;
        }
        super::CONTENT_WEIGHT / (self.asked as f64 / 4.0).max(1.0).sqrt()
    }

    #[inline(always)]
    pub(super) fn prefix_mask(&self, raw: &[u8]) -> u32 {
        self.first_mask[usize::from(raw[0])]
            & self.second_mask[usize::from(raw[1])]
            & self.third_mask[usize::from(raw[2])]
    }

    /// Counts a 3-byte token directly using the 3-byte prefix masks and `len3_mask`.
    #[inline(always)]
    pub(super) fn count_three(&self, tok: &[u8], frequencies: &mut [u32]) {
        let mut bits = self.prefix_mask(tok) & self.len3_mask;
        while bits != 0 {
            let index = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            frequencies[index] = frequencies[index].saturating_add(1);
        }
    }

    /// Counts any query terms matched by `tok` (or its split parts), returning whether at least
    /// one term matched.
    #[inline]
    pub(super) fn count_token(&self, tok: &[u8], frequencies: &mut [u32]) -> bool {
        if tok.len() < 3 {
            return false;
        }
        // Branchless 2-byte adjacent prefilter: every matching term (len >= 3) must have its first
        // two bytes consecutively inside `tok[..tok.len() - 1]`. Rejects ~98% of snake_case and
        // camelCase identifiers without running the case/underscore splitter.
        let mut prev = self.first_mask[usize::from(tok[0])];
        let mut pair_hit = 0u32;
        for &byte in &tok[1..tok.len() - 1] {
            pair_hit |= prev & self.second_mask[usize::from(byte)];
            prev = self.first_mask[usize::from(byte)];
        }
        if pair_hit == 0 {
            return false;
        }
        let mut matched = false;
        each_raw_bytes(tok, |raw| {
            if let Some(index) = self.position_bytes(raw) {
                frequencies[index] = frequencies[index].saturating_add(1);
                matched = true;
            }
        });
        matched
    }

    /// Where a raw ASCII term is among the question's terms.
    #[inline(always)]
    pub(super) fn position_bytes(&self, raw: &[u8]) -> Option<usize> {
        if raw.len() < 3 {
            return None;
        }
        let mut candidates = self.prefix_mask(raw);
        if candidates == 0 {
            return None;
        }
        let (prefix_len, add_y) = normalized_stem(raw);
        let length = prefix_len + usize::from(add_y);
        if !self.lengths.contains(&length) {
            return None;
        }
        while candidates != 0 {
            let index = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            let term = self.terms[index].as_bytes();
            if stem_eq(raw, prefix_len, add_y, term) {
                return Some(index);
            }
        }
        None
    }
}
