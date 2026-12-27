// SPDX-License-Identifier: Apache-2.0

//! Which files a question is about. Every file gets a score from four kinds of evidence: being
//! named in the question, a path or a definition that matches a word of it, and its text, scored
//! with BM25 so that a word found in every file says little and one found in a few says much.
//! Files linked to well matching ones by the names they define and use then gain a little.
//!
//! Words are whole identifiers and their parts (`tax_cents`, `tax`, `cents`), so a fragment such
//! as `com` from a link never matches `commercial`. Links in the question are left out entirely:
//! the model cannot open them, and their pieces say nothing about the project.

mod graph;
mod query;
mod scan;
mod stem;

use crate::index::Source;

pub(crate) use query::{MAX_TERMS, Query};
pub(crate) use scan::{
    CacheScratch, CachedScan, Hits, Scan, Scratch, defines, hits, scan, scan_for_cache,
};
pub use stem::has_link;
pub(crate) use stem::{
    definition_bloom, each_raw_bytes, normalized_stem, stem_eq, terms_of, tokens, tokens_bytes,
};

use graph::{active_neighbour_scores, full_neighbour_scores};

pub(crate) const NAMED: f64 = 30.0;
pub(crate) const NAMED_BY_FILE_NAME: f64 = 25.0;
/// The most a path or a definition adds for one word, when only one file has it. A word that many
/// files have adds less, in proportion to how rare it is, as in BM25.
pub(crate) const PATH_MATCH: f64 = 6.0;
pub(crate) const DEFINITION_MATCH: f64 = 5.0;
/// A definition whose whole name is a word of the question, as `route_request` in "fix
/// route_request", is nearly as good as naming its file.
pub(crate) const EXACT_DEFINITION: f64 = 12.0;
/// Boost given to files inside caller-supplied focus paths so scoped files and their linked
/// neighbours rank ahead of unrelated files.
pub(crate) const FOCUS_BOOST: f64 = 15.0;
/// What a path or definition match must add to count as evidence on its own.
pub(crate) const FIELD_EVIDENCE: f64 = 2.0;
pub(crate) const CONTENT_WEIGHT: f64 = 2.0;
/// What a test file's evidence counts for when the question is not about tests.
pub(crate) const TEST_WEIGHT: f64 = 0.75;
/// What a generated snapshot's evidence counts for when the question is not about tests.
pub(crate) const SNAPSHOT_WEIGHT: f64 = 0.4;
/// Text alone must score this well, with BM25, to count as evidence. A rare word found once in a
/// project of hundreds of files passes; a common word, or any word in a project of a few files,
/// does not.
pub(crate) const CONTENT_EVIDENCE: f64 = 2.0;
pub(crate) const K1: f64 = 1.2;
pub(crate) const B: f64 = 0.75;

/// Why a file matches, in the words an agent is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reason {
    Named,
    Defines(String),
    Heading(String),
    Path(String),
    Mentions(String),
}

impl Reason {
    pub fn describe_with(&self, config: &crate::Config) -> String {
        match self {
            Self::Named => "named in the task".to_owned(),
            Self::Defines(name) => {
                format!(
                    "defines {}",
                    crate::context::clean_inline_with(name, config)
                )
            }
            Self::Heading(title) => {
                format!(
                    "section \"{}\"",
                    crate::context::clean_inline_with(title, config)
                )
            }
            Self::Path(term) => format!("its path matches \"{term}\""),
            Self::Mentions(term) => format!("mentions \"{term}\""),
        }
    }
}

pub(crate) fn is_doc_path(path_lower: &str) -> bool {
    path_lower
        .rsplit_once('.')
        .is_some_and(|(_, ext)| matches!(ext, "md" | "mdx" | "rst" | "adoc"))
}

pub(crate) fn is_noisy_test_def_name(name: &str) -> bool {
    name.starts_with("test_")
        || name.ends_with("_test")
        || (name.len() >= 28 && name.bytes().filter(|&b| b == b'_').count() >= 4)
}

/// How well each file matches, in the order of `sources`.
pub(crate) struct Ranking {
    /// A file's own evidence plus what linked files and well known names add. Orders the map.
    pub rank: Vec<f64>,
    /// The strongest reason a file is evidence on its own, or none when it is not.
    pub reason: Vec<Option<Reason>>,
}

impl Ranking {
    /// The files best first, and files that score the same in path order.
    pub fn order(&self, sources: &[Source]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..sources.len()).collect();
        order.sort_by(|&a, &b| {
            self.rank[b]
                .total_cmp(&self.rank[a])
                .then_with(|| sources[a].path.cmp(&sources[b].path))
        });
        order
    }
}

/// Whether `character` next to a file name makes it part of a longer name. Letters without case,
/// as in Chinese, Japanese or Korean, do not: such text is written without spaces around a name.
#[inline]
pub(crate) fn is_name_char(character: char) -> bool {
    if character.is_ascii() {
        character.is_ascii_alphanumeric() || matches!(character, '_' | '-')
    } else {
        character.is_lowercase() || character.is_uppercase()
    }
}

/// Whether `name` appears in `text` as a whole word, so `a.rs` is not found inside `data.rs`.
pub(crate) fn mentions(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(is_name_char)
            && !text[at + name.len()..].starts_with(is_name_char)
    })
}

/// How the lowercased question names a file: `Path` when it holds the whole path, `FileName` when
/// it holds only the last part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NamedBy {
    FileName,
    Path,
}

impl NamedBy {
    pub(crate) fn weight(self) -> f64 {
        match self {
            Self::FileName => NAMED_BY_FILE_NAME,
            Self::Path => NAMED,
        }
    }
}

/// Files with a name that is one plain word and that people do mean when they write it.
const WORD_FILES: &[&str] = &[
    "authors",
    "brewfile",
    "changelog",
    "codeowners",
    "contributing",
    "dockerfile",
    "gemfile",
    "jenkinsfile",
    "justfile",
    "license",
    "makefile",
    "procfile",
    "rakefile",
    "readme",
    "vagrantfile",
];

/// Whether, and how, the lowercased `question` names the file at the lowercased `path`. A name
/// that is also an everyday word, as `script/setup` in "why does setup fail", counts only when the
/// question writes it as a file.
pub(crate) fn named_by(question: &str, path: &str) -> Option<NamedBy> {
    let file_name = path.rsplit('/').next().unwrap_or_default();
    let nested = file_name.len() < path.len();
    if nested && mentions(question, path) {
        return Some(NamedBy::Path);
    }
    let everyday_word =
        file_name.chars().all(char::is_alphabetic) && !WORD_FILES.contains(&file_name);
    let found = if everyday_word {
        written_as_file(question, file_name)
    } else {
        mentions(question, file_name)
    };
    found.then_some(if nested {
        NamedBy::FileName
    } else {
        NamedBy::Path
    })
}

/// Whether `name` is quoted, ends a path, or is followed by "file" or "script" in `question`.
fn written_as_file(question: &str, name: &str) -> bool {
    !name.is_empty()
        && question.match_indices(name).any(|(at, _)| {
            let before = question[..at].chars().next_back();
            let after = &question[at + name.len()..];
            let ends = !after.starts_with(is_name_char);
            let quoted =
                matches!(before, Some('`' | '"' | '\'')) && after.starts_with(['`', '"', '\'']);
            let kind = after.strip_prefix(' ').is_some_and(|next| {
                ["file", "script"].iter().any(|kind| {
                    next.strip_prefix(kind)
                        .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
                })
            });
            ends && (quoted
                || before == Some('/')
                || (kind && before.is_none_or(char::is_whitespace)))
        })
}

pub(crate) fn in_focus(path: &str, focus: &[String]) -> bool {
    focus.iter().any(|entry| {
        let trimmed = entry.trim_matches('/');
        !trimmed.is_empty()
            && (path == trimmed
                || path
                    .strip_prefix(trimmed)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

pub(crate) fn rank_with_focus(sources: &[Source], question: &Query, focus: &[String]) -> Ranking {
    let count = sources.len();
    let terms = question.terms.len();

    let mut docs = 0usize;
    let mut total_len = 0u64;
    let mut frequency_in = [0u32; MAX_TERMS];
    let mut path_count = [0usize; MAX_TERMS];
    let mut def_count = [0usize; MAX_TERMS];
    for source in sources {
        let mut pmask = source.hits.path;
        while pmask != 0 {
            let term = pmask.trailing_zeros() as usize;
            pmask &= pmask - 1;
            path_count[term] += 1;
        }
        for &(term, _, _) in &source.hits.definition {
            def_count[usize::from(term)] += 1;
        }
        if let Some(scan) = &source.scan {
            docs += 1;
            total_len += u64::from(scan.length);
            for (term, &freq) in scan.frequencies.as_slice().iter().enumerate() {
                if freq > 0 {
                    frequency_in[term] += 1;
                }
            }
        }
    }
    let documents = docs.max(1) as f64;
    let average = (total_len as f64 / documents).max(1.0);
    let mut idf = [0.0f64; MAX_TERMS];
    for term in 0..terms {
        let with = f64::from(frequency_in[term]);
        idf[term] = (1.0 + (documents - with + 0.5) / (with + 0.5)).ln();
    }

    let files = count as f64;
    let most = (1.0 + (files - 1.0 + 0.5) / 1.5).ln();
    let rarity = |files_with: usize| {
        let with = files_with as f64;
        ((1.0 + (files - with + 0.5) / (with + 0.5)).ln() / most).clamp(0.0, 1.0)
    };
    let content_weight = question.content_weight(&path_count);
    let mut path_rarity = [0.0f64; MAX_TERMS];
    let mut definition_rarity = [0.0f64; MAX_TERMS];
    for term in 0..terms {
        path_rarity[term] = rarity(path_count[term]);
        definition_rarity[term] = rarity(def_count[term]);
    }
    question.drop_joined(&mut idf);
    question.drop_joined(&mut path_rarity);

    let mut direct = vec![0.0; count];
    let mut reason = vec![None; count];
    let mut path_lower = String::new();
    let mut active = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        path_lower.clear();
        if source.path.is_ascii() {
            path_lower.push_str(&source.path);
            path_lower.make_ascii_lowercase();
        } else {
            path_lower.push_str(&source.path.to_lowercase());
        }
        let mut score = 0.0;
        let mut best: Option<(f64, Reason)> = None;
        let mut consider = |weight: f64, why: Reason| {
            if best.as_ref().is_none_or(|(known, _)| weight > *known) {
                best = Some((weight, why));
            }
        };
        let named = question.named_by(&path_lower);
        if let Some(by) = named {
            score += by.weight();
            consider(by.weight(), Reason::Named);
        }
        let mut pmask = source.hits.path;
        while pmask != 0 {
            let term_index = pmask.trailing_zeros() as usize;
            pmask &= pmask - 1;
            let weight = question.path_weight(term_index, path_rarity[term_index]);
            score += weight;
            if weight >= FIELD_EVIDENCE {
                consider(weight, Reason::Path(question.terms[term_index].clone()));
            }
        }
        let doc_file = is_doc_path(&path_lower);
        for (term_index, name, exact) in &source.hits.definition {
            let term_index = usize::from(*term_index);
            let weight =
                question.definition_weight(term_index, *exact, definition_rarity[term_index]);
            score += weight;
            if weight >= FIELD_EVIDENCE {
                if doc_file {
                    consider(weight + 0.25, Reason::Heading(name.clone()));
                } else {
                    let display_weight = if is_noisy_test_def_name(name) {
                        weight + 0.1
                    } else {
                        weight + 0.5
                    };
                    consider(display_weight, Reason::Defines(name.clone()));
                }
            }
        }
        if let Some(scan) = &source.scan {
            let length = f64::from(scan.length);
            let mut content = 0.0;
            let mut strongest: Option<(f64, usize)> = None;
            for (term, &frequency) in scan.frequencies.as_slice().iter().enumerate() {
                if frequency == 0 {
                    continue;
                }
                let frequency = f64::from(frequency);
                let part = idf[term] * frequency * (K1 + 1.0)
                    / (frequency + K1 * (1.0 - B + B * length / average));
                content += part;
                if strongest.is_none_or(|(known, _)| part > known) {
                    strongest = Some((part, term));
                }
            }
            score += content_weight * content;
            if content >= CONTENT_EVIDENCE
                && let Some((_, term)) = strongest
            {
                consider(
                    content.min(PATH_MATCH - 0.5),
                    Reason::Mentions(question.terms[term].clone()),
                );
            }
        }
        score = question.path_prior(&source.path, named.is_some(), score);
        if !focus.is_empty() && in_focus(&source.path, focus) {
            score += FOCUS_BOOST;
        }
        direct[index] = score;
        if score > 0.0 {
            active.push(index);
        }
        reason[index] = best.map(|(_, why)| why);
    }

    let neighbours = if active.is_empty() {
        vec![0.0; count]
    } else if active.len() * 2 < count || count < 1024 {
        active_neighbour_scores(sources, &direct, &active)
    } else {
        full_neighbour_scores(sources, &direct)
    };
    let mut rank = direct;
    if !active.is_empty() {
        for (index, source) in sources.iter().enumerate() {
            rank[index] += 0.1 * neighbours[index].min(100.0);
            if matches!(
                source.path.as_str(),
                "README.md" | "AGENTS.md" | "CLAUDE.md"
            ) {
                rank[index] += 0.5;
            }
        }
    }
    Ranking { rank, reason }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{graph::neighbour_scores, stem::each_hyphenated, stem::terms_of, *};
    use crate::definitions::regex;

    fn collect(token: &str) -> Vec<String> {
        let mut all = Vec::new();
        terms_of(token, |term| all.push(term));
        all
    }

    #[test]
    fn an_identifier_is_one_term_and_its_parts() {
        assert_eq!(collect("tax_cents"), ["tax_cent", "tax", "cent"]);
        assert_eq!(
            collect("billingTotal"),
            ["billingtotal", "billing", "total"]
        );
        assert_eq!(collect("HTTPServer"), ["httpserver", "http", "server"]);
        assert_eq!(collect("casks"), ["cask"]);
        assert_eq!(collect("class"), ["class"]);
        assert_eq!(collect("classes"), ["class"]);
        assert_eq!(collect("retries"), ["retry"]);
        assert_eq!(collect("statuses"), ["status"]);
        assert_eq!(collect("status"), ["status"]);
        assert_eq!(collect("aliases"), ["alias"]);
        assert_eq!(collect("alias"), ["alias"]);
        assert_eq!(collect("indexes"), ["index"]);
        assert_eq!(collect("hashes"), ["hash"]);
        assert_eq!(collect("matches"), ["match"]);
        assert_eq!(collect("caches"), ["cache"]);
        assert_eq!(collect("cookies"), ["cookie"]);
        assert_eq!(collect("ab"), Vec::<String>::new());
        assert_eq!(collect("___"), Vec::<String>::new());
        assert_eq!(collect("_a_"), Vec::<String>::new());
    }

    #[test]
    fn a_link_and_the_words_of_a_request_are_not_terms() {
        let query = Query::new(
            "tell me more if https://github.com/PhonePe/Tempest/pull/20 is of good quality and mergeable? dont make any changes",
            &HashSet::new(),
        );
        assert_eq!(query.terms, ["mergeable"]);
        assert!(!query.lower.contains("github"));
        assert!(has_link("see www.example.com/x"));
        assert!(!has_link("see example.rs"));
    }

    #[test]
    fn multiline_pasted_code_prioritizes_domain_symbols_over_boilerplate() {
        let pasted = "\
I hit a bug while refactoring this handler:
```rust
use std::collections::HashMap;
use std::path::Path;
pub struct HandlerState {
    pub items: Vec<String>,
    pub count: usize,
    pub enabled: bool,
}
impl HandlerState {
    pub fn process_default(&mut self, input: Option<String>) -> Result<Vec<u64>, String> {
        let mut out = Vec::new();
        for line in self.items.iter() {
            if line.is_empty() {
                continue;
            }
            out.push(line.len() as u64);
        }
        if out.is_empty() {
            return Err(String::from(\"empty\"));
        }
        assert!(self.enabled);
        println!(\"{:?}\", out.clone());
        Ok(out)
    }
}
```
Why does DirCursor fail when round_refund_cents runs under retry_backoff?
";
        let exts: HashSet<String> = ["rs"].into_iter().map(str::to_owned).collect();
        let query = Query::new(pasted, &exts);
        assert!(query.terms.len() <= MAX_TERMS);
        assert!(
            query.terms.iter().any(|t| t == "round_refund_cent"),
            "missing snake_case symbol at bottom: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "retry_backoff"),
            "missing retry_backoff at bottom: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "dircursor"),
            "missing camelCase symbol DirCursor: {:?}",
            query.terms
        );
        assert!(
            query.terms.iter().any(|t| t == "cursor"),
            "camelCase DirCursor should split into cursor: {:?}",
            query.terms
        );

        let short = Query::new("where do we use unwrap", &exts);
        assert!(
            short.terms.iter().any(|t| t == "unwrap"),
            "{:?}",
            short.terms
        );

        let huge = format!(
            "top_error_origin: parse_git_index failed\n{}\nfinal question about round_refund_cents",
            "noise line 1234567890\n".repeat(1_200)
        );
        let huge_query = Query::new(&huge, &exts);
        assert!(
            huge_query.terms.iter().any(|t| t == "parse_git_index"),
            "missing head symbol: {:?}",
            huge_query.terms
        );
        assert!(
            huge_query.terms.iter().any(|t| t == "round_refund_cent"),
            "missing tail symbol: {:?}",
            huge_query.terms
        );
    }

    #[test]
    fn whole_word_mentions_do_not_match_inside_longer_names() {
        assert!(mentions("edit a.rs now", "a.rs"));
        assert!(!mentions("edit data.rs now", "a.rs"));
        assert!(mentions("edit configuration.nix.", "configuration.nix"));
    }

    #[test]
    fn a_link_counts_once_in_either_direction() {
        let uses = vec![vec![1], vec![0], vec![0], vec![3]];
        let scores = [1.0, 10.0, 100.0, 1000.0];
        assert_eq!(neighbour_scores(&uses, &scores), [110.0, 1.0, 1.0, 0.0]);
    }

    #[test]
    fn active_neighbour_scores_matches_full_graph() {
        let query = Query::new("alpha beta", &HashSet::new());
        let files = [
            (
                "a.rs",
                &["alpha_fn", "shared_fn"][..],
                "alpha_fn beta_fn common_fn",
            ),
            (
                "b.rs",
                &["beta_fn", "common_fn"][..],
                "alpha_fn gamma_fn common_fn",
            ),
            (
                "c.rs",
                &["gamma_fn", "common_fn"][..],
                "shared_fn common_fn",
            ),
            ("d.rs", &["delta_fn", "common_fn"][..], "alpha_fn shared_fn"),
            ("e.rs", &["common_fn"][..], "delta_fn"),
            ("f.rs", &["common_fn"][..], "common_fn"),
        ];
        let mut scratch = Scratch::default();
        let sources: Vec<Source> = files
            .iter()
            .map(|(path, defs, body)| {
                let names: Vec<&[u8]> = defs.iter().map(|d| d.as_bytes()).collect();
                Source {
                    path: (*path).to_owned(),
                    size: body.len() as u64,
                    defines: defines(&names, &mut scratch),
                    hits: hits(path, &names, &query, &mut scratch),
                    scan: Some(scan(body.as_bytes(), &query, &mut scratch)),
                }
            })
            .collect();
        let direct = [12.5, 0.0, 0.0, 4.25, 0.0, 0.0];
        let active = [0, 3];
        assert_eq!(
            active_neighbour_scores(&sources, &direct, &active),
            full_neighbour_scores(&sources, &direct)
        );
    }

    #[test]
    fn active_neighbour_scores_matches_full_graph_above_radix_threshold() {
        let query = Query::new("billing_token", &HashSet::new());
        let mut scratch = Scratch::default();
        // 160 files with 90 active files (> RADIX_ACTIVE_THRESHOLD = 64) to exercise the compact
        // radix-sorted unique-definition path and confirm bit-for-bit parity with the full graph.
        let mut sources = Vec::with_capacity(160);
        let mut direct = Vec::with_capacity(160);
        let mut active = Vec::new();
        for i in 0..160 {
            let def_name = format!("unique_symbol_{i}");
            let shared_name = format!("shared_symbol_{}", i % 50);
            let next = (i + 1) % 160;
            let prev = (i + 159) % 160;
            let body = format!(
                "fn {def_name}() {{ unique_symbol_{next}(); shared_symbol_{}(); }}",
                prev % 50
            );
            let path = format!("src/f{i}.rs");
            let names = [def_name.as_bytes(), shared_name.as_bytes()];
            sources.push(Source {
                size: body.len() as u64,
                defines: defines(&names, &mut scratch),
                hits: hits(&path, &names, &query, &mut scratch),
                path,
                scan: Some(scan(body.as_bytes(), &query, &mut scratch)),
            });
            if i < 90 {
                direct.push(1.0 + (i as f64) * 0.25);
                active.push(i);
            } else {
                direct.push(0.0);
            }
        }
        let actual = active_neighbour_scores(&sources, &direct, &active);
        let expected = full_neighbour_scores(&sources, &direct);
        assert_eq!(actual.len(), expected.len());
        for (i, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
            assert!(
                (a - e).abs() < 1e-12,
                "file {i} mismatch: actual={a} expected={e}"
            );
        }
    }

    #[test]
    fn single_pass_scan_matches_repeated_and_three_letter_terms() {
        let query = Query::new("tax refund retry", &HashSet::new());
        let text =
            "tax Tax TAX tax_cents round_refund_cents round_refund_cents retryBackoff retryBackoff";
        let mut scratch = Scratch::default();
        let scanned = scan(text.as_bytes(), &query, &mut scratch);
        // The question's own words come first, then the names two of them could form.
        assert_eq!(scanned.frequencies.as_slice()[..3], [4, 2, 2]);
        assert_eq!(scanned.length, 8);
    }

    #[test]
    fn cached_scan_matches_direct_scan_for_all_queries() {
        let corpus = concat!(
            "tax Tax TAX _tax_ ___ _a_ casks class classes retries status statuses ",
            "HTTPServer billingTotal round_refund_cents round_refund_cents retryBackoff ",
            "café_helper read_only ab x y z 12345 foo_bar_baz foo_bar_baz"
        );
        let mut cache_scratch = CacheScratch::default();
        let cached = scan_for_cache(corpus.as_bytes(), &mut cache_scratch);
        let mut direct_scratch = Scratch::default();
        for prompt in [
            "tax refund retry",
            "retries statuses aliases",
            "read-only http server class cask",
            "billing total baz",
            "absent_term",
            "please show me the",
        ] {
            let query = Query::new(prompt, &HashSet::new());
            let direct = scan(corpus.as_bytes(), &query, &mut direct_scratch);
            let from_cache = cached.to_scan(&query);
            assert_eq!(
                from_cache.frequencies.as_slice(),
                direct.frequencies.as_slice(),
                "{prompt}"
            );
            assert_eq!(from_cache.length, direct.length, "{prompt}");
            assert_eq!(from_cache.identifiers, direct.identifiers, "{prompt}");
        }
    }

    #[test]
    fn a_file_named_like_an_everyday_word_counts_only_when_written_as_a_file() {
        for question in [
            "how is an entry retried when setup fails?",
            "initialize the setup",
            "does set-up or setup_entry fail",
            "the 'setup",
        ] {
            assert_eq!(named_by(question, "script/setup"), None, "{question}");
        }
        assert_eq!(named_by("initialize the bridge", "init"), None);
        for question in [
            "why does script/setup fail",
            "in ./script/setup, why",
            "script/setup",
        ] {
            assert_eq!(
                named_by(question, "script/setup"),
                Some(NamedBy::Path),
                "{question}"
            );
        }
        for question in [
            "what does `setup` do",
            "run the setup script first",
            "tools/setup is slow",
        ] {
            assert_eq!(
                named_by(question, "script/setup"),
                Some(NamedBy::FileName),
                "{question}"
            );
        }
        assert_eq!(
            named_by("is the dockerfile cached", "docker/dockerfile"),
            Some(NamedBy::FileName)
        );
        assert_eq!(named_by("see the license", "license"), Some(NamedBy::Path));
        assert_eq!(
            named_by("why does purge.py lock", "recorder/purge.py"),
            Some(NamedBy::FileName)
        );
    }

    /// Every file is checked against the question, so a long question must not be walked again for
    /// each one: that took 200 ms of every query on a project of 30,000 files.
    #[test]
    fn a_long_question_costs_no_more_per_file_than_a_short_one() {
        // Compared with each other and not with a clock, which a busy machine would fail.
        let cost = |words: usize| {
            let question = Query::new(&"abc def ghi jkl ".repeat(words), &HashSet::new());
            (0..5)
                .map(|_| {
                    let started = std::time::Instant::now();
                    for file in 0..5_000 {
                        let path = format!("src/part{file}/jkl_mno.rs");
                        assert_eq!(question.path_prior(&path, false, 1.0), 1.0);
                        assert_eq!(question.named_by(&path), None);
                    }
                    started.elapsed()
                })
                .min()
                .expect("a run")
        };
        let (short, long) = (cost(1), cost(1_000));
        assert!(long < short * 10, "{short:?} became {long:?}");
    }

    #[test]
    fn small_talk_has_no_terms_until_the_question_names_something_else() {
        let terms = |text: &str| Query::new(text, &Default::default()).terms;
        for text in [
            "hi",
            "thanks, that's great!",
            "Yes please go ahead.",
            "Can you summarise what we discussed so far?",
            "ok, sounds perfect, continue with the next step",
        ] {
            assert_eq!(terms(text), Vec::<String>::new(), "{text}");
        }
        for (text, kept) in [
            ("look ahead in the lexer", "ahead"),
            ("where is the next token read", "next"),
            ("summarize the recorder", "summarize"),
        ] {
            let terms = terms(text);
            assert!(terms.iter().any(|term| term == kept), "{text}: {terms:?}");
        }
    }

    #[test]
    fn a_sentence_about_the_reply_adds_no_terms() {
        let terms = |text: &str| Query::new(text, &HashSet::new()).terms;
        let plain = terms("Which code debounces calls?");
        for form in [
            "Answer in two sentences with the file path.",
            "Reply with its path only",
            "respond briefly.",
        ] {
            assert_eq!(
                terms(&format!("Which code debounces calls? {form}")),
                plain,
                "{form}"
            );
        }
        // Alone, about the project, or naming a part of it, it is the question.
        assert!(!terms("Answer in two sentences.").is_empty());
        for kept in [
            "Reply handler drops messages.",
            "Answer with the code of retry_later.",
        ] {
            assert!(terms(&format!("Which code? {kept}")).len() > 1, "{kept}");
        }
        let named = Query::new("Which code? Answer in purge.py only.", &HashSet::new());
        assert!(named.named_by("recorder/purge.py").is_some());
    }

    #[test]
    fn only_plain_words_next_to_each_other_are_joined() {
        let terms = |text: &str| Query::new(text, &HashSet::new()).terms;
        assert_eq!(
            terms("the state machines?"),
            ["state", "machine", "statemachine", "state_machine"]
        );
        for apart in [
            "state. machine",
            "state of machine",
            "state/x machine",
            "state",
        ] {
            assert!(
                !terms(apart)
                    .iter()
                    .any(|term| term.contains("statemachine")),
                "{apart}"
            );
        }
        let long = (0..60)
            .map(|n| format!("word{} other", (b'a' + n % 26) as char))
            .collect::<Vec<_>>();
        assert!(terms(&long.join(" ")).len() <= MAX_TERMS);
    }

    #[test]
    fn a_file_type_named_in_the_question_is_not_a_term() {
        let extensions = HashSet::from(["nix".to_owned()]);
        let query = Query::new("add btop to configuration.nix", &extensions);
        assert_eq!(query.terms, ["btop", "configuration"]);
    }

    #[test]
    fn hyphenated_scanner_matches_reference_regex() {
        let reference = regex(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+");
        for sample in [
            "read-only and end-to-end-test with a-1-b2",
            "-leading - -double--dash trailing- 123-abc",
            "HTTP-2-client foo-bar-baz x-y",
            "no hyphens here at all",
            "café-bar a-b_c-d",
        ] {
            let expected: Vec<&str> = reference.find_iter(sample).map(|m| m.as_str()).collect();
            let mut actual = Vec::new();
            each_hyphenated(sample, |phrase| actual.push(phrase));
            assert_eq!(actual, expected, "{sample:?}");
        }
    }

    #[test]
    fn test_files_are_recognised_by_the_conventions_of_each_language() {
        for path in [
            "tests/a.py",
            "pkg/test_purge.py",
            "pkg/purge_test.go",
            "spec/models/user_spec.rb",
            "web/button.test.tsx",
            "web/__tests__/button.tsx",
            "src/main/InvoiceTest.java",
            "src/InvoiceTests.swift",
            "src/InvoiceSpec.scala",
            "app/src/androidTest/kotlin/Login.kt",
            "Billing.Tests/Invoice.cs",
            "BillingUITests/Login.swift",
        ] {
            assert!(query::is_test_path(path), "{path}");
        }
        for path in [
            "src/contest.rs",
            "src/Contest.java",
            "src/latest/plan.rs",
            "src/attest_key.rs",
            "src/testament.py",
            "src/Protest/March.java",
            "src/inspect.rs",
        ] {
            assert!(!query::is_test_path(path), "{path}");
        }
    }

    #[test]
    fn a_file_the_question_names_keeps_its_full_weight() {
        let query = Query::new("fix the rounding in InvoiceTest.java", &HashSet::new());
        assert_eq!(query.path_prior("src/InvoiceTest.java", true, 60.0), 60.0);
        assert!(query.path_prior("src/InvoiceTest.java", false, 60.0) < 60.0);
        assert_eq!(query.path_prior("src/other.java", false, 0.0), 0.0);
    }

    #[test]
    fn a_file_name_gains_the_same_in_snake_kebab_and_camel_case() {
        let query = Query::new("why does the device trigger not fire", &HashSet::new());
        for path in [
            "a/device_trigger.py",
            "a/device-trigger.ts",
            "a/DeviceTrigger.java",
            "a/deviceTriggers.js",
        ] {
            assert_eq!(
                query.path_prior(path, false, 1.0),
                1.0 + 2.0 * PATH_MATCH,
                "{path}"
            );
        }
        let query = Query::new("how is a config entry retried", &HashSet::new());
        for path in ["a/config_entries.py", "a/config_entry.py"] {
            assert_eq!(
                query.path_prior(path, false, 1.0),
                1.0 + 2.0 * PATH_MATCH,
                "{path}"
            );
        }
        let query = Query::new("why does the device trigger not fire", &HashSet::new());
        for path in [
            "a/trigger_device.py",
            "a/device_trigger_store.py",
            "a/main.py",
        ] {
            assert_eq!(query.path_prior(path, false, 1.0), 1.0, "{path}");
        }
    }

    #[test]
    fn a_subject_narrows_content_only_when_the_project_has_that_part() {
        let extensions = HashSet::new();
        let text = "battery voltage reading missing from the hallway climate card";
        for subject in ["shelly: ", "fix(shelly): ", "feat(shelly)!: ", "shelly!: "] {
            let query = Query::new(&format!("{subject}{text}"), &extensions);
            let term = query.terms.iter().position(|t| t == "shelly").unwrap();
            let mut in_paths = [0usize; MAX_TERMS];
            assert_eq!(query.content_weight(&in_paths), CONTENT_WEIGHT, "{subject}");
            in_paths[term] = 1;
            assert!(
                query.content_weight(&in_paths) < CONTENT_WEIGHT,
                "{subject}"
            );
        }
        for plain in ["https://x.test/a", "fix: ", "note: ", "see a b: "] {
            let query = Query::new(&format!("{plain}{text}"), &extensions);
            assert_eq!(
                query.content_weight(&[1; MAX_TERMS]),
                CONTENT_WEIGHT,
                "{plain}"
            );
        }
    }
}
