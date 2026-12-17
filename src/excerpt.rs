// SPDX-License-Identifier: Apache-2.0

//! The parts of a file that matter to a question, when the whole file does not fit. A file is
//! cut into blocks at the definitions the map found (or into windows around matching lines when
//! it has none). The blocks with the most question words go first, a long block keeps the lines
//! around its matches, and the lines left out are marked with their numbers, so a model still
//! cites real lines. Seeing the matching function beats seeing the first few kilobytes of a file.

use std::collections::HashSet;

use crate::{context::head, definitions::Definition, rank::terms_of};

/// Lines kept around a match in a file with no definitions, on each side.
const WINDOW: usize = 12;
/// The longest stretch of one block that is kept.
const MAX_BLOCK_LINES: usize = 60;
/// The opening lines of a file, usually its imports, which say what the rest uses.
const OPENING_LINES: usize = 6;
/// Matching lines beyond this many in one block add nothing, so a long test that repeats a name
/// does not crowd out the code it tests.
const MAX_COUNTED_LINES: usize = 6;
/// A block whose own name holds a question word, such as `fn round_tax` for "tax rounding".
const NAMED_BLOCK: usize = 25;
/// Comment and attribute lines kept with the definition they precede, at most.
const MAX_LEADING_LINES: usize = 12;

/// Whether a line belongs to the definition below it: a doc comment, comment or attribute.
fn leads(line: &str) -> bool {
    let line = line.trim_start();
    ["///", "//", "#[", "#!", "/**", "/*", "* ", "*/", "@", "--"]
        .iter()
        .any(|start| line.starts_with(start))
        || line == "*"
}

/// How much of a file is in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Shown {
    /// The whole file.
    Whole,
    /// The blocks that match the question, with the lines left out marked.
    Parts,
    /// Its start: nothing in it matches the question words, but the question named it.
    Start,
}

#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    /// Whether the definition that opens the block has a question word in its name.
    named: bool,
}

fn marker(from: usize, to: usize) -> String {
    format!("[... lines {from}-{to} not shown ...]\n")
}

/// `text` within `room` bytes: whole when it fits, otherwise the parts that hold `terms`.
/// `truncated` says the text is only the start of a longer file.
#[cfg(test)]
pub(crate) fn excerpt(
    text: &str,
    definitions: &[Definition],
    terms: &HashSet<String>,
    room: usize,
    truncated: bool,
) -> (String, Shown) {
    excerpt_with_line_map(text, definitions, terms, room, truncated, None)
}

/// Like [`excerpt`], accepting an optional per-line `(orig_start, orig_end)` 1-based line map so
/// omitted-line markers and definition alignments stay exact when multi-line secrets (such as PEM
/// private keys) collapse to `[redacted]`.
pub(crate) fn excerpt_with_line_map(
    text: &str,
    definitions: &[Definition],
    terms: &HashSet<String>,
    room: usize,
    truncated: bool,
    line_map: Option<&[(usize, usize)]>,
) -> (String, Shown) {
    if text.len() <= room && !truncated {
        return (text.to_owned(), Shown::Whole);
    }
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let count = lines.len();
    let term_list: Vec<&[u8]> = terms.iter().map(String::as_bytes).collect();
    let mut first_byte = [false; 256];
    for &term in &term_list {
        if let Some(&first) = term.first() {
            first_byte[usize::from(first)] = true;
            first_byte[usize::from(first.to_ascii_uppercase())] = true;
        }
    }
    let matched: Vec<u64> = lines
        .iter()
        .map(|line| {
            let mut found = 0u64;
            for token in crate::rank::tokens(line) {
                crate::rank::each_raw_bytes(token.as_bytes(), |raw| {
                    let Some(&first) = raw.first() else {
                        return;
                    };
                    if !first_byte[usize::from(first)] {
                        return;
                    }
                    let (prefix_len, add_y) = crate::rank::normalized_stem(raw);
                    for (index, &term) in term_list.iter().enumerate() {
                        if index < 64 && crate::rank::stem_eq(raw, prefix_len, add_y, term) {
                            found |= 1u64 << index;
                        }
                    }
                });
            }
            found
        })
        .collect();
    if matched.iter().all(|&mask| mask == 0) {
        let (start, _) = head(text, room);
        return (start.to_owned(), Shown::Start);
    }

    let mut blocks: Vec<Span> = Vec::new();
    let mut starts: Vec<(usize, bool)> = definitions
        .iter()
        .map(|definition| {
            let mut named = false;
            terms_of(&definition.name, |term| named |= terms.contains(&term));
            let idx = match line_map {
                Some(map) => map.partition_point(|&(_, end)| end < definition.line),
                None => definition.line.saturating_sub(1),
            };
            (idx, named)
        })
        .filter(|&(line, _)| line < count)
        .collect();
    if starts.is_empty() {
        for (line, &found) in matched.iter().enumerate() {
            if found != 0 {
                blocks.push(Span {
                    start: line.saturating_sub(WINDOW),
                    end: (line + WINDOW + 1).min(count),
                    named: false,
                });
            }
        }
    } else {
        starts.push((0, false));
        starts.sort_unstable();
        starts.dedup_by_key(|(line, _)| *line);
        // Each definition takes the comments and attributes just above it.
        let mut previous = 0;
        for (start, _) in &mut starts {
            let floor = previous.max(start.saturating_sub(MAX_LEADING_LINES));
            while *start > floor && *start > 0 && leads(lines[*start - 1]) {
                *start -= 1;
            }
            previous = *start + 1;
        }
        for (index, &(start, named)) in starts.iter().enumerate() {
            let end = starts.get(index + 1).map_or(count, |&(next, _)| next);
            if end > start {
                blocks.push(Span { start, end, named });
            }
        }
    }

    let worth = |span: &Span| {
        let mut distinct = 0u64;
        let mut lines_hit = 0;
        for &found in &matched[span.start..span.end] {
            if found != 0 {
                lines_hit += 1;
                distinct |= found;
            }
        }
        let named = if span.named { NAMED_BLOCK } else { 0 };
        (distinct.count_ones() as usize) * 10 + lines_hit.min(MAX_COUNTED_LINES) + named
    };
    let mut candidates: Vec<(usize, Span)> = blocks
        .into_iter()
        .map(|span| (worth(&span), span))
        .filter(|(worth, _)| *worth > 0)
        .collect();
    candidates.sort_by(|(a, first), (b, second)| b.cmp(a).then(first.start.cmp(&second.start)));

    let cost = |span: &Span| -> usize {
        lines[span.start..span.end]
            .iter()
            .map(|line| line.len())
            .sum::<usize>()
            + 56
    };
    let mut chosen: Vec<Span> = Vec::new();
    let mut used = 0;
    let mut take = |span: Span, chosen: &mut Vec<Span>| {
        let bytes = cost(&span);
        if used + bytes <= room {
            used += bytes;
            chosen.push(span);
        }
    };
    take(
        Span {
            start: 0,
            end: OPENING_LINES.min(count),
            named: false,
        },
        &mut chosen,
    );
    for (_, span) in candidates {
        if span.end - span.start <= MAX_BLOCK_LINES {
            take(span, &mut chosen);
            continue;
        }
        // A long block keeps its first line, which names it, and the lines around its matches.
        let first = (span.start..span.end)
            .find(|&line| matched[line] != 0)
            .unwrap_or(span.start);
        let start = first.saturating_sub(8).max(span.start);
        take(
            Span {
                start: span.start,
                end: span.start + 1,
                named: false,
            },
            &mut chosen,
        );
        take(
            Span {
                start,
                end: (start + MAX_BLOCK_LINES).min(span.end),
                named: false,
            },
            &mut chosen,
        );
    }

    chosen.sort_by_key(|span| span.start);
    let mut merged: Vec<Span> = Vec::new();
    for span in chosen {
        match merged.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    let orig_start = |idx: usize| -> usize {
        line_map
            .and_then(|map| map.get(idx))
            .map_or(idx + 1, |&(start, _)| start)
    };
    let orig_end = |idx: usize| -> usize {
        line_map
            .and_then(|map| map.get(idx))
            .map_or(idx + 1, |&(_, end)| end)
    };
    let mut shown = String::new();
    let mut next = 0;
    for span in merged {
        if span.start > next {
            shown.push_str(&marker(orig_start(next), orig_end(span.start - 1)));
        }
        if span.start > 0 {
            shown.push_str(&format!(
                "[lines {}-{}]\n",
                orig_start(span.start),
                orig_end(span.end - 1)
            ));
        }
        for line in &lines[span.start..span.end] {
            shown.push_str(line);
        }
        if !shown.ends_with('\n') {
            shown.push('\n');
        }
        next = span.end;
    }
    if next < count {
        shown.push_str(&marker(orig_start(next), orig_end(count - 1)));
    }
    if truncated {
        shown.push_str("[... the rest of the file was not read ...]\n");
    }
    // The markers are counted in the cost above, so this holds; it keeps the promise if a line
    // count or marker ever changes.
    if shown.len() > room {
        let (start, _) = head(&shown, room);
        return (start.to_owned(), Shown::Parts);
    }
    (shown, Shown::Parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition(line: usize, name: &str) -> Definition {
        Definition {
            line,
            name: name.to_owned(),
            label: format!("fn {name}()"),
        }
    }

    fn terms(words: &[&str]) -> HashSet<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_file_that_fits_is_sent_whole() {
        let (text, shown) = excerpt("a\nb\n", &[], &terms(&["a"]), 100, false);
        assert_eq!((text.as_str(), shown), ("a\nb\n", Shown::Whole));
    }

    #[test]
    fn the_matching_function_is_kept_and_the_rest_is_marked_with_line_numbers() {
        let mut text = String::from("use std::fmt;\n");
        let mut definitions = Vec::new();
        for index in 0..40 {
            definitions.push(definition(
                text.lines().count() + 1,
                &format!("item_{index}"),
            ));
            text.push_str(&format!(
                "fn item_{index}() {{\n    let filler = {index};\n}}\n"
            ));
        }
        let line = text.lines().count() + 1;
        text.push_str("/// Rounds to whole tenths.\n");
        definitions.push(definition(line + 1, "round_tax"));
        text.push_str("fn round_tax(cents: u64) -> u64 {\n    cents / 10 * 10\n}\n");
        for index in 40..80 {
            definitions.push(definition(
                text.lines().count() + 1,
                &format!("item_{index}"),
            ));
            text.push_str(&format!(
                "fn item_{index}() {{\n    let filler = {index};\n}}\n"
            ));
        }
        let (shown, kind) = excerpt(&text, &definitions, &terms(&["tax", "round"]), 600, false);
        assert_eq!(kind, Shown::Parts);
        assert!(shown.len() <= 600, "{}", shown.len());
        assert!(shown.starts_with("use std::fmt;\n"), "{shown}");
        assert!(shown.contains(
            "/// Rounds to whole tenths.\nfn round_tax(cents: u64) -> u64 {\n    cents / 10 * 10\n}\n"
        ));
        assert!(
            shown.contains(&format!("[... lines 7-{} not shown ...]", line - 1)),
            "{shown}"
        );
        assert!(!shown.contains("item_70"));
    }

    #[test]
    fn without_definitions_the_lines_around_a_match_are_kept() {
        let mut text = String::new();
        for index in 1..=300 {
            text.push_str(&if index == 150 {
                "the rounding rule lives here\n".to_owned()
            } else {
                format!("plain line {index}\n")
            });
        }
        let (shown, kind) = excerpt(&text, &[], &terms(&["rounding"]), 2_000, true);
        assert_eq!(kind, Shown::Parts);
        assert!(shown.contains("plain line 138\n") && shown.contains("plain line 162\n"));
        assert!(shown.contains("[... lines 7-137 not shown ...]"), "{shown}");
        assert!(shown.ends_with("[... the rest of the file was not read ...]\n"));
    }

    #[test]
    fn a_named_file_with_no_matching_line_shows_its_start() {
        let text = "x\n".repeat(500);
        let (shown, kind) = excerpt(&text, &[], &terms(&["absent"]), 100, false);
        assert_eq!(kind, Shown::Start);
        assert!(shown.len() <= 100);
    }
}
