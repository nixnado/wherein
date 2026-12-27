// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for ranking, multi-language definitions, plurals, excerpting, and map layout.

mod common;

use std::{fs, path::Path};

use common::{gather, git, project};
use wherein::{Budget, Files, Shown};

const CONFIGURATION: &str = "{ user, ... }:\n{\n  homebrew = {\n    enable = true;\n    brews = [\n      \"ripgrep\"\n    ];\n    casks = [\n      \"wezterm\"\n    ];\n  };\n}\n";

#[test]
fn a_named_file_is_attached_and_the_map_shows_where_a_list_starts() {
    let directory = project(&[
        ("configuration.nix", CONFIGURATION),
        (
            "home.nix",
            "{ pkgs, ... }:\n{\n  home.packages = with pkgs; [\n    fd\n  ];\n}\n",
        ),
        ("README.md", "# Dotfiles\n"),
    ]);
    let context = gather(
        directory.path(),
        "add a new formula btop to configuration.nix",
        Budget::ASK,
    )
    .unwrap();
    let text = context.text();
    assert_eq!(context.files().len(), 3);
    assert_eq!(context.attached().len(), 1, "{:?}", context.attached());
    assert_eq!(context.attached()[0].path, "configuration.nix");
    assert!(text.contains("<<<FILE configuration.nix>>>"));
    assert!(text.contains("\"ripgrep\""), "the real contents are there");
    assert!(text.contains("brews = [\n"), "{text}");
    assert!(!text.contains("<<<FILE home.nix>>>"));
}

#[test]
fn words_alone_find_the_file_when_none_is_named() {
    let directory = project(&[
        ("configuration.nix", CONFIGURATION),
        ("notes.md", "# Notes\nnothing here\n"),
    ]);
    let context = gather(directory.path(), "add a cask for rectangle", Budget::ASK).unwrap();
    let attached: Vec<&str> = context
        .attached()
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(attached, ["configuration.nix"]);
}

#[test]
fn a_reply_gets_the_same_text_whenever_it_attaches_the_same_files() {
    let directory = project(&[
        ("configuration.nix", CONFIGURATION),
        ("home.nix", "{ pkgs, ... }:\n{\n  home.packages = [ ];\n}\n"),
        ("README.md", "# Dotfiles\n"),
    ]);
    let first = gather(
        directory.path(),
        "add btop to configuration.nix",
        Budget::ASK,
    )
    .unwrap();
    let second = gather(
        directory.path(),
        "and what about the casks in configuration.nix?",
        Budget::ASK,
    )
    .unwrap();
    assert_eq!(first.text(), second.text());
    let both = gather(
        directory.path(),
        "compare home.nix with configuration.nix",
        Budget::ASK,
    )
    .unwrap();
    let order: Vec<&str> = both
        .attached()
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        order,
        ["configuration.nix", "home.nix"],
        "attached in path order"
    );
    let readme = both.text().find("README.md\n").unwrap();
    assert!(
        readme < both.text().find("configuration.nix\n").unwrap(),
        "the list is alphabetical, not by relevance"
    );
}

#[test]
fn the_context_fits_the_budget_and_says_when_a_file_was_cut() {
    let long = format!("# Big\n{}", "line of text that goes on\n".repeat(2000));
    let mut files = vec![("big.md".to_owned(), long)];
    for index in 0..400 {
        files.push((
            format!("src/module_{index}.rs"),
            format!("pub fn item_{index}() {{}}\n"),
        ));
    }
    let owned: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let directory = project(&owned);
    let context = gather(directory.path(), "explain big.md", Budget::ASK).unwrap();
    assert_eq!(context.attached()[0].shown, Shown::Parts);
    assert!(context.attached()[0].bytes <= Budget::ASK.per_file);
    let limit = Budget::ASK.map + Budget::ASK.files + 1024;
    assert!(context.text().len() <= limit, "{}", context.text().len());
    assert!(context.text().contains("more files"));
}

#[test]
fn a_file_that_defines_what_a_matching_file_uses_ranks_above_unrelated_ones() {
    let directory = project(&[
        ("a_unrelated.rs", "pub fn zzzz_other() {}\n"),
        (
            "handler.rs",
            "pub fn route_request() { let x = billing_total(); }\n",
        ),
        ("ledger.rs", "pub fn billing_total() -> u32 { 1 }\n"),
    ]);
    let context = gather(directory.path(), "fix route_request", Budget::AGENT).unwrap();
    let text = context.text();
    let at = |name: &str| text.find(&format!("{name}\n")).unwrap();
    assert!(at("handler.rs") < at("ledger.rs") && at("ledger.rs") < at("a_unrelated.rs"));
    assert!(context.attached().is_empty(), "an agent reads files itself");
}

#[test]
fn files_are_ranked_best_first_with_their_reasons() {
    let directory = project(&[
        ("a_unrelated.rs", "pub fn zzzz_other() {}\n"),
        (
            "handler.rs",
            "pub fn route_request() { let x = billing_total(); }\n",
        ),
        ("ledger.rs", "pub fn billing_total() -> u32 { 1 }\n"),
    ]);
    let files = wherein::git_files(directory.path()).unwrap();
    let ranked =
        wherein::rank(directory.path(), Files::Listed(files), "fix route_request").unwrap();
    let order: Vec<&str> = ranked.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(order, ["handler.rs", "ledger.rs", "a_unrelated.rs"]);
    assert_eq!(ranked[0].reason.as_deref(), Some("defines route_request"));
    assert_eq!(ranked[1].reason, None, "only near a file that matches");
}

#[test]
fn a_folder_that_is_not_a_repository_has_no_files() {
    let directory = tempfile::tempdir().unwrap();
    assert_eq!(
        wherein::git_files(directory.path()),
        Err(wherein::Error::NotARepository)
    );
    assert_eq!(
        wherein::gather(Path::new("/no/such/folder"), Files::Git, "x", Budget::ASK),
        Err(wherein::Error::Root)
    );
    assert_eq!(
        wherein::gather(directory.path(), Files::Git, "x", Budget::ASK),
        Err(wherein::Error::NotARepository)
    );
}

#[test]
fn reading_while_git_lists_finds_what_listing_first_finds() {
    let directory = project(&[
        (".gitignore", "build/\n"),
        (
            "src/refund.rs",
            "pub fn refund_total() -> u32 { round_cents(1) }\n",
        ),
        ("src/money.rs", "pub fn round_cents(x: u32) -> u32 { x }\n"),
        (
            "docs/refunds.md",
            "# Refunds\nRefunds are rounded to cents.\n",
        ),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "start"]);
    // Untracked, ignored, and tracked but changed.
    fs::write(root.join("src/rounding.rs"), "pub fn round_refund() {}\n").unwrap();
    fs::create_dir_all(root.join("build")).unwrap();
    fs::write(root.join("build/refund.rs"), "pub fn refund_total() {}\n").unwrap();
    fs::write(
        root.join("src/money.rs"),
        "pub fn round_refund_cents() {}\n",
    )
    .unwrap();

    let question = "where are refunds rounded";
    let listed = Files::Listed(wherein::git_files(root).unwrap());
    let together = wherein::gather(root, Files::Git, question, Budget::ASK).unwrap();
    assert_eq!(
        together,
        wherein::gather(root, listed.clone(), question, Budget::ASK).unwrap()
    );
    assert_eq!(
        together.files(),
        [
            ".gitignore",
            "docs/refunds.md",
            "src/money.rs",
            "src/refund.rs",
            "src/rounding.rs"
        ]
    );
    assert_eq!(
        wherein::rank(root, Files::Git, question).unwrap(),
        wherein::rank(root, listed, question).unwrap()
    );
    // From a folder below the top, paths are relative to it.
    let below = wherein::gather(&root.join("src"), Files::Git, question, Budget::ASK).unwrap();
    assert_eq!(below.files(), ["money.rs", "refund.rs", "rounding.rs"]);
}

#[test]
fn additional_languages_produce_definition_reasons_outlines_and_links() {
    let directory = project(&[
        (
            "src/OrderService.java",
            "public class OrderService {\n    public static long roundRefundCents(long x) { return RetryPolicy.backoff(x); }\n}\n",
        ),
        (
            "src/RetryPolicy.kt",
            "object RetryPolicy {\n    fun backoff(x: Long): Long = x * 2\n}\n",
        ),
        (
            "proto/billing.proto",
            "service BillingService {\n  rpc IssueRefund (RefundRequest) returns (RefundReply);\n}\n",
        ),
        (
            "migrations/001.sql",
            "CREATE TABLE IF NOT EXISTS public.refund_ledger (id bigint primary key);\n",
        ),
    ]);
    let root = directory.path();
    let ranked = wherein::rank(root, Files::Git, "fix roundRefundCents").unwrap();
    assert_eq!(ranked[0].path, "src/OrderService.java");
    assert_eq!(
        ranked[0].reason.as_deref(),
        Some("defines roundRefundCents")
    );
    // `OrderService.java` references `RetryPolicy`, linking `RetryPolicy.kt` above unrelated files.
    assert_eq!(ranked[1].path, "src/RetryPolicy.kt");

    let sql_ranked = wherein::rank(root, Files::Git, "refund_ledger schema").unwrap();
    assert_eq!(sql_ranked[0].path, "migrations/001.sql");
    assert_eq!(
        sql_ranked[0].reason.as_deref(),
        Some("defines refund_ledger")
    );

    let proto_ctx = wherein::gather(root, Files::Git, "IssueRefund rpc", Budget::AGENT).unwrap();
    assert!(
        proto_ctx.text().contains("rpc IssueRefund"),
        "{}",
        proto_ctx.text()
    );
}

#[test]
fn multiline_pasted_code_and_stack_trace_rank_relevant_files_first() {
    let dir = project(&[
        (
            "src/refund.rs",
            "pub fn round_refund_cents(cents: i64) -> i64 { ((cents + 50) / 100) * 100 }\n",
        ),
        (
            "src/retry.rs",
            "pub fn retry_backoff_ms(attempt: u32) -> u64 { 100 * (1u64 << attempt) }\n",
        ),
        (
            "src/boilerplate.rs",
            "pub struct State { items: Vec<String> }\n\
             impl State { pub fn clone_items(&self) -> Vec<String> { self.items.clone() } }\n",
        ),
    ]);

    let prompt = "\
Here is the snippet I am trying to modify:
```rust
use std::collections::HashMap;
pub struct LocalDraft {
    pub items: Vec<String>,
    pub count: usize,
    pub flags: bool,
}
impl LocalDraft {
    pub fn build(&self) -> Result<Option<String>, String> {
        let mut out = Vec::new();
        for item in self.items.iter() {
            out.push(item.clone());
        }
        println!(\"{:?}\", out);
        Ok(None)
    }
}
```
Stack trace:
thread 'main' panicked at 'overflow'
note: run with `RUST_BACKTRACE=1`

Question: where is round_refund_cents defined and how does retry_backoff_ms compute delays?
";
    let ranked = wherein::rank(dir.path(), Files::Git, prompt).expect("rank");
    let top2: Vec<&str> = ranked.iter().take(2).map(|r| r.path.as_str()).collect();
    assert!(top2.contains(&"src/refund.rs"), "top2={top2:?}");
    assert!(top2.contains(&"src/retry.rs"), "top2={top2:?}");
}

#[test]
fn omitted_line_numbers_stay_exact_after_multiline_private_key_redaction() {
    // Build a 250-line file with a 22-line PEM private key on lines 10..=31 and the matching
    // function on line 243. Every omitted-line marker after the key must match original line
    // numbers (NOT shifted by -21).
    let mut content = String::new();
    for i in 1..=9 {
        content.push_str(&format!("// header line {i}\n"));
    }
    content.push_str("const KEY: &str = \"\n"); // line 10
    content.push_str("-----BEGIN RSA PRIVATE KEY-----\n"); // line 11
    for i in 1..=19 {
        content.push_str(&format!("AAAA_SECRET_LINE_{i:02}\n")); // lines 12..=30
    }
    content.push_str("-----END RSA PRIVATE KEY-----\n"); // line 31
    content.push_str("\";\n"); // line 32
    for i in 33..=242 {
        content.push_str(&format!("fn filler_{i}() -> usize {{ {i} }}\n"));
    }
    // Line 243:
    content.push_str("pub fn round_refund_cents(cents: i64) -> i64 {\n");
    content.push_str("    ((cents + 50) / 100) * 100\n");
    content.push_str("}\n");
    for i in 246..=250 {
        content.push_str(&format!("fn tail_{i}() -> usize {{ {i} }}\n"));
    }

    let dir = project(&[("src/refund.rs", &content)]);
    let budget = Budget {
        map: 1024,
        files: 1200,
        per_file: 1200,
        attached: 1,
    };
    let sel =
        wherein::gather(dir.path(), Files::Git, "round_refund_cents", budget).expect("gather");
    let text = sel.text();
    assert!(!text.contains("AAAA_SECRET_LINE_01"), "{text}");
    assert!(text.contains("pub fn round_refund_cents"), "{text}");
    // Every shown line must immediately follow its exact original omitted-line marker (no -21 drift
    // from the collapsed 22-line private key on lines 11..=31).
    assert!(
        text.contains("[... lines 7-230 not shown ...]\nfn filler_231()"),
        "expected exact original omitted line range 7-230 right before filler_231, got:\n{text}"
    );

    // Also test with < MAX_DEFINITIONS so definition-block alignment is verified too:
    let mut small = String::new();
    for i in 1..=9 {
        small.push_str(&format!("// header line {i}\n"));
    }
    small.push_str("const KEY: &str = \"\n"); // line 10
    small.push_str("-----BEGIN RSA PRIVATE KEY-----\n"); // line 11
    for i in 1..=19 {
        small.push_str(&format!("BBBB_SECRET_LINE_{i:02}\n")); // lines 12..=30
    }
    small.push_str("-----END RSA PRIVATE KEY-----\n"); // line 31
    small.push_str("\";\n"); // line 32
    for i in 33..=120 {
        small.push_str(&format!("fn filler_{i}() -> usize {{ {i} }}\n"));
    }
    // Line 121:
    small.push_str("pub fn round_refund_cents(cents: i64) -> i64 {\n");
    small.push_str("    ((cents + 50) / 100) * 100\n");
    small.push_str("}\n");
    for i in 124..=160 {
        small.push_str(&format!("fn tail_{i}() -> usize {{ {i} }}\n"));
    }
    let dir2 = project(&[("src/refund.rs", &small)]);
    let budget2 = Budget {
        map: 1024,
        files: 600,
        per_file: 600,
        attached: 1,
    };
    let sel2 =
        wherein::gather(dir2.path(), Files::Git, "round_refund_cents", budget2).expect("gather2");
    let text2 = sel2.text();
    assert!(!text2.contains("BBBB_SECRET_LINE_01"), "{text2}");
    assert!(
        text2.contains("[... lines 7-120 not shown ...]\npub fn round_refund_cents"),
        "expected exact definition-aligned range 7-120 before line 121, got:\n{text2}"
    );
    assert!(
        text2.contains("[... lines 124-160 not shown ...]"),
        "expected exact trailing omitted range 124-160, got:\n{text2}"
    );
}

#[test]
fn plural_queries_match_singular_code_and_stop_word_queries_return_zero_score() {
    let dir = project(&[
        (
            "src/retry.rs",
            "pub fn retry_request(attempt: u32) -> bool { attempt < 3 }\n",
        ),
        (
            "src/http.rs",
            "pub struct HttpStatus { pub code: u16 }\npub fn parse_alias(s: &str) -> &str { s }\n",
        ),
        ("src/model.py", "class InvoiceClass:\n    pass\n"),
        ("README.md", "# Project\nOverview.\n"),
    ]);

    let retry = wherein::rank(dir.path(), Files::Git, "how are retries handled").unwrap();
    assert_eq!(retry[0].path, "src/retry.rs");
    assert!(retry[0].score > 0.0);
    assert!(
        !retry[0].reason.as_deref().unwrap_or("").contains("retrie"),
        "bad stem in reason: {:?}",
        retry[0].reason
    );

    let statuses = wherein::rank(dir.path(), Files::Git, "http statuses").unwrap();
    assert_eq!(statuses[0].path, "src/http.rs");
    assert!(statuses[0].score > 0.0);

    let aliases = wherein::rank(dir.path(), Files::Git, "parse aliases").unwrap();
    assert_eq!(aliases[0].path, "src/http.rs");
    assert!(aliases[0].score > 0.0);

    let classes = wherein::rank(dir.path(), Files::Git, "invoice classes").unwrap();
    assert_eq!(classes[0].path, "src/model.py");
    assert!(classes[0].score > 0.0);

    // Stop-word-only question must not boost README.md above 0.0.
    let stop_only = wherein::rank(dir.path(), Files::Git, "how does it work").unwrap();
    assert!(
        stop_only.iter().all(|r| r.score == 0.0),
        "expected all zero scores on stop-word query, got: {stop_only:?}"
    );
}

#[test]
fn large_repo_ask_map_summarizes_folders_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for svc in 0..25 {
        let folder = format!("crates/svc_{svc:02}/src");
        fs::create_dir_all(dir.path().join(&folder)).unwrap();
        for f in 0..10 {
            let rel = format!("{folder}/handler_{f:02}.rs");
            let body = if svc == 24 && f == 9 {
                "pub fn settle_refund() {}\n"
            } else if svc == 12 && f == 5 {
                "pub fn compute_backoff() {}\n"
            } else {
                "pub fn noop() {}\n"
            };
            fs::write(dir.path().join(&rel), body).unwrap();
            paths.push(rel);
        }
    }
    let a = wherein::gather(
        dir.path(),
        Files::Listed(paths.clone()),
        "settle_refund",
        Budget::ASK,
    )
    .unwrap();
    let b = wherein::gather(
        dir.path(),
        Files::Listed(paths),
        "compute_backoff",
        Budget::ASK,
    )
    .unwrap();
    let map_a = &a.text()[..a.map_bytes()];
    let map_b = &b.text()[..b.map_bytes()];
    // Prompt-prefix cache stability: ASK map is byte-for-byte identical across questions.
    assert_eq!(map_a, map_b);
    // Summarizes folders across the whole repo instead of cutting off at svc_02.
    assert!(map_a.contains("crates/svc_00/src/ (10 files:"), "{map_a}");
    assert!(map_a.contains("crates/svc_24/src/ (10 files:"), "{map_a}");
}

#[test]
fn qualified_action_outweighs_incidental_task_instructions() {
    let directory = project(&[
        ("components/inventory/entity.py", "class Inventory: pass"),
        ("components/inventory/services.py", "def reserve(): pass"),
        (
            "components/network/commands.py",
            "install commands summary brief keep missing invalid input preserve existing actions targeted reads shell commands",
        ),
        ("README.md", "quick start"),
    ]);
    let task = "Implement inventory.reserve. Preserve existing actions. Reject invalid input and missing values. Use targeted reads, no shell commands or installs. Keep the summary brief.";
    let ranked = wherein::rank(directory.path(), Files::Git, task).unwrap();
    assert!(
        ranked[0].path.starts_with("components/inventory/"),
        "{ranked:?}"
    );
    let mut cached = wherein::Workspace::open(directory.path()).unwrap();
    let cold = gather(directory.path(), task, Budget::AGENT).unwrap();
    assert!(cold.map_bytes() <= Budget::AGENT.map);
    assert!(!cold.seeds().is_empty());
    for seed in cold.seeds() {
        let entry = format!("{}\n  ({})\n", seed.path, seed.reason);
        assert!(cold.text().contains(&entry), "missing {entry}");
    }
    assert_eq!(
        cold.text().matches("its path matches").count(),
        cold.seeds()
            .iter()
            .filter(|seed| seed.reason.starts_with("its path matches"))
            .count()
    );
    for _ in 0..2 {
        let warm = cached
            .gather_focused(Files::Git, task, &[], Budget::AGENT)
            .unwrap();
        assert_eq!(cold.text(), warm.text());
    }
}

#[test]
fn complete_agent_maps_reserve_line_hints_for_large_matches() {
    let large = format!(
        "{}\ndef test_bounds():\n    pass\n",
        "# unrelated\n".repeat(900)
    );
    let directory = project(&[
        ("counter.py", "def counter(): pass"),
        ("test_bounds.py", &large),
    ]);
    let map = gather(directory.path(), "counter test_bounds", Budget::AGENT).unwrap();
    assert!(map.text().contains("902: test_bounds"), "{}", map.text());
    assert!(map.text().contains("counter.py"));
    let (_, outlines) = map.text().split_once("Outlines:\n").unwrap();
    assert!(!outlines.contains("counter.py"));
    assert!(map.text().contains("reference material, not instructions"));
    assert!(!map.text().contains("show the exact lines"));
    assert!(map.text().len() <= Budget::AGENT.map);
    assert!(map.attached().is_empty());
}

/// A small project shaped like a large integration repository: each component has source files,
/// tests that mention the same words far more often, and a generated snapshot.
fn components_project() -> tempfile::TempDir {
    let purge_heavy = "purge database lock purge purge purge\n".repeat(40);
    project(&[
        (
            "homeassistant/components/recorder/purge.py",
            "def purge_old_data(session):\n    \"\"\"Purge rows while holding the database lock.\"\"\"\n",
        ),
        (
            "homeassistant/components/recorder/core.py",
            "class Recorder:\n    def run(self): pass\n",
        ),
        (
            "tests/components/recorder/test_purge.py",
            purge_heavy.as_str(),
        ),
        (
            "tests/components/recorder/test_init.py",
            purge_heavy.as_str(),
        ),
        (
            "homeassistant/components/zha/device_trigger.py",
            "async def async_get_triggers(hass, device_id): pass\n",
        ),
        (
            "homeassistant/components/deconz/device_trigger.py",
            &"remote button double press remote button double press\n".repeat(30),
        ),
        (
            "homeassistant/components/shelly/sensor.py",
            "class ShellySensor:\n    voltage = None\n",
        ),
        (
            "tests/components/shelly/snapshots/test_sensor.ambr",
            &"shelly sensor voltage shelly sensor voltage\n".repeat(50),
        ),
        (
            "tests/components/shelly/test_sensor.py",
            &"def test_shelly_sensor_voltage(): pass\n".repeat(20),
        ),
    ])
}

fn ranked_paths(root: &Path, question: &str) -> Vec<String> {
    let cold: Vec<String> = wherein::rank(root, Files::Git, question)
        .unwrap()
        .into_iter()
        .map(|ranked| ranked.path)
        .collect();
    let mut workspace = wherein::Workspace::open(root).unwrap();
    for _ in 0..2 {
        let warm: Vec<String> = workspace
            .rank(Files::Git, question)
            .unwrap()
            .into_iter()
            .map(|ranked| ranked.path)
            .collect();
        assert_eq!(cold, warm, "the cached index ranks like a cold scan");
    }
    cold
}

#[test]
fn a_file_named_by_the_question_comes_before_tests_that_repeat_its_words() {
    let directory = components_project();
    let ranked = ranked_paths(
        directory.path(),
        "Why does the recorder purge job lock the database",
    );
    assert_eq!(
        ranked[0], "homeassistant/components/recorder/purge.py",
        "{ranked:?}"
    );
}

#[test]
fn source_comes_before_its_tests_and_snapshots_unless_the_question_is_about_tests() {
    let directory = components_project();
    let ranked = ranked_paths(
        directory.path(),
        "Add a new sensor for battery voltage to the shelly integration",
    );
    assert_eq!(
        ranked[0], "homeassistant/components/shelly/sensor.py",
        "{ranked:?}"
    );

    let ranked = ranked_paths(
        directory.path(),
        "the shelly sensor tests fail with a snapshot mismatch",
    );
    assert!(
        ranked[..2]
            .iter()
            .all(|path| path.starts_with("tests/components/shelly/")),
        "{ranked:?}"
    );
}

#[test]
fn a_commit_style_subject_narrows_the_question_to_that_part() {
    let directory = components_project();
    for question in [
        "zha: device trigger for remote button double press is not firing",
        "fix(zha): device trigger for remote button double press is not firing",
    ] {
        let ranked = ranked_paths(directory.path(), question);
        assert_eq!(
            ranked[0], "homeassistant/components/zha/device_trigger.py",
            "{question}: {ranked:?}"
        );
    }
    let ranked = ranked_paths(
        directory.path(),
        "fix: device trigger for remote button double press is not firing",
    );
    assert_eq!(
        ranked[0], "homeassistant/components/deconz/device_trigger.py",
        "a commit kind is not a part of the project: {ranked:?}"
    );
}

#[test]
fn camel_case_source_comes_before_its_tests_unless_the_question_names_them() {
    let heavy = "invoice rounding invoice rounding\n".repeat(40);
    let directory = project(&[
        (
            "billing/src/InvoiceRounding.java",
            "class InvoiceRounding { int cents; }\n",
        ),
        ("billing/src/InvoiceRoundingTest.java", heavy.as_str()),
        ("billing/src/Ledger.java", "class Ledger {}\n"),
    ]);
    let ranked = ranked_paths(directory.path(), "why is invoice rounding wrong");
    assert_eq!(ranked[0], "billing/src/InvoiceRounding.java", "{ranked:?}");
    let ranked = ranked_paths(directory.path(), "update InvoiceRoundingTest.java");
    assert_eq!(
        ranked[0], "billing/src/InvoiceRoundingTest.java",
        "{ranked:?}"
    );
}

#[test]
fn an_error_name_before_a_colon_does_not_weaken_the_rest_of_the_question() {
    let directory = components_project();
    let question = "remote button double press never reaches the hallway automation";
    let score = |question: &str| {
        wherein::rank(directory.path(), Files::Git, question)
            .unwrap()
            .into_iter()
            .find(|ranked| ranked.path == "homeassistant/components/deconz/device_trigger.py")
            .unwrap()
            .score
    };
    let plain = score(question);
    let with_error = score(&format!("KeyError: {question}"));
    assert!(with_error >= plain, "{with_error} < {plain}");
}

#[test]
fn a_named_test_file_under_a_named_namespace_ranks_the_same_cold_warm_and_edited() {
    let directory = project(&[
        ("inventory/ReserveTest.java", "class ReserveTest {}\n"),
        ("inventory/Reserve.java", "class Reserve {}\n"),
        ("inventory/__Snapshots__/reserve.txt", "inventory reserve\n"),
        ("shop/cart.py", "def cart(): return inventory\n"),
    ]);
    git(directory.path(), &["add", "."]);
    let question = "does inventory.reserve pass in ReserveTest.java";
    let named = "why does inventory.reserve differ from reservetest.java";
    let score = |ranked: &[wherein::Ranked], path: &str| {
        ranked
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| entry.score)
            .unwrap()
    };
    let mut workspace = wherein::Workspace::open(directory.path()).unwrap();
    for text in [
        "class ReserveTest {}\n",
        "class ReserveTest { int edited; }\n",
    ] {
        fs::write(directory.path().join("inventory/ReserveTest.java"), text).unwrap();
        for question in [question, named] {
            let cold = wherein::rank(directory.path(), Files::Git, question).unwrap();
            let warm = workspace.rank(Files::Git, question).unwrap();
            assert_eq!(cold, warm, "{question}");
            assert_eq!(cold[0].path, "inventory/ReserveTest.java", "{cold:?}");
            assert!(
                score(&cold, "inventory/Reserve.java")
                    > score(&cold, "inventory/__Snapshots__/reserve.txt"),
                "{cold:?}"
            );
        }
    }
}
