// SPDX-License-Identifier: MIT

//! The public API against real Git repositories.

use std::{fs, path::Path};

use wherein::{Budget, Files, Selection, Shown};

fn gather(root: &Path, question: &str, budget: Budget) -> Result<Selection, wherein::Error> {
    wherein::gather(root, Files::Git, question, budget)
}

fn git(root: &Path, arguments: &[&str]) {
    let null_config = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let status = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(arguments)
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", null_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    git(directory.path(), &["init", "-q"]);
    for (path, content) in files {
        let full = directory.path().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }
    directory
}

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
fn credentials_are_never_read_listed_or_attached() {
    let directory = project(&[
        (".env", "API_KEY=abc\n"),
        ("deploy/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\n"),
        ("config.toml", "token = \"hunter2hunter2\"\nname = \"x\"\n"),
        ("flake.lock", "{}"),
    ]);
    let context = gather(directory.path(), "show config.toml and .env", Budget::ASK).unwrap();
    let text = context.text();
    assert!(!text.contains(".env") && !text.contains("id_rsa") && !text.contains("flake.lock"));
    assert!(text.contains("<<<FILE config.toml>>>"));
    assert!(!text.contains("hunter2hunter2"), "{text}");
    assert!(text.contains("[redacted]"));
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

#[cfg(unix)]
#[test]
fn a_tracked_folder_swapped_for_a_link_out_of_the_project_is_not_read() {
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("notes.md"), "# Private plans\n").unwrap();
    let directory = project(&[
        ("src/lib.rs", "pub fn plans() {}\n"),
        ("docs/notes.md", "# Public notes\n"),
    ]);
    let git = |arguments: &[&str]| {
        assert!(
            std::process::Command::new("git")
                .args(arguments)
                .current_dir(directory.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .status()
                .unwrap()
                .success()
        );
    };
    git(&["add", "."]);
    git(&["commit", "-qm", "files"]);
    fs::remove_dir_all(directory.path().join("docs")).unwrap();
    std::os::unix::fs::symlink(outside.path(), directory.path().join("docs")).unwrap();
    let context = gather(directory.path(), "show docs/notes.md plans", Budget::ASK).unwrap();
    assert!(
        !context.text().contains("Private plans"),
        "{}",
        context.text()
    );
    assert!(
        context
            .attached()
            .iter()
            .all(|file| file.path != "docs/notes.md")
    );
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
fn workspace_matches_cold_gather_and_rank_across_multiple_questions() {
    let directory = project(&[
        (
            "src/refund.rs",
            "pub fn refund_total() -> u32 { round_cents(1) }\n",
        ),
        ("src/money.rs", "pub fn round_cents(x: u32) -> u32 { x }\n"),
        (
            "src/retry.rs",
            "pub fn retry_backoff(attempt: u32) -> u64 { 100 << attempt }\n",
        ),
        (
            "docs/guide.md",
            "# Refunds\nRefunds use tax and retry backoff.\n",
        ),
    ]);
    let root = directory.path();
    // Include a binary file (NUL byte) and an oversized (>256 KiB) file to verify both cache paths.
    fs::write(root.join("logo.bin"), b"\x89PNG\r\n\x1a\n\0binary").unwrap();
    fs::write(root.join("huge.txt"), "a".repeat(300 * 1024)).unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let mut ws = wherein::Workspace::open(root).unwrap();
    assert_eq!(ws.cached_files(), 0);
    for question in [
        "where are refunds rounded",
        "how does retry backoff work",
        "show huge.txt and money.rs",
    ] {
        for budget in [Budget::ASK, Budget::AGENT] {
            let warm = ws.gather(Files::Git, question, budget).unwrap();
            let cold = wherein::gather(root, Files::Git, question, budget).unwrap();
            assert_eq!(warm, cold, "gather mismatch for {question:?}");
        }
        let warm_rank = ws.rank(Files::Git, question).unwrap();
        let cold_rank = wherein::rank(root, Files::Git, question).unwrap();
        assert_eq!(warm_rank, cold_rank, "rank mismatch for {question:?}");

        let listed = wherein::git_files(root).unwrap();
        assert_eq!(
            ws.rank(Files::Listed(listed.clone()), question).unwrap(),
            wherein::rank(root, Files::Listed(listed), question).unwrap()
        );
    }
    assert!(ws.cached_files() >= 6);
    ws.clear();
    assert_eq!(ws.cached_files(), 0);
}

#[test]
fn workspace_detects_edits_additions_and_deletions_between_turns() {
    let directory = project(&[
        ("src/a.rs", "pub fn alpha_calc() -> u32 { 1 }\n"),
        ("src/b.rs", "pub fn beta_calc() -> u32 { 2 }\n"),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let mut ws = wherein::Workspace::open(root).unwrap();
    let first = ws.rank(Files::Git, "gamma_calc").unwrap();
    assert_eq!(
        first,
        wherein::rank(root, Files::Git, "gamma_calc").unwrap()
    );
    assert!(first.iter().all(|f| f.reason.is_none()));

    // Edit an existing file, add a new untracked file, and delete another file.
    fs::write(
        root.join("src/a.rs"),
        "pub fn alpha_calc() -> u32 { 1 }\npub fn gamma_calc() -> u32 { delta_helper() }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/c.rs"),
        "pub fn delta_helper() -> u32 { 3 }\n",
    )
    .unwrap();
    fs::remove_file(root.join("src/b.rs")).unwrap();

    let second = ws
        .gather(Files::Git, "fix gamma_calc", Budget::ASK)
        .unwrap();
    let cold = wherein::gather(root, Files::Git, "fix gamma_calc", Budget::ASK).unwrap();
    assert_eq!(second, cold);
    assert_eq!(second.attached()[0].path, "src/a.rs");
    assert!(!second.files().iter().any(|p| p == "src/b.rs"));
    assert!(second.files().iter().any(|p| p == "src/c.rs"));
}

#[cfg(unix)]
#[test]
fn workspace_rejects_folder_swapped_for_symlink_after_caching() {
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("notes.md"), "# Private plans\n").unwrap();
    let directory = project(&[
        ("src/lib.rs", "pub fn plans() {}\n"),
        ("docs/notes.md", "# Public notes\n"),
    ]);
    let root = directory.path();
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "files"]);

    let mut ws = wherein::Workspace::open(root).unwrap();
    let before = ws
        .gather(Files::Git, "show docs/notes.md", Budget::ASK)
        .unwrap();
    assert!(before.text().contains("Public notes"));

    // Swap `docs` for a symlink escaping the repository after it was already cached.
    fs::remove_dir_all(root.join("docs")).unwrap();
    std::os::unix::fs::symlink(outside.path(), root.join("docs")).unwrap();

    let after = ws
        .gather(Files::Git, "show docs/notes.md plans", Budget::ASK)
        .unwrap();
    assert!(!after.text().contains("Private plans"), "{}", after.text());
    assert!(
        after
            .attached()
            .iter()
            .all(|file| file.path != "docs/notes.md")
    );
    assert_eq!(
        after,
        wherein::gather(root, Files::Git, "show docs/notes.md plans", Budget::ASK).unwrap()
    );
}

#[test]
fn workspace_never_exposes_credentials_and_redacts_new_secrets() {
    let directory = project(&[("config.toml", "name = \"demo\"\n")]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let mut ws = wherein::Workspace::open(root).unwrap();
    let _ = ws
        .gather(Files::Git, "show config.toml", Budget::ASK)
        .unwrap();

    // Add a credential file and inject a secret into a tracked file after caching.
    fs::write(root.join(".env"), "API_KEY=supersecret\n").unwrap();
    fs::write(
        root.join("config.toml"),
        "name = \"demo\"\ntoken = \"ghp_0123456789abcdefghijABCDEFGHIJ012345\"\n",
    )
    .unwrap();

    let after = ws
        .gather(Files::Git, "show config.toml and .env", Budget::ASK)
        .unwrap();
    assert!(!after.text().contains(".env"));
    assert!(!after.text().contains("ghp_0123456789"));
    assert!(after.text().contains("[redacted]"));
}

#[test]
fn focused_paths_and_their_linked_neighbours_rank_first_cold_and_cached() {
    let directory = project(&[
        ("a_unrelated.rs", "pub fn unrelated_work() {}\n"),
        ("b_shared.rs", "pub fn billing_ledger_step() -> u32 { 7 }\n"),
        (
            "z_target/mod.rs",
            "pub fn run() -> u32 { billing_ledger_step() }\n",
        ),
    ]);
    let root = directory.path();
    let focus = vec!["z_target".to_owned()];
    let cold_rank = wherein::rank_focused(root, Files::Git, "update behavior", &focus).unwrap();
    let order: Vec<&str> = cold_rank.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(order, ["z_target/mod.rs", "b_shared.rs", "a_unrelated.rs"]);

    let cold_sel =
        wherein::gather_focused(root, Files::Git, "update behavior", &focus, Budget::AGENT)
            .unwrap();
    let mut ws = wherein::Workspace::open(root).unwrap();
    let cached_rank = ws
        .rank_focused(Files::Git, "update behavior", &focus)
        .unwrap();
    let cached_sel = ws
        .gather_focused(Files::Git, "update behavior", &focus, Budget::AGENT)
        .unwrap();
    assert_eq!(cached_rank, cold_rank);
    assert_eq!(cached_sel, cold_sel);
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
fn unignored_build_dependency_and_artifact_directories_are_excluded() {
    // No `.gitignore`: verify wherein still skips build/dependency trees and minified artifacts
    // while keeping real source files whose own names resemble ignored directory names.
    let directory = project(&[
        (
            "src/billing.rs",
            "pub fn round_refund_cents() -> u64 { 1 }\n",
        ),
        (
            "src/target.rs",
            "pub fn target_currency() -> &'static str { \"USD\" }\n",
        ),
        (
            "target/debug/deps/round_refund_cents.rs",
            "pub fn round_refund_cents() {}\n",
        ),
        (
            "crates/app/target/release/out.rs",
            "pub fn round_refund_cents() {}\n",
        ),
        (
            "node_modules/pkg/round_refund_cents.js",
            "export function round_refund_cents() {}\n",
        ),
        (
            ".venv/lib/round_refund_cents.py",
            "def round_refund_cents(): pass\n",
        ),
        (
            "dist/round_refund_cents.js",
            "function round_refund_cents() {}\n",
        ),
        (
            "web/.next/chunks/round_refund_cents.js",
            "function round_refund_cents() {}\n",
        ),
        ("web/app.min.js", "function round_refund_cents(){}\n"),
        ("web/app.js.map", "{\"sources\":[\"round_refund_cents\"]}\n"),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "no gitignore"]);

    let cold = wherein::gather(root, Files::Git, "round_refund_cents", Budget::ASK).unwrap();
    assert_eq!(cold.files(), ["src/billing.rs", "src/target.rs"]);
    assert_eq!(cold.attached().len(), 1);
    assert_eq!(cold.attached()[0].path, "src/billing.rs");

    let mut ws = wherein::Workspace::open(root).unwrap();
    assert_eq!(
        ws.gather(Files::Git, "round_refund_cents", Budget::ASK)
            .unwrap(),
        cold
    );
    assert_eq!(
        ws.gather(Files::Git, "target_currency", Budget::ASK)
            .unwrap()
            .attached()[0]
            .path,
        "src/target.rs"
    );
}

#[cfg(feature = "cli")]
#[test]
fn cli_agent_json_and_list_json_contract() {
    let directory = project(&[
        (".env", "API_KEY=ghp_0123456789abcdefghijABCDEFGHIJ012345\n"),
        (
            "src/refund.rs",
            "pub fn round_refund_cents(x: u64) -> u64 { x }\n",
        ),
        (
            "src/config.rs",
            "pub const TOKEN: &str = \"ghp_0123456789abcdefghijABCDEFGHIJ012345\";\n",
        ),
    ]);
    let root = directory.path();
    let bin = env!("CARGO_BIN_EXE_wherein");

    // `--agent --json`: structured output for external coding-agent harnesses.
    let agent_out = std::process::Command::new(bin)
        .args([
            "-C",
            root.to_str().unwrap(),
            "--agent",
            "--json",
            "round_refund_cents",
        ])
        .output()
        .unwrap();
    assert!(agent_out.status.success(), "{:?}", agent_out);
    let agent: serde_json::Value = serde_json::from_slice(&agent_out.stdout).unwrap();
    assert_eq!(
        agent["files"],
        serde_json::json!(["src/config.rs", "src/refund.rs"])
    );
    assert_eq!(agent["attached"], serde_json::json!([]));
    assert_eq!(agent["seeds"][0]["path"], "src/refund.rs");
    assert_eq!(agent["seeds"][0]["reason"], "defines round_refund_cents");
    assert!(!agent["text"].as_str().unwrap().contains(".env"));

    // `--list 2 --json`: ranked list with score and reason.
    let list_out = std::process::Command::new(bin)
        .args([
            "-C",
            root.to_str().unwrap(),
            "--list",
            "2",
            "--json",
            "round_refund_cents",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["path"], "src/refund.rs");
    assert!(list[0]["score"].as_f64().unwrap() > 0.0);

    // Default `--json` redacts secrets in attached files.
    let ask_out = std::process::Command::new(bin)
        .args(["-C", root.to_str().unwrap(), "--json", "config.rs TOKEN"])
        .output()
        .unwrap();
    assert!(ask_out.status.success());
    let ask: serde_json::Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let text = ask["text"].as_str().unwrap();
    assert!(text.contains("[redacted]"), "{text}");
    assert!(!text.contains("ghp_0123456789"), "{text}");

    // Bad CLI usage exits with status 2.
    let bad = std::process::Command::new(bin)
        .args(["--unknown-flag", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
