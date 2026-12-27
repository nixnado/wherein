// SPDX-License-Identifier: Apache-2.0

//! Multi-turn `Workspace` cache validation, focus prioritization, and 5,000-file cap tests.

mod common;

use std::fs;

use common::{git, project};
use wherein::{Budget, Files};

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
fn repos_beyond_5000_files_are_indexed_with_full_coverage() {
    let dir = tempfile::tempdir().expect("tempdir");
    // 5,200 docs files + one real source file in `src/` that is 80 KiB with the target function
    // near byte 70,000: all 5,201 files must be indexed with zero omissions.
    let mut paths: Vec<String> = (0..5_200).map(|i| format!("docs/page_{i:04}.md")).collect();
    paths.push("src/refund.rs".to_owned());
    fs::create_dir_all(dir.path().join("docs")).unwrap();
    for i in 0..5_200 {
        fs::write(dir.path().join(format!("docs/page_{i:04}.md")), "# doc\n").unwrap();
    }
    fs::create_dir_all(dir.path().join("src")).unwrap();
    let mut big_src = String::new();
    for i in 0..1_200 {
        big_src.push_str(&format!(
            "// padding line {i:04} keeping this file well past 26 KiB before the target fn\n"
        ));
    }
    assert!(big_src.len() > 70 * 1024);
    big_src.push_str("pub fn deep_tail_refund_settlement(cents: i64) -> i64 { cents }\n");
    fs::write(dir.path().join("src/refund.rs"), &big_src).unwrap();

    let sel = wherein::gather(
        dir.path(),
        Files::Listed(paths.clone()),
        "deep_tail_refund_settlement",
        Budget::AGENT,
    )
    .expect("gather");
    assert_eq!(sel.omitted_files(), 0);
    assert_eq!(sel.files().len(), 5_201);
    assert!(
        sel.seeds()
            .first()
            .is_some_and(|s| s.path == "src/refund.rs"),
        "expected src/refund.rs to rank first across all 5,201 files: {:?}",
        sel.seeds()
    );

    // Warm Workspace produces the exact same result.
    let mut ws = wherein::Workspace::open(dir.path()).expect("open");
    let ws_sel = ws
        .gather(
            Files::Listed(paths),
            "deep_tail_refund_settlement",
            Budget::AGENT,
        )
        .expect("ws gather");
    assert_eq!(ws_sel, sel);
}

#[test]
fn workspace_matches_cold_on_binary_missing_and_untracked_extensions() {
    // 1. Binary-only extension (`logo.png`) + 2. listed-but-missing extension (`db/schema.csv`)
    // + 3. untracked-only extension (`notes.sql` while tracked files exist).
    let directory = project(&[
        (
            "src/a.rs",
            "pub fn export_blurry_handler() { /* png csv sql export */ }\n",
        ),
        (
            "src/b.rs",
            "pub fn schema_exporter() { /* csv schema export */ }\n",
        ),
    ]);
    let root = directory.path();
    fs::create_dir_all(root.join("assets")).unwrap();
    fs::write(root.join("assets/logo.png"), b"\x89PNG\r\n\x1a\n\0binary").unwrap();
    fs::create_dir_all(root.join("db")).unwrap();
    fs::write(root.join("db/schema.csv"), "id,name\n1,demo\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);
    // Remove `db/schema.csv` from disk while leaving it listed in `.git/index`.
    fs::remove_file(root.join("db/schema.csv")).unwrap();
    // Add an untracked `.sql` file while tracked files exist.
    fs::write(
        root.join("notes.sql"),
        "SELECT * FROM export_jobs WHERE slow = 1;\n",
    )
    .unwrap();

    let mut ws = wherein::Workspace::open(root).unwrap();
    for question in [
        "why is the png export blurry",
        "csv schema export broken",
        "sql export is slow",
    ] {
        let cold_rank = wherein::rank(root, Files::Git, question).unwrap();
        let warm_rank = ws.rank(Files::Git, question).unwrap();
        assert_eq!(warm_rank, cold_rank, "rank parity failed for {question:?}");

        let cold_sel = wherein::gather(root, Files::Git, question, Budget::ASK).unwrap();
        let warm_sel = ws.gather(Files::Git, question, Budget::ASK).unwrap();
        assert_eq!(warm_sel, cold_sel, "gather parity failed for {question:?}");
    }
}

#[test]
fn workspace_respects_max_memory_bytes_and_falls_back_to_cold() {
    let directory = project(&[
        (
            "src/refund.rs",
            "pub fn refund_settlement(cents: u64) -> u64 { round_half_up(cents) }\n",
        ),
        (
            "src/money.rs",
            "pub fn round_half_up(cents: u64) -> u64 { cents }\n",
        ),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let cold_sel = wherein::gather(root, Files::Git, "refund_settlement", Budget::ASK).unwrap();
    let cold_rank = wherein::rank(root, Files::Git, "refund_settlement").unwrap();

    // 1. Zero cap disables caching and returns identical results.
    let mut zero_ws = wherein::Workspace::open(root)
        .unwrap()
        .with_max_memory_bytes(0);
    assert_eq!(
        zero_ws
            .gather(Files::Git, "refund_settlement", Budget::ASK)
            .unwrap(),
        cold_sel
    );
    assert_eq!(
        zero_ws.rank(Files::Git, "refund_settlement").unwrap(),
        cold_rank
    );
    assert_eq!(zero_ws.cached_files(), 0);
    assert_eq!(zero_ws.memory_bytes(), 0);

    // 2. Tiny cap (128 bytes) forces graceful cold fallback with zero retained index memory.
    let mut tiny_ws = wherein::Workspace::open(root)
        .unwrap()
        .with_max_memory_bytes(128);
    assert_eq!(
        tiny_ws
            .gather(Files::Git, "refund_settlement", Budget::ASK)
            .unwrap(),
        cold_sel
    );
    assert_eq!(tiny_ws.cached_files(), 0);
    assert_eq!(tiny_ws.memory_bytes(), 0);

    // 3. Generous cap retains the in-memory index and reports non-zero heap bytes.
    let mut roomy_ws = wherein::Workspace::open(root)
        .unwrap()
        .with_max_memory_bytes(64 * 1024 * 1024);
    assert_eq!(
        roomy_ws
            .gather(Files::Git, "refund_settlement", Budget::ASK)
            .unwrap(),
        cold_sel
    );
    assert!(roomy_ws.cached_files() >= 2);
    assert!(roomy_ws.memory_bytes() > 0);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_atomic_replacement_drops_cached_text_and_tracks_later_edits() {
    let directory = project(&[("src/item.rs", "pub fn prior_item() {}\n")]);
    let root = directory.path();
    git(root, &["add", "."]);
    let mut ws = wherein::Workspace::open(root).unwrap();
    let question = "item.rs prior fresh final";
    let path = root.join("src/item.rs");
    let mut previous = ws.gather(Files::Git, question, Budget::ASK).unwrap();
    for (name, atomic) in [("fresh", true), ("final", false)] {
        let contents = format!("pub fn {name}_item() {{}}\n");
        if atomic {
            let temp = root.join("src/item.tmp");
            fs::write(&temp, contents).unwrap();
            fs::rename(temp, &path).unwrap();
        } else {
            fs::write(&path, contents).unwrap();
        }
        let warm = ws.gather(Files::Git, question, Budget::ASK).unwrap();
        assert_ne!(warm, previous);
        assert_eq!(
            warm,
            wherein::gather(root, Files::Git, question, Budget::ASK).unwrap()
        );
        previous = warm;
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_cached_file_rejects_fifo_and_recovers_after_recreation() {
    use rustix::fs::{CWD, Mode, mkfifoat};

    let directory = project(&[
        ("item.rs", "pub fn prior_item() {}\n"),
        ("keep.rs", "pub fn keep() {}\n"),
    ]);
    let root = directory.path();
    git(root, &["add", "."]);
    let path = root.join("item.rs");
    let mut ws = wherein::Workspace::open(root).unwrap();
    let question = "item.rs prior_item fresh_item";
    let original = ws.gather(Files::Git, question, Budget::ASK).unwrap();
    fs::remove_file(&path).unwrap();
    mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
    let missing = ws.gather(Files::Git, question, Budget::ASK).unwrap();
    assert_ne!(original, missing);
    assert_eq!(
        missing,
        wherein::gather(root, Files::Git, question, Budget::ASK).unwrap()
    );
    fs::remove_file(&path).unwrap();
    fs::write(path, "pub fn fresh_item() {}\n").unwrap();
    let restored = ws.gather(Files::Git, question, Budget::ASK).unwrap();
    assert_ne!(restored, missing);
    assert_eq!(
        restored,
        wherein::gather(root, Files::Git, question, Budget::ASK).unwrap()
    );
}

/// Questions and edits nobody chose: the cached path must agree with the cold one on all of them.
#[test]
fn workspace_matches_cold_on_random_questions_between_random_edits() {
    const NAMES: [&str; 8] = [
        "refund",
        "ledger",
        "retry",
        "setup",
        "purge",
        "config",
        "Dockerfile",
        "state",
    ];
    const FOLDERS: [&str; 5] = ["src", "src/billing", "tests", "docs", "script"];
    const ENDINGS: [&str; 5] = [".rs", ".py", ".md", "_test.go", ""];
    const WORDS: [&str; 22] = [
        "refund",
        "ledger.rs",
        "retry",
        "why",
        "does",
        "setup",
        "script/setup",
        "`setup`",
        "purge",
        "state",
        "machine",
        "StateMachine",
        "retry_ledger()",
        "tests",
        "fails?",
        "fix:",
        "config",
        "src/billing/refund.rs",
        "Dockerfile",
        "docs",
        "read-only",
        "é",
    ];
    let mut seed = 0x0dd5_eed5u64;
    let mut next = move |bound: usize| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(seed >> 33).unwrap() % bound
    };
    let mut file = move || {
        let path = format!(
            "{}/{}{}",
            FOLDERS[next(FOLDERS.len())],
            NAMES[next(NAMES.len())],
            ENDINGS[next(ENDINGS.len())]
        );
        let (a, b, c) = (next(8), next(8), next(8));
        let text = format!(
            "pub fn {}_{}() {{ {}_{}() }}\nclass StateMachine{c}:\n# {} {}\n",
            NAMES[a], NAMES[b], NAMES[b], NAMES[c], NAMES[c], NAMES[a],
        );
        let question: Vec<&str> = (0..=next(7)).map(|_| WORDS[next(WORDS.len())]).collect();
        (path, text, question.join(" "), next(3))
    };
    let directory = project(&[("src/state_machine.rs", "pub struct StateMachine;\n")]);
    let root = directory.path();
    for folder in FOLDERS {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    let mut workspace = wherein::Workspace::open(root).unwrap();
    for turn in 0..60 {
        let (path, text, question, action) = file();
        // The first turns only add files, later ones also remove them.
        if turn > 20 && action == 0 {
            let _ = fs::remove_file(root.join(&path));
        } else {
            fs::write(root.join(&path), text).unwrap();
        }
        assert_eq!(
            workspace.rank(Files::Git, &question).unwrap(),
            wherein::rank(root, Files::Git, &question).unwrap(),
            "turn {turn}: rank differs for {question:?} after {path}"
        );
        let budget = [Budget::ASK, Budget::AGENT][turn % 2];
        assert_eq!(
            workspace.gather(Files::Git, &question, budget).unwrap(),
            wherein::gather(root, Files::Git, &question, budget).unwrap(),
            "turn {turn}: context differs for {question:?} after {path}"
        );
    }
}
