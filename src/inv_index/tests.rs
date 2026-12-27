// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use crate::{Budget, Config, Files};

use super::{InvertedIndex, QueryScratch};

#[test]
fn inverted_index_matches_cold_rank_and_gather_bit_for_bit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src/billing")).unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::create_dir_all(root.join("pages/posts")).unwrap();
    std::fs::create_dir_all(root.join("docker")).unwrap();
    std::fs::create_dir_all(root.join("src/web")).unwrap();
    let files = [
        ("README.md", "# Project\nOverview of billing and retries.\n"),
        (
            "src/billing/refund.rs",
            "pub fn round_refund_cents(cents: u64) -> u64 { helper_retry_backoff(cents) }\n",
        ),
        (
            "src/billing/retry.rs",
            "pub fn helper_retry_backoff(attempt: u64) -> u64 { attempt * 2 }\n",
        ),
        (
            "src/billing/ledger.rs",
            "pub struct RefundLedger { pub total: u64 }\npub fn record_status(s: u64) -> u64 { s }\n",
        ),
        (
            "docs/refunds.md",
            "# Refund Rounding\nStatuses and retries for refund policies.\n",
        ),
        ("src/other.rs", "pub fn unrelated_work() -> u32 { 42 }\n"),
        (
            "src/OrderController.java",
            "public class OrderController {\n    public void createOrder() {}\n}\n",
        ),
        (
            "src/UserService.java",
            "public class UserService {\n    public void lookupUser() {}\n}\n",
        ),
        (
            "tests/test_refund.py",
            "def test_refund():\n    return round_refund_cents(5)\n",
        ),
        (
            "docs/Über-Guide.md",
            "# Intro\nGuide to internationalised billing.\n",
        ),
        (
            "pages/posts/[id].tsx",
            "export function PostPage() { return null; }\n",
        ),
        ("docker/Dockerfile", "FROM rust:1.98\nRUN cargo build\n"),
        (
            "src/web/a.b.c.d.e.f.g.h.i.j.k.config.ts",
            "export const deepDottedConfig = true;\n",
        ),
    ];
    for (rel, body) in &files {
        std::fs::write(root.join(rel), body).unwrap();
    }
    std::fs::write(root.join("logo.bin"), b"\x89PNG\0binary").unwrap();
    std::fs::write(root.join("huge.txt"), "a".repeat(300 * 1024)).unwrap();

    let paths: Vec<String> = files
        .iter()
        .map(|(p, _)| (*p).to_owned())
        .chain(["logo.bin".to_owned(), "huge.txt".to_owned()])
        .collect();
    let sorted = crate::files::project_files(paths.clone());
    let exts = crate::index::extensions(&sorted);

    let idx = InvertedIndex::build_from_paths(root, &sorted);
    assert!(idx.heap_bytes() > 0);
    // Tiny memory cap aborts cleanly during build.
    assert!(InvertedIndex::build_from_paths_bounded(root, &sorted, Some(64)).is_none());

    let mut scratch = QueryScratch::default();
    let queries = [
        "where are refunds rounded and how do retries work",
        "edit src/billing/refund.rs or retry.rs",
        "statuses policies ledger",
        "round_refund_cents",
        "show README.md and huge.txt",
        "how does it work",
        "nonexistent_xyzzy_symbol",
        "OrderController.java",
        "UserService.java",
        "test_refund",
        "docs/Über-Guide.md",
        "why does [id].tsx crash",
        "pages/posts/[id].tsx",
        "check **Dockerfile** and @Dockerfile",
        "at com.acme.shop.orders.internal.service.impl.v2.handlers.util.x.OrderController.createOrder(OrderController.java:42)",
        "broken (a.b.c.d.e.f.g.h.i.j.k.config.ts) import",
        r"why does src\billing\refund.rs fail",
        r#"{"file":"C:\\work\\src\\billing\\retry.rs"}"#,
        "src/billing/refund.rsx and xsrc/other.rs",
        "请修复refund.rs文件",
        "docs/über-guide.mdを直して",
    ];
    for q in queries {
        let cold_rank = crate::rank(root, Files::Listed(paths.clone()), q).unwrap();
        let inv_rank = idx.rank_all(q, &exts, &[], &Config::default(), &mut scratch);
        assert_eq!(inv_rank, cold_rank, "rank mismatch for {q:?}");

        for budget in [Budget::ASK, Budget::AGENT] {
            let cold_sel = crate::gather(root, Files::Listed(paths.clone()), q, budget).unwrap();
            let (inv_sel, _) = idx.build_selection(
                root,
                q,
                &exts,
                &[],
                budget,
                &Config::default(),
                0,
                true,
                &mut scratch,
            );
            assert_eq!(inv_sel, cold_sel, "gather mismatch for {q:?}");
        }
    }
}

#[test]
fn delta_overlay_newly_defined_symbol_links_base_users_identically_to_cold_rank() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    // Existing base file already calls `brand_new_delta_symbol`, which is not yet defined.
    std::fs::write(
        root.join("src/caller.rs"),
        "pub fn invoke_pipeline() -> u64 { brand_new_delta_symbol(10) }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/unrelated.rs"),
        "pub fn noop() -> u32 { 0 }\n",
    )
    .unwrap();

    let initial = crate::files::project_files(vec![
        "src/caller.rs".to_owned(),
        "src/unrelated.rs".to_owned(),
    ]);
    let initial_exts = crate::index::extensions(&initial);
    let mut idx = InvertedIndex::build_from_paths(root, &initial);
    let mut scratch = QueryScratch::default();

    // 1. Body-only edit (same defined symbols): `defs_changed` stays `false` and warm matches
    //    cold bit-for-bit WITHOUT compacting!
    std::fs::write(
        root.join("src/caller.rs"),
        "pub fn invoke_pipeline() -> u64 { brand_new_delta_symbol(99) + 1 }\n",
    )
    .unwrap();
    idx.reconcile_with_listing(root, &initial);
    assert!(
        !idx.defs_changed,
        "body-only edit must not mark defs_changed"
    );
    let cold_body = crate::rank(root, Files::Listed(initial.clone()), "invoke_pipeline").unwrap();
    let warm_body = idx.rank_all(
        "invoke_pipeline",
        &initial_exts,
        &[],
        &Config::default(),
        &mut scratch,
    );
    assert_eq!(warm_body, cold_body, "body-only delta must match cold");

    // 2. Adding a brand-new file defining `brand_new_delta_symbol` marks `defs_changed`, and
    //    compacting produces 100% exact links in both directions.
    std::fs::write(
        root.join("src/provider.rs"),
        "pub fn brand_new_delta_symbol(v: u64) -> u64 { v + 1 }\n",
    )
    .unwrap();
    let updated_paths = vec![
        "src/caller.rs".to_owned(),
        "src/provider.rs".to_owned(),
        "src/unrelated.rs".to_owned(),
    ];
    let updated_sorted = crate::files::project_files(updated_paths.clone());
    let updated_exts = crate::index::extensions(&updated_sorted);
    idx.reconcile_with_listing(root, &updated_sorted);
    assert!(idx.defs_changed, "new definition must mark defs_changed");
    idx.compact(root);
    for q in ["invoke_pipeline", "brand_new_delta_symbol"] {
        let cold = crate::rank(root, Files::Listed(updated_paths.clone()), q).unwrap();
        let warm = idx.rank_all(q, &updated_exts, &[], &Config::default(), &mut scratch);
        assert_eq!(warm, cold, "compacted graph parity mismatch for {q:?}");
    }

    // 3. Mutual delta-to-delta body-only edits + untouched base neighbor must NOT double-count
    //    mutual edges and must match cold `crate::rank` down to the exact IEEE-754 float bits!
    std::fs::write(
            root.join("src/alpha_side.rs"),
            "pub fn alpha_side_entry() -> u64 { beta_side_entry() + base_bridge_fn() }\n// quasar_marker\n",
        )
        .unwrap();
    std::fs::write(
            root.join("src/beta_side.rs"),
            "pub fn beta_side_entry() -> u64 { alpha_side_entry() + base_bridge_fn() }\n// quasar_marker\n",
        )
        .unwrap();
    std::fs::write(
        root.join("src/bridge.rs"),
        "pub fn base_bridge_fn() -> u64 { 7 }\n// quasar_marker\n",
    )
    .unwrap();
    let mutual_paths = vec![
        "src/alpha_side.rs".to_owned(),
        "src/beta_side.rs".to_owned(),
        "src/bridge.rs".to_owned(),
        "src/caller.rs".to_owned(),
        "src/provider.rs".to_owned(),
        "src/unrelated.rs".to_owned(),
    ];
    let mutual_sorted = crate::files::project_files(mutual_paths.clone());
    let mutual_exts = crate::index::extensions(&mutual_sorted);
    let mut midx = InvertedIndex::build_from_paths(root, &mutual_sorted);
    // Body-only edits to BOTH mutually-linked files (no compaction!).
    std::fs::write(
            root.join("src/alpha_side.rs"),
            "pub fn alpha_side_entry() -> u64 { beta_side_entry() + base_bridge_fn() + 1 }\n// quasar_marker edited\n",
        )
        .unwrap();
    std::fs::write(
            root.join("src/beta_side.rs"),
            "pub fn beta_side_entry() -> u64 { alpha_side_entry() + base_bridge_fn() + 2 }\n// quasar_marker edited\n",
        )
        .unwrap();
    midx.reconcile_with_listing(root, &mutual_sorted);
    assert!(
        !midx.defs_changed,
        "mutual body-only edits must not mark defs_changed"
    );
    let cold_m = crate::rank(root, Files::Listed(mutual_paths), "quasar_marker").unwrap();
    let warm_m = midx.rank_all(
        "quasar_marker",
        &mutual_exts,
        &[],
        &Config::default(),
        &mut scratch,
    );
    assert_eq!(
        warm_m, cold_m,
        "mutual delta-to-delta and base-adjacent scores must match cold bit-for-bit"
    );
}

#[test]
fn build_selection_matches_cold_with_over_100_linked_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/hub.rs"),
        "pub fn central_ledger_hub(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    let mut paths = vec!["src/hub.rs".to_owned()];
    for i in 0..90 {
        let rel = format!("src/user_{i:03}.rs");
        std::fs::write(
            root.join(&rel),
            format!("pub fn use_hub_{i}() -> u64 {{ central_ledger_hub({i}) }}\n"),
        )
        .unwrap();
        paths.push(rel);
    }
    for i in 0..30 {
        let rel = format!("src/hub_note_{i:03}.rs");
        std::fs::write(
            root.join(&rel),
            format!("pub fn note_{i}() -> u64 {{ {i} }}\n"),
        )
        .unwrap();
        paths.push(rel);
    }
    let sorted = crate::files::project_files(paths.clone());
    let exts = crate::index::extensions(&sorted);
    let idx = InvertedIndex::build_from_paths(root, &sorted);
    let mut scratch = QueryScratch::default();
    let cfg = Config::default();

    for budget in [Budget::AGENT, Budget::ASK] {
        let cold = crate::gather(root, Files::Listed(paths.clone()), "hub", budget).unwrap();
        let (warm, _) =
            idx.build_selection(root, "hub", &exts, &[], budget, &cfg, 0, true, &mut scratch);
        assert_eq!(warm.seeds(), cold.seeds(), "seeds mismatch for {budget:?}");
        assert_eq!(
            warm.attached(),
            cold.attached(),
            "attached mismatch for {budget:?}"
        );
        assert_eq!(warm.text(), cold.text(), "text mismatch for {budget:?}");
    }
}
