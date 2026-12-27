// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for the foreground `wherein serve --stdio` NDJSON session:
//! bit-for-bit parity with cold CLI, zero disk writes, live watcher freshness, symlink/FIFO
//! confinement, startup-only `--config`, bounded request lines, and `WHEREIN_MAX_RAM_MIB` fallback.

#![cfg(feature = "cli")]

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use common::{git, project};
use serde_json::{Value, json};

struct StdioSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl StdioSession {
    fn spawn(extra_args: &[&str], envs: &[(&str, &Path)]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wherein"));
        cmd.arg("serve").arg("--stdio").args(extra_args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wherein serve --stdio");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send_raw(&mut self, line: &[u8]) -> Value {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line).expect("write line");
        stdin.write_all(b"\n").expect("write nl");
        stdin.flush().expect("flush");
        let mut resp = String::new();
        let n = self.stdout.read_line(&mut resp).expect("read resp");
        assert!(n > 0, "unexpected EOF from wherein serve --stdio");
        serde_json::from_str(&resp).expect("valid json response")
    }

    fn query(&mut self, req: &Value) -> Value {
        let line = serde_json::to_string(req).expect("serialize req");
        self.send_raw(line.as_bytes())
    }

    fn finish(mut self) {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait child");
        assert!(status.success(), "serve --stdio exited with {status}");
    }
}

fn run_cold(root: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_wherein"))
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("run cold wherein");
    assert!(
        output.status.success(),
        "cold wherein failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

fn dir_is_empty(path: &Path) -> bool {
    fs::read_dir(path).expect("read_dir").next().is_none()
}

/// The forms that once passed through, in every kind of output there is.
#[test]
fn no_output_mode_shows_a_secret() {
    let directory = project(&[
        (
            "quokka/quokka.js",
            "export const password = `hunter2!${tenant}`;\nexport const apiKey = `hunter2!\\${x}`;\nexport function quokka() {}\n",
        ),
        (
            "quokka/quokka.ps1",
            "function quokka {\r\n  curl.exe -u alice:hunter2!\r\n  & \"C:\\bin\\mysql.exe\" -phunter2!\r\n}\r\n",
        ),
        (
            "quokka/quokka_lines.js",
            "export const password = `one hunter2 a\ntwo hunter2`;\nexport function quokkaLines() {}\n",
        ),
        (
            "quokka/quokka.rs",
            "pub const PASSWORD: &str = \"one hunter2 a\ntwo hunter2\";\npub const API_KEY: &str = r#\"one hunter2 a\ntwo\"#;\npub fn quokka() {}\n",
        ),
        (".id_rsa.swp", "quokka hunter2 swap\n"),
        (".rclone.conf.swp", "quokka hunter2 swap\n"),
    ]);
    let root = directory.path();
    let question = "quokka.js quokka.ps1 quokka password apiKey";
    let mut outputs = Vec::new();
    for mode in [
        &[][..],
        &["--json"],
        &["--agent"],
        &["--agent", "--json"],
        &["--list=100"],
        &["--list=100", "--json"],
    ] {
        outputs.push(run_cold(root, &[mode, &[question]].concat()));
        // Each file alone, so that its outline is shown whatever else there is.
        for name in ["quokka.js", "quokka_lines.js", "quokka.ps1", "quokka.rs"] {
            let output = run_cold(root, &[mode, &[name]].concat());
            assert!(!output.contains("hunter2"), "{name} {mode:?}: {output}");
        }
    }
    assert!(outputs[0].contains("[redacted]"), "{}", outputs[0]);
    let mut session = StdioSession::spawn(&[], &[]);
    for mode in ["ask", "agent"] {
        let answer = session.query(&json!({"root": root, "question": question, "mode": mode}));
        assert_eq!(answer["ok"], true, "{answer}");
        outputs.push(answer.to_string());
    }
    session.finish();
    for output in outputs {
        assert!(output.contains("quokka.js"), "{output}");
        assert!(!output.contains("hunter2"), "{output}");
        assert!(!output.contains(".swp"), "{output}");
    }
}

#[test]
fn stdio_session_zero_disk_writes_and_cold_parity() {
    let directory = project(&[
        (
            "src/refund.rs",
            "pub fn round_refund_cents(cents: u64) -> u64 { helper_backoff(cents) }\n",
        ),
        (
            "src/retry.rs",
            "pub fn helper_backoff(n: u64) -> u64 { n * 2 }\n",
        ),
        (
            "docs/guide.md",
            "# Refund guide\nExplains round_refund_cents.\n",
        ),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    // Point every common cache/temp/runtime env dir to brand-new empty directories and verify
    // `wherein serve --stdio` writes 0 bytes anywhere on disk.
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();

    let mut session = StdioSession::spawn(
        &[],
        &[
            ("TMPDIR", tmp.path()),
            ("HOME", home.path()),
            ("XDG_CACHE_HOME", cache.path()),
            ("XDG_RUNTIME_DIR", runtime.path()),
        ],
    );

    let root_str = root.to_str().unwrap();
    let cases: &[(&str, bool, Option<usize>, &[&str])] = &[
        ("ask", false, None, &["round_refund_cents"]),
        ("agent", false, None, &["--agent", "round_refund_cents"]),
        ("list", false, Some(5), &["--list=5", "round_refund_cents"]),
        (
            "agent",
            true,
            None,
            &["--agent", "--json", "round_refund_cents"],
        ),
        (
            "list",
            true,
            Some(3),
            &["--list=3", "--json", "round_refund_cents"],
        ),
    ];

    for &(mode, json_flag, limit, cold_args) in cases {
        let mut req = json!({
            "root": root_str,
            "question": "round_refund_cents",
            "mode": mode,
            "json": json_flag,
        });
        if let Some(n) = limit {
            req["limit"] = json!(n);
        }
        let resp = session.query(&req);
        assert_eq!(resp["ok"], json!(true), "{resp}");
        let cold_stdout = run_cold(root, cold_args);
        assert_eq!(
            resp["stdout"].as_str().unwrap(),
            cold_stdout,
            "parity mismatch for mode={mode} json={json_flag}"
        );
    }

    session.finish();

    assert!(dir_is_empty(tmp.path()), "TMPDIR must remain empty");
    assert!(dir_is_empty(home.path()), "HOME must remain empty");
    assert!(
        dir_is_empty(cache.path()),
        "XDG_CACHE_HOME must remain empty"
    );
    assert!(
        dir_is_empty(runtime.path()),
        "XDG_RUNTIME_DIR must remain empty"
    );
}

#[test]
fn stdio_session_live_freshness_dist_recreate_and_confinement() {
    let directory = project(&[
        ("src/a.rs", "pub fn alpha_entry() -> u32 { 1 }\n"),
        (
            "dist/bundle.js",
            "export function tracked_dist_symbol() { return 1; }\n",
        ),
        ("docs/notes.md", "# Public notes\n"),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("notes.md"),
        "# Secret outside content\n",
    )
    .unwrap();

    let mut session = StdioSession::spawn(&[], &[]);
    let root_str = root.to_str().unwrap();

    // Prime the in-memory index and OS watcher.
    let r0 = session.query(&json!({
        "root": root_str,
        "question": "alpha_entry",
        "mode": "list",
    }));
    assert_eq!(r0["ok"], json!(true));
    assert!(r0["stdout"].as_str().unwrap().contains("src/a.rs"));

    // 1. Live edit on tracked file (0 ms wait).
    fs::write(
        root.join("src/a.rs"),
        "pub fn alpha_entry() -> u32 { 1 }\npub fn freshly_edited_token() -> u32 { 2 }\n",
    )
    .unwrap();
    let r1 = session.query(&json!({
        "root": root_str,
        "question": "freshly_edited_token",
        "mode": "list",
    }));
    assert_eq!(r1["ok"], json!(true));
    assert_eq!(
        r1["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "freshly_edited_token"])
    );
    assert!(r1["stdout"].as_str().unwrap().contains("src/a.rs"));

    // 2. Delete and recreate a tracked `dist/` directory.
    fs::remove_dir_all(root.join("dist")).unwrap();
    let r2a = session.query(&json!({
        "root": root_str,
        "question": "tracked_dist_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r2a["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "tracked_dist_symbol"])
    );
    fs::create_dir_all(root.join("dist")).unwrap();
    fs::write(
        root.join("dist/bundle.js"),
        "export function recreated_dist_symbol() { return 9; }\n",
    )
    .unwrap();
    let r2b = session.query(&json!({
        "root": root_str,
        "question": "recreated_dist_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r2b["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "recreated_dist_symbol"])
    );
    assert!(r2b["stdout"].as_str().unwrap().contains("dist/bundle.js"));

    // 3. Nested `mkdir -p` followed by a new untracked file.
    fs::create_dir_all(root.join("nested/sub/deep")).unwrap();
    fs::write(
        root.join("nested/sub/deep/leaf.rs"),
        "pub fn deep_nested_leaf_symbol() -> u32 { 42 }\n",
    )
    .unwrap();
    let r3 = session.query(&json!({
        "root": root_str,
        "question": "deep_nested_leaf_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r3["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "deep_nested_leaf_symbol"])
    );
    assert!(
        r3["stdout"]
            .as_str()
            .unwrap()
            .contains("nested/sub/deep/leaf.rs")
    );

    // 4. `.gitignore` edit ignores a newly created untracked file.
    fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::create_dir_all(root.join("ignored_dir")).unwrap();
    fs::write(
        root.join("ignored_dir/skip.rs"),
        "pub fn gitignored_secret_symbol() {}\n",
    )
    .unwrap();
    let r4 = session.query(&json!({
        "root": root_str,
        "question": "gitignored_secret_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r4["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "gitignored_secret_symbol"])
    );
    assert!(
        !r4["stdout"]
            .as_str()
            .unwrap()
            .contains("ignored_dir/skip.rs")
    );

    // 4b. Truncating `.gitignore` in place (`set_len(0)`) un-ignores `ignored_dir/skip.rs`.
    fs::OpenOptions::new()
        .write(true)
        .open(root.join(".gitignore"))
        .unwrap()
        .set_len(0)
        .unwrap();
    let r4b = session.query(&json!({
        "root": root_str,
        "question": "gitignored_secret_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r4b["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "gitignored_secret_symbol"])
    );
    assert!(
        r4b["stdout"]
            .as_str()
            .unwrap()
            .contains("ignored_dir/skip.rs")
    );

    // 5. Swap `docs/` for a symlink pointing outside the repo: must never leak outside content.
    #[cfg(unix)]
    {
        fs::remove_dir_all(root.join("docs")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("docs")).unwrap();
        let r5 = session.query(&json!({
            "root": root_str,
            "question": "show docs/notes.md",
            "mode": "ask",
        }));
        assert_eq!(r5["ok"], json!(true));
        let out = r5["stdout"].as_str().unwrap();
        assert!(!out.contains("Secret outside content"), "{out}");
        assert_eq!(out, run_cold(root, &["show docs/notes.md"]));
    }

    session.finish();
}

#[test]
fn stdio_session_startup_config_bounds_and_ram_cap_fallback() {
    let directory = project(&[
        (
            "src/keep.rs",
            "pub fn refund_handler() { let tok = \"CUSTOM_SECRET_999\"; }\n",
        ),
        (
            "generated/skip.rs",
            "pub fn refund_handler_generated() {}\n",
        ),
    ]);
    let root = directory.path();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    let cfg_dir = tempfile::tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("wherein.toml");
    fs::write(
        &cfg_path,
        "ignore_paths = [\"generated/\"]\nredact_literals = [\"CUSTOM_SECRET_999\"]\n",
    )
    .unwrap();

    // 1. Startup `--config` is honored and per-request `config_path` is rejected.
    let mut session = StdioSession::spawn(&["--config", cfg_path.to_str().unwrap()], &[]);
    let root_str = root.to_str().unwrap();

    let ok = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "mode": "ask",
    }));
    assert_eq!(ok["ok"], json!(true), "{ok}");
    let out = ok["stdout"].as_str().unwrap();
    assert!(!out.contains("generated/skip.rs"), "{out}");
    assert!(!out.contains("CUSTOM_SECRET_999"), "{out}");
    assert!(out.contains("[redacted]"), "{out}");

    let rejected_cfg = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "config_path": cfg_path.to_str().unwrap(),
    }));
    assert_eq!(rejected_cfg["ok"], json!(false));
    assert!(rejected_cfg["error"].as_str().unwrap().contains("--config"));

    let rejected_null_cfg = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "config_path": null,
    }));
    assert_eq!(rejected_null_cfg["ok"], json!(false));

    let rejected_unknown = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "config": "/tmp/evil.toml",
    }));
    assert_eq!(rejected_unknown["ok"], json!(false));

    // 2. Oversized > 256 KiB NDJSON line is rejected without crashing, and next request succeeds.
    let giant = format!(
        "{{\"root\":\"{root_str}\",\"question\":\"{}\"}}",
        "a".repeat(300 * 1024)
    );
    let oversized = session.send_raw(giant.as_bytes());
    assert_eq!(oversized["ok"], json!(false));
    assert!(oversized["error"].as_str().unwrap().contains("256 KiB"));

    // Invalid JSON and zero list limit are handled cleanly.
    let bad_json = session.send_raw(b"{not valid json");
    assert_eq!(bad_json["ok"], json!(false));

    let bad_limit = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "mode": "list",
        "limit": 0,
    }));
    assert_eq!(bad_limit["ok"], json!(false));

    // Session is still healthy after errors.
    let after = session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "mode": "list",
    }));
    assert_eq!(after["ok"], json!(true));
    assert!(after["stdout"].as_str().unwrap().contains("src/keep.rs"));
    session.finish();

    // 3. `WHEREIN_MAX_RAM_MIB=0` forces stateless cold fallback with identical results.
    let mut cold_session = StdioSession::spawn(&[], &[("WHEREIN_MAX_RAM_MIB", Path::new("0"))]);
    let resp = cold_session.query(&json!({
        "root": root_str,
        "question": "refund_handler",
        "mode": "list",
    }));
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(
        resp["stdout"].as_str().unwrap(),
        run_cold(root, &["--list", "refund_handler"])
    );
    cold_session.finish();
}

#[test]
fn stdio_session_linked_worktree_git_metadata_freshness() {
    let main_dir = project(&[
        ("src/a.rs", "pub fn alpha_entry() -> u32 { 1 }\n"),
        (
            "dist/bundle.js",
            "export function worktree_dist_symbol() { return 1; }\n",
        ),
    ]);
    let main_root = main_dir.path();
    git(main_root, &["add", "-A"]);
    git(main_root, &["commit", "-qm", "init"]);

    let wt_parent = tempfile::tempdir().unwrap();
    let wt_root = wt_parent.path().join("linked-wt");
    git(
        main_root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_root.to_str().unwrap(),
        ],
    );
    assert!(
        wt_root.join(".git").is_file(),
        "worktree .git must be a file"
    );

    let mut session = StdioSession::spawn(&[], &[]);
    let wt_str = wt_root.to_str().unwrap();

    // Prime watcher in linked worktree.
    let r0 = session.query(&json!({
        "root": wt_str,
        "question": "worktree_dist_symbol",
        "mode": "list",
    }));
    assert_eq!(r0["ok"], json!(true));
    assert!(r0["stdout"].as_str().unwrap().contains("dist/bundle.js"));

    // Untrack `dist/bundle.js` in the linked worktree (modifies `.git/worktrees/.../index`).
    git(&wt_root, &["rm", "--cached", "-q", "dist/bundle.js"]);
    let r1 = session.query(&json!({
        "root": wt_str,
        "question": "worktree_dist_symbol",
        "mode": "list",
    }));
    assert_eq!(
        r1["stdout"].as_str().unwrap(),
        run_cold(&wt_root, &["--list", "worktree_dist_symbol"]),
        "worktree git rm --cached parity failed"
    );
    assert!(!r1["stdout"].as_str().unwrap().contains("dist/bundle.js"));

    // Add a rule to the shared common dir's `info/exclude`.
    fs::write(
        wt_root.join("scratch.rs"),
        "pub fn excluded_worktree_scratch() {}\n",
    )
    .unwrap();
    let r2 = session.query(&json!({
        "root": wt_str,
        "question": "excluded_worktree_scratch",
        "mode": "list",
    }));
    assert!(r2["stdout"].as_str().unwrap().contains("scratch.rs"));

    fs::create_dir_all(main_root.join(".git/info")).unwrap();
    fs::write(main_root.join(".git/info/exclude"), "scratch.rs\n").unwrap();
    let r3 = session.query(&json!({
        "root": wt_str,
        "question": "excluded_worktree_scratch",
        "mode": "list",
    }));
    assert_eq!(
        r3["stdout"].as_str().unwrap(),
        run_cold(&wt_root, &["--list", "excluded_worktree_scratch"]),
        "worktree info/exclude parity failed"
    );
    assert!(!r3["stdout"].as_str().unwrap().contains("scratch.rs"));

    session.finish();
}

#[test]
fn stdio_session_ram_cap_growth_and_two_repo_eviction_never_returns_empty() {
    // Helper generating a Rust file with ~500 distinct identifiers (~25 KiB) so a small number
    // of files cleanly crosses a 2 MiB / 4 MiB retained-index cap in tests.
    fn make_dense_file(tag: &str, idx: usize) -> String {
        use std::fmt::Write as _;
        let mut s = format!("pub fn {tag}_entry_{idx}() -> u64 {{ {tag}_target_symbol() }}\n");
        for k in 0..350 {
            let _ = writeln!(
                s,
                "pub fn {tag}_sym_{idx}_{k}(arg_{idx}_{k}: u64) -> u64 {{ arg_{idx}_{k} + {k} }}"
            );
        }
        s
    }

    // Repro 1: single repo starts under 2 MiB cap, then grows past the cap -> must fall back to
    // cold with exact non-empty parity on every subsequent query (never empty!).
    let r1_dir = tempfile::tempdir().unwrap();
    let r1 = r1_dir.path();
    fs::create_dir_all(r1.join("src")).unwrap();
    fs::write(
        r1.join("src/target.rs"),
        "pub fn grow_target_symbol() -> u64 { 42 }\n",
    )
    .unwrap();
    for i in 0..10 {
        fs::write(
            r1.join(format!("src/m_{i:03}.rs")),
            make_dense_file("grow", i),
        )
        .unwrap();
    }
    git(r1, &["init", "-q"]);
    git(r1, &["add", "-A"]);
    git(r1, &["commit", "-qm", "init"]);

    let mut s1 = StdioSession::spawn(&[], &[("WHEREIN_MAX_RAM_MIB", Path::new("2"))]);
    let r1_str = r1.to_str().unwrap();
    let initial = s1.query(&json!({
        "root": r1_str,
        "question": "grow_target_symbol",
        "mode": "list",
    }));
    assert_eq!(initial["ok"], json!(true));
    assert_eq!(
        initial["stdout"].as_str().unwrap(),
        run_cold(r1, &["--list", "grow_target_symbol"])
    );

    // Grow repo past 2 MiB retained index cap.
    for i in 10..60 {
        fs::write(
            r1.join(format!("src/m_{i:03}.rs")),
            make_dense_file("grow", i),
        )
        .unwrap();
    }
    let expected_grown = run_cold(r1, &["--list", "grow_target_symbol"]);
    assert!(!expected_grown.is_empty());
    for turn in 0..3 {
        let resp = s1.query(&json!({
            "root": r1_str,
            "question": "grow_target_symbol",
            "mode": "list",
        }));
        assert_eq!(resp["ok"], json!(true));
        assert_eq!(
            resp["stdout"].as_str().unwrap(),
            expected_grown,
            "post-growth turn {turn} must match cold and never return empty"
        );
    }
    s1.finish();

    // Repro 2: two repos A + B fit together under a 3 MiB cap; editing/growing A forces
    // compaction that no longer fits alongside B -> `sync_existing` fails, evicts B, and rebuilds
    // A cleanly (never returning empty!).
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let (a, b) = (a_dir.path(), b_dir.path());
    fs::create_dir_all(a.join("src")).unwrap();
    fs::create_dir_all(b.join("src")).unwrap();
    fs::write(
        a.join("src/target.rs"),
        "pub fn alpha_target_symbol() -> u64 { 1 }\n",
    )
    .unwrap();
    for i in 0..18 {
        fs::write(
            a.join(format!("src/a_{i:03}.rs")),
            make_dense_file("alpha", i),
        )
        .unwrap();
    }
    for i in 0..14 {
        fs::write(
            b.join(format!("src/b_{i:03}.rs")),
            make_dense_file("beta", i),
        )
        .unwrap();
    }
    for repo in [a, b] {
        git(repo, &["init", "-q"]);
        git(repo, &["add", "-A"]);
        git(repo, &["commit", "-qm", "init"]);
    }

    let mut s2 = StdioSession::spawn(
        &[],
        &[
            ("WHEREIN_MAX_RAM_MIB", Path::new("3")),
            ("WHEREIN_TRACE", Path::new("1")),
        ],
    );
    let (a_str, b_str) = (a.to_str().unwrap(), b.to_str().unwrap());
    let ra0 = s2.query(&json!({"root": a_str, "question": "alpha_target_symbol", "mode": "list"}));
    assert_eq!(ra0["ok"], json!(true));
    assert!(
        !ra0["trace"].as_str().unwrap().contains("cold-ram-cap"),
        "repo A should fit under 3 MiB cap: {}",
        ra0["trace"]
    );
    let rb0 = s2.query(&json!({"root": b_str, "question": "beta_entry_0", "mode": "list"}));
    assert_eq!(rb0["ok"], json!(true));
    assert!(
        !rb0["trace"].as_str().unwrap().contains("cold-ram-cap"),
        "repo B should fit alongside A under 3 MiB cap: {}",
        rb0["trace"]
    );
    // Verify BOTH A and B are simultaneously cached before mutating A (`hit=true` on A).
    let ra_still_cached =
        s2.query(&json!({"root": a_str, "question": "alpha_target_symbol", "mode": "list"}));
    assert_eq!(ra_still_cached["ok"], json!(true));
    assert!(
        ra_still_cached["trace"]
            .as_str()
            .unwrap()
            .contains("hit=true"),
        "expected A to remain cached alongside B before edit, got: {}",
        ra_still_cached["trace"]
    );

    // Edit `src/target.rs` and add 22 dense files to A so A (~2.2 MiB) still fits alone under
    // 3 MiB, but no longer fits alongside B (~1.2 MiB) -> forces `sync_existing` to fail, evict B,
    // and cleanly rebuild A.
    fs::write(
        a.join("src/target.rs"),
        "pub fn alpha_target_symbol() -> u64 { 2 }\npub fn alpha_edited_symbol() -> u64 { 3 }\n",
    )
    .unwrap();
    for i in 18..40 {
        fs::write(
            a.join(format!("src/a_{i:03}.rs")),
            make_dense_file("alpha", i),
        )
        .unwrap();
    }
    let expected_a = run_cold(a, &["--list", "alpha_edited_symbol"]);
    assert!(expected_a.contains("src/target.rs"));
    for turn in 0..3 {
        let resp = s2.query(&json!({
            "root": a_str,
            "question": "alpha_edited_symbol",
            "mode": "list",
        }));
        assert_eq!(resp["ok"], json!(true));
        let trace = resp["trace"].as_str().unwrap();
        if turn == 0 {
            assert!(
                trace.contains("hit=false") && !trace.contains("cold-ram-cap"),
                "expected eviction + clean rebuild of A on turn 0, got: {trace}"
            );
        } else {
            assert!(
                trace.contains("hit=true"),
                "expected warm cache hit on turn {turn}, got: {trace}"
            );
        }
        assert_eq!(
            resp["stdout"].as_str().unwrap(),
            expected_a,
            "two-repo eviction turn {turn} must match cold and never return empty"
        );
    }
    // Verify B was genuinely evicted during A's rebuild.
    let rb_after = s2.query(&json!({"root": b_str, "question": "beta_entry_0", "mode": "list"}));
    assert_eq!(rb_after["ok"], json!(true));
    assert!(
        rb_after["trace"].as_str().unwrap().contains("hit=false"),
        "expected B to have been evicted when A rebuilt, got: {}",
        rb_after["trace"]
    );
    s2.finish();
}

#[test]
fn stdio_session_pinned_root_defaults_and_rejects_other_roots() {
    let dir_a = project(&[(
        "src/alpha.rs",
        "pub fn pinned_alpha_symbol() -> u32 { 1 }\n",
    )]);
    let dir_b = project(&[(
        "src/beta.rs",
        "pub fn foreign_beta_secret_symbol() -> u32 { 2 }\n",
    )]);
    let a = dir_a.path();
    let b = dir_b.path();
    let a_str = a.to_str().unwrap();
    let b_str = b.to_str().unwrap();

    let mut session = StdioSession::spawn(&["--root", a_str], &[]);

    // 1. Omitting `root` defaults cleanly to the pinned root.
    let r_default = session.query(&json!({
        "question": "pinned_alpha_symbol",
        "mode": "list",
    }));
    assert_eq!(r_default["ok"], json!(true), "{r_default}");
    assert!(
        r_default["stdout"]
            .as_str()
            .unwrap()
            .contains("src/alpha.rs"),
        "{r_default}"
    );

    // 2. Passing the matching pinned root explicitly also succeeds.
    let r_same = session.query(&json!({
        "root": a_str,
        "question": "pinned_alpha_symbol",
        "mode": "list",
    }));
    assert_eq!(r_same["ok"], json!(true), "{r_same}");

    // 3. Passing a different root is rejected without leaking anything from repo B.
    let r_other = session.query(&json!({
        "root": b_str,
        "question": "foreign_beta_secret_symbol",
        "mode": "list",
    }));
    assert_eq!(r_other["ok"], json!(false), "{r_other}");
    let err = r_other["error"].as_str().unwrap();
    assert!(
        err.contains("pinned --root"),
        "expected pinned --root error, got: {err}"
    );
    assert!(r_other["stdout"].is_null());

    // 4. Swapping the pinned directory for a symlink to repo B must be blocked (never escape).
    #[cfg(unix)]
    {
        let moved_a = a.with_file_name("moved_pinned_a");
        fs::rename(a, &moved_a).expect("rename pinned dir");
        std::os::unix::fs::symlink(b, a).expect("symlink pinned dir to B");

        let r_swap_default = session.query(&json!({
            "question": "foreign_beta_secret_symbol",
            "mode": "list",
        }));
        assert_eq!(r_swap_default["ok"], json!(false), "{r_swap_default}");
        assert!(r_swap_default["stdout"].is_null());

        let r_swap_explicit = session.query(&json!({
            "root": a_str,
            "question": "foreign_beta_secret_symbol",
            "mode": "list",
        }));
        assert_eq!(r_swap_explicit["ok"], json!(false), "{r_swap_explicit}");
        assert!(r_swap_explicit["stdout"].is_null());

        // Restore so tempdir cleanup works cleanly.
        let _ = fs::remove_file(a);
        let _ = fs::rename(&moved_a, a);
    }

    session.finish();
}

#[test]
fn stdio_session_closes_cleanly_on_unterminated_oversized_stream_past_64_mib() {
    let mut session = StdioSession::spawn(&[], &[]);
    let chunk = vec![b'x'; 1024 * 1024];
    let mut stdin = session.stdin.take().expect("stdin");
    // Stream 66 MiB without any newline on a writer thread so the child's drain cap (64 MiB)
    // fires and closes cleanly without hanging.
    let writer = std::thread::spawn(move || {
        for _ in 0..66 {
            if stdin.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = stdin.flush();
    });

    let mut resp_line = String::new();
    let n = session.stdout.read_line(&mut resp_line).expect("read resp");
    assert!(
        n > 0,
        "expected error response before closing oversized stream"
    );
    let resp: Value = serde_json::from_str(&resp_line).expect("valid json");
    assert_eq!(resp["ok"], json!(false));
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("closing oversized stream"),
        "unexpected error: {resp}"
    );

    let status = session.child.wait().expect("child should exit cleanly");
    assert!(status.success(), "expected clean exit, got {status}");
    let _ = writer.join();
}

#[test]
fn stdio_session_external_gitdir_uses_stat_fallback_safely() {
    let external = tempfile::tempdir().expect("external");
    let repo = tempfile::tempdir().expect("repo");
    // 1. Adversarial `.git` file pointing at a non-git external directory is rejected cleanly.
    fs::write(
        repo.path().join(".git"),
        format!("gitdir: {}\n", external.path().display()),
    )
    .expect("write .git");
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn external_gitdir_probe() -> u32 { 42 }\n",
    )
    .expect("write lib.rs");

    let mut session = StdioSession::spawn(&[], &[("WHEREIN_TRACE", Path::new("1"))]);
    let bad = session.query(&json!({
        "root": repo.path().to_str().unwrap(),
        "question": "external_gitdir_probe",
        "mode": "list",
    }));
    assert_eq!(bad["ok"], json!(false), "{bad}");

    // 2. Real `--separate-git-dir` repo pointing outside `root` succeeds using `tier=stat`
    //    (never opening OS watches on the external git dir) and stays fresh on edits.
    let sep_git = tempfile::tempdir().expect("sep_git");
    let sep_repo = tempfile::tempdir().expect("sep_repo");
    let sep_git_dir = sep_git.path().join("ext.git");
    git(
        sep_repo.path(),
        &["init", "--separate-git-dir", sep_git_dir.to_str().unwrap()],
    );
    fs::write(
        sep_repo.path().join("lib.rs"),
        "pub fn external_gitdir_probe() -> u32 { 42 }\n",
    )
    .expect("write lib.rs");
    git(sep_repo.path(), &["add", "lib.rs"]);
    git(sep_repo.path(), &["commit", "-m", "init"]);

    let r1 = session.query(&json!({
        "root": sep_repo.path().to_str().unwrap(),
        "question": "external_gitdir_probe",
        "mode": "list",
    }));
    assert_eq!(r1["ok"], json!(true), "{r1}");
    assert!(r1["stdout"].as_str().unwrap().contains("lib.rs"), "{r1}");
    let trace = r1["trace"].as_str().unwrap();
    assert!(
        trace.contains("tier=stat"),
        "external gitdir must use stat fallback, not OS watcher: {trace}"
    );

    // Edit file and verify stat fallback catches the change immediately.
    fs::write(
        sep_repo.path().join("lib.rs"),
        "pub fn external_gitdir_updated_probe() -> u32 { 99 }\n",
    )
    .expect("rewrite lib.rs");
    let r2 = session.query(&json!({
        "root": sep_repo.path().to_str().unwrap(),
        "question": "external_gitdir_updated_probe",
        "mode": "list",
    }));
    assert_eq!(r2["ok"], json!(true), "{r2}");
    assert!(r2["stdout"].as_str().unwrap().contains("lib.rs"), "{r2}");
    session.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_stdio_inotify_atomic_replacement_fifo_and_git_fallback() {
    use rustix::fs::{CWD, Mode, mkfifoat};

    // 1. Atomic replacement (`write temp + rename`), in-place edit, and FIFO swap/recovery
    //    under Linux inotify must stay fresh, never hang, and match cold output bit-for-bit.
    let dir = project(&[
        ("src/item.rs", "pub fn prior_item() -> u32 { 1 }\n"),
        ("src/keep.rs", "pub fn keep_item() -> u32 { 2 }\n"),
    ]);
    let root = dir.path();
    git(root, &["add", "."]);

    let mut session = StdioSession::spawn(&[], &[("WHEREIN_TRACE", Path::new("1"))]);
    let question = "item.rs prior_item fresh_item final_item recovered_item";
    let ask = |s: &mut StdioSession| {
        let resp = s.query(&json!({
            "root": root.to_str().unwrap(),
            "question": question,
            "mode": "agent",
        }));
        assert_eq!(resp["ok"], json!(true), "{resp}");
        resp
    };

    let r0 = ask(&mut session);
    assert!(
        r0["trace"].as_str().unwrap().contains("tier=inotify"),
        "expected linux inotify watcher: {}",
        r0["trace"]
    );
    assert_eq!(
        r0["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );

    let item_path = root.join("src/item.rs");
    let tmp_path = root.join("src/item.tmp");
    fs::write(&tmp_path, "pub fn fresh_item() -> u32 { 3 }\n").expect("write tmp");
    fs::rename(&tmp_path, &item_path).expect("atomic rename");
    let r_atomic = ask(&mut session);
    assert_eq!(
        r_atomic["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_atomic["stdout"].as_str().unwrap().contains("fresh_item"),
        "{r_atomic}"
    );

    fs::write(&item_path, "pub fn final_item() -> u32 { 4 }\n").expect("in-place write");
    let r_edit = ask(&mut session);
    assert_eq!(
        r_edit["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_edit["stdout"].as_str().unwrap().contains("final_item"),
        "{r_edit}"
    );

    // Replace with a FIFO: must not hang and must match cold output.
    fs::remove_file(&item_path).expect("remove regular file");
    mkfifoat(CWD, &item_path, Mode::RUSR | Mode::WUSR).expect("mkfifo");
    let r_fifo = ask(&mut session);
    assert_eq!(
        r_fifo["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        !r_fifo["stdout"].as_str().unwrap().contains("final_item"),
        "{r_fifo}"
    );

    // Recover after replacing the FIFO back with a regular file.
    fs::remove_file(&item_path).expect("remove fifo");
    fs::write(&item_path, "pub fn recovered_item() -> u32 { 5 }\n").expect("recreate regular");
    let r_recovered = ask(&mut session);
    assert_eq!(
        r_recovered["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_recovered["stdout"]
            .as_str()
            .unwrap()
            .contains("recovered_item"),
        "{r_recovered}"
    );
    session.finish();

    // 2. Under forced Git fallback (`GIT_INDEX_FILE`), `serve --stdio` must still preserve
    //    tracked files in `target/` while excluding untracked `dist/` build output.
    let fb_dir = project(&[
        ("target/real source.rs", "pub fn billing_target() {}\n"),
        ("dist/generated.rs", "pub fn billing_dist() {}\n"),
        ("src/new.rs", "pub fn billing_new() {}\n"),
    ]);
    let fb_root = fb_dir.path();
    git(fb_root, &["add", "-f", "target/real source.rs"]);

    let index_file = fb_root.join(".git/index");
    let mut fb_session = StdioSession::spawn(&[], &[("GIT_INDEX_FILE", index_file.as_path())]);
    let fb_resp = fb_session.query(&json!({
        "root": fb_root.to_str().unwrap(),
        "question": "billing",
        "mode": "agent",
        "json": true,
    }));
    assert_eq!(fb_resp["ok"], json!(true), "{fb_resp}");
    let payload: Value =
        serde_json::from_str(fb_resp["stdout"].as_str().unwrap()).expect("valid json");
    assert_eq!(
        payload["files"],
        json!(["src/new.rs", "target/real source.rs"])
    );
    fb_session.finish();
}

#[cfg(windows)]
#[test]
fn windows_stdio_stat_reconcile_junction_swap_root_replace_and_git_fallback() {
    use std::process::Command;

    let outside = tempfile::tempdir().expect("outside dir");
    let canary = "WINDOWS_STDIO_JUNCTION_CANARY_991122";
    fs::write(
        outside.path().join("item.rs"),
        format!("pub fn prior_item() -> &'static str {{ \"{canary}\" }}\n"),
    )
    .expect("outside canary");

    // 1. Atomic rename, in-place CRLF edit, leaf junction swap/recovery, and parent directory
    //    junction swap under Windows `tier=stat` reconciliation must stay fresh, never leak
    //    outside canaries, and match cold output bit-for-bit.
    let dir = project(&[
        (
            "src/item.rs",
            "pub fn prior_item() -> u32 {\r\n    1\r\n}\r\n",
        ),
        (
            "src/keep.rs",
            "pub fn keep_item() -> u32 {\r\n    2\r\n}\r\n",
        ),
    ]);
    let root = dir.path();
    git(root, &["add", "."]);

    let mut session = StdioSession::spawn(&[], &[("WHEREIN_TRACE", Path::new("1"))]);
    let question = "item.rs prior_item fresh_item final_item recovered_item";
    let ask = |s: &mut StdioSession| {
        let resp = s.query(&json!({
            "root": root.to_str().unwrap(),
            "question": question,
            "mode": "agent",
        }));
        assert_eq!(resp["ok"], json!(true), "{resp}");
        resp
    };

    let r0 = ask(&mut session);
    assert!(
        r0["trace"].as_str().unwrap().contains("tier=stat"),
        "expected windows stat tier: {}",
        r0["trace"]
    );
    assert_eq!(
        r0["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );

    // Atomic replacement (write temp + rename).
    let item_path = root.join("src").join("item.rs");
    let tmp_path = root.join("src").join("item.tmp");
    fs::write(&tmp_path, "pub fn fresh_item() -> u32 {\r\n    3\r\n}\r\n").expect("write tmp");
    fs::rename(&tmp_path, &item_path).expect("atomic rename");
    let r_atomic = ask(&mut session);
    assert_eq!(
        r_atomic["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_atomic["stdout"].as_str().unwrap().contains("fresh_item"),
        "{r_atomic}"
    );

    // In-place CRLF edit.
    fs::write(&item_path, "pub fn final_item() -> u32 {\r\n    4\r\n}\r\n").expect("in-place");
    let r_edit = ask(&mut session);
    assert_eq!(
        r_edit["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_edit["stdout"].as_str().unwrap().contains("final_item"),
        "{r_edit}"
    );

    // Replace leaf file with an NTFS junction pointing outside: must not leak and must match cold.
    fs::remove_file(&item_path).expect("remove item.rs");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            item_path.to_str().unwrap(),
            outside.path().to_str().unwrap(),
        ])
        .status()
        .expect("mklink /J leaf");
    assert!(status.success(), "mklink /J leaf failed");
    let r_leaf_junc = ask(&mut session);
    assert_eq!(
        r_leaf_junc["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        !r_leaf_junc["stdout"].as_str().unwrap().contains(canary),
        "stdio leaked through leaf NTFS junction: {r_leaf_junc}"
    );
    assert!(
        !r_leaf_junc["stdout"]
            .as_str()
            .unwrap()
            .contains("final_item"),
        "{r_leaf_junc}"
    );

    // Recover after replacing the leaf junction back with a regular file.
    fs::remove_dir(&item_path).expect("remove leaf junction");
    fs::write(
        &item_path,
        "pub fn recovered_item() -> u32 {\r\n    5\r\n}\r\n",
    )
    .expect("recreate regular");
    let r_recovered = ask(&mut session);
    assert_eq!(
        r_recovered["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        r_recovered["stdout"]
            .as_str()
            .unwrap()
            .contains("recovered_item"),
        "{r_recovered}"
    );

    // Replace parent directory `src` with an NTFS junction pointing outside: must never leak.
    let src_dir = root.join("src");
    fs::remove_dir_all(&src_dir).expect("remove src");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            src_dir.to_str().unwrap(),
            outside.path().to_str().unwrap(),
        ])
        .status()
        .expect("mklink /J dir");
    assert!(status.success(), "mklink /J dir failed");
    let r_dir_junc = ask(&mut session);
    assert_eq!(
        r_dir_junc["stdout"].as_str().unwrap(),
        run_cold(root, &["--agent", question])
    );
    assert!(
        !r_dir_junc["stdout"].as_str().unwrap().contains(canary),
        "stdio leaked through parent NTFS junction: {r_dir_junc}"
    );
    session.finish();

    // 2. Pinned `--root` replaced by an NTFS junction must be rejected cleanly (`ok: false`).
    let pin_parent = tempfile::tempdir().expect("pin parent");
    let pinned_dir = pin_parent.path().join("repo");
    fs::create_dir_all(pinned_dir.join("src")).expect("create pinned repo");
    git(&pinned_dir, &["init", "-q"]);
    fs::write(
        pinned_dir.join("src").join("a.rs"),
        "pub fn pinned_ok() -> u32 { 1 }\n",
    )
    .expect("write pinned");
    git(&pinned_dir, &["add", "."]);

    let mut pinned = StdioSession::spawn(&["--root", pinned_dir.to_str().unwrap()], &[]);
    let ok_resp = pinned.query(&json!({
        "question": "pinned_ok",
        "mode": "list",
    }));
    assert_eq!(ok_resp["ok"], json!(true), "{ok_resp}");

    fs::remove_dir_all(&pinned_dir).expect("remove pinned dir");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            pinned_dir.to_str().unwrap(),
            outside.path().to_str().unwrap(),
        ])
        .status()
        .expect("mklink /J pinned root");
    assert!(status.success(), "mklink /J pinned root failed");
    let rejected = pinned.query(&json!({
        "question": "prior_item",
        "mode": "list",
    }));
    assert_eq!(
        rejected["ok"],
        json!(false),
        "pinned root swapped for junction must be rejected: {rejected}"
    );
    pinned.finish();

    // 3. Under forced Git fallback (`GIT_INDEX_FILE`), `serve --stdio` on Windows must still
    //    preserve tracked files in `target/` while excluding untracked `dist/` build output.
    let fb_dir = project(&[
        ("target/real source.rs", "pub fn billing_target() {}\n"),
        ("dist/generated.rs", "pub fn billing_dist() {}\n"),
        ("src/new.rs", "pub fn billing_new() {}\n"),
    ]);
    let fb_root = fb_dir.path();
    git(fb_root, &["add", "-f", "target/real source.rs"]);

    let index_file = fb_root.join(".git").join("index");
    let mut fb_session = StdioSession::spawn(&[], &[("GIT_INDEX_FILE", index_file.as_path())]);
    let fb_resp = fb_session.query(&json!({
        "root": fb_root.to_str().unwrap(),
        "question": "billing",
        "mode": "agent",
        "json": true,
    }));
    assert_eq!(fb_resp["ok"], json!(true), "{fb_resp}");
    let payload: Value =
        serde_json::from_str(fb_resp["stdout"].as_str().unwrap()).expect("valid json");
    assert_eq!(
        payload["files"],
        json!(["src/new.rs", "target/real source.rs"])
    );
    fb_session.finish();
}
