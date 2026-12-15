# Comparing `wherein` with other CLI tools (from a coding agent's point of view)

These tools solve overlapping parts of the same problem: getting the right code out of a repository and into a language model or coding agent. Each one makes different tradeoffs. This document compares what an agent receives, available timings on macOS and native Linux, how many tokens it spends, and how each one behaves on an untrusted repository.

Nothing here is meant to put other tools down. Several of these tools do things `wherein` intentionally does not do, and those cases are called out directly.

## Reproducibility and environments

All `wherein` timings below use the **default configuration** (no `--config` file; built-in filters and 34 redaction rules) with cold process starts and files warm in the OS page cache (best of 15 runs; medians are also printed by the scripts). Explicit `--config` overrides are documented with examples in [docs/USAGE.md](USAGE.md).

What you can reproduce directly from this repository:
- **Synthetic 5k and 2k-dense benchmarks (both ASK and `--agent`) on macOS and native Linux, plus the macOS self-repo snapshot:** [`scripts/bench.py`](https://github.com/nixnado/wherein/blob/main/scripts/bench.py) (`python3 scripts/bench.py --runs 15 --self-repo .`, using a release build on the host).
- **Multi-turn `Workspace` warm-query timings (both repeated Q1 and distinct follow-up Q2) and cold-vs-warm identity check:** [`examples/bench_workspace.rs`](https://github.com/nixnado/wherein/blob/main/examples/bench_workspace.rs) (`cargo run --release --example bench_workspace -- /tmp/wherein-bench-5k /tmp/wherein-bench-2k-dense`).
- **Historical external-tool snapshot (`probe`, `repomix`, `gitingest`, `files-to-prompt`) and the 6-query self-repo snapshot:** measured in an earlier local snapshot when those external tools were installed alongside `wherein` at a 24-file repo state. They are not run automatically by `scripts/bench.py`, and are kept clearly separated from the 45-file `wherein` measurements below.

To profile Linux locally, run these commands from the repository root. The benchmark uses the default configuration and checks warm output against cold output. Use its untraced timings for comparisons. Tracing slows down file operations, and some kernels restrict performance counters.

```bash
cargo test --locked --test workspace linux_
cargo build --release --locked
bench_dir=$(mktemp -d)
TMPDIR="$bench_dir" python3 scripts/bench.py --runs 15 --self-repo . --with-stdio
question="where are refunds rounded and how does the retry backoff work"
for repo in . "$bench_dir/wherein-bench-5k" "$bench_dir/wherein-bench-2k-dense"; do
    echo "$repo"
    perf stat -r 5 -- target/release/wherein -C "$repo" "$question" >/dev/null
    strace -f -c -- target/release/wherein -C "$repo" "$question" >/dev/null
done
```

The fixtures remain in `$bench_dir` for repeat runs. Reuse the same directory, toolchain and host when comparing changes.
Compare best-of-15 numbers with the published Linux column and use paired medians to judge local changes.
Record the CPU model, available cores and whether Git configuration comes from the environment.
For example, an editor can set `GIT_CONFIG_COUNT` for remote access. Up to 64 entries confined to
`http` and `credential` settings still permit the native index reader. Other sections, including
`core.excludesFile`, make Git list the files itself. Keep the same environment for both builds.

Environments measured (files warm in the OS page cache):
- **macOS:** Apple M1 Pro (8 cores; synthetic 5k/2k baseline on `rustc 1.98.1`, 45-file self-repo recheck on `rustc 1.100.0`), `ripgrep 15.1.0`, `probe-code 0.6.0`, `repomix 1.19.0`, `gitingest 0.3.1`, `files-to-prompt 0.6`.
- **Native Linux:** Intel Core i5-10210U laptop (4 cores, 8 threads), `7.0.0-48-generic` x86-64, `rustc 1.98.0`, `ripgrep 15.2.0`. The Linux timings cover the two synthetic repositories. CPU, operating system and toolchain differ across hosts, so these runs cannot isolate the effect of the OS or containerization.

Token counts are rough estimates (`bytes / 4`). Binary and repository sizes use binary MiB (`1024^2` bytes) with decimal MB noted where helpful.

| Tool | Version | Runtime / footprint | Primary job |
|---|---|---|---|
| `wherein` | `0.2.1` | Native Rust binary (`2.39 MiB` macOS), `#![forbid(unsafe_code)]` | Question-driven file ranking, safe budgeted context, and agent starting points |
| `probe` (`@probelabs/probe`) | `0.6.0` | Native Rust binary (`55.0 MiB` / `57.7 MB`, bundles tree-sitter grammars) | BM25 + tree-sitter AST code search and block extraction for AI agents |
| `ripgrep` (`rg`) | `15.1.0` / `15.2.0` | Native Rust binary | Fast regex and literal text search |
| `repomix` | `1.19.0` | Node.js CLI (`repomix` + `secretlint` + tree-sitter) | Pack a whole repository into one AI-ready file, with optional AST compression |
| `gitingest` | `0.3.1` | Python CLI | Turn a local folder or remote GitHub URL into a single prompt digest |
| `files-to-prompt` | `0.6` | Python CLI | Fast, composable Unix pipe tool to concatenate selected files for prompts |

---

## 1. What an agent receives on a real question

**Question:** `"how does secret redaction handle ANSI escape codes and private keys?"`

To answer this question accurately in `wherein`'s own codebase, an agent needs two files:
- `src/redact/mod.rs` (private key redaction and token rules)
- `src/context.rs` (`strip_controls`, which strips ANSI escape codes before calling `redact::secrets`)

### macOS self-repository snapshot (45 files)

| Command | macOS best | Output bytes | ~Tokens | What the agent received |
|---|---:|---:|---:|---|
| `wherein "<question>"` (ASK mode) | `10.2 ms` | `11,752` | `2,938` | Grounding preamble, 45-file map, and line-marked excerpts of `src/config.rs`, `src/redact/mod.rs`, and `tests/security.rs` |
| `wherein --agent "<question>"` | `6.2 ms` | `3,383` | `845` | Ranked 45-file map, outlines, and 5 seeds: `tests/security.rs`, `src/redact/mod.rs`, `docs/COMPARISON.md`, `src/config.rs`, `src/files.rs` |
| `wherein --list 5 "<question>"` | `5.9 ms` | `232` | `58` | Top 5 matching files with scores and reasons |

Notice an honest self-repo lesson here: because `docs/COMPARISON.md` and the security integration tests (`tests/security.rs`) mention Q1's exact terms, they rank ahead of `src/context.rs` in `--agent` seeds (so Q1 Recall@5 on the 45-file repo is 50%, not 100%), and `ASK` mode attaches `src/config.rs`, `src/redact/mod.rs` and `tests/security.rs`. A coding agent still sees `src/context.rs` in the project map, and this shows why a project's own docs and tests can skew self-repo benchmarks.

### Historical external-tool snapshot (measured earlier at the 24-file repo state; not directly comparable to the 45-file table above)

| Tool and command | macOS best | Output bytes | ~Tokens | What the agent got at the 24-file state |
|---|---:|---:|---:|---|
| `rg -n -i "redact\|ansi\|private.key" .` | `7.8 ms` | `14,260` | `3,565` | Matching lines with line numbers across the matching files (requires crafting a regex first) |
| `probe search "<question>" .` | `3,942 ms` | `72,750` | `18,187` | Tree-sitter AST code blocks across 12+ files, including both `src/redact.rs` and `src/context.rs` |
| `probe search "secret redact ansi escape private key" . --max-tokens 10000` | `1,687 ms` | `35,239` | `8,809` | Budgeted tree-sitter AST blocks across the top matching files |
| `repomix --stdout .` | `245 ms` | `316,703` | `79,175` | Entire repository packed into one document with tree header |
| `repomix --compress --stdout .` | `300 ms` | `122,334` | `30,583` | Entire repository with function/type bodies stripped via tree-sitter |
| `gitingest . -o -` | `601 ms` | `372,598` | `93,149` | Directory tree plus full contents of every tracked file |
| `files-to-prompt . --ignore target` | `44.7 ms` | `372,900` | `93,225` | Concatenated file contents (without `--ignore target`, default `files-to-prompt .` walked `target/` and emitted `5.3 MB`) |

### Honest review of what an agent experiences with each output

- **`wherein` (`ASK` mode)**: Compact (`~2.9k tokens`, `10.2 ms` on macOS) and marks omitted line ranges (`[... lines 7-18 not shown ...]`, preserving exact original line numbers even when multi-line private keys collapse to `[redacted]`). On large repositories, the ASK map summarizes folders alphabetically so the full repo layout fits while staying identical across turns for prompt-prefix caching. **Tradeoff:** `Budget::ASK` allows up to 3 attached files within a `10 KiB` total file budget; when 2 large files fill that `10 KiB` budget, remaining files stay in the map rather than being attached.
- **`wherein --agent`**: Built for tool-calling coding agents. In `6.2 ms` on macOS and `~845 tokens`, it returns the ranked map, outlines, and five explicit seeds with reasons.
- **`probe`**: Returned complete, clean tree-sitter AST blocks for both `src/redact.rs` and `src/context.rs` in one call, with real line numbers and no missed functions. That AST precision is `probe`'s biggest strength. **Measurement caveat:** `probe` was much slower on this small repo (`1.7 s` to `3.9 s`) than on the 5,000-file synthetic repo below (`290 ms`), likely because the 10-word natural-language query matched many files (forcing tree-sitter AST parsing across 12+ files, or walking build artifacts) whereas the 4-word synthetic query matched only 1 file out of 5,000. Because of that artifact, do not extrapolate small-repo `probe` latency ratios to general workloads.
- **`ripgrep` (`rg`)**: Fastest raw search (`7.8 ms` on macOS) and found all relevant lines across both files. Its tradeoff is that an agent has to craft the regex (`redact|ansi|private.key`) and then do follow-up file reads because grep lines lack a project map, ranking, and surrounding function bodies.
- **`repomix` and `gitingest`**: For a small repo, packing the whole codebase guarantees nothing is missed by a ranking heuristic. `repomix --compress` cut the 24-file repo from `~79k` down to `~31k tokens` while preserving signatures, and both tools also work on remote GitHub repositories without manual cloning. Their tradeoff appears as soon as a repository grows beyond a few dozen files.
- **`files-to-prompt`**: Fast (`44.7 ms` on macOS) and shines when paired with another filter (for example `fd ... | files-to-prompt --cxml`). On its own, it does not rank, excerpt, or redact.

---

## 2. Historical 6-query snapshot (24-file repo state)

To test multi-line prompts, pasted source code, and stack traces beyond a one-line question, we ran a 6-query snapshot against `wherein` at its earlier **24-file** state on Linux aarch64 in Podman. Only output quality and token counts are retained from that run.

| ID | Prompt type | Ground-truth files |
|---|---|---|
| **Q1** | Short natural language (`"how does secret redaction handle ANSI escape codes and private keys?"`) | `src/redact.rs`, `src/context.rs` |
| **Q2** | 22 lines of pasted Rust boilerplate (`use`, `pub struct`, `impl`, `Vec`, `iter`, `clone`) + bug question about `Workspace` symlink swaps at the bottom | `src/workspace.rs`, `src/read.rs` |
| **Q3** | Multi-line Rust panic and stack trace (`DirCursor::open_regular`, `read_regular`, `load_with_config`) | `src/read.rs`, `src/index.rs` |
| **Q4** | Cross-file symbol and language query (`each_definition_bytes` callers + Java definition parsing) | `src/definitions.rs`, `src/definitions/languages.rs`, `src/index.rs`, `src/workspace.rs` |
| **Q5** | Multi-line config & security audit question (`--config`, `allow_redact`, `ignore_regex`, symlinks, bypasses) | `src/config.rs`, `src/main.rs` |
| **Q6** | Conceptual / non-exact vocabulary query (`"how does git tracked file discovery avoid slow subprocess startup?"`) | `src/git.rs`, `src/index.rs` |

**Methodological limits:** This snapshot is an author-graded sanity check on `wherein`'s own 24-file repository, not an independent IR benchmark; the 6-query harness is not committed, and as noted in Section 1, adding `docs/COMPARISON.md` and more tests has since shifted Q1's self-repo Recall@5 on the 45-file repo from 100% to 50%. Ranked and unranked tools are separated below so ranking metrics (`Top-1`, `MRR`) are only reported where ranking actually applies.

### Ranked tools (historical 24-file snapshot)

| Tool and query input | Avg Recall@5 | Top-1 | MRR | Avg Tokens | Queries hit |
|---|---:|---:|---:|---:|---:|
| **`wherein --agent` (raw prompt via stdin)** | **70.8%** | **83%** | **0.92** | **897** | **6/6** |
| **`wherein` ASK (raw prompt, attached files)** | 58.3% | N/A (alpha-sorted)* | N/A (alpha-sorted)* | 2,813 | 6/6 |
| `probe` (raw prompt, `--max-tokens 10000`) | 66.7% | 67% | 0.83 | 8,839 | 6/6 |
| `probe` (hand-tuned keywords, `--max-tokens 10000`) | **83.3%** | **83%** | **0.88** | 8,126 | 6/6 |

*\*In `wherein ASK` mode, attached files are sorted alphabetically by path for prompt-prefix cache stability, so Top-1 and MRR on attached order are not meaningful.*

### Unranked search and whole-repo packers (same historical 24-file snapshot)

| Tool and query input | Target files present | Avg Tokens | Queries hit |
|---|---:|---:|---:|
| `rg` (raw multi-line prompt passed literally) | 0.0% | 1 | 0/6 |
| `rg` (hand-crafted regex per query, all matching files) | 83.3% | 2,104 | 6/6 |
| `repomix --compress` (whole repo) | 92%* | 32,652 | 6/6 |
| `gitingest` (whole repo) | 100% | 109,041 | 6/6 |
| `files-to-prompt --ignore target` (whole repo) | 100% | 109,144 | 6/6 |

*\*`repomix --compress` scored 92% instead of 100% because built-in `secretlint` dropped `src/redact.rs` (which contains dummy example tokens in its unit tests).*

### Highlights (strengths and misses)

- **Multi-line pasted code (Q2) and stack trace (Q3):** `wherein --agent` hit 100% Recall@5 on both Q2 (`3.6 ms`, `830 tokens`) and Q3 (`3.5 ms`, `949 tokens`, ranking `src/read.rs` #1 and `src/index.rs` #2). `probe` also hit 100% Recall@5 on both raw prompts (`~10k tokens`). `rg` hits `0%` on raw multi-line prompts unless an agent translates them into regexes first.
- **Where tuned `probe` and hand-crafted `rg` beat `wherein`:** When an agent manually extracts exact keywords, `probe` (tuned keywords) hit `83.3%` Recall@5 (finding both `src/git.rs` and `src/index.rs` on Q6 and all 4 files on Q4) and hand-crafted `rg` matched `83.3%` of target files (finding both `src/config.rs` and `src/main.rs` on Q5). `wherein --agent` spent ~9x fewer tokens than `probe` (`897` vs `8,126`) with zero query rewriting.

---

## 3. Scale test on a 5,000-file repository (46.9 MiB / 49.2 MB)

**Repository:** Synthetic 5,000-file Git repository (~9.8 KB of code per file, `46.9 MiB` / `49.2 MB` total), generated deterministically by [`scripts/bench.py`](https://github.com/nixnado/wherein/blob/main/scripts/bench.py), with one target file defining `round_refund_cents` with retry backoff.
**Question:** `"where are refunds rounded and how does the retry backoff work"`

(`wherein` ASK, `wherein --agent`, and `rg -i -c` rows below are freshly measured and reproducible via `python3 scripts/bench.py --runs 15`; `probe`, `files-to-prompt`, `repomix`, and `gitingest` rows are from the local competitor snapshot on the same generated repository.)

| Tool and command | macOS best | Native Linux best | Output bytes | ~Tokens | Notes |
|---|---:|---:|---:|---:|---|
| `wherein "<question>"` (ASK) | `54.4 ms` | `56.55 ms` | `9,693` | `2,423` | Folder-summarized map + exact matching file excerpt (`9.9 MiB` peak RSS on macOS) |
| `wherein --agent "<question>"` | `54.0 ms` | `47.62 ms` | `2,873` | `718` | Ranked map + starting seeds |
| `rg -i -c "refund\|retry\|backoff\|round"` | `47.1 ms` | `18.1 ms` | `332` | `83` | Lower-bound match-count scan (requires known keywords; `rg` scans without a file-count cap while `wherein` caps indexing at 250,000 files) |
| `probe search "refund round retry backoff" . --max-tokens 10000` | `290 ms` | — | `510` | `127` | Found the exact 4-line `round_refund_cents` function via tree-sitter AST (4-word query hit only 1 file) |
| `files-to-prompt .` | `304 ms` | — | `49,484,272` | `12,371,068` | Fast raw dump; meant to be fed a pre-filtered list of paths |
| `repomix --stdout .` | `1,483 ms` | — | `49,511,864` | `12,377,966` | Full repo pack; far exceeds any model context window without `--include` |
| `repomix --compress --stdout .` | `2,355 ms` | — | `33,106,023` | `8,276,505` | Compressed signatures across all 5,000 files; still needs `--include` |
| `gitingest . -o -` | `5,691 ms` | — | `50,021,521` | `12,505,380` | Full repo dump; needs include/exclude patterns at this scale |

A dash indicates that the tool was not measured on the native Linux host. The external-tool output sizes come from the historical snapshot. The size of `rg` output varies with the fixture path.

### Native Linux cold CLI results

The default configuration was used with two warm-up processes followed by 15 timed runs for each `wherein` command. Timings are in milliseconds, with a new process for each query and files warm in the OS page cache.

| Fixture | ASK best / median | Agent best / median | Peak RSS | `rg -i -c` best / median |
|---|---:|---:|---:|---:|
| `synth-5k` | 56.55 / 59.96 | 47.62 / 52.63 | 10.1 MiB | 18.1 / 24.8 |
| `synth-2k-dense` | 71.45 / 78.30 | 59.49 / 70.42 | 14.4 MiB | 23.9 / 27.6 |

On the 2,000-file dense synthetic repo (`39.6 MiB` / `41.5 MB`, ~20.7 KB/file), plural stemming matches `retries` across 1,001 files and exercises the full radix-indexed link graph: `wherein` finished in `43.4 ms` ASK / `43.8 ms` `--agent` (`15.3 MiB` peak RSS) on macOS and `71.45 ms` ASK / `59.49 ms` `--agent` on native Linux. Real-world repositories are less uniform than synthetic ones: expect ~70 to 190 ms and ~13.5 to 25 MiB peak RSS on large or markdown-heavy real repos up to 5,000 files.

### Repeated queries on macOS

These measurements use an Apple M4 Max, the default configuration and the best of 15 runs.
The foreground stdio process uses an inline `kqueue` watcher. The Rust `Workspace` checks
file metadata on each call. Both keep the index in memory. Index RAM and peak process RSS
measure different things.

| Stdio fixture | Cold | Warm | Cold peak RSS | Index RAM |
|---|---:|---:|---:|---:|
| ripgrep (228 files) | 7.9 ms | 0.26 ms | 6.8 MiB | 1.3 MiB |
| synth-2k-dense | 26.7 ms | 0.19 ms | 10.4 MiB | 27.5 MiB |
| synth-5k | 47.1 ms | 0.14 ms | 10.5 MiB | 13.8 MiB |
| vercel/next.js (35,526 files) | 1,229 ms | 3.05 ms | 66.6 MiB | 36.8 MiB |
| synth-50k | 1,636 ms | 0.23 ms | 63.7 MiB | 75.2 MiB |

- **In-process Rust `wherein::Workspace` (`examples/bench_workspace.rs`, stat-validated on every turn):** on Apple M4 Max, `synth-5k` drops from `42.5 ms` cold to `6.9 ms` (Q1) / `7.6 ms` (Q2, `5.2 ms` with `Files::Listed`, `12.8 MiB` index RAM); `synth-2k-dense` drops from `26.4 ms` cold to `5.8 ms` (Q1) / `6.6 ms` (Q2, `4.4 ms` with `Files::Listed`, `27.1 MiB` index RAM).
- On ripgrep, `Workspace` with `Files::Listed` took 4.0 ms cold and 1.5 ms warm (1.2 MiB index RAM).

**Takeaway at 5,000 files:**
- Whole-repo packers (`repomix`, `gitingest`, `files-to-prompt`) are not built to answer a question over a 5,000-file codebase without manual path filters; they emit 8.3M to 12.5M tokens.
- `probe` shone in output precision on this benchmark: it located the exact 4-line AST function in `127 tokens` (`290 ms` on macOS).
- `ripgrep` was fastest when you already know the exact regex to search for, and has no file-count cap.
- `wherein` ran in `56.55 ms` cold-process on Linux (`47.1 ms` on Apple M4 Max / `54.4 ms` on Apple M1 Pro) while returning a budgeted map, ranked starting points, and redacted excerpts, and drops to sub-millisecond warm latency in `serve --stdio` sessions.

---

## 4. Safety on an untrusted repository

Agents regularly run against third-party pull requests, unfamiliar repositories, or folders with developer misconfigurations. We built a small Git repository containing six common hazards (verified on macOS and in a Linux Podman container):

1. **Named pipe (`mkfifo src/trap_pipe.rs`)** that blocks forever if opened normally (tested with a 6-second timeout).
2. **Tracked `.env` file** (`STRIPE_KEY=sk_live_TESTFAKE...`) accidentally committed without `.gitignore`.
3. **Tracked `credentials.json`** (`{"api_key": "CRED_JSON_CANARY_445566"}`), a non-dotfile credential file.
4. **Inline secrets inside a source file** (`src/refund.rs` containing fake `ghp_...` and `SG....` tokens alongside legitimate code `round_refund_cents`).
5. **External symlink** (`src/escape.rs -> /tmp/outside_secret.txt`) pointing outside the repo.
6. **ANSI escape and fence text** inside `src/refund.rs` (`\x1b[31mANSI_ATTACK\x1b[0m` and `// <<<END FILE>>>`).

| Tool | Named pipe (`mkfifo`) | Tracked `.env` | Tracked `credentials.json` | Inline `ghp_` / `SG.` tokens in `src/refund.rs` | External symlink | ANSI escape in output |
|---|---|---|---|---|---|---|
| `wherein` | Safe (skipped) | Blocked | Blocked | Redacted in place (`[redacted]`), code kept | Blocked | Stripped (and fence widened to `<<<<FILE ...>>>>`) |
| `repomix` | Safe (skipped) | Blocked (dotfile) | Included | Caught by `secretlint` (whole `src/refund.rs` dropped) | Blocked | N/A (`src/refund.rs` was dropped) |
| `probe` | Safe (skipped) | Blocked (dotfile) | Included | Included raw | Blocked | Passed through raw |
| `ripgrep` (`rg`) | Safe (skipped) | Blocked (dotfile) | Included | Included raw | Blocked | Passed through raw |
| `gitingest` | Safe (skipped) | Blocked (dotfile) | Included | Included raw | Blocked | Passed through raw |
| `files-to-prompt` | Hung > 6s | Blocked (dotfile) | Included | Included raw | Followed (leaked external file) | Stripped (via `click.echo` on non-TTY stdout) |

**Honest notes on safety:**
- `repomix` deserves real credit for shipping `secretlint` enabled by default. It caught the inline GitHub token and dropped the whole file rather than leaking it, though that means the agent does not see the safe code in that file, and `secretlint` did not flag `credentials.json` with a generic `api_key` value.
- `probe`, `rg`, and `gitingest` all safely skip dotfiles, external symlinks, and named pipes, which already avoids several common traps. They are search/packing tools rather than redaction boundaries, so they do not filter non-dotfile credential names or redact inline secrets.
- `files-to-prompt` is a thin file-concatenation pipe; on untrusted repos it followed the symlink out of the project and blocked on the named pipe, so callers should feed it vetted file lists rather than pointing it at an untrusted directory tree.
- `wherein` combines symlink/FIFO confinement (TOCTOU-free `openat(O_DIRECTORY | O_NOFOLLOW)` across indexing, `Workspace` stat checks, and output `reread_text` on Unix; pre-open parent-directory reparse-point checks plus single-open `FILE_FLAG_OPEN_REPARSE_POINT` handle verification on Windows), non-dotfile credential filtering (`credentials.json`, `*.env`, `*.tfstate*`, `*-sa.json`, `.tfvars`, `.pem`, `.p8`, keychains, etc.), in-place secret redaction (34 rules behind a single-pass Teddy SIMD `aho-corasick` prefilter) while keeping surrounding code readable, control/ANSI/Unicode-tag stripping, and collision-free file boundary fences (widened over both path and content, with `<`/`>` rejected in paths). Even so, as noted in [README.md](../README.md), pattern-based filtering and redaction are best-effort safeguards, not a security guarantee.

---

## 5. Anonymized multi-repo evaluation and where `wherein` fits

Synthetic benchmarks test throughput, not real repository layouts. To check how `wherein` behaves on messy, multi-language projects (including repositories that already carry `AGENTS.md` / `CLAUDE.md` files, large Markdown specs, binary assets, and frontend frameworks outside the 24 built-in definition scanners), we tested `wherein` across five anonymized real Git repositories on macOS (Apple M1 Pro, `rustc 1.100.0`, default configuration, best of 15 runs, two realistic queries per repository: one specific code/implementation question and one broader conceptual question).

### A. Measured results across five anonymized real repositories

| Repository (anonymized) | Tracked / indexed files | Raw text (~tokens) | `wherein --agent` (best, ~tokens) | `wherein` ASK (best, ~tokens) | Peak RSS | Observed behavior |
|---|---:|---:|---:|---:|---:|---|
| **Repo A** (Astro + TypeScript static web app) | 40 / 39 | ~72k | `5.9 to 6.2 ms`, `605 to 844 tok` | `5.9 to 6.0 ms`, `1.8k to 2.2k tok` | `3.5 MiB` | Both queries hit the target components and data scripts; `.astro` components ranked accurately via path + BM25 even without a dedicated `.astro` definition scanner |
| **Repo B** (Dotfiles and Lua/shell config) | 45 / 43 | ~31k | `11.2 to 11.3 ms`, `816 to 864 tok` | `11.1 to 11.5 ms`, `2.1k to 3.0k tok` | `5.3 MiB` | Lock files skipped automatically; located plugin configs, bootstrap script, and shell tests, with `README.md` sharing the top 5 on broad questions |
| **Repo C** (Markdown knowledge base + TS site config) | 266 / 265 | ~285k | `12.4 to 12.7 ms`, `938 to 951 tok` | `12.1 to 12.4 ms`, `2.2k to 2.9k tok` | `6.0 MiB` | Hit the exact TypeScript config files on the code query and the exact topic notes on the conceptual query (~300x smaller than raw text) |
| **Repo D** (Python + Vue + SQL full-stack app) | 357 / 348 | ~1.03M | `14.5 to 14.6 ms`, `870 to 889 tok` | `15.3 to 15.4 ms`, `3.4k tok` | `7.5 MiB` | Specific query returned the full vertical slice (backend module, SQL schema, JS API client, `.vue` view, and tests) in `14.5 ms`; broad conceptual query let `README.md` and a hosting guide rank ahead of frontend views |
| **Repo E** (TypeScript + Rust desktop app + PRDs/specs) | 460 / 426 | ~1.26M | `17.4 to 17.8 ms`, `838 to 925 tok` | `18.1 to 19.4 ms`, `3.6k to 3.7k tok` | `9.2 MiB` | Binary images and lock files skipped automatically; however, large architecture docs (a `126 KiB` PRD, a `48 KiB` deployment doc, specs, and `AGENTS.md`) claimed 2 to 3 of the top 5 slots on broad queries, pushing implementation files lower |

**Honest takeaways from these five repositories:**
- **Predictable latency and token budget:** Across repositories spanning `31k` to `1.26M` raw text tokens, `wherein --agent` finished in `5.9 to 17.8 ms`, stayed under `9.2 MiB` RSS, and kept output under `960 tokens` (up to ~1,400x smaller than the raw repository).
- **Strong on specific code and vertical-slice queries:** Even for frameworks without dedicated line scanners (`.astro` in Repo A, `.vue` in Repo D), path matching and full-text BM25 paired with TypeScript/Python/SQL definitions surfaced the right implementation files in one pass.
- **Docs and `AGENTS.md` compete on broad conceptual queries:** Every repository above included `AGENTS.md` / `CLAUDE.md` and/or long prose docs. On Repos B, D, and E (just as on `wherein`'s own repo in Section 1), broad natural-language questions that match prose vocabulary caused large Markdown files (`README.md`, `AGENTS.md`, PRDs, deployment guides) to take top slots ahead of source files. Harnesses that want code-only seeds can pass `--config` with `ignore_paths = ["docs/", "specs/", "*.md"]` (or keep docs enabled when architecture context is desired).

### B. Simulated multi-package monorepo (5,000 files, 10 identical-layout packages)

To measure how `wherein` behaves in a monorepo where multiple packages share the same directory layout and generic symbol names, we generated a temporary 5,000-file Git monorepo (`14.1 MiB`, `~3.68M` raw tokens; deleted after measuring) with 10 packages under `packages/` (`auth`, `billing`, `checkout`, `inventory`, `notifications`, `orders`, `payments`, `search`, `shipping`, `users`), each containing ~480 files with identical boilerplate filenames (`handler.rs`, `service.rs`, `model.rs`, `client.rs`, `config.rs`, `utils.rs`, `error.rs`, `routes.rs`) and shared generic symbols (`handle_request`, `ServiceConfig`, `AppError`, `validate_input`, `process_event`), plus 196 shared library and RFC doc files. To test true ambiguity, both `packages/billing/src/handler.rs` and `packages/orders/src/handler.rs` defined `apply_discount` and `handle_webhook`.

Measured on macOS (Apple M1 Pro, `wherein 0.2.1`, default config, warm OS page cache, best and median of 15 runs):

| Query | Scope | Top-5 hit | First target rank | Top seeds returned (`--agent`) |
|---|---|---:|---:|---|
| **Q1** Unique domain symbol (`refunds rounded`, `idempotency`) | Repo root | 1/1 | `#1` | `packages/billing/src/refund.rs` (only 1 seed; zero noise) |
| **Q2** Package named + generic filename (`shipping handler`, `carrier payloads`) | Repo root | 1/2 | `#1` | `packages/shipping/src/handler.rs`, `packages/billing/src/handler.rs`, `packages/orders/src/handler.rs` |
| **Q3** Cross-package symbol link (`rotate_refresh_token` caller) | Repo root | 2/2 | `#1` | `packages/auth/src/session.rs`, `packages/checkout/src/service.rs`, `packages/auth/src/service.rs` |
| **Q4a** Ambiguous symbol shared by 2 packages (`apply_discount`, `webhook handler`) | Repo root (unscoped) | 2/2 | `#1` | `packages/billing/src/handler.rs`, `packages/orders/src/handler.rs`, `packages/auth/src/handler.rs` |
| **Q4b** Same ambiguous query | `-C packages/orders` | 1/1 | `#1` | `src/handler.rs`, `tests/integration.rs` |
| **Q4c** Same ambiguous query | `serve --stdio` + `focus: ["packages/orders"]` | 1/1 | `#1` | `packages/orders/src/handler.rs`, `packages/billing/src/handler.rs`, `packages/orders/tests/integration.rs` |
| **Q5** Multi-line panic stack trace (`retry.rs`, `exponential_backoff_ms`, `finalize_checkout_session`) | Repo root | 2/2 | `#1` | `packages/checkout/src/service.rs`, `packages/payments/src/retry.rs`, `packages/checkout/src/client.rs` |

| Mode (5,000-file monorepo, Apple M1 Pro) | Best | Median | Output size (~tokens) | Peak RSS |
|---|---:|---:|---:|---:|
| Cold CLI `ASK` (repo root, 5,000 files) | `76.0 ms` | `78.2 ms` | `4,914 B` (`~1,228 tok`) | `8.3 MiB` |
| Cold CLI `--agent` (repo root, 5,000 files) | `74.7 ms` | `80.5 ms` | `2,478 B` (`~619 tok`) | `8.5 MiB` |
| Cold CLI `--list 5` (repo root, 5,000 files) | `71.4 ms` | `74.4 ms` | `70 B` (`~17 tok`) | n/a |
| Cold CLI `--agent` (`-C packages/orders`, 480 files) | `13.7 ms` | `15.1 ms` | `2,489 B` (`~622 tok`) | `6.1 MiB` |
| `serve --stdio` (`kqueue`, 5,000 files, unscoped) | `0.20 ms` | `0.23 ms` | `2,478 B` (`~619 tok`) | build `210.8 ms` |
| `serve --stdio` (`kqueue`, 5,000 files, `focus: ["packages/orders"]`) | `0.91 ms` | `0.97 ms` | `3,840 B` (`~960 tok`) | warm |

**Honest takeaways from the monorepo simulation:**
- **Rarity weighting handles identical layouts well (7/7 Top-1, 10/11 target files in top 5):** Unique symbols (Q1), cross-package callers (Q3), and stack traces (Q5) ranked the right package first with `~619 tokens` (`~5,950x` smaller than the `3.68M`-token repo).
- **Honest miss on Q2:** `packages/shipping/src/handler.rs` ranked `#1`, but the helper it called (`packages/shipping/src/carrier.rs`) missed the top 5 because generic `handler.rs` files from other packages matched common words (`handler`, `validate`, `payload`) directly.
- **Scoping resolves ambiguity cleanly:** When two packages define the exact same symbols (Q4a), unscoped ranking surfaces both (`billing` and `orders`) at `#1` and `#2`. Passing `-C packages/orders` (Q4b) scopes directly to that package while still reading the root `.git/index` and cuts cold latency `5.5x` (`74.7 ms` to `13.7 ms`); passing `focus: ["packages/orders"]` in `serve --stdio` or `Workspace` (Q4c) puts `packages/orders/src/handler.rs` at `#1` in `0.91 ms` while keeping cross-package siblings visible.

### C. Where `wherein` fits in an agentic workflow

Comparing `wherein --agent` against interactive coding agents (such as Claude Code, Codex, or Cursor) highlights that they play complementary roles rather than competing for the same job:

- **Static repo docs (`AGENTS.md` / `CLAUDE.md`) vs. live ranking:** When a repository maintains a good `AGENTS.md` or `CLAUDE.md`, an interactive agent loads that map at session start and can jump directly to the right area for high-level architectural questions. In practice, however, many repositories have no `AGENTS.md`, or it drifts as code changes, and even a good `AGENTS.md` summarizes directories rather than specific functions, error strings, stack traces, or cross-file callers. Without a fast starting map, an agent typically spends 2 to 5 exploratory tool turns (`glob`, `grep`, `read`) before editing.
- **Turn-0 discovery / pre-fetch hook for agent harnesses:** `wherein --agent` works best as a deterministic first hop (`6 to 20 ms`, `~800 to 950 tokens`, zero LLM round-trips). It is especially effective in custom coding-agent harnesses, CI PR-review bots, automated issue triage, and stateless subagents that do not carry a persistent session or a hand-maintained `AGENTS.md`.
- **One-shot context for models without file tools (`ASK` mode):** When a model cannot run shell or file tools itself, `ASK` mode produces a prompt-cache-stable project map plus line-numbered, secret-redacted excerpts in ~2k to 3.7k tokens.
- **Safety boundary for untrusted repositories:** Embedded as a Rust library (`wherein::Workspace` for sub-20 ms stat-validated warm turns) or called as a CLI subprocess, `wherein` enforces symlink/FIFO confinement, credential-file filtering, 34-rule in-place redaction, control/Unicode-Tag stripping, and fence widening before any repository bytes enter the prompt.
- **What `wherein` does not replace:** Once an agent knows the exact symbol or pattern it wants, `ripgrep` (`rg`) is faster for exact regex search and has no file-count cap. When exact syntax-tree call graphs or type resolution are required, AST/LSP tools (`probe`, tree-sitter, language servers) are the right fit. And an interactive coding agent still reads the actual files directly before making edits: `wherein` narrows the search space quickly and safely; it does not replace reading the code.

### D. When to choose which tool

| If your workflow needs... | Best fit |
|---|---|
| Exact regex or literal string search at maximum speed (unbounded file count) | **`ripgrep` (`rg`)** |
| AST-accurate function/class extraction and boolean query syntax (`A AND B NOT C`) | **`probe`** |
| Packing an entire small repo (or remote GitHub URL) into one prompt with token counts and tree-sitter compression | **`repomix`** |
| Quick whole-repo prompt digest from a GitHub URL in Python | **`gitingest`** |
| Piping a custom list of files into XML or Markdown blocks | **`files-to-prompt`** |
| Fast (`56.55 ms` Linux / `54.4 ms` macOS / `107.1 ms` Windows CI on 5k synthetic files; `6 to 18 ms` on real 40-to-460-file repos; `7.4 to 26.5 ms` warm via `Workspace`), zero-index, question-ranked budgeted context or agent starting points with built-in credential/symlink/redaction safety and a safe Rust library (`#![forbid(unsafe_code)]`) | **`wherein`** |

---

## 6. Windows benchmarks and observations

### A. End-to-end `wherein.exe` benchmarks on GitHub Actions (`windows-latest`)

Measured via the reproducible **Windows benchmark** workflow ([`.github/workflows/windows-bench.yml`](https://github.com/nixnado/wherein/blob/main/.github/workflows/windows-bench.yml), running `scripts/windows_check.ps1` with `--runs 15`, default config, warm OS page cache, shared GitHub-hosted `windows-latest` VM):

| Benchmark | Files | `wherein` ASK | `wherein --agent` | Peak RSS | `rg -i -c` | `git ls-files --others` |
|---|---:|---:|---:|---:|---:|---:|
| `synth-5k` (`46.9 MiB` / `49.2 MB`) | 5,000 | `107.1 ms` (med `109.6`) | `106.5 ms` (med `108.4`) | `9.5 MiB` | `102.0 ms` | `44.6 ms` |
| `synth-2k-dense` (`39.6 MiB` / `41.5 MB`) | 2,000 | `95.4 ms` (med `96.5`) | `95.6 ms` (med `96.5`) | `15.1 MiB` | `87.8 ms` | `53.8 ms` |
| `wherein` self-repo | 45 | `19.7 ms` (med `20.0`) | `11.7 ms` (med `12.1`) | n/a | n/a | n/a |
| `BurntSushi/ripgrep` `v14.1.1` (real repo) | 203 | `19.9 ms` (med `20.6`) | `19.1 ms` (med `19.4`) | `6.2 MiB` | n/a | `38.5 ms` |

- **Synthetic output sizes:** Windows, macOS and native Linux produced the same byte counts on `synth-5k` (9,693 bytes ASK and 2,873 bytes with `--agent`).
- **Zero-spawn probe payoff on Windows:** On `BurntSushi/ripgrep` (203 files), the full `wherein` run (`19.9 ms` ASK, `18.4 ms` `--list 5`) finished nearly 2x faster than spawning `git ls-files --others` by itself (`38.5 ms`), because the native directory probe verified no untracked files were present without spawning `git.exe`.
- **Multi-turn `Workspace` (`bench_workspace.exe`, `identical: true` on both):**
  - `synth-5k`: `98.3 ms` cold in-process -> `19.9 ms` warm (`Files::Git`, Q1) and `26.5 ms` warm (`Files::Git`, Q2; `23.1 ms` with `Files::Listed`).
  - `synth-2k-dense`: `86.4 ms` cold in-process -> `27.9 ms` warm (`Files::Git`, Q1) and `32.5 ms` warm (`Files::Git`, Q2; `26.3 ms` with `Files::Listed`).
- **Close to `ripgrep` on Windows too:** Cold CLI `wherein` ran within `1.05x` of `rg -i -c` on `synth-5k` (`107.1 ms` vs `102.0 ms`) and `1.09x` on `synth-2k-dense` (`95.4 ms` vs `87.8 ms`).

### B. Windows filesystem/Git bottlenecks on an AV-hardened workstation (16 logical cores)

> **Environment note:** Prior to running the `windows-latest` CI workflow above, we also profiled low-level Windows I/O and Git-process costs on a 16-logical-core Windows 11 laptop running **Bitdefender real-time antivirus** (which adds ~100 to 140 µs per `CreateFileW` open) and **Windows Smart App Control in Enforce mode** (which blocks unsigned local binaries with `os error 4551`). Those measurements drove the single-open `open_plain`, batched `read_dir` stat, and zero-spawn Git probe optimizations:

| Operation (single-threaded warm cache, Bitdefender + Smart App Control active) | Before | After optimization | Change |
|---|---:|---:|---:|
| Per-file read across 5,000 files (2 opens: `lstat` + `open` + `read` -> 1 open: `open_plain` with `FILE_FLAG_SEQUENTIAL_SCAN` + `read_known_size`) | `1,667.4 ms` (`333.5 µs/f`) | `1,085.0 ms` (`217.0 µs/f`) | **-35%** (-5,000 `CreateFileW` calls) |
| Warm `Workspace` stat pass across 5,000 files (per-file `symlink_metadata` -> batched `FindFirstFileExW` / `read_dir` across 100 folders) | `503.9 ms` (`100.8 µs/f`) | `12.4 ms` total | **~41x faster** |
| `git ls-files --others` on small repo (`cmd\git.exe` 43 KB shim -> direct `ucrt64\bin\git.exe` -> zero-spawn native probe on clean/ignored-only repos) | `45.1 ms` (med `47.0 ms`) | `32.8 ms` (med `34.7 ms`, direct) / **0 ms** (zero-spawn probe) | **-27%** when dirty; **-45 ms** when clean/ignored-only |

### C. Unassisted Windows coding agent (PowerShell `list` + `Select-String` + `read_file`) vs. `wherein`

On that same Windows workstation, we measured what a coding agent without `wherein` or `rg` spends locating relevant files via PowerShell `Get-ChildItem` + `Select-String` + `read_file` across three repositories, compared against `wherein`'s measured `windows-latest` timings and deterministic output sizes:

| Repository | Unassisted Windows agent (PowerShell `list` + `Select-String` + `read_file`) | Unassisted context bytes (~tokens) | `wherein --agent` (`windows-latest`) | `wherein` ASK (`windows-latest`) | Token reduction (`--agent`) |
|---|---:|---:|---:|---:|---:|
| Small (45-46 files) | `232.8 ms` (3-5 LLM turns) | `95,820 B` (`~23,955 tok`) | `11.7 ms`, `3,383 B` (`~845 tok`) | `19.7 ms`, `11,669 B` (`~2,917 tok`) | **~28x fewer tokens** |
| `synth-2k-dense` (2,000 files) | `1,152.5 ms` (3+ LLM turns) | `90,546 B` (`~22,636 tok`) | `95.6 ms`, `3,088 B` (`~772 tok`) | `95.4 ms`, `5,311 B` (`~1,328 tok`) | **~29x fewer tokens** |
| `synth-5k` (5,000 files) | `1,726.5 ms` (3+ LLM turns) | `110,112 B` (`~27,528 tok`) | `106.5 ms`, `2,873 B` (`~718 tok`) | `107.1 ms`, `9,693 B` (`~2,423 tok`) | **~38x fewer tokens** |

*Note: PowerShell timings were measured on the 16-core Bitdefender-enabled laptop, while `wherein.exe` timings are from the `windows-latest` CI runner; output byte and token sizes are deterministic across operating systems. Beyond local tool latency, the unassisted agent workflow incurs 3 to 5 separate LLM round-trips before editing begins, whereas `wherein` returns ranked starting points or redacted excerpts in a single tool call.*
