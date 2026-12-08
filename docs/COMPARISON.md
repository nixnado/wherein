# Comparing `wherein` with other CLI tools (from a coding agent's point of view)

These tools solve overlapping parts of the same problem: getting the right code out of a repository and into a language model or coding agent. Each one makes different tradeoffs. This document compares what an agent actually receives, how fast each tool runs on both macOS and Linux (via Podman), how many tokens it spends, and how each one behaves on an untrusted repository.

Nothing here is meant to put other tools down. Several of these tools do things `wherein` intentionally does not do, and those cases are called out directly.

## Tools and environments tested

All `wherein` timings below use the **default configuration** (no `--config` file; built-in filters and 23 redaction rules). Explicit `--config` overrides are documented with examples in [docs/USAGE.md](USAGE.md).

All benchmarks were run locally with files in the OS page cache on two environments:
- **macOS:** Apple M1 Pro (8 cores), `ripgrep 15.1.0`, `probe-code 0.6.0`, `repomix 1.19.0`, `gitingest 0.3.1`, `files-to-prompt 0.6`.
- **Linux (Podman):** `Linux 6.17.7-300.fc43.aarch64` (`docker.io/library/rust:1.98-trixie`), `ripgrep 14.1.1`, `probe-code 0.6.0`, `repomix 1.19.0`, `gitingest 0.3.1`, `files-to-prompt 0.6`.

Token counts are rough estimates (`bytes / 4`).

| Tool | Version | Runtime / footprint | Primary job |
|---|---|---|---|
| `wherein` | `0.1.0` | Native Rust binary (`1.8 MB` macOS, `2.1 MB` Linux), `#![forbid(unsafe_code)]` | Question-driven file ranking, safe budgeted context, and agent starting points |
| `probe` (`@probelabs/probe`) | `0.6.0` | Native Rust binary (`57.7 MB`, bundles tree-sitter grammars) | BM25 + tree-sitter AST code search and block extraction for AI agents |
| `ripgrep` (`rg`) | `15.1.0` / `14.1.1` | Native Rust binary | Fast regex and literal text search |
| `repomix` | `1.19.0` | Node.js CLI (`repomix` + `secretlint` + tree-sitter) | Pack a whole repository into one AI-ready file, with optional AST compression |
| `gitingest` | `0.3.1` | Python CLI | Turn a local folder or remote GitHub URL into a single prompt digest |
| `files-to-prompt` | `0.6` | Python CLI | Fast, composable Unix pipe tool to concatenate selected files for prompts |

---

## 1. What an agent actually receives on a real question

**Repository:** `wherein` itself (24 tracked files, ~350 KB of Rust, tests, and docs).
**Question:** `"how does secret redaction handle ANSI escape codes and private keys?"`

To answer this question accurately, an agent needs two files:
- `src/redact.rs` (private key redaction and token rules)
- `src/context.rs` (`strip_controls`, which strips ANSI escape codes before calling `redact::secrets`)

### Measured output size and speed (macOS and Linux via Podman)

| Tool and command | macOS best | Linux (Podman) best | Output bytes | ~Tokens | What the agent gets |
|---|---:|---:|---:|---:|---|
| `wherein "<question>"` (ASK mode) | `13.5 ms` | `5.3 ms` | `11,367` | `2,841` | Grounding preamble, 24-file map, and line-marked excerpts of the top 2 files (`src/redact.rs` and `src/files.rs`) |
| `wherein --agent "<question>"` | `10.6 ms` | `2.4 ms` | `3,111` | `777` | Ranked 24-file map, top outlines, and 5 starting points with reasons, including both `src/redact.rs` and `src/context.rs` |
| `wherein --list 5 "<question>"` | `10.4 ms` | `2.1 ms` | `225` | `56` | Top 5 ranked files with scores and reasons |
| `rg -n -i "redact\|ansi\|private.key" .` | `7.8 ms` | `3.0 ms` | `14,260` | `3,565` | Matching lines with line numbers across the matching files (requires crafting a regex first) |
| `probe search "<question>" .` | `3,942 ms` | `4,642 ms` | `72,750` | `18,187` | Tree-sitter AST code blocks across 12+ files, including both `src/redact.rs` and `src/context.rs` |
| `probe search "secret redact ansi escape private key" . --max-tokens 10000` | `1,687 ms` | `2,077 ms` | `35,239` | `8,809` | Budgeted tree-sitter AST blocks across the top matching files |
| `repomix --stdout .` | `245 ms` | `422 ms` | `316,703` | `79,175` | Entire repository packed into one document with tree header |
| `repomix --compress --stdout .` | `300 ms` | `534 ms` | `122,334` | `30,583` | Entire repository with function/type bodies stripped via tree-sitter |
| `gitingest . -o -` | `601 ms` | `468 ms` | `372,598` | `93,149` | Directory tree plus full contents of every tracked file |
| `files-to-prompt . --ignore target` | `44.7 ms` | `30.4 ms` | `372,900` | `93,225` | Concatenated file contents (note: without `--ignore target`, default `files-to-prompt .` walked `target/` and emitted `5.3 MB`) |

### Honest review of what an agent experiences with each output

- **`wherein` (`ASK` mode)**: Compact (`~2.8k tokens`, `5.3 ms` on Linux, `13.5 ms` on macOS) and marks omitted line ranges (`[... lines 7-18 not shown ...]`). **Important tradeoff:** because `Budget::ASK` caps attached files at 2 (`src/redact.rs` and `src/files.rs`), `src/context.rs` (ranked #5 for `mentions "ansi"`) was listed in the map rather than attached. A single-turn model without file tools knows `src/context.rs` exists from the map and states what it did not see rather than guessing. Also worth noting: `wherein`'s conservative redaction rule matched the prose phrase `credential: key` inside a doc comment in `src/files.rs` and replaced `key` with `[redacted]`.
- **`wherein --agent`**: The sweet spot for a tool-calling coding agent. In `2.4 ms` on Linux (`10.6 ms` on macOS) and `~777 tokens`, it handed the agent the ranked map, outlines, and five explicit seeds:
  ```text
  src/redact.rs (defines secrets)
  src/files.rs (defines private)
  tests/gather.rs (mentions "private")
  README.md (mentions "redaction")
  src/context.rs (mentions "ansi")
  ```
  An agent sees both `src/redact.rs` and `src/context.rs` immediately and opens only the exact lines it needs.
- **`probe`**: Returned complete, clean tree-sitter AST blocks for both `src/redact.rs` and `src/context.rs` in one call, with real line numbers and no missed functions. That AST precision is `probe`'s biggest strength. Its tradeoffs on this small repo were high latency (`1.7s` to `4.6s` even using the native `probe` binary directly), a `57.7 MB` binary, and `~8.8k` to `~18.2k tokens` of output.
- **`ripgrep` (`rg`)**: Fastest raw search (`3.0 ms` on Linux, `7.8 ms` on macOS) and found all relevant lines across both files. Its tradeoff is that an agent has to craft the regex (`redact|ansi|private.key`) and then do follow-up file reads because grep lines lack a project map, ranking, and surrounding function bodies.
- **`repomix` and `gitingest`**: For a small 24-file repo, packing the whole codebase guarantees nothing is missed by a ranking heuristic. `repomix --compress` cut the repo from `~79k` down to `~31k tokens` while preserving signatures, and both tools also work on remote GitHub repositories without manual cloning. Their tradeoff appears as soon as a repository grows beyond a few dozen files.
- **`files-to-prompt`**: Fast (`30.4 ms` on Linux, `44.7 ms` on macOS) and shines when paired with another filter (for example `fd ... | files-to-prompt --cxml`). On its own, it does not rank, excerpt, or redact.

---

## 2. Objective relevance grading across 6 realistic prompt types

A single short question does not show how a tool behaves when a user pastes 25 lines of source code, a compiler backtrace, or a multi-line audit question. To grade output quality objectively, we ran a reproducible 6-query suite against the `wherein` repository itself (verified on Linux aarch64 in Podman) where every ground-truth file can be checked directly in the codebase:

| ID | Prompt type | Ground-truth files |
|---|---|---|
| **Q1** | Short natural language (`"how does secret redaction handle ANSI escape codes and private keys?"`) | `src/redact.rs`, `src/context.rs` |
| **Q2** | 22 lines of pasted Rust boilerplate (`use`, `pub struct`, `impl`, `Vec`, `iter`, `clone`) + bug question about `Workspace` symlink swaps at the bottom | `src/workspace.rs`, `src/read.rs` |
| **Q3** | Multi-line Rust panic and stack trace (`DirCursor::open_regular`, `read_regular`, `load_with_config`) | `src/read.rs`, `src/index.rs` |
| **Q4** | Cross-file symbol and language query (`each_definition_bytes` callers + Java definition parsing) | `src/definitions.rs`, `src/definitions/languages.rs`, `src/index.rs`, `src/workspace.rs` |
| **Q5** | Multi-line config & security audit question (`--config`, `allow_redact`, `ignore_regex`, symlinks, bypasses) | `src/config.rs`, `src/main.rs` |
| **Q6** | Conceptual / non-exact vocabulary query (`"how does git tracked file discovery avoid slow subprocess startup?"`) | `src/git.rs`, `src/index.rs` |

### Grading metrics

- **Avg Recall@5:** Fraction of ground-truth files present in the tool's top 5 ranked files (or attached files for `wherein ASK`). Whole-repo packers include every file without ranking, shown as `(all)`.
- **Top-1:** Percentage of queries where the #1 ranked file is a ground-truth file. (Note: `wherein ASK` intentionally sorts attached files alphabetically for LLM prompt-prefix cache stability rather than by relevance.)
- **MRR (Mean Reciprocal Rank):** Average of `1 / rank` of the first ground-truth file (`1.00` = relevant file ranked #1 on every query).
- **Avg Tokens & Avg ms:** Average tokens (`bytes / 4`) and wall-clock latency per query.

### Aggregate 6-query results (Linux aarch64 in Podman)

| Tool and mode | Avg Recall@5 | Top-1 | MRR | Avg Tokens | Avg ms | Queries hit |
|---|---:|---:|---:|---:|---:|---:|
| **`wherein --agent` (raw prompt via stdin)** | **70.8%** | **83%** | **0.92** | **897** | **3.4 ms** | **6/6** |
| **`wherein` ASK (raw prompt, attached files)** | 58.3% | 50%* | 0.75* | 2,813 | 4.2 ms | 6/6 |
| `probe` (raw prompt, `--max-tokens 10000`) | 66.7% | 67% | 0.83 | 8,839 | 5,025 ms | 6/6 |
| `probe` (hand-tuned keywords, `--max-tokens 10000`) | **83.3%** | **83%** | 0.88 | 8,126 | 3,173 ms | 6/6 |
| `rg` (raw prompt passed literally) | 0.0% | 0% | 0.00 | 1 | 2.8 ms | 0/6 |
| `rg` (hand-crafted regex per query) | **83.3%** | 67% | 0.81 | 2,104 | 3.5 ms | 6/6 |
| `repomix --compress` (unranked whole repo) | 92% (all)** | N/A | N/A | 32,652 | 581 ms | 6/6 |
| `gitingest` (unranked whole repo) | 100% (all) | N/A | N/A | 109,041 | 5,306 ms | 6/6 |
| `files-to-prompt --ignore target` (unranked whole repo) | 100% (all) | N/A | N/A | 109,144 | 32.3 ms | 6/6 |

*\*In `wherein ASK` mode, attached files are sorted alphabetically by path so prompt-prefix caches hit across turns, which lowers Top-1/MRR on attached-file order compared to `--agent` (which ranks by relevance).*
*\*\*`repomix --compress` scored 92% instead of 100% because built-in `secretlint` dropped `src/redact.rs` (which contains dummy example tokens in its unit tests).*

### Per-query highlights (honest strengths and misses)

- **Multi-line pasted code (Q2) and stack trace (Q3):** `wherein --agent` achieved **100% Recall@5** on both Q2 (`3.6 ms`, `830 tokens`) and Q3 (`3.5 ms`, `949 tokens`, ranking `src/read.rs` #1 and `src/index.rs` #2). `probe` also achieved 100% Recall@5 on both raw prompts, taking `11.2s` on Q2 and `3.9s` on Q3 (`~10k tokens`). `rg` gets `0%` on raw multi-line prompts unless an agent translates them into regexes first.
- **Where tuned `probe` and hand-crafted `rg` beat `wherein`:** When an agent manually extracts exact keywords, `probe (tuned kw)` hit `83.3%` Recall@5 (finding both `src/git.rs` and `src/index.rs` on Q6 and all 4 files on Q4) and hand-crafted `rg` hit `83.3%` Recall@5 (finding both `src/config.rs` and `src/main.rs` on Q5). `wherein --agent` ranked the primary file #1 on 5 of 6 queries (MRR `0.92`), while spending **9x fewer tokens than `probe`** (`897` vs `8,126`) and running **~900x to 1,400x faster** (`3.4 ms` vs `3.2s` to `5.0s`), with zero query rewriting needed.

---

## 3. Scale test on a 5,000-file repository (47 MB)

**Repository:** Synthetic 5,000-file Git repository (~10 KB of code per file, 47 MB total), with one target file defining `round_refund_cents` with retry backoff.
**Question:** `"where are refunds rounded and how does the retry backoff work"`

| Tool and command | macOS best | Linux (Podman) best | Output bytes | ~Tokens | Notes |
|---|---:|---:|---:|---:|---|
| `wherein "<question>"` (ASK) | `54.0 ms` | `28.6 ms` | `7,297` | `1,824` | Budgeted map + exact matching file excerpt |
| `wherein --agent "<question>"` | `56.6 ms` | `28.5 ms` | `2,873` | `718` | Ranked map + starting seeds |
| `rg -n -i "refund\|round\|retry\|backoff"` | `49.2 ms` | `15.1 ms` | `332` | `83` | Fastest raw line search (requires known keywords) |
| `probe search "refund round retry backoff" . --max-tokens 10000` | `290 ms` | `768 ms` | `510` | `127` | Found the exact 4-line `round_refund_cents` function via tree-sitter AST |
| `files-to-prompt .` | `304 ms` | `459 ms` | `49,484,272` | `12,371,068` | Fast raw dump; meant to be fed a pre-filtered list of paths |
| `repomix --stdout .` | `1,483 ms` | `1,889 ms` | `49,511,864` | `12,377,966` | Full repo pack; far exceeds any model context window without `--include` |
| `repomix --compress --stdout .` | `2,355 ms` | `4,780 ms` | `33,106,023` | `8,276,505` | Compressed signatures across all 5,000 files; still needs `--include` |
| `gitingest . -o -` | `5,691 ms` | `6,081 ms` | `50,021,521` | `12,505,380` | Full repo dump; needs include/exclude patterns at this scale |

On the 2,000-file dense synthetic repo (40 MB, 302k definitions), `wherein` finished in `36.4 ms` on macOS and `27.3 ms` on Linux (Podman).

**Takeaway at 5,000 files:**
- Whole-repo packers (`repomix`, `gitingest`, `files-to-prompt`) are not built to answer a question over a 5,000-file codebase without manual path filters; they emit 8.3M to 12.5M tokens.
- `probe` shone in output precision on this benchmark: it located the exact 4-line AST function in `127 tokens` (`290 ms` on macOS, `768 ms` on Linux).
- `ripgrep` was fastest on Linux (`15.1 ms`) when you already know the exact regex to search for.
- `wherein` ran in `28.6 ms` cold on Linux (`54.0 ms` on macOS), while returning a budgeted map, ranked starting points, and redacted excerpts. In multi-turn Rust library sessions (`wherein::Workspace`), follow-up queries on the same 5,000-file repo drop to `~13.0 ms` (`Files::Git`) or `~8.1 ms` (`Files::Listed`).

---

## 4. Safety on an untrusted repository

Agents regularly run against third-party pull requests, unfamiliar repositories, or folders with developer misconfigurations. We built a small Git repository containing six common hazards (verified on both macOS and Linux in Podman):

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
- `wherein` is the only tool in this group that combines symlink/FIFO confinement, non-dotfile credential filtering (`credentials.json`, `.tfvars`, `.pem`, `.p8`, keychains, etc.), in-place secret redaction (23 rules behind a single-pass Teddy SIMD `aho-corasick` prefilter) while keeping surrounding code readable, control/ANSI/Unicode-tag stripping, and collision-free file boundary fences. Even so, as noted in [README.md](../README.md), pattern-based filtering and redaction are best-effort safeguards, not a cryptographic guarantee.

---

## 5. When to choose which tool

| If your workflow needs... | Best fit |
|---|---|
| Exact regex or literal string search at maximum speed | **`ripgrep` (`rg`)** |
| AST-accurate function/class extraction and boolean query syntax (`A AND B NOT C`) | **`probe`** |
| Packing an entire small repo (or remote GitHub URL) into one prompt with token counts and tree-sitter compression | **`repomix`** |
| Quick whole-repo prompt digest from a GitHub URL in Python | **`gitingest`** |
| Piping a custom list of files into XML or Markdown blocks | **`files-to-prompt`** |
| Fast (`~28 ms` Linux / `~54 ms` macOS cold on 5k files, `~10 ms` warm), zero-index, question-ranked budgeted context or agent starting points with built-in credential/symlink/redaction safety and a safe Rust library (`#![forbid(unsafe_code)]`) | **`wherein`** |
