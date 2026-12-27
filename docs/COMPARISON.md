# Comparing `wherein` with other CLI tools

These tools solve overlapping parts of the same problem: getting the right code out of a repository and into a language model or coding agent. Each makes different tradeoffs. This guide compares tool fit, cross-platform performance, real-repo and monorepo relevance, safety on untrusted repositories, and output quality.

Nothing here is meant to put other tools down. Several tools do things `wherein` intentionally does not do, and those cases are called out directly.

**Jump to:** [Quick guide](#quick-guide-when-to-choose-which-tool) · [1. Cross-platform performance](#1-cross-platform-performance) · [2. Real repositories & monorepo](#2-real-repositories-and-monorepo-relevance) · [3. Safety on untrusted repos](#3-safety-on-an-untrusted-repository) · [4. Output & multi-query comparison](#4-output-and-multi-query-comparison) · [5. Reproducibility & environments](#5-reproducibility-and-environments)

> **Measurement baseline:** All `wherein` timings use the **default configuration** of the version tested (no `--config` file) with files warm in the OS page cache (best of 15 runs unless median is noted). Earlier releases used fewer than the current 54 redaction rules. Token counts are rough estimates (`bytes / 4`), and binary/repo sizes use binary MiB (`1024^2` bytes) with decimal MB noted where helpful. See [Section 5](#5-reproducibility-and-environments) for exact host/toolchain details and reproduction commands.

---

## Quick guide: when to choose which tool

| If your workflow needs... | Best fit |
|---|---|
| Exact regex or literal string search at maximum speed (unbounded file count) | **`ripgrep` (`rg`)** |
| AST-accurate function/class extraction and boolean query syntax (`A AND B NOT C`) | **`probe`** |
| Packing an entire small repo (or remote GitHub URL) into one prompt with token counts and tree-sitter compression | **`repomix`** |
| Quick whole-repo prompt digest from a GitHub URL in Python | **`gitingest`** |
| Piping a custom list of files into XML or Markdown blocks | **`files-to-prompt`** |
| Fast (`26.7 ms` Linux / `54.4 ms` macOS / `107.1 ms` Windows CI on 5k synthetic files; `6 to 18 ms` on real 40-to-460-file repos; `0.12 to 0.54 ms` warm via `serve --stdio`; `3.1 to 7.6 ms` warm via Unix `Workspace`), zero-index, question-ranked budgeted context or agent starting points with built-in credential/symlink/redaction safety and a safe Rust library (`#![forbid(unsafe_code)]`) | **`wherein`** |

### Tools compared

| Tool | Version | Runtime / footprint | Primary job |
|---|---|---|---|
| `wherein` | `0.2.1` | Native Rust binary (`2.39 MiB` macOS, `2.79 MiB` Windows), `#![forbid(unsafe_code)]` | Question-driven file ranking, safe budgeted context, and agent starting points |
| `probe` (`@probelabs/probe`) | `0.6.0` | Native Rust binary (`55.0 MiB` / `57.7 MB`, bundles tree-sitter grammars) | BM25 + tree-sitter AST code search and block extraction for AI agents |
| `ripgrep` (`rg`) | `15.1.0` / `15.2.0` | Native Rust binary | Fast regex and literal text search |
| `repomix` | `1.19.0` | Node.js CLI (`repomix` + `secretlint` + tree-sitter) | Pack a whole repository into one AI-ready file, with optional AST compression |
| `gitingest` | `0.3.1` | Python CLI | Turn a local folder or remote GitHub URL into a single prompt digest |
| `files-to-prompt` | `0.6` | Python CLI | Fast, composable Unix pipe tool to concatenate selected files for prompts |

---

## 1. Cross-platform performance

Two deterministic synthetic Git repositories from [`scripts/bench.py`](https://github.com/nixnado/wherein/blob/main/scripts/bench.py) stress different bottlenecks:
- **`synth-5k`** (5,000 files, `46.9 MiB` / `49.2 MB`, ~9.8 KB/file): one target file defines `round_refund_cents` with retry backoff; deterministic output is `9,693 B` (`~2,423 tok`) in ASK mode and `2,873 B` (`~718 tok`) in `--agent` mode across all OSes.
- **`synth-2k-dense`** (2,000 files, `39.6 MiB` / `41.5 MB`, ~20.7 KB/file): plural stemming matches `retries` across 1,001 files and exercises the full radix-indexed link graph.

### A. Cold CLI & warm session summary (Native Linux, macOS, Windows)

| Platform & host | Fixture | Cold ASK (best / med) | Cold `--agent` (best / med) | Peak RSS | `serve --stdio` warm | `Workspace` warm (Q1 / Q2) | `rg -i -c` |
|---|---|---:|---:|---:|---:|---:|---:|
| **Native Linux** (i5-10210U, `rustc 1.100.1`) | `synth-5k` | `26.72 / 27.47 ms` | `26.77 / 28.59 ms` | `10.1 MiB` | `0.12 / 0.12 ms` (`inotify`, build `110.5 ms`) | `3.98 / 5.13 ms` (`4.22` Listed, `12.8 MiB`) | `18.1 / 24.8 ms` |
| **Native Linux** (i5-10210U, `rustc 1.100.1`) | `synth-2k-dense` | `36.36 / 38.64 ms` | `36.98 / 37.88 ms` | `12.6 MiB` | `0.54 / 0.56 ms` (`inotify`, build `155.7 ms`) | `3.07 / 4.75 ms` (`3.80` Listed, `27.1 MiB`) | `23.9 / 27.6 ms` |
| **macOS** (Apple M1 Pro, `rustc 1.98.1`) | `synth-5k` | `54.4 ms` | `54.0 ms` | `9.9 MiB` | — | — | `47.1 ms` |
| **macOS** (Apple M1 Pro, `rustc 1.98.1`) | `synth-2k-dense` | `43.4 ms` | `43.8 ms` | `15.3 MiB` | — | — | — |
| **macOS** (Apple M4 Max) | `synth-5k` | `47.1 ms` | — | `10.5 MiB` | `0.14 ms` (`kqueue`, `13.8 MiB` index) | `6.9 / 7.6 ms` (`5.2` Listed, `12.8 MiB`) | — |
| **macOS** (Apple M4 Max) | `synth-2k-dense` | `26.7 ms` | — | `10.4 MiB` | `0.19 ms` (`kqueue`, `27.5 MiB` index) | `5.8 / 6.6 ms` (`4.4` Listed, `27.1 MiB`) | — |
| **Native Windows** (16-thread, Bitdefender AV, `rustc 1.100.1`) | `synth-5k` | `66.46 / 71.02 ms` | `63.11 / 67.10 ms` | `11.0 MiB` | `8.25 / 9.32 ms` (`stat`, build `91.9 ms`) | `8.36 / 8.66 ms` (`6.57` Listed, `12.7 MiB`) | — |
| **Native Windows** (16-thread, Bitdefender AV, `rustc 1.100.1`) | `synth-2k-dense` | `42.05 / 43.15 ms` | `43.06 / 43.65 ms` | `13.8 MiB` | `11.38 / 12.12 ms` (`stat`, build `105.3 ms`) | `12.69 / 13.72 ms` (`8.77` Listed, `27.0 MiB`) | — |
| **Windows CI** (`windows-latest`) | `synth-5k` | `107.1 / 109.6 ms` | `106.5 / 108.4 ms` | `9.5 MiB` | — | `19.9 / 26.5 ms` (`23.1` Listed) | `102.0 ms` |
| **Windows CI** (`windows-latest`) | `synth-2k-dense` | `95.4 / 96.5 ms` | `95.6 / 96.5 ms` | `15.1 MiB` | — | `27.9 / 32.5 ms` (`26.3` Listed) | `87.8 ms` |

*Notes:*
- Every `Workspace` run verifies `identical: true` against cold output. Index RAM (`memory_bytes`) and peak process RSS measure different things.
- On **macOS (M4 Max)** `serve --stdio` (`kqueue`) also scaled cleanly to larger repositories: `ripgrep` (228 files: `7.9 ms` cold -> `0.26 ms` warm, `6.8 MiB` cold RSS, `1.3 MiB` index RAM; `Workspace` with `Files::Listed` `4.0 ms` cold -> `1.5 ms` warm, `1.2 MiB` index RAM), `vercel/next.js` (35,526 files: `1,229 ms` cold -> `3.05 ms` warm, `66.6 MiB` cold RSS, `36.8 MiB` index RAM), and `synth-50k` (`1,636 ms` cold -> `0.23 ms` warm, `63.7 MiB` cold RSS, `75.2 MiB` index RAM).
- Real-world repositories are less uniform than synthetic ones: expect ~70 to 190 ms and ~13.5 to 25 MiB peak RSS on large or Markdown-heavy real repos up to 5,000 files.

### B. 5,000-file tool comparison (`synth-5k`)

**Question:** `"where are refunds rounded and how does the retry backoff work"`

(`wherein` ASK, `wherein --agent`, and `rg -i -c` rows are reproducible via `python3 scripts/bench.py --runs 15`; `probe`, `files-to-prompt`, `repomix`, and `gitingest` rows are from the local competitor snapshot on the same generated repository. A dash indicates the tool was not measured on native Linux; external-tool sizes are from the historical snapshot, and `rg` output size varies with the fixture path.)

| Tool and command | macOS best | Native Linux best | Output bytes | ~Tokens | Notes |
|---|---:|---:|---:|---:|---|
| `wherein "<question>"` (ASK) | `54.4 ms` | `26.72 ms` | `9,693` | `2,423` | Folder-summarized map + exact matching file excerpt (`9.9 MiB` RSS macOS, `10.1 MiB` Linux) |
| `wherein --agent "<question>"` | `54.0 ms` | `26.77 ms` | `2,873` | `718` | Ranked map + starting seeds |
| `rg -i -c "refund\|retry\|backoff\|round"` | `47.1 ms` | `18.1 ms` | `332` | `83` | Lower-bound match-count scan (requires known keywords; unbounded file count vs. `wherein`'s 250,000-file cap) |
| `probe search "refund round retry backoff" . --max-tokens 10000` | `290 ms` | — | `510` | `127` | Found the exact 4-line `round_refund_cents` function via tree-sitter AST (4-word query hit only 1 file) |
| `files-to-prompt .` | `304 ms` | — | `49,484,272` | `12,371,068` | Fast raw dump; meant to be fed a pre-filtered list of paths |
| `repomix --stdout .` | `1,483 ms` | — | `49,511,864` | `12,377,966` | Full repo pack; far exceeds any model context window without `--include` |
| `repomix --compress --stdout .` | `2,355 ms` | — | `33,106,023` | `8,276,505` | Compressed signatures across all 5,000 files; still needs `--include` |
| `gitingest . -o -` | `5,691 ms` | — | `50,021,521` | `12,505,380` | Full repo dump; needs include/exclude patterns at this scale |

**Takeaways at 5,000 files:**
- Whole-repo packers (`repomix`, `gitingest`, `files-to-prompt`) are not built to answer a question over a 5,000-file codebase without manual path filters; they emit 8.3M to 12.5M tokens.
- `probe` shone in output precision on this benchmark: it located the exact 4-line AST function in `127 tokens` (`290 ms` on macOS).
- `ripgrep` was fastest when you already know the exact regex to search for, and has no file-count cap.
- `wherein` ran in `26.72 ms` cold-process on native Linux (`47.1 ms` on Apple M4 Max / `54.4 ms` on Apple M1 Pro) while returning a budgeted map, ranked starting points, and redacted excerpts, and drops to sub-millisecond warm latency in `serve --stdio` sessions (`0.12 ms` on Linux `inotify`, `0.14 ms` on macOS `kqueue`).

### C. Windows-specific measurements and observations

On GitHub Actions (`windows-latest`, [`.github/workflows/windows-bench.yml`](https://github.com/nixnado/wherein/blob/main/.github/workflows/windows-bench.yml)):
- **Close to `ripgrep`:** Cold CLI `wherein` ran within `1.05x` of `rg -i -c` on `synth-5k` (`107.1 ms` vs `102.0 ms`, `git ls-files --others` `44.6 ms`) and `1.09x` on `synth-2k-dense` (`95.4 ms` vs `87.8 ms`, `git ls-files --others` `53.8 ms`).
- **Zero-spawn probe payoff:** On `BurntSushi/ripgrep` `v14.1.1` (203 files), the full `wherein` run (`19.9 ms` ASK / `20.6 ms` med, `19.1 ms` `--agent` / `19.4 ms` med, `18.4 ms` `--list 5`, `6.2 MiB` RSS) finished nearly 2x faster than spawning `git ls-files --others` by itself (`38.5 ms`), because the native directory probe verified no untracked files were present without spawning `git.exe`. On `wherein`'s own 45-file repo, `wherein.exe` ran in `19.7 ms` ASK (med `20.0`) and `11.7 ms` `--agent` (med `12.1`).
- **In-process `Workspace` (`bench_workspace.exe`):** `synth-5k` dropped from `98.3 ms` cold to `19.9 ms` warm Q1 / `26.5 ms` warm Q2 (`23.1 ms` `Files::Listed`); `synth-2k-dense` dropped from `86.4 ms` cold to `27.9 ms` warm Q1 / `32.5 ms` warm Q2 (`26.3 ms` `Files::Listed`).

**Native Windows workstation (16 logical cores, `rustc 1.100.1`, Bitdefender real-time AV active, Smart App Control Off):**
- **End-to-end `wherein.exe` (`0.2.1`):** Even with Bitdefender real-time scanning active (~100 to 140 µs per `CreateFileW` open), cold CLI runs finished in `66.46 ms` ASK (`63.11 ms` `--agent`, `11.0 MiB` peak RSS) on `synth-5k`, `42.05 ms` ASK (`43.06 ms` `--agent`, `13.8 MiB` peak RSS) on `synth-2k-dense`, and `19.94 ms` ASK / `17.19 ms` `--agent` on `wherein`'s own repo.
- **Warm sessions (`tier=stat`, bit-for-bit cold parity verified):** `serve --stdio` ran in `8.25 ms` warm (med `9.32 ms`, build `91.9 ms`) on `synth-5k`, `11.38 ms` warm (med `12.12 ms`, build `105.3 ms`) on `synth-2k-dense`, and `2.27 ms` warm (med `2.55 ms`, build `14.2 ms`) on `wherein`'s own repo. In-process `Workspace` (`bench_workspace.exe`) dropped `synth-5k` from `58.34 ms` cold to `8.36 ms` Q1 / `8.66 ms` Q2 (`6.57 ms` `Files::Listed`, `12.7 MiB` index RAM) and `synth-2k-dense` from `30.42 ms` cold to `12.69 ms` Q1 / `13.72 ms` Q2 (`8.77 ms` `Files::Listed`, `27.0 MiB` index RAM), both `identical: true`.
- **I/O primitive profiling that drove the Windows optimizations** (measured earlier on the same host with Bitdefender + Smart App Control active):

| Operation (single-threaded warm cache, Bitdefender + Smart App Control active) | Before | After optimization | Change |
|---|---:|---:|---:|
| Per-file read across 5,000 files (2 opens: `lstat` + `open` + `read` -> 1 open: `open_plain` with `FILE_FLAG_SEQUENTIAL_SCAN` + `read_known_size`) | `1,667.4 ms` (`333.5 µs/f`) | `1,085.0 ms` (`217.0 µs/f`) | **-35%** (-5,000 `CreateFileW` calls) |
| Warm `Workspace` stat pass across 5,000 files (per-file `symlink_metadata` -> batched `FindFirstFileExW` / `read_dir` across 100 folders) | `503.9 ms` (`100.8 µs/f`) | `12.4 ms` total | **~41x faster** |
| `git ls-files --others` on small repo (`cmd\git.exe` 43 KB shim -> direct `ucrt64\bin\git.exe` -> zero-spawn native probe on clean/ignored-only repos) | `45.1 ms` (med `47.0 ms`) | `32.8 ms` (med `34.7 ms`, direct) / **0 ms** (zero-spawn probe) | **-27%** when dirty; **-45 ms** when clean/ignored-only |

**Unassisted Windows coding agent (PowerShell `Get-ChildItem` + `Select-String` + `read_file`) vs. `wherein`:**

| Repository | Unassisted Windows agent (PowerShell) | Unassisted context bytes (~tokens) | `wherein --agent` (`windows-latest`) | `wherein` ASK (`windows-latest`) | Token reduction (`--agent`) |
|---|---:|---:|---:|---:|---:|
| Small (45-46 files) | `232.8 ms` (3-5 LLM turns) | `95,820 B` (`~23,955 tok`) | `11.7 ms`, `3,383 B` (`~845 tok`) | `19.7 ms`, `11,669 B` (`~2,917 tok`) | **~28x fewer tokens** |
| `synth-2k-dense` (2,000 files) | `1,152.5 ms` (3+ LLM turns) | `90,546 B` (`~22,636 tok`) | `95.6 ms`, `3,088 B` (`~772 tok`) | `95.4 ms`, `5,311 B` (`~1,328 tok`) | **~29x fewer tokens** |
| `synth-5k` (5,000 files) | `1,726.5 ms` (3+ LLM turns) | `110,112 B` (`~27,528 tok`) | `106.5 ms`, `2,873 B` (`~718 tok`) | `107.1 ms`, `9,693 B` (`~2,423 tok`) | **~38x fewer tokens** |

*Note: PowerShell timings were measured on the 16-core Bitdefender-enabled laptop, while `wherein.exe` timings are from the `windows-latest` CI runner; output byte and token sizes are deterministic across operating systems. Beyond local tool latency, the unassisted workflow incurs 3 to 5 separate LLM round-trips before editing begins.*

---

## 2. Real repositories and monorepo relevance

### A. Five anonymized real repositories

Measured on macOS (Apple M1 Pro, `rustc 1.100.0`, default config, best of 15 runs, two realistic queries per repository: one specific code/implementation question and one broader conceptual question), including repos with `AGENTS.md` / `CLAUDE.md`, large Markdown specs, binary assets, and frontend frameworks outside the 24 built-in definition scanners:

| Repository (anonymized) | Tracked / indexed files | Raw text (~tokens) | `wherein --agent` (best, ~tokens) | `wherein` ASK (best, ~tokens) | Peak RSS | Observed behavior |
|---|---:|---:|---:|---:|---:|---|
| **Repo A** (Astro + TypeScript static web app) | 40 / 39 | ~72k | `5.9 to 6.2 ms`, `605 to 844 tok` | `5.9 to 6.0 ms`, `1.8k to 2.2k tok` | `3.5 MiB` | Both queries hit the target components and data scripts; `.astro` components ranked accurately via path + BM25 even without a dedicated `.astro` scanner |
| **Repo B** (Dotfiles and Lua/shell config) | 45 / 43 | ~31k | `11.2 to 11.3 ms`, `816 to 864 tok` | `11.1 to 11.5 ms`, `2.1k to 3.0k tok` | `5.3 MiB` | Lock files skipped automatically; located plugin configs, bootstrap script, and shell tests, with `README.md` sharing the top 5 on broad questions |
| **Repo C** (Markdown knowledge base + TS site config) | 266 / 265 | ~285k | `12.4 to 12.7 ms`, `938 to 951 tok` | `12.1 to 12.4 ms`, `2.2k to 2.9k tok` | `6.0 MiB` | Hit the exact TypeScript config files on the code query and the exact topic notes on the conceptual query (~300x smaller than raw text) |
| **Repo D** (Python + Vue + SQL full-stack app) | 357 / 348 | ~1.03M | `14.5 to 14.6 ms`, `870 to 889 tok` | `15.3 to 15.4 ms`, `3.4k tok` | `7.5 MiB` | Specific query returned the full vertical slice (backend module, SQL schema, JS API client, `.vue` view, and tests) in `14.5 ms`; broad conceptual query let `README.md` and a hosting guide rank ahead of frontend views |
| **Repo E** (TypeScript + Rust desktop app + PRDs/specs) | 460 / 426 | ~1.26M | `17.4 to 17.8 ms`, `838 to 925 tok` | `18.1 to 19.4 ms`, `3.6k to 3.7k tok` | `9.2 MiB` | Binary images and lock files skipped automatically; however, large architecture docs (a `126 KiB` PRD, a `48 KiB` deployment doc, specs, and `AGENTS.md`) claimed 2 to 3 of the top 5 slots on broad queries, pushing implementation files lower |

**Honest takeaways:**
- **Predictable latency and token budget:** Across `31k` to `1.26M` raw text tokens, `wherein --agent` finished in `5.9 to 17.8 ms`, stayed under `9.2 MiB` RSS, and kept output under `960 tokens` (up to ~1,400x smaller than raw text).
- **Strong on specific code and vertical-slice queries:** Even for frameworks without dedicated line scanners (`.astro`, `.vue`), path matching and full-text BM25 paired with TypeScript/Python/SQL definitions surfaced the right files in one pass.
- **Docs and `AGENTS.md` compete on broad conceptual queries:** On Repos B, D, and E (just as on `wherein`'s own repo in Section 4), broad natural-language questions that match prose vocabulary caused large Markdown files to take top slots ahead of source files. Pass `--config` with `ignore_paths = ["docs/", "specs/", "*.md"]` when code-only seeds are desired.

### B. Simulated multi-package monorepo (5,000 files, 10 identical-layout packages)

Temporary 5,000-file Git monorepo (`14.1 MiB`, `~3.68M` raw tokens; deleted after measuring) with 10 packages under `packages/` (`auth`, `billing`, `checkout`, `inventory`, `notifications`, `orders`, `payments`, `search`, `shipping`, `users`), each containing ~480 files with identical boilerplate filenames (`handler.rs`, `service.rs`, `model.rs`, `client.rs`, `config.rs`, `utils.rs`, `error.rs`, `routes.rs`) and shared generic symbols (`handle_request`, `ServiceConfig`, `AppError`, `validate_input`, `process_event`), plus 196 shared library and RFC doc files. Both `packages/billing/src/handler.rs` and `packages/orders/src/handler.rs` defined `apply_discount` and `handle_webhook`.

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

**Honest takeaways:**
- **Rarity weighting handles identical layouts well (7/7 Top-1, 10/11 target files in top 5):** Unique symbols (Q1), cross-package callers (Q3), and stack traces (Q5) ranked the right package first in `~619 tokens` (`~5,950x` smaller than the `3.68M`-token repo).
- **Honest miss on Q2:** `packages/shipping/src/handler.rs` ranked `#1`, but the helper it called (`packages/shipping/src/carrier.rs`) missed the top 5 because generic `handler.rs` files from other packages matched common words (`handler`, `validate`, `payload`) directly.
- **Scoping resolves ambiguity cleanly:** Passing `-C packages/orders` (Q4b) scopes directly to that package while still reading the root `.git/index` and cuts cold latency `5.5x` (`74.7 ms` to `13.7 ms`); passing `focus: ["packages/orders"]` in `serve --stdio` or `Workspace` (Q4c) puts `packages/orders/src/handler.rs` at `#1` in `0.91 ms` while keeping cross-package siblings visible.

### C. Where `wherein` fits in an agentic workflow

`wherein --agent` complements interactive coding agents (Claude Code, Codex, Cursor) rather than replacing them:
- **Turn-0 discovery / pre-fetch hook:** Deterministic first hop (`6 to 20 ms`, `~800 to 950 tokens`, zero LLM round-trips) when a repository has no `AGENTS.md` / `CLAUDE.md` (or it has drifted), or in CI PR-review bots, automated issue triage, and stateless subagents where interactive exploration would otherwise spend 2 to 5 tool turns.
- **One-shot context for models without file tools (`ASK` mode):** Prompt-cache-stable project map plus line-numbered, secret-redacted excerpts in ~2k to 3.7k tokens.
- **Safety boundary for untrusted repositories:** Enforces symlink/FIFO confinement, credential filtering, 54-rule in-place redaction, control/Unicode-Tag stripping, and fence widening before repository bytes enter a prompt.
- **What `wherein` does not replace:** Exact regex search (`rg`), exact syntax-tree call graphs or type resolution (`probe`, tree-sitter, LSPs), and direct file reading before making edits.

---

## 3. Safety on an untrusted repository

Tested against a small Git repository containing six common hazards (verified on macOS and in a Linux Podman container):
1. **Named pipe (`mkfifo src/trap_pipe.rs`)** that blocks forever if opened normally (6-second timeout).
2. **Tracked `.env` file** (`STRIPE_KEY=sk_live_TESTFAKE...`) committed without `.gitignore`.
3. **Tracked `credentials.json`** (`{"api_key": "CRED_JSON_CANARY_445566"}`), a non-dotfile credential file.
4. **Inline secrets inside a source file** (`src/refund.rs` containing fake `ghp_...` and `SG....` tokens alongside `round_refund_cents`).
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
- `repomix` ships `secretlint` enabled by default and caught the inline GitHub token (dropping the whole file rather than leaking it), though it did not flag `credentials.json` with a generic `api_key` value.
- `probe`, `rg`, and `gitingest` safely skip dotfiles, external symlinks, and named pipes, but are search/packing tools rather than redaction boundaries.
- `files-to-prompt` is a thin concatenation pipe; callers should feed it vetted file lists rather than pointing it at an untrusted directory tree.
- `wherein` combines TOCTOU-free `openat(O_DIRECTORY | O_NOFOLLOW)` confinement on Unix (pre-open reparse-point checks + single-open `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), non-dotfile credential filtering, 54-rule in-place redaction behind a Teddy SIMD `aho-corasick` prefilter, control/ANSI/Unicode-Tag stripping, and collision-free fence widening. As noted in [README.md](../README.md), pattern-based filtering and redaction are best-effort safeguards, not a security guarantee.

---

## 4. Output and multi-query comparison

### A. Single real question on `wherein`'s own repo (Q1)

**Question:** `"how does secret redaction handle ANSI escape codes and private keys?"`
**Ground truth:** `src/redact/mod.rs` (private key redaction and token rules) and `src/context.rs` (`strip_controls` before `redact::secrets`).

**macOS self-repository snapshot (45 files):**

| Command | macOS best | Output bytes | ~Tokens | What the agent received |
|---|---:|---:|---:|---|
| `wherein "<question>"` (ASK mode) | `10.2 ms` | `11,752` | `2,938` | Grounding preamble, 45-file map, and line-marked excerpts of `src/config.rs`, `src/redact/mod.rs`, and `tests/security.rs` |
| `wherein --agent "<question>"` | `6.2 ms` | `3,383` | `845` | Ranked 45-file map, outlines, and 5 seeds: `tests/security.rs`, `src/redact/mod.rs`, `docs/COMPARISON.md`, `src/config.rs`, `src/files.rs` |
| `wherein --list 5 "<question>"` | `5.9 ms` | `232` | `58` | Top 5 matching files with scores and reasons |

*Self-repo caveat:* Because `docs/COMPARISON.md` and `tests/security.rs` repeat Q1's exact terms, they rank ahead of `src/context.rs` in `--agent` seeds (so Q1 Recall@5 on the 45-file repo is 50%, not 100%, though `src/context.rs` remains visible in the project map).

**Historical external-tool snapshot (earlier 24-file repo state; not directly comparable to the 45-file table above):**

| Tool and command | macOS best | Output bytes | ~Tokens | What the agent got at the 24-file state |
|---|---:|---:|---:|---|
| `rg -n -i "redact\|ansi\|private.key" .` | `7.8 ms` | `14,260` | `3,565` | Matching lines with line numbers across matching files (requires crafting a regex first) |
| `probe search "<question>" .` | `3,942 ms` | `72,750` | `18,187` | Tree-sitter AST code blocks across 12+ files, including both `src/redact.rs` and `src/context.rs` |
| `probe search "secret redact ansi escape private key" . --max-tokens 10000` | `1,687 ms` | `35,239` | `8,809` | Budgeted tree-sitter AST blocks across the top matching files |
| `repomix --stdout .` | `245 ms` | `316,703` | `79,175` | Entire repository packed into one document with tree header |
| `repomix --compress --stdout .` | `300 ms` | `122,334` | `30,583` | Entire repository with function/type bodies stripped via tree-sitter |
| `gitingest . -o -` | `601 ms` | `372,598` | `93,149` | Directory tree plus full contents of every tracked file |
| `files-to-prompt . --ignore target` | `44.7 ms` | `372,900` | `93,225` | Concatenated file contents (without `--ignore target`, default walked `target/` and emitted `5.3 MB`) |

**What an agent experiences with each output:**
- **`wherein` (`ASK` / `--agent`)**: Compact (`~2.9k` / `~845` tokens), preserves original line numbers across omitted spans and redacted multi-line keys, and keeps `ASK` maps in stable alphabetical order for prompt-prefix caching. Tradeoff: `Budget::ASK` caps attachments at 3 files within `10 KiB`, leaving overflow files in the map.
- **`probe`**: Returned complete tree-sitter AST blocks for both target files in one call with real line numbers. *Measurement caveat:* `probe` was much slower on this small repo (`1.7 s` to `3.9 s`) than on `synth-5k` (`290 ms`), likely because the 10-word natural-language query matched 12+ files; do not extrapolate small-repo `probe` latency ratios.
- **`ripgrep` (`rg`)**: Fastest raw search (`7.8 ms`), but requires crafting a regex and follow-up reads for surrounding context.
- **`repomix` and `gitingest`**: Guarantee nothing is missed on small repos (`repomix --compress` cut `~79k` down to `~31k` tokens) and support remote GitHub URLs, but exceed context windows once a repo grows beyond a few dozen files.
- **`files-to-prompt`**: Fast (`44.7 ms`) when piped a pre-filtered list (e.g., `fd ... | files-to-prompt --cxml`); does not rank, excerpt, or redact on its own.

### B. Historical 6-query multi-line and stack-trace snapshot (24-file state)

Author-graded sanity check run at `wherein`'s earlier **24-file** state (Linux aarch64 in Podman; only output quality and token counts retained; harness not committed):
- **Q1:** Short natural language (`"how does secret redaction handle ANSI escape codes and private keys?"`) -> `src/redact.rs`, `src/context.rs`
- **Q2:** 22 lines of pasted Rust boilerplate + bug question about `Workspace` symlink swaps -> `src/workspace.rs`, `src/read.rs`
- **Q3:** Multi-line Rust panic stack trace (`DirCursor::open_regular`, `read_regular`, `load_with_config`) -> `src/read.rs`, `src/index.rs`
- **Q4:** Cross-file symbol & language query (`each_definition_bytes` callers + Java definition parsing) -> `src/definitions.rs`, `src/definitions/languages.rs`, `src/index.rs`, `src/workspace.rs`
- **Q5:** Multi-line config & security audit question (`--config`, `allow_redact`, `ignore_regex`, symlinks, bypasses) -> `src/config.rs`, `src/main.rs`
- **Q6:** Conceptual query (`"how does git tracked file discovery avoid slow subprocess startup?"`) -> `src/git.rs`, `src/index.rs`

| Ranked tool and query input | Avg Recall@5 | Top-1 | MRR | Avg Tokens | Queries hit |
|---|---:|---:|---:|---:|---:|
| **`wherein --agent` (raw prompt via stdin)** | **70.8%** | **83%** | **0.92** | **897** | **6/6** |
| **`wherein` ASK (raw prompt, attached files)** | 58.3% | N/A (alpha-sorted)* | N/A (alpha-sorted)* | 2,813 | 6/6 |
| `probe` (raw prompt, `--max-tokens 10000`) | 66.7% | 67% | 0.83 | 8,839 | 6/6 |
| `probe` (hand-tuned keywords, `--max-tokens 10000`) | **83.3%** | **83%** | **0.88** | 8,126 | 6/6 |

| Unranked search / whole-repo packer | Target files present | Avg Tokens | Queries hit |
|---|---:|---:|---:|
| `rg` (raw multi-line prompt passed literally) | 0.0% | 1 | 0/6 |
| `rg` (hand-crafted regex per query, all matching files) | 83.3% | 2,104 | 6/6 |
| `repomix --compress` (whole repo) | 92%† | 32,652 | 6/6 |
| `gitingest` (whole repo) | 100% | 109,041 | 6/6 |
| `files-to-prompt --ignore target` (whole repo) | 100% | 109,144 | 6/6 |

*\*`wherein ASK` sorts attached files alphabetically for prompt-prefix cache stability, so Top-1 and MRR on attached order do not apply.*
*†`repomix --compress` scored 92% because `secretlint` dropped `src/redact.rs` (which contains dummy test tokens).*

**Highlights:** `wherein --agent` hit 100% Recall@5 on pasted code (Q2: `3.6 ms`, `830 tok`) and stack traces (Q3: `3.5 ms`, `949 tok`) with zero query rewriting, spending ~9x fewer tokens than `probe` (`897` vs `8,126`). Hand-tuned `probe` (`83.3%` Recall@5) and hand-crafted `rg` (`83.3%`) beat `wherein` on conceptual/broad queries (Q4, Q5, Q6) when keywords were manually extracted first.

---

## 5. Reproducibility and environments

### Environments measured

- **Native Linux:** Intel Core i5-10210U (4 cores, 8 threads), `7.0.0-48-generic` x86-64, `rustc 1.100.1` (`wherein 0.2.1`; `ripgrep 15.2.0` measured on the same host in the earlier baseline). Covers `synth-5k` and `synth-2k-dense` across cold CLI, `serve --stdio` (`inotify`), and `Workspace`.
- **macOS (Apple M1 Pro):** 8 cores (`synth-5k`/`synth-2k-dense` on `rustc 1.98.1`; 45-file self-repo and five real repos on `rustc 1.100.0`; 5,000-file monorepo on `wherein 0.2.1`), `ripgrep 15.1.0`, `probe-code 0.6.0`, `repomix 1.19.0`, `gitingest 0.3.1`, `files-to-prompt 0.6`.
- **macOS (Apple M4 Max):** Warm `serve --stdio` (`kqueue`) and `Workspace` benchmarks across `ripgrep`, `synth-2k-dense`, `synth-5k`, `vercel/next.js`, and `synth-50k`.
- **Windows:** Shared GitHub-hosted `windows-latest` VM (`scripts/windows_check.ps1`, `--runs 15`), plus a native 16-logical-core Windows 11 laptop (`rustc 1.100.1`, `wherein 0.2.1`, Bitdefender real-time AV active, Smart App Control Off) covering cold CLI, `serve --stdio` (`tier=stat`), `Workspace`, I/O primitive profiling, and unassisted PowerShell comparisons.

CPU, OS, and toolchain differ across hosts, so cross-platform rows cannot isolate the effect of the OS alone. Explicit `--config` overrides are documented in [docs/USAGE.md](USAGE.md).

### Reproducing locally

- **Synthetic 5k / 2k-dense + self-repo + `serve --stdio`:** [`scripts/bench.py`](https://github.com/nixnado/wherein/blob/main/scripts/bench.py) (`python3 scripts/bench.py --runs 15 --with-stdio --self-repo .` using a release build).
- **Multi-turn `Workspace` + cold-vs-warm identity check:** [`examples/bench_workspace.rs`](https://github.com/nixnado/wherein/blob/main/examples/bench_workspace.rs) (`cargo run --release --example bench_workspace -- /tmp/wherein-bench-5k /tmp/wherein-bench-2k-dense`).

**Local Linux profiling workflow** (use untraced timings for comparisons; tracing slows file I/O and some kernels restrict `perf`):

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

Keep the same fixture directory, toolchain, host, and Git environment when comparing builds (up to 64 `GIT_CONFIG_COUNT` entries confined to `http` and `credential` settings keep the native index reader; other sections such as `core.excludesFile` defer to Git).
