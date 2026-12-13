# wherein

Finds the files of a project that a prompt or question is about, fast and without a persistent
index, and builds safe, budgeted context for a language model or coding agent: a map of the
project with what its files define, the likely places to start with stated reasons and, for models
that cannot read files themselves, excerpts of the best-matching files with omitted line numbers
marked.

## Why this exists

`wherein` came out of building a coding-agent harness where an agent needed the right files from a
repository based on the keywords in a prompt, without paying for a background indexer, without
dumping unrelated code into the context window, and without trusting the agent or the repository
blindly.

It is packaged as both a standalone CLI (`wherein`) and a Rust library with no `unsafe` code, so
it drops into an agent harness, an editor workflow or a shell pipeline. The test suite runs in CI on
Linux, macOS, and Windows (`ubuntu-latest`, `macos-latest`, `windows-latest`), and the benchmarks
below are measured on macOS, Linux (aarch64 via Podman), and Windows (`windows-latest` CI).

## Safety and honesty first

- **Credential and noise filtering**: Files that commonly hold secrets (`.env`, `*.env`, private
  keys, `.npmrc`, `.netrc`/`_netrc`, cloud and CLI configs (`.aws`, `.kube`, `kubeconfig.*`,
  `gh/hosts.yml`, `.m2`, `.terraformrc`, `.dev.vars`), keychains, `.tfvars`, `*.tfstate*`,
  service-account JSON like `*-sa.json` and `*adminsdk*.json`, token stores like `token.json`, and
  more), lock files, test snapshots (`.snap`), minified/compiled artifacts, and
  common build/dependency folders (`node_modules`, `target`, `.venv`, `dist`, `__pycache__`,
  `.next`, `.gradle`, etc.) are never read or listed, even if `.gitignore` misses them.
- **Confined file reading**: Only regular files inside the project root are opened: never symlinks
  or junctions, and never devices or pipes. On Unix (macOS and Linux), parent folders are walked
  step-by-step via `openat(O_DIRECTORY | O_NOFOLLOW)` so a folder swapped for a symlink cannot lead
  outside the project. On Windows, parent directory reparse points are checked before opening the
  file (best-effort without Unix `openat` directory handles, so a concurrent directory swap race is
  not prevented).
- **Output redaction and prompt hygiene**: 34 built-in redaction rules (PEM private keys,
  AWS/GitHub/GitLab/OpenAI/Anthropic/Slack/Google/npm/Stripe/PyPI/Hugging Face/SendGrid/Vault/DigitalOcean/Shopify/Postman/Twilio/Atlassian/Grafana/Linear/Doppler
  tokens, Google OAuth tokens, Stripe webhook secrets, JWTs, Slack and Discord webhooks,
  authorization headers, bare `Bearer` tokens, URL passwords, and code-aware sensitive values:
  assignments in snake, kebab, dotted, camelCase and PascalCase (`SECRET_KEY`, `dbPassword`,
  `AccountKey`, `pwd`), Go `:=` and Ruby `||=`, `String::from("...")`, quoted keys in calls,
  hashes and subscripts (`define('DB_PASSWORD', '...')`, `os.environ["API_KEY"] = "..."`,
  `'password' => '...'`), and markup such as `<password>...</password>`) replace matches with
  `[redacted]` across attached excerpts, the project map, outlines, and reasons, gated by
  a single-pass Teddy SIMD `aho-corasick` prefilter so clean files pay no regex compilation cost.
  ANSI escape codes, control characters, invisible Unicode Tag smuggling (`U+E0000..=U+E007F`),
  zero-width invisibles, and bidirectional overrides are stripped before redaction, and file
  boundary fences (`<<<FILE ...>>>`) automatically widen whenever a file contains matching delimiter
  text so file contents cannot close their own block.
- **Explainable and grounded**: Every suggested file carries the reason it was selected
  (e.g. `defines round_refund_cents`, `its path matches "refund"`, `mentions "backoff"`). Partial
  files mark omitted spans with their exact line numbers (`[... lines 7-140 not shown ...]`) and
  label each shown span with its line range (`[lines 141-180]`), so a model can cite real lines
  without extra tool calls. Default (`ASK`) mode also keeps the project map and attached
  files in stable path order so LLM prompt-prefix caches hit across turns.
- **Always fresh, local only**: `wherein` keeps no index on disk, makes no network requests, and
  reads live saved files on every run (including uncommitted edits and unignored untracked files).
  You decide what to do with the output.

## Install and CLI usage

```bash
cargo install wherein
```

Or install directly from Git or a local checkout:

```bash
cargo install --git https://github.com/nixnado/wherein
cargo install --path .
```

```bash
wherein where are refunds rounded
```

Complex multi-line prompts, compiler errors, stack traces, or pasted source code can be passed as
arguments or piped on `stdin` (retaining up to 64 KiB: the full input, or the first 32 KiB + last
32 KiB when longer, draining up to 64 MiB in bounded memory):

```bash
pbpaste | wherein --agent
cargo test 2>&1 | wherein --list 5
```

The context text goes to `stdout` and a concise summary goes to `stderr` (when attached to a
terminal), so it pipes cleanly into other tools or an agent harness:

```bash
wherein how does the retry backoff work | pbcopy
```

Options:

- `-C, --root <dir>`: Project directory (default: current directory). The CLI requires a Git
  repository (for non-Git folders, use the Rust library with `Files::Listed`); tracked files are
  read directly from `.git/index` while Git discovers unignored untracked files in parallel.
- `--config <file>`: Explicit TOML config file for extra path exclusions (`ignore_paths`,
  `ignore_regex`) and custom redaction rules (`redact_literals`, `redact_regex`, `allow_redact`).
  Never auto-loaded from inside the target repository. See
  [docs/USAGE.md](https://github.com/nixnado/wherein/blob/main/docs/USAGE.md) for examples and
  security rules.
- `--agent`: Map and up to five likely places to start (with reasons), with no file contents, for
  agents that read files themselves.
- `--list[=<n>]` / `-n, --limit <n>`: Print up to the top `n` matching files (default 10, omitting
  `0.00`-score non-matches) with their scores and reasons. Bare `--list <n>` treats `1..=100` as
  the count so queries like `--list 404 error handling` do not swallow HTTP status codes. Warns on
  `stderr` when a repository exceeds the 250,000-file cap.
- `--json`: Emit structured JSON instead of text.
- `serve --stdio [-C|--root <dir>] [--config <file>]`: Run a foreground persistent NDJSON session
  over `stdin`/`stdout` (exits on EOF; zero disk writes, zero background daemon). Keeps a compact,
  RAM-bounded in-memory inverted index (`WHEREIN_MAX_RAM_MIB`, default `512` MiB) with synchronous
  inline `kqueue`/`inotify` watching on macOS/Linux and stat-validated fallback on Windows, linked
  worktrees/external `.git`, or above the macOS vnode budget (`WHEREIN_KQUEUE_BUDGET`). Passing
  `--root <dir>` pins the session to one canonical repository root.
- `-h, --help`, `-V, --version`: Print usage or version.

For an external agent harness (Python, TypeScript, Go, or shell) that wants structured starting
points without reading full file bodies:

```bash
wherein --agent --json "where are refunds rounded"
```

```json
{
  "text": "This was attached from the project folder...",
  "map_bytes": 2410,
  "attached": [],
  "files": ["src/money.rs", "src/refund.rs"],
  "seeds": [
    { "path": "src/refund.rs", "reason": "defines round_refund_cents" }
  ]
}
```

## Library usage

Add `wherein` to your `Cargo.toml`. Disable default features (`default-features = false`) to use
the library without the CLI binary or JSON dependencies; enable `serde` if you want `Serialize` on
the result types.

```rust
use std::path::Path;

let root = Path::new(".");
let selection = wherein::gather(
    root,
    wherein::Files::Git,
    "where are refunds rounded",
    wherein::Budget::ASK,
)?;
for file in selection.attached() {
    println!("{} ({:?}, {} bytes)", file.path, file.shown, file.bytes);
}
let prompt = format!("{}\n\nWhere are refunds rounded?", selection.text());
```

- Pass `wherein::Files::Git` to overlap reading tracked files from `.git/index` with Git's
  untracked file discovery, or `wherein::Files::Listed(paths)` to supply your own relative file
  list.
- For multi-turn agent harnesses that ask repeated questions against the same repository, use
  `wherein::Workspace`. It keeps a compact, stat-validated in-memory inverted index (no file
  contents and nothing written to disk, optionally bounded via `with_max_memory_bytes` /
  `memory_bytes`) so unchanged files are not re-opened while edits, additions, deletions, and
  symlink swaps are detected automatically:

```rust
use std::path::Path;

let mut ws = wherein::Workspace::open(Path::new("."))?
    .with_max_memory_bytes(256 * 1024 * 1024);
let turn1 = ws.gather(wherein::Files::Git, "where are refunds rounded", wherein::Budget::AGENT)?;
let turn2 = ws.gather(wherein::Files::Git, "how does retry backoff work", wherein::Budget::AGENT)?;
```

- `wherein::rank` returns all project files ordered by relevance with their scores and reasons.
- `wherein::credential_like`, `wherein::project_files`, `wherein::open_read`, `wherein::git_files`,
  `wherein::has_link`, and `wherein::redact::secrets` are exported for harnesses that read or
  filter files themselves.

See [docs/USAGE.md](https://github.com/nixnado/wherein/blob/main/docs/USAGE.md) for the full CLI
and Rust library guide (options, JSON schemas, exit codes, custom budgets, `focus` paths,
`Workspace` sessions, and feature flags).

## How it works

1. **Overlapped file discovery**: With `Files::Git`, tracked paths are parsed directly from Git's
   binary index while Git looks for unignored untracked files in parallel.
2. **Single-pass parallel indexing**: Files are read across worker threads without storing file
   text in memory. Hand-written per-language line scanners extract definitions (functions, types,
   methods, headings, schemas, and keys) without compiling or invoking regexes or language parsers
   for Rust, TypeScript/JavaScript, Python, Go, Java, Kotlin, C#, C/C++, Swift, Ruby, PHP, Zig,
   Scala, Elixir, Lua, SQL, Protocol Buffers, GraphQL, Terraform/HCL, Shell, Nix, Markdown, TOML,
   and YAML (with full-text BM25 and window excerpts working on every other text language too).
3. **Tokenizing and scoring**: Query words are normalized and split into identifier terms
   (`tax_cents` → `tax_cent`, `tax`, `cent`; `read-only` → `read_only`) with URLs, stop words, and
   project extensions stripped. Files are scored on four signals: being named in the prompt, path
   and definition matches weighted by rarity, and full-text BM25. A single pass over raw file bytes
   uses 3-byte prefix bitmasks and an L1-resident generation-stamped deduplication table to count
   query term frequencies and collect identifier fingerprints. Two intent-driven adjustments then
   apply: test files score ×0.7 when the question is not about tests (so they stop crowding out
   the production code they cover), and when the question asks where something comes from, files
   whose names start with a read verb (`Get*`, `Find*`, `Select*`, `Fetch*`, `List*`, `Load*`)
   get +15 — the same magnitude as the focus-path boost. Both adjustments are applied identically
   by both the cold scan path and the cached inverted-index path, so they cannot drift apart.
4. **Active-set link propagation**: Files that define or reference rare names used by matching
   files receive a bounded neighbor boost computed strictly over the active matching set. Only
   files with direct evidence of their own are ever attached as file contents.

## Retrieval benchmark

A retrieval benchmark compared `wherein` against a grep/glob/read baseline on 25 questions across
three repositories the tool was not tuned on. Each question ran in a fresh agent session (model
`claude-sonnet-4-6`, effort low, 25-turn limit). Results below are paired means.

| Metric | wherein | grep only |
|---|---:|---:|
| Answer score | **0.94** | 0.82 |
| Unanswered (hit turn limit) | **0** | 3 |
| Tool calls | **5.5** | 8.5 (−35%) |
| Input tokens | **270k** | 353k (−23%) |
| Wall time | **62 s** | 72 s (−14%) |

On one additional repository (nine questions), `wherein` used 58% fewer tool calls and 42% fewer
input tokens versus CoCo's built-in semantic search (`tgrep`).

A separate benchmark on a fourth repository exposed four concrete retrieval failures that drove
the scoring changes in this release:

| Failure | Root cause | Fix |
|---|---|---|
| A "where does X come from?" question returned write-path files instead of the query that serves the data | Scoring had no concept of read vs. write path; the serving query ranked far below write-side code | Read-path boost: +15 to files whose names start with a read verb on provenance questions |
| A test file ranked #2 on every query and displaced production code | Test files repeat the names of the code they cover, so they match question terms well | Test-file weight: ×0.7 on test files when the question is not about tests |
| The correct file scored only 3 points below #2 but was not attached | Hard cutoff at exactly 3 files regardless of score gaps | Near-tie attach: up to 2 extra files if they score within 90% of the third |
| Agents made 2–4 extra `grep`/`sed` calls only to find line numbers to cite | Partial excerpts showed content but not the line numbers of what was shown | Line-number labels: each shown span now opens with `[lines N-M]` |

The read-path boost moved the correct serving query from rank #19 to #4. A control question that
was not a provenance question ranked identically to before. Warm-query time was 107 ms after vs
117 ms before — within noise.

The benchmark method, caveats, and per-repository numbers are in `bench/REPORT.md`.

## Performance

All numbers below are measured using the **default configuration** (no `--config` file; built-in
filters and 34 redaction rules). Passing an explicit `--config` file adds sub-millisecond startup
overhead for parsing and compiling user patterns (plus any regex matching cost on your custom
rules).

Measured on an Apple M1 Pro (8 cores, `rustc 1.98.1`) with cold process starts and files warm in
the OS page cache (not cold disk). Each time is the whole command, best of 15 runs (medians are
also printed by `scripts/bench.py`), for the question
`"where are refunds rounded and how does the retry backoff work"`. Peak memory is maximum resident
set size (`/usr/bin/time -l`, reported in MiB). `rg -i -c` (`ripgrep`) is shown only as a
lower-bound reference for scanning the same files on repos up to 5,000 files, not a like-for-like
comparison: `rg -c` only counts matching lines for four fixed words
(`rg -i -c 'refund|retry|backoff|round'`), while `wherein` reads `.git/index`, finds definitions,
links files, ranks them, redacts secrets, and builds budgeted output.

| Project | Files | Text read | `wherein` ASK | `wherein --agent` | Peak memory | `rg -i -c` |
|---|---:|---:|---:|---:|---:|---:|
| Synthetic, ~9.8 KB of code a file | 5,000 | 46.9 MiB (49.2 MB) | 54.4 ms | 54.0 ms | 9.9 MiB | 47.1 ms |
| Synthetic, ~20.7 KB of dense code a file | 2,000 | 39.6 MiB (41.5 MB) | 43.4 ms | 43.8 ms | 15.3 MiB | 28.7 ms |

The synthetic repository generator and benchmark runner are in the repository at
[`scripts/bench.py`](https://github.com/nixnado/wherein/blob/main/scripts/bench.py)
(`python3 scripts/bench.py`), and the `Workspace` warm-query benchmark is at
[`examples/bench_workspace.rs`](https://github.com/nixnado/wherein/blob/main/examples/bench_workspace.rs)
(`cargo run --release --example bench_workspace -- /tmp/wherein-bench-5k /tmp/wherein-bench-2k-dense`).

Synthetic repos are uniform and flatter the tool compared to messy real-world repositories: on
large or markdown-heavy real-world repos up to 5,000 files, expect ~70 to 190 ms cold-process
latency and ~13.5 to 25 MiB peak RSS because memory scales with the number of distinct identifier
names rather than raw file size (on `synth-2k-dense`, plural matching hits `retries` across 1,001
files and exercises the full radix-indexed link graph at 15.3 MiB RSS).

For repeated and follow-up queries without paying cold-process scan cost on every turn, `wherein`
supports two stateful in-memory session paths (both write nothing to disk and produce bit-for-bit
identical output to the stateless cold CLI):

- **Foreground `wherein serve --stdio` (macOS Apple M4 Max, default config, best of 15 runs, inline
  `kqueue` watcher):**
  - `ripgrep` (228 files): `7.9 ms` cold (`6.8 MiB` RSS) -> `0.26 ms` warm (`1.3 MiB` index RAM)
  - `synth-2k-dense` (2,000 dense files): `26.7 ms` cold (`10.4 MiB` RSS) -> `0.19 ms` warm (`27.5 MiB` index RAM)
  - `synth-5k` (5,000 files): `47.1 ms` cold (`10.5 MiB` RSS) -> `0.14 ms` warm (`13.8 MiB` index RAM)
  - `vercel/next.js` (35,526 files): `1,229 ms` cold (`66.6 MiB` RSS) -> `3.05 ms` warm (`36.8 MiB` index RAM)
  - `synth-50k` (50,000 files): `1,636 ms` cold (`63.7 MiB` RSS) -> `0.23 ms` warm (`75.2 MiB` index RAM)
- **In-process Rust `wherein::Workspace` (stat-validated on every call, no OS watchers, via
  `bench_workspace`, best of 15 runs, `identical: true`):**
  - **macOS (Apple M4 Max):** `ripgrep` `4.0 ms` cold -> `1.5 ms` warm (`Files::Listed`, `1.2 MiB`);
    `synth-5k` `42.5 ms` cold -> `6.9 ms` Q1 / `7.6 ms` Q2 (`Files::Git`; `5.2 ms` `Files::Listed`, `12.8 MiB`);
    `synth-2k-dense` `26.4 ms` cold -> `5.8 ms` Q1 / `6.6 ms` Q2 (`Files::Git`; `4.4 ms` `Files::Listed`, `27.1 MiB`).
  - **Linux (aarch64 in Podman, baseline `rustc 1.98.1`):** cold CLI finishes `synth-5k` in `28.5 ms` ASK
    (`28.2 ms` `--agent`) and `synth-2k-dense` in `35.8 ms` ASK (`37.2 ms` `--agent`), and this
    repo (45-file baseline) in `2.6 ms` with `--agent` (`6.6 ms` in ASK mode).
  - **Windows (`windows-latest` GitHub Actions runner, baseline best of 15 via `Windows benchmark` workflow):**
    cold CLI finishes `synth-5k` in `107.1 ms` ASK (`106.5 ms` `--agent`, `9.5 MiB` peak RSS, vs
    `102.0 ms` for `rg -i -c`), `synth-2k-dense` in `95.4 ms` ASK (`95.6 ms` `--agent`, `15.1 MiB`
    peak RSS, vs `87.8 ms` for `rg -i -c`), and `BurntSushi/ripgrep` v14.1.1 (203 files) in `19.9 ms`
    ASK (`19.1 ms` `--agent`, `6.2 MiB` peak RSS; `git ls-files --others` alone took `38.5 ms`).

## How it compares and where it fits

| Approach | Examples | Strength | Where `wherein` differs |
|---|---|---|---|
| Repo packers | `repomix`, `gitingest`, `files-to-prompt` | Pack whole repos into one prompt | Ranks and budgets per question, never dumps unrelated code, redacts secrets, marks omitted line spans |
| Tree-sitter repo maps / search | `probe`, Aider ports | AST-accurate symbol graphs and code blocks | Pure safe Rust (`#![forbid(unsafe_code)]`), ~2.4 MiB macOS binary, zero C grammars or persistent disk index, built-in symlink/credential/redaction boundary |
| Vector / semantic indexers | Embedding DBs, RAG tools | Match concepts without shared words | Zero disk index, no model downloads or background daemon, live freshness on uncommitted edits in tens of milliseconds (or sub-millisecond in `serve --stdio`) |
| Raw text search | `ripgrep` | Fastest exact regex search (unbounded file count) | Combines path, definition, BM25, and symbol-link ranking into prompt-ready budgeted context with stated reasons |

From an agentic implementation standpoint, `wherein` is designed as a fast, deterministic **first hop** rather than a replacement for reading files or running exact search:

- **Turn-0 discovery in agent harnesses:** Across five diverse real repositories (40 to 460 files, ~31k to 1.26M raw tokens), `wherein --agent` returned ranked maps, outlines, and five starting seeds in `6 to 18 ms` and `< 960 tokens` without extra LLM round-trips. This helps most in custom agent loops, CI reviewers, stateless subagents, or repositories without a maintained `AGENTS.md` / `CLAUDE.md`.
- **One-shot safe context (`ASK` mode):** When a model cannot call filesystem tools directly, `ASK` mode provides a prompt-cache-stable project map plus line-numbered, secret-redacted excerpts in ~2k to 3.7k tokens.
- **Untrusted-repository boundary:** Whether called as a CLI or embedded via `wherein::Workspace`, symlink/FIFO confinement, credential-file filtering, 34-rule redaction, and boundary-fence widening run automatically before repository text reaches a model.
- **Honest boundaries:** Interactive agents with a well-maintained `AGENTS.md` already have a strong high-level map; broad conceptual queries on doc-heavy repositories can let large Markdown specs or `README.md` files compete with source code unless filtered with `--config`; and once an agent knows the exact pattern or syntax structure it needs, `ripgrep` or an AST/LSP tool is the better fit.

For side-by-side outputs, cross-OS latency (macOS, Linux, and Windows CI), anonymized multi-repo evaluations, and untrusted-repo safety tests against `probe`, `ripgrep`, `repomix`, `gitingest`, and `files-to-prompt`, see
[docs/COMPARISON.md](https://github.com/nixnado/wherein/blob/main/docs/COMPARISON.md).

## Limits

- Definitions come from fast line scanners rather than full AST parsers, so unusual formatting can
  be missed. Ranking is lexical (identifiers and words), not semantic embeddings.
- Up to 250,000 files are indexed per run. When a repository has more than 250,000 eligible files,
  `wherein` prioritizes production source code over tests/configs and docs/fixtures and balances
  across folder buckets (rather than dropping the end of the alphabet), and reports the exact
  omitted count in the project map header, `Selection::omitted_files()`, `RankReport::omitted_files`,
  and a warning on `stderr` in all CLI modes (including `--list`).
- Files larger than 256 KiB are listed without reading their contents; binary files containing a
  NUL byte are skipped (neither listed nor read). Every readable file up to 256 KiB is read in full
  while total bytes read stay within the 256 MiB budget; if a repository exceeds 256 MiB of
  readable text, remaining files fall back to reading their first guaranteed prefix (clamped so
  total bytes read never exceed 256 MiB).
- Tracked source packages using plain names (such as rustfmt's `tests/target/`, CPython's
  `Lib/venv/`, coverage.py's `coverage/`), capitalized folders (`lib/Target/X86/...`), and source
  files whose names contain words like `password` or `secret` (`src/password_reset.py`) stay
  visible, while untracked build folders (`target/`, `dist/`, `coverage/`, `venv/`), unmistakable
  build subtrees (`target/debug/`, `target/release/`, `node_modules/`, `.venv/`, `coverage/lcov.info`),
  credential extensions (`.pem`, `.key`, `.tfvars`, `.p8`, `*.tfstate*`, `*.env`), dotfiles
  (`.env`, `.npmrc`, `credentials.json`), service-account JSON (`*-sa.json`), and secret
  data/config files (`secrets.yaml`, `db_password.txt`) remain blocked.

## Development

Common development tasks are wrapped in [Makefile](https://github.com/nixnado/wherein/blob/main/Makefile)
(run `make` or `make help` to list them):

```bash
make check          # Mega wrapper: lint, test, security, doc, and package checks
make test           # Unit, integration, and doc tests (all-features and library-only)
make lint           # Clippy (-D warnings) across all features and library-only mode
make security       # SPDX check, unsafe-forbid check, security tests, and cargo audit
make doc            # Build Rustdoc with warnings as errors
make package        # Verify crate file list and crates.io publish dry-run
make run Q="how does secret redaction work" ARGS="--list 5"
```

On Windows (no `make`), one PowerShell script runs formatting, Clippy, both test suites, rustdoc,
the release build, a non-UTF-8/CRLF stdin check, the synthetic and `Workspace` benchmarks, and
optionally a benchmark of one of your own repositories, then writes
`windows-diagnostics-report.txt` (environment, Defender and Git settings, timings, peak working set):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows_check.ps1 -ExtraRepo C:\path\to\a\repo
```

It needs Rust, Git and Python 3 on `PATH` (`ripgrep` is optional). For step-by-step instructions
(installing the tools, copying the project, getting fair timings and sending the report back), see
[docs/WINDOWS.md](https://github.com/nixnado/wherein/blob/main/docs/WINDOWS.md).

## Disclaimer

This software is provided **"as is"**, without warranty of any kind. Installing, integrating, and
running `wherein` is entirely at your own risk.

Credential path filtering and secret redaction rely on pattern matching and are **best-effort
safeguards, not a security guarantee**. Secrets in unfamiliar formats or file names can pass
through. Known gaps: a name that ends only in `key` (`STRIPE_KEY`, `cache_key`) is not treated as
sensitive, because most such names are not secrets; in Go and Ruby code only a quoted value after
`:=` or `||=` is redacted; and the paths in `--list` and JSON fields are printed as they are so
tools can open them (the prompt text redacts them). You are solely responsible for reviewing any context produced by `wherein` before sending
it to a language model, agent, or third-party service.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution
details.
