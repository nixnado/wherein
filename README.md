# wherein

Finds the files of a project that a prompt or question is about — with no persistent disk index, no
background daemon, and no arbitrary small file cap — and builds safe, budgeted context for a
language model or coding agent: a map of the project with what its files define, the likely places
to start with stated reasons and, for models that cannot read files themselves, excerpts of the
best-matching files with omitted line numbers marked.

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
  files mark omitted spans with their exact line numbers (`[... lines 7-140 not shown ...]`) so a
  model can still cite real lines. Default (`ASK`) mode also keeps the project map and attached
  files in stable path order so LLM prompt-prefix caches hit across turns.
- **Zero disk writes, zero background daemon**: `wherein` makes no network requests, spawns no
  background processes, and never writes anything to disk — neither inside the repository nor in
  any cache or temp directory. Single-shot CLI calls scan live files directly in-process. For
  multi-turn agent loops, both the Rust library (`wherein::Workspace`) and the foreground
  `wherein serve --stdio [--config <file>]` NDJSON session keep a compact, memory-bounded
  in-memory inverted index (never storing raw file text) and exit cleanly when the session ends.
  On macOS and Linux, `serve --stdio` uses synchronous inline OS watchers (`kqueue` `O_EVTONLY`
  within a 64k vnode budget on macOS; native `inotify` on Linux) and falls back cleanly to parallel
  stat-validated reconciliation above budget or on Windows. You decide what to do with the output.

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
  the count so queries like `--list 404 error handling` do not swallow HTTP status codes.
- `wherein serve --stdio [--config <file>]`: Foreground NDJSON session over stdin/stdout for agent
  harnesses, keeping a bounded in-memory inverted index (`WHEREIN_MAX_RAM_MIB`, default `512 MiB`)
  with synchronous OS-watcher freshness (zero disk writes, exits cleanly on stdin EOF).
- `--json`: Emit structured JSON instead of text.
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
  `wherein::Workspace`. It keeps a compact, stat-validated in-memory index (no file contents and
  nothing written to disk) so unchanged files are not re-opened while edits, additions, deletions,
  and symlink swaps are detected automatically:

```rust
use std::path::Path;

let mut ws = wherein::Workspace::open(Path::new("."))?;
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
   query term frequencies and collect identifier fingerprints.
4. **Active-set link propagation**: Files that define or reference rare names used by matching
   files receive a bounded neighbor boost computed strictly over the active matching set. Only
   files with direct evidence of their own are ever attached as file contents.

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

For repeated and follow-up queries in a single process using `wherein::Workspace`, unchanged files
are verified with `stat` instead of re-opened and scored through a compact in-memory inverted index
and CSR symbol link graph (`12.8 MiB` for 5,000 files, `65.5 MiB` for 50,000 files, never storing
raw file text or writing to disk). For non-Rust harnesses, `wherein serve --stdio` exposes the same
in-memory index with synchronous inline OS watchers (`kqueue` on macOS, `inotify` on Linux),
bringing warm queries down to `0.14–0.30 ms` on 220–5,000 files and `0.23–5.8 ms` on 35k–50k files
with bit-for-bit cold parity (see [docs/COMPARISON.md](https://github.com/nixnado/wherein/blob/main/docs/COMPARISON.md)
for full 15-run tables and attribution ablations). Measured via `bench_workspace` (best of 15 runs,
bit-for-bit identical output for both repeated Q1 and a distinct follow-up Q2):

- **macOS (Apple M4 Max, `rustc 1.100.1`):** `synth-5k` drops from `44.9 ms` cold in-process to
  `7.6 ms` warm on Q1 and `8.1 ms` on Q2 with `Files::Git` (`4.3 ms` with `Files::Listed`,
  `12.8 MiB` index RAM); `synth-2k-dense` drops from `28.1 ms` cold to `5.2 ms` on Q1 and `6.1 ms`
  on Q2 (`3.9 ms` with `Files::Listed`, `27.1 MiB`); `synth-50k` (all 50,000 files, 0 omitted)
  drops from `988.2 ms` cold to `77.2 ms` on Q1 and `82.0 ms` on Q2 (`48.8 ms` with
  `Files::Listed`, `65.5 MiB`).
- **macOS (Apple M1 Pro, earlier 5k baseline):** `synth-5k` dropped from `48.3 ms` cold to
  `14.2 ms` warm on Q1 and `17.4 ms` on Q2 (`11.5 ms` with `Files::Listed`).
- **Linux (aarch64 in Podman, `rustc 1.98.1`):** cold CLI finishes `synth-5k` in `28.5 ms` ASK
  (`28.2 ms` `--agent`) and `synth-2k-dense` in `35.8 ms` ASK (`37.2 ms` `--agent`), and this
  45-file repo in `2.6 ms` with `--agent` (`6.6 ms` in ASK mode). Warm `Workspace` queries drop to
  `7.4 ms` (Q1) / `11.9 ms` (Q2, `9.8 ms` with `Files::Listed`) on `synth-5k`, and `15.0 ms`
  (Q1) / `15.8 ms` (Q2, `14.3 ms` with `Files::Listed`) on `synth-2k-dense`.
- **Windows (`windows-latest` GitHub Actions runner, best of 15 via `Windows benchmark` workflow):**
  cold CLI finishes `synth-5k` in `107.1 ms` ASK (`106.5 ms` `--agent`, `9.5 MiB` peak RSS, vs
  `102.0 ms` for `rg -i -c`), `synth-2k-dense` in `95.4 ms` ASK (`95.6 ms` `--agent`, `15.1 MiB`
  peak RSS, vs `87.8 ms` for `rg -i -c`), this 45-file repo in `11.7 ms` `--agent` (`19.7 ms` ASK),
  and `BurntSushi/ripgrep` v14.1.1 (203 files) in `19.9 ms` ASK (`19.1 ms` `--agent`, `6.2 MiB`
  peak RSS; `git ls-files --others` alone took `38.5 ms`). Warm `Workspace` queries drop to
  `19.9 ms` (Q1) / `26.5 ms` (Q2, `23.1 ms` with `Files::Listed`) on `synth-5k`, and `27.9 ms`
  (Q1) / `32.5 ms` (Q2, `26.3 ms` with `Files::Listed`) on `synth-2k-dense` (`identical: true`).

## How it compares and where it fits

| Approach | Examples | Strength | Where `wherein` differs |
|---|---|---|---|
| Repo packers | `repomix`, `gitingest`, `files-to-prompt` | Pack whole repos into one prompt | Ranks and budgets per question, never dumps unrelated code, redacts secrets, marks omitted line spans |
| Tree-sitter repo maps / search | `probe`, Aider ports | AST-accurate symbol graphs and code blocks | Pure safe Rust (`#![forbid(unsafe_code)]`), ~2.0 MiB macOS / ~2.2 MiB Linux binary, zero C grammars or persistent index, built-in symlink/credential/redaction boundary |
| Vector / semantic indexers | Embedding DBs, RAG tools | Match concepts without shared words | No model downloads, external DB, persistent index, or background daemon; pure local lexical + symbol-graph ranking with immediate freshness on uncommitted edits |
| Raw text search | `ripgrep` | Fastest exact regex search | Combines path, definition, BM25, and symbol-link ranking into prompt-ready budgeted context with stated reasons; sub-millisecond to ~10 ms on 2k–50k file repos in foreground `serve --stdio` sessions |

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
- **No arbitrary small file cap**: `wherein` indexes eligible files without the earlier 5,000-file
  cap (bounded only by a 10,000,000-file OOM safety ceiling). Cold single-shot runs pack per-file
  identifiers into per-worker arenas and a compact radix definition table; multi-turn sessions
  (`Workspace::with_max_memory_bytes` and `WHEREIN_MAX_RAM_MIB`, default `512 MiB` in
  `serve --stdio`) drop the in-memory index and fall back to stateless cold scans if a repository
  exceeds the configured RAM cap. Nothing is ever written to disk.
- Files larger than 256 KiB are listed without reading their contents; binary files containing a
  NUL byte are skipped (neither listed nor read). Every readable file up to 256 KiB is read in full
  deterministically.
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
