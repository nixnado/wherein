# AGENTS.md

Instructions and engineering invariants for AI agents and contributors working on `wherein`.

## Project overview

`wherein` is a standalone Rust CLI and library crate (Edition `2024`, MSRV `1.98`, Apache-2.0) that finds the files of a repository relevant to a prompt, fast and with zero persistent disk index, and produces safe, budgeted context for a language model or coding agent.

### Module map

| File | Responsibility |
|---|---|
| `src/lib.rs` | Public library API (`gather`, `gather_focused`, `gather_with_config`, `rank`, `rank_focused`, `rank_with_config`, `rank_report_with_config`, `Budget`, `Files`, `Selection`, `Ranked`, `RankReport`, `Workspace`, `Error`) |
| `src/main.rs` | CLI (`wherein`), argument parsing, `serve --stdio [--root <dir>] [--config <file>]`, `--config`, bounded 64 KiB `stdin` prompt support (draining up to 64 MiB), JSON/text output |
| `src/config.rs` | Explicit-only TOML-subset config parser (`Config`, `ConfigError`), additive path exclusions, span-aware custom redaction and exact-span `allow_redact` |
| `src/git.rs` | Binary `.git/index` reader (v2/v3/v4, SHA-1, 256 MiB cap) overlapped with `git ls-files --others` (`core.fsmonitor=false`, `core.untrackedCache=false`) |
| `src/files.rs` | Path validation, built-in credential path blocking, lock/minified/snapshot/build-dir filtering, priority + folder-balanced 250,000-file cap |
| `src/read.rs` | Confined parallel file reading and directory traversal (`RootDir`/`DirCursor` via `openat(O_DIRECTORY | O_NOFOLLOW)` and `O_NOFOLLOW | O_NONBLOCK` on Unix, pre-open reparse-point checks on Windows), shared 256 MiB `ReadBudget`, guided self-scheduling (`parallel_filter_map_indexed` / `parallel_filter_map_io`) |
| `src/definitions.rs` & `src/definitions/languages.rs` | Zero-regex hand-written byte line scanners for 24 language families (verified against reference regexes in tests) |
| `src/index.rs` | Single-pass parallel indexing without keeping file text in memory |
| `src/rank/` (`mod.rs`, `stem.rs`, `query.rs`, `scan.rs`, `graph.rs`) | Plural stemming & tokenization (`stem.rs`), prompt term extraction & prefix masks (`query.rs`), raw-byte SWAR/unrolled scanner with L1 `SeenTable` (`scan.rs`), hybrid active-set & compact radix-indexed link graph (`graph.rs`), BM25 & reason selection (`mod.rs`) |
| `src/inv_index/` (`mod.rs`, `build.rs`, `delta.rs`, `query.rs`, `tests.rs`) | Compact, RAM-bounded in-memory inverted index and CSR link graph with delta overlay and bit-for-bit cold parity (zero disk I/O) |
| `src/workspace.rs` | Stat-validated in-memory multi-turn session cache (`Workspace`) backed by `InvertedIndex` with `with_max_memory_bytes` / `memory_bytes` and cold fallback |
| `src/stdio.rs` | Foreground persistent NDJSON session (`wherein serve --stdio`), LRU multi-repo cache bounded by `WHEREIN_MAX_RAM_MIB`, optional `--root` pinning, 256 KiB request / 64 MiB drain caps |
| `src/watch.rs` | Inline synchronous Unix filesystem watchers (`kqueue` on macOS, `inotify` via `/proc/self/fd` on Linux) using confined `openat(O_DIRECTORY | O_NOFOLLOW)` traversal, falling back to stat reconciliation on external `.git` / vnode cap / Windows |
| `src/excerpt.rs` | Budgeted file excerpting with exact omitted line ranges (`[... lines X-Y not shown ...]`) |
| `src/context.rs` | Single-source-of-truth prompt assembly (`render_selection`, `render_ask_map`), ANSI/control/Unicode-Tag/Bidi stripping before redaction, collision-free fence widening (`fence_for_file`) |
| `src/redact/` (`mod.rs`, `scanners.rs`) | 76 built-in secret redaction rules: 58 fixed-shape rules gated by a single-pass Teddy SIMD `aho-corasick` prefilter + lazy `OnceLock<Regex>` (`mod.rs`), plus zero-regex prefilters and scanners for bare Bearer, code-aware sensitive assignments (snake/camel/Pascal keys), quoted keys in calls/hashes/subscripts, YAML block scalars, markup elements, header values, declarations with a type or size, defaults, calls, name/value pairs, SQL passwords, `#define`/`ENV`/`setx` lines, command-line flags, `curl -u` and database client passwords (`scanners.rs`); every scanner must stay linear on hostile repetition |
| `tests/` (`ranking.rs`, `security.rs`, `workspace.rs`, `stdio.rs`, `config.rs`, `cli.rs`, `common/mod.rs`) | Focused end-to-end integration test suites covering ranking, security boundaries, `Workspace` caching, `serve --stdio` sessions, `--config`, and CLI contracts |

---

## Hard invariants (never weaken or break)

### 1. Code safety and licensing
- `#![forbid(unsafe_code)]` is enforced in `Cargo.toml` (`[lints.rust] unsafe_code = "forbid"`). Never introduce `unsafe`.
- `#![warn(missing_docs)]` is enabled on the library crate. Every public item must have rustdoc comments that pass `RUSTDOCFLAGS="-D warnings" cargo doc`.
- Every `.rs` file in `src/` and `tests/` must begin on line 1 with `// SPDX-License-Identifier: Apache-2.0`.
- Keep the library build working with both `--all-features` and `--no-default-features` (no `serde` / `serde_json` dependency in library-only mode).

### 2. Security boundaries
- **Confined file reading and watching:** Only regular files inside the canonical project root may be opened. Never follow symlinks or NTFS junctions, never open FIFOs/pipes/devices (`O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` check), and verify parent directories via `DirCursor` / `openat(O_DIRECTORY | O_NOFOLLOW)` on Unix across every indexing pass, cached `Workspace` turn, `reread_text` pass, and `watch.rs` directory traversal (never path-based check-then-open on Unix). Never open OS watches on external `.git` `gitdir:` or `commondir` targets outside canonical `root`; fall back to stat-validated reconciliation instead. The only optional watch opened outside `root` is a single regular-file watch (`O_NOFOLLOW`, `S_ISREG`) on the user's own global Git excludes file (`core.excludesFile` / `~/.gitignore_global`), never its parent directory (`$HOME`).
- **Zero disk writes and zero background daemons:** Non-test `src/` must never write cache files, sockets, lockfiles, or spawn background daemons (enforced in `make security`). `serve --stdio` is foreground-only over stdin/stdout and exits on EOF.
- **Never trust repo-local configuration:** Never auto-load `.wherein.toml` or `wherein.toml` from inside a scanned repository. Always pass `-c core.fsmonitor=false -c core.untrackedCache=false` when spawning `git`.
- **Config loading limits:** `Config::from_file` must refuse symlinks, pipes, devices, NUL bytes, and files > `64 KiB`. Keep list lengths capped (`64` per section) and user regexes bounded (`1 MiB` NFA + `1 MiB` DFA via `RegexBuilder`).
- **Additive exclusions and exact-span allowlists:** User `ignore_paths`/`ignore_regex` may only exclude additional paths; they can never un-exclude built-in credential files (`.env`, `.pem`, `credentials.json`, etc.). `allow_redact` must accept exact literals only (never regexes) and only skip a redaction span when the allowed literal completely encloses it (`allow_start <= start && end <= allow_end`).
- **Strip controls before redaction:** Always strip ANSI CSI/OSC escapes, control chars, Unicode Tag smuggling (`U+E0000..=U+E007F`), zero-width invisibles, and Bidi overrides **before** running secret redaction so injected bytes cannot break `\b` word boundaries.
- **Collision-free fences:** File boundaries (`<<<FILE ...>>>` / `<<<END FILE>>>`) must widen automatically (`fence_for_file`) over both path and content, and `plain()` must reject `<`, `>`, control chars, and Unicode Tag/Bidi smuggling in paths so filenames cannot close or forge file boundaries.
- **Bounded inputs everywhere:** Keep hard size bounds on `.git/index` (`256 MiB`, preallocation bounded by `bytes.len() / MIN_INDEX_ENTRY_BYTES`), `.git/config` (`64 KiB`), native untracked probe (`4,096` dirs), config files (`64 KiB`), piped `stdin` prompts (`64 KiB`), `serve --stdio` NDJSON lines (`256 KiB` request, `64 MiB` oversized drain cap), query text (`16,000` chars head+tail), and per-file reads (`256 KiB` / `256 MiB` total / `250,000` files).

### 3. Regex and redaction policy
- **Greedy vs. non-greedy:**
  - Use **greedy** quantifiers (`+`, `{N,}`) for single-token secrets (e.g., `\bACME-[A-Z0-9]{16,}\b`) so the entire token is redacted instead of leaking a trailing suffix.
  - Use **non-greedy** quantifiers (`*?`) for delimited multi-line blocks (e.g., `(?s)-----BEGIN ... PRIVATE KEY-----.*?(?:-----END ... PRIVATE KEY-----|\z)`) so two blocks in one file do not swallow legitimate code between them.
- **ASCII word boundaries:** Prefer `(?-u:\b)` inside regexes where ASCII boundaries suffice, to avoid Unicode DFA blowup.
- **Zero cold-path regex compilation:** Every fixed-shape redaction rule must have a mandatory literal marker in `PREFILTER_NEEDLES` (single-pass Teddy SIMD `aho-corasick`) and compile lazily via `OnceLock<Regex>` only when that marker appears. Short markers (`sk-`, `xox`, `eyJ`, `hf_`, `SG.`) must also pass word-boundary/length guards before compiling.
- **Reference equivalence tests:** Any hand-written byte scanner (definitions, hyphenated phrases, sensitive assignments, redaction prefilters) must keep a unit test proving byte-for-byte equivalence against its reference regex.

### 4. Performance boundaries
- Do not add heavy runtime dependencies (no C tree-sitter grammars, no Node/Python runtime calls, no disk index).
- Keep cold-process (warm OS page cache) CLI latency competitive with raw `ripgrep` (~10 to 55 ms on macOS, ~26 to 37 ms on the native Linux i5-10210U synthetic baseline, best of 15; real-world repos up to 5,000 files typically run ~70 to 190 ms with ~13 to 25 MiB peak RSS depending on file count and identifier vocabulary).
- Keep `Workspace` warm queries stat-validated and bit-for-bit identical to cold `gather()`/`rank()`.
- Benchmark every performance change before and after on real and synthetic repos; discard changes that do not measurably improve latency or memory.
- Keep `Cargo.toml` release profile (`lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`).
- Always note in docs that published benchmarks reflect the **default configuration** (no `--config` file).

---

## Build, test, and Makefile commands

Run `make` or `make help` to see all targets:

```bash
make fmt        # cargo fmt
make lint       # cargo clippy (-D warnings) for --all-features and --no-default-features
make test       # cargo test for --all-features and --no-default-features (unit + integration + doc)
make security   # unsafe_code=forbid, SPDX header check on all .rs files, security tests, cargo audit
make doc        # RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
make package    # cargo package --allow-dirty --list and cargo publish --dry-run --allow-dirty
make check      # Mega wrapper: lint + test + security + doc + package
make release    # Optimized release binary (target/release/wherein)
make run Q="how does ranking work" ARGS="--agent"
```

### Linux verification from Linux, macOS or Windows

Before opening a pull request or cutting a release, verify the locked build and tests on Linux.
On Linux, run the four Cargo commands below directly from the repository root.

```bash
cargo test --all-features --locked
cargo test --no-default-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
cargo build --release --locked
```

From macOS or Windows, use [Podman](https://podman.io/docs/installation) for general Linux testing,
including these pre-PR and release checks. Start the Linux guest with `podman machine start`
after initial setup. Run this example from the repository root in a POSIX shell, such as Bash
on macOS or WSL on Windows with Podman configured. Keep native macOS and Windows checks for
platform-specific behavior.

```bash
podman run --rm -v "$(pwd):/src:ro" docker.io/library/rust:1.98-trixie bash -euo pipefail -c '
  mkdir /tmp/wherein
  cd /src && tar --exclude=./target -cf - . | tar -xf - -C /tmp/wherein
  cd /tmp/wherein
  cargo test --all-features --locked
  cargo test --no-default-features --locked
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
  cargo build --release --locked
'
```

Use native Linux hosts for published Linux performance baselines. Record the CPU, architecture,
kernel, Rust version, fixture, run count, best and median. Use the default configuration and
a warm OS page cache. Keep container timings separate from published results.

---

## Pre-PR and CI checklist

GitHub Actions (`.github/workflows/ci.yml`) runs across `ubuntu-latest`, `macos-latest`, and `windows-latest` with `--locked`. Before pushing or opening a PR, verify every item below:

1. `cargo fmt --all -- --check` exits `0` with no formatting diffs.
2. `make lint` exits `0` (zero Clippy warnings under both `--all-features` and `--no-default-features`).
3. `make test` exits `0` (all unit, integration, and doc tests pass under both feature sets).
4. `make security` exits `0` (SPDX headers present on all `.rs` files, `unsafe_code = "forbid"`, and all redaction/confinement/config/adversarial tests pass; note `cargo audit` respects local Cargo `min-publish-age` settings).
5. `make doc` exits `0` with zero rustdoc warnings.
6. `make package` exits `0` and `cargo package --allow-dirty --list` contains only intended crate files (no stray scratch files, benchmarks, or credentials).
7. `Cargo.lock` is up to date so `--locked` CI runs succeed on Linux, macOS, and Windows.
8. Any new feature, flag, redaction rule, or security boundary has dedicated unit and integration tests (including negative/adversarial tests) and updated docs (`README.md`, `docs/USAGE.md`, and `docs/COMPARISON.md` where applicable).
