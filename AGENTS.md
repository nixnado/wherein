# AGENTS.md

Instructions and engineering invariants for AI agents and contributors working on `wherein`.

## Project overview

`wherein` is a standalone Rust CLI and library crate (Edition `2024`, MSRV `1.98`, Apache-2.0) that finds the files of a repository relevant to a prompt — scaling smoothly from small repos to 100k+ file monorepos — and produces safe, budgeted context for a language model or coding agent.

### Module map

| File | Responsibility |
|---|---|
| `src/lib.rs` | Public library API (`gather`, `gather_focused`, `gather_with_config`, `rank`, `rank_focused`, `rank_with_config`, `rank_report_with_config`, `Budget`, `Files`, `Selection`, `Ranked`, `RankReport`, `Error`) |
| `src/main.rs` | CLI (`wherein`, links only `libSystem` / `libiconv` on macOS), argument parsing, `--config`, `serve --stdio [--config <file>]` foreground NDJSON session, bounded 64 KiB `stdin` prompt support (draining up to 64 MiB), JSON/text output |
| `src/config.rs` | Explicit-only TOML-subset config parser (`Config`, `ConfigError`), safe `read_file_text` loader, additive path exclusions, span-aware custom redaction and exact-span `allow_redact` |
| `src/git.rs` | Binary `.git/index` reader (v2/v3/v4, SHA-1, up to 1 GiB) overlapped with `git ls-files --others` (`core.fsmonitor=false`, `core.untrackedCache=false`), skipping the serial untracked probe above 8,000 tracked files so Git overlaps with parallel indexing |
| `src/files.rs` | Path validation, built-in credential path blocking, lock/minified/snapshot/build-dir filtering, capless scaling (10,000,000-file OOM safety ceiling, priority + folder-balanced `select_bounded_to`) |
| `src/read.rs` | Confined parallel file reading (`RootDir`/`DirCursor` via `openat(O_DIRECTORY \| O_NOFOLLOW)` and `O_NOFOLLOW \| O_NONBLOCK` on Unix, plus confined macOS `O_EVTONLY` opens for `kqueue`, pre-open reparse-point checks on Windows), deterministic `MAX_FILE_BYTES` (256 KiB per file), macOS I/O thread cap (`MAX_IO_THREADS = 6`), guided self-scheduling (`parallel_filter_map_indexed`, `parallel_filter_map_io_with_arenas`) |
| `src/definitions.rs` & `src/definitions/languages.rs` | Zero-regex hand-written byte line scanners for 24 language families (verified against reference regexes in tests) |
| `src/index.rs` | Single-pass parallel indexing into per-worker contiguous `u64` arenas (`SourceIndex`, `U64Span`) without keeping file text in memory |
| `src/rank/` (`mod.rs`, `stem.rs`, `query.rs`, `scan.rs`, `graph.rs`) | Plural stemming & tokenization (`stem.rs`), prompt term extraction & prefix masks (`query.rs`), raw-byte SWAR/unrolled scanner with L1 `SeenTable` and sparse `Frequencies` (`scan.rs`), unified compact radix-indexed link graph (`graph.rs`), BM25 & reason selection (`mod.rs`) |
| `src/inv_index.rs` | Compact in-memory SoA inverted index (`BaseIndex` + `InvertedIndex`, zero disk I/O): bytewise sorted `field` index, 64-shard varint `content` BM25 index, CSR undirected/directed symbol link graph, lazy top-K reason reconstruction, exact symbol-graph compaction on definition edits, and bounded-RAM build/compact abort (`build_from_paths_bounded`, `compact_bounded`) |
| `src/workspace.rs` | Stat-validated in-memory multi-turn session cache (`Workspace`) backed by `InvertedIndex` with explicit `with_max_memory_bytes` / `memory_bytes` and transparent cold fallback (never writes to disk) |
| `src/watch.rs` | Synchronous inline OS watchers (`#[cfg(all(feature = "cli", unix))]`): macOS confined `kqueue` (`O_EVTONLY \| O_NOFOLLOW \| O_CLOEXEC`, ~15 µs drain, default 64k global vnode budget) and Linux native `rustix::fs::inotify` directory watcher (~10 µs drain), falling back cleanly to parallel stat-validated reconciliation above budget or on Windows |
| `src/stdio.rs` | Foreground persistent NDJSON session (`wherein serve --stdio [--config <file>]`, `#[cfg(feature = "cli")]`): startup-only config, bounded 256 KiB request lines, in-memory LRU up to 8 repos bounded by global `WHEREIN_MAX_RAM_MIB` (default 512 MiB) with cold fallback, synchronous inline OS watcher on Unix (stat fallback on Windows), zero disk writes, exits cleanly on stdin EOF |
| `src/excerpt.rs` | Budgeted file excerpting with exact omitted line ranges (`[... lines X-Y not shown ...]`) |
| `src/context.rs` | Prompt assembly, ANSI/control/Unicode-Tag/Bidi stripping before redaction, collision-free fence widening (`fence_for_file`) |
| `src/redact/` (`mod.rs`, `scanners.rs`) | 34 built-in secret redaction rules: 30 fixed-shape rules gated by a single-pass Teddy SIMD `aho-corasick` prefilter + lazy `OnceLock<Regex>` (`mod.rs`), plus zero-regex prefilters and scanners for bare Bearer, code-aware sensitive assignments (snake/camel/Pascal keys), quoted keys in calls/hashes/subscripts, and markup elements (`scanners.rs`) |
| `tests/` (`ranking.rs`, `security.rs`, `workspace.rs`, `config.rs`, `cli.rs`, `stdio.rs`, `common/mod.rs`) | Focused end-to-end integration test suites covering ranking, security boundaries, `Workspace` caching/memory bounds, `--config`, CLI contracts, and foreground `serve --stdio` freshness, confinement, and zero-disk-writes invariants |

---

## Hard invariants (never weaken or break)

### 1. Code safety and licensing
- `#![forbid(unsafe_code)]` is enforced in `Cargo.toml` (`[lints.rust] unsafe_code = "forbid"`). Never introduce `unsafe`.
- `#![warn(missing_docs)]` is enabled on the library crate. Every public item must have rustdoc comments that pass `RUSTDOCFLAGS="-D warnings" cargo doc`.
- Every `.rs` file in `src/` and `tests/` must begin on line 1 with `// SPDX-License-Identifier: Apache-2.0`.
- Keep the library build working with both `--all-features` and `--no-default-features` (no `serde` / `serde_json` dependency in library-only mode).

### 2. Security boundaries
- **Confined file reading:** Only regular files inside the canonical project root may be opened. Never follow symlinks or NTFS junctions, never open FIFOs/pipes/devices (`O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` check), and verify parent directories via `DirCursor` (`openat(O_DIRECTORY | O_NOFOLLOW)` on Unix) on every indexing pass, cached `Workspace` turn, and `reread_text` pass (never path-based check-then-open on Unix).
- **Never trust repo-local configuration:** Never auto-load `.wherein.toml` or `wherein.toml` from inside a scanned repository. Always pass `-c core.fsmonitor=false -c core.untrackedCache=false` when spawning `git`.
- **Config loading limits:** `Config::from_file` must refuse symlinks, pipes, devices, NUL bytes, and files > `64 KiB`. Keep list lengths capped (`64` per section) and user regexes bounded (`1 MiB` NFA + `1 MiB` DFA via `RegexBuilder`).
- **Additive exclusions and exact-span allowlists:** User `ignore_paths`/`ignore_regex` may only exclude additional paths; they can never un-exclude built-in credential files (`.env`, `.pem`, `credentials.json`, etc.). `allow_redact` must accept exact literals only (never regexes) and only skip a redaction span when the allowed literal completely encloses it (`allow_start <= start && end <= allow_end`).
- **Strip controls before redaction:** Always strip ANSI CSI/OSC escapes, control chars, Unicode Tag smuggling (`U+E0000..=U+E007F`), zero-width invisibles, and Bidi overrides **before** running secret redaction so injected bytes cannot break `\b` word boundaries.
- **Collision-free fences:** File boundaries (`<<<FILE ...>>>` / `<<<END FILE>>>`) must widen automatically (`fence_for_file`) over both path and content, and `plain()` must reject `<`, `>`, control chars, and Unicode Tag/Bidi smuggling in paths so filenames cannot close or forge file boundaries.
- **Bounded inputs everywhere:** Keep hard size bounds on `.git/index` (`1 GiB`, preallocation bounded by `bytes.len() / MIN_INDEX_ENTRY_BYTES`), `.git/config` (`64 KiB`), config files (`64 KiB`), piped `stdin` prompts (`64 KiB`), `serve --stdio` NDJSON lines (`256 KiB` with streaming drain), `focus` lists (`1,024` entries, `4 KiB` each), query text (`16,000` chars head+tail), per-file reads (`256 KiB` deterministic cap; capless file count up to `10,000,000` OOM safety ceiling), and in-memory session RAM (`Workspace::with_max_memory_bytes` and `WHEREIN_MAX_RAM_MIB`, default `512 MiB` aggregate across up to `8` LRU repos in `serve --stdio`, falling back cleanly to stateless cold scans when exceeded).
- **Zero disk writes and zero background daemons (enforced mechanically in `make security`):** Neither the Rust library nor the CLI ever writes to disk, creates cache/socket/temp files, or spawns background processes. In `wherein serve --stdio [--config <file>]`:
  - `--config` is accepted only at CLI startup (never per-request `config_path` in NDJSON).
  - Never store raw file text inside the in-memory `InvertedIndex`.
  - Open every macOS `kqueue` watch descriptor (`O_EVTONLY | O_NOFOLLOW | O_CLOEXEC`) and every returned top-K file through a fresh confined `RootDir`/`DirCursor`, and verify canonical root identity `(dev, ino)` before reusing a cached repo.
  - Exit cleanly on `stdin` EOF with zero leftover processes or files.

### 3. Regex and redaction policy
- **Greedy vs. non-greedy:**
  - Use **greedy** quantifiers (`+`, `{N,}`) for single-token secrets (e.g., `\bACME-[A-Z0-9]{16,}\b`) so the entire token is redacted instead of leaking a trailing suffix.
  - Use **non-greedy** quantifiers (`*?`) for delimited multi-line blocks (e.g., `(?s)-----BEGIN ... PRIVATE KEY-----.*?(?:-----END ... PRIVATE KEY-----|\z)`) so two blocks in one file do not swallow legitimate code between them.
- **ASCII word boundaries:** Prefer `(?-u:\b)` inside regexes where ASCII boundaries suffice, to avoid Unicode DFA blowup.
- **Zero cold-path regex compilation:** Every fixed-shape redaction rule must have a mandatory literal marker in `PREFILTER_NEEDLES` (single-pass Teddy SIMD `aho-corasick`) and compile lazily via `OnceLock<Regex>` only when that marker appears. Short markers (`sk-`, `xox`, `eyJ`, `hf_`, `SG.`) must also pass word-boundary/length guards before compiling.
- **Reference equivalence tests:** Any hand-written byte scanner (definitions, hyphenated phrases, sensitive assignments, redaction prefilters) must keep a unit test proving byte-for-byte equivalence against its reference regex.

### 4. Performance boundaries
- Do not add heavy runtime dependencies (no C tree-sitter grammars, no Node/Python runtime calls, no external database/service). Keep `--no-default-features` lean (zero `serde`/`notify` dependencies).
- Keep cold-process (warm OS page cache) CLI latency competitive with raw `ripgrep` across 2k–50k file repos while indexing 100% of eligible files, and keep warm `serve --stdio` queries in sub-millisecond to ~10 ms across 2k–50k file repos with 100% cold parity.
- Keep `Workspace` warm queries and foreground `serve --stdio` responses bit-for-bit identical to cold `gather()`/`rank()`.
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

### Linux verification via Podman (matching Ubuntu CI)

Before opening a pull request or cutting a release, verify the exact locked build and tests on Linux:

```bash
podman run --rm -v "$(pwd):/src:ro" docker.io/library/rust:1.98-trixie bash -euo pipefail -c '
  cp -r /src /tmp/wherein && cd /tmp/wherein
  cargo test --all-features --locked
  cargo test --no-default-features --locked
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
  cargo build --release --locked
'
```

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
