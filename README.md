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
it drops into an agent harness, an editor workflow or a shell pipeline. It is developed and tested
on macOS; it builds for Linux and Windows, but has not been tested there yet.

## Safety and honesty first

- **Credential and noise filtering**: Files that commonly hold secrets (`.env`, private keys,
  `.npmrc`, cloud configs, keychains, `.tfvars`, and more), lock files, minified/compiled
  artifacts, and common build/dependency folders (`node_modules`, `target`, `.venv`, `dist`,
  `__pycache__`, `.next`, `.gradle`, etc.) are never read or listed, even if `.gitignore` misses
  them.
- **Confined file reading**: Only regular files inside the project root are opened: never symlinks
  or junctions, never devices or pipes, and never through a directory swapped for a link leading
  outside the project.
- **Output redaction**: Values shaped like tokens, private keys, authorization headers, URL
  passwords, or sensitive key assignments are replaced with `[redacted]` in everything shown.
- **Explainable and grounded**: Every suggested file carries the reason it was selected
  (e.g. `defines round_refund_cents`, `its path matches "refund"`, `mentions "backoff"`). Partial
  files mark omitted spans with their exact line numbers (`[... lines 7-140 not shown ...]`) so a
  model can still cite real lines.
- **Local only**: `wherein` makes no network requests and sends nothing anywhere. You decide what
  to do with the output.

## Install and CLI usage

```bash
cargo install wherein
```

```bash
wherein where are refunds rounded
```

The context text goes to `stdout` and a concise summary goes to `stderr` (when attached to a
terminal), so it pipes cleanly into other tools or an agent harness:

```bash
wherein how does the retry backoff work | pbcopy
```

Options:

- `-C, --root <dir>`: Project directory (default: current directory). Must be inside a Git
  repository; tracked files are read directly from `.git/index` while Git discovers unignored
  untracked files in parallel.
- `--agent`: Map and up to five likely places to start (with reasons), with no file contents, for
  agents that read files themselves.
- `--list [<n>]`: Print the top `n` files (default 10) with their scores and reasons.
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

```rust,no_run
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
# Ok::<(), wherein::Error>(())
```

- Pass `wherein::Files::Git` to overlap reading tracked files from `.git/index` with Git's
  untracked file discovery, or `wherein::Files::Listed(paths)` to supply your own relative file
  list.
- For multi-turn agent harnesses that ask repeated questions against the same repository, use
  `wherein::Workspace`. It keeps a compact, stat-validated in-memory index (no file contents and
  nothing written to disk) so unchanged files are not re-opened while edits, additions, deletions,
  and symlink swaps are detected automatically:

```rust,no_run
use std::path::Path;

let mut ws = wherein::Workspace::open(Path::new("."))?;
let turn1 = ws.gather(wherein::Files::Git, "where are refunds rounded", wherein::Budget::AGENT)?;
let turn2 = ws.gather(wherein::Files::Git, "how does retry backoff work", wherein::Budget::AGENT)?;
# let _ = (turn1, turn2);
# Ok::<(), wherein::Error>(())
```

- `wherein::rank` returns all project files ordered by relevance with their scores and reasons.
- `wherein::credential_like`, `wherein::project_files`, `wherein::open_read`, `wherein::git_files`,
  `wherein::has_link`, and `wherein::redact::secrets` are exported for harnesses that read or
  filter files themselves.

See [docs/USAGE.md](docs/USAGE.md) for the full CLI and Rust library guide (options, JSON schemas,
exit codes, custom budgets, `focus` paths, `Workspace` sessions, and feature flags).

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

Measured on an Apple M1 Pro (8 cores) with the files in the file system cache. Each time is the
whole command, process start included, best of 15 runs, for the question "where are refunds rounded
and how does the retry backoff work". ripgrep is shown for scale: it only searches the same files
for four words (`rg -i -c 'refund|retry|backoff|round'`), while `wherein` also lists the files with
Git, finds definitions, links files, ranks them and builds the text.

| Project | Files | Text read | `wherein` | Peak memory | ripgrep |
|---|---:|---:|---:|---:|---:|
| A real Rust and TypeScript project | 469 | 4 MB | 16 ms | 9 MB | |
| The same project copied 12 times | 5,628 | 32 MB | 83 ms | 17 MB | 80 ms |
| Synthetic, about 10 KB of code a file | 5,000 | 51 MB | 105 ms | 47 MB | 106 ms |
| Synthetic, about 22 KB of dense code a file | 2,000 | 45 MB | 67 ms | 35 MB | 50 ms |

On a large project most of the time goes to opening files. On this Mac, opening files stops getting
faster beyond a few threads, at about 10 microseconds a file. File contents are not
kept, so memory grows with the number of distinct names in the project rather than with its size.

For repeated queries in a single process using `wherein::Workspace`, unchanged files are checked
with `stat` instead of re-opened: on the synthetic 5,000-file repository, a follow-up query drops
from ~53 ms cold to ~15 ms with `Files::Git` and ~8.6 ms with `Files::Listed`, while producing the
same output as a cold run.

## How it compares

| Approach | Examples | Strength | Where `wherein` differs |
|---|---|---|---|
| Repo packers | `repomix`, `gitingest` | Pack whole repos into one prompt | Ranks and budgets per question, never dumps unrelated code, redacts secrets, marks omitted line spans |
| Tree-sitter repo maps | `probe`, Aider ports | AST-accurate symbol graphs | Pure safe Rust (`#![forbid(unsafe_code)]`), zero C grammars or persistent index, ~10 MB RSS, built-in symlink/credential/redaction boundary |
| Raw text search | `ripgrep` | Fastest exact regex search | Combines path, definition, BM25, and symbol-link ranking into prompt-ready budgeted context with stated reasons |

## Limits

- Definitions come from fast line scanners rather than full AST parsers, so unusual formatting can
  be missed. Ranking is lexical (identifiers and words), not semantic embeddings.
- Up to 5,000 files are considered per run, files larger than 256 KiB or containing NUL bytes are
  listed but not read, and at most 128 MiB is read in total.

## Disclaimer

This software is provided **"as is"**, without warranty of any kind. Installing, integrating, and
running `wherein` is entirely at your own risk.

Credential path filtering and secret redaction rely on pattern matching and are **best-effort
safeguards, not a security guarantee**. Secrets in unfamiliar formats or file names can pass
through. You are solely responsible for reviewing any context produced by `wherein` before sending
it to a language model, agent, or third-party service.

## License

Licensed under the [MIT License](LICENSE).
