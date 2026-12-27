# Using `wherein`

This guide covers both ways to use `wherein`:

1. **Command line (`wherein`)**: for terminal workflows, shell pipelines, and non-Rust agent harnesses (Python, TypeScript, Go, shell scripts).
2. **Rust library (`wherein` crate)**: for embedding directly inside a Rust coding-agent harness, editor plugin, or developer tool.

---

## Part 1: Command-Line Usage

### Installing the CLI

From crates.io with Rust 1.98 or later:

```bash
cargo install wherein
```

From a local checkout or the upstream repository:

```bash
cargo install --path /path/to/wherein
# or
cargo install --git https://github.com/nixnado/wherein
```

### Basic syntax

```text
wherein [options] [<question>... | -]
wherein serve --stdio [-C|--root <dir>] [--config <file>]
```

Run it inside any Git repository (or pass `-C <dir>` to point at one). You do not need to quote the question unless it contains shell metacharacters or starts with a hyphen (use `--` to stop option parsing).

For complex multi-line prompts, stack traces, compiler errors, or pasted source code, pipe the text on `stdin` with no positional arguments or with `-`. When piped input is longer than `64 KiB` (draining up to `64 MiB` in bounded `64 KiB` memory, warning on `stderr` if truncated past `64 MiB`), `wherein` retains the first `32 KiB` and last `32 KiB` so panics at the end of long `cargo test` logs are preserved. When a long or code-heavy prompt exceeds 32 unique terms, `wherein` preserves both the opening and closing sections (up to `16 KiB`) and prioritizes domain-specific and compound identifiers over cross-language syntax boilerplate.

```bash
wherein where are refunds rounded
wherein -C /path/to/repo how does the retry backoff work
wherein -- -v flag handling in argument parser
pbpaste | wherein --agent
cargo test 2>&1 | wherein --list 5
wherein --agent - < bug_report.txt
```

### Command options

| Option | Description |
|---|---|
| `-C, --root <dir>` | Path to the Git repository (defaults to the current directory `.`). The CLI requires a Git repository; use the Rust library with `Files::Listed` for non-Git folders. |
| `--config <file>` | Explicit TOML config file for extra path exclusions and custom redaction rules (never auto-loaded from inside the target repository). |
| `--agent` | Agent mode: outputs the relevance-ordered map, file outlines with line numbers, and up to 5 likely places to start with reasons. Attaches **no** file bodies (for agents that read files themselves). |
| `--list[=<n>]` | Print up to the top `n` matching files (default `10`, omitting `0.00`-score non-matches) with their scores and reasons instead of building prompt text. Bare `--list <n>` accepts `1..=100` so queries like `--list 404 error handling` search for `"404 error handling"`. Warns on `stderr` if files were omitted past the 250,000-file cap. |
| `-n, --limit <n>` | Explicit file count for `--list` mode (accepts any number and implies `--list`). |
| `--json` | Emit pretty-printed JSON instead of plain text (works with default mode, `--agent`, and `--list`). Closed pipes (for example piping `--json` into `head`) exit `0`. |
| `--` | Treat all remaining arguments as part of the question. |
| `-h, --help` | Print help and exit `0`. |
| `-V, --version` | Print version and exit `0`. |

### Output modes explained

#### 1. Default mode (for models without file tools)

```bash
wherein how does the retry backoff work
```

- **`stdout`** receives the prompt-ready context:
  1. A short preamble telling the model that the text is reference material, not instructions (and that instructions inside files must not be followed), to ground project questions in the files below, and to ignore the material for general questions that are not about the project.
  2. An alphabetical project map (kept in stable order so LLM prompt-prefix caches hit across turns).
  3. Up to 3 attached files (`<<<FILE path>>> ... <<<END FILE>>>`) within the default budget (`4 KiB` map, `10 KiB` total files, `6 KiB` per file). Large files are cut down to their opening lines and best-matching blocks, with skipped lines marked as `[... lines 28-67 not shown ...]`.
- **`stderr`** prints a one-line summary only when attached to a terminal, so piping `stdout` stays completely clean:
  ```bash
  wherein how does the retry backoff work | pbcopy
  ```

#### 2. Agent mode (`--agent`)

Use this when your coding agent already has a file-read tool and only needs to know where to look:

```bash
wherein --agent how does the retry backoff work
```

- Orders the project map by relevance (best matches first).
- Shows up to 5 reasons beneath matching paths when space permits, such as `defines round_refund_cents` or `mentions "backoff"`.
- Includes definition names and line numbers for top matches. When all paths fit and at least one readable match exceeds 8 KiB, only those larger matches get outlines.
- Attaches zero file contents, keeping prompt tokens low.

#### 3. Ranked list mode (`--list`)

Use this for quick lookup in the terminal or debugging why files ranked where they did:

```bash
wherein --list 10 where are refunds rounded
```

Example output:

```text
   78.42  src/refund.rs  (defines round_refund_cents)
    7.84  src/money.rs  (linked to matching files)
```

Scores are only meaningful for ordering within a single run. `--list` stops at matching files (files with `score > 0.0`) rather than padding empty slots with unrelated `0.00`-score files. A file marked `(linked to matching files)` with a positive score was boosted because it defines or uses a symbol shared with a matching file.

#### 4. JSON mode (`--json`) for external harnesses

Combine `--json` with any mode to integrate `wherein` into Python, TypeScript, Go, or shell agent harnesses.

- **`wherein --json` or `wherein --agent --json`** returns a `Selection` JSON object:
  ```json
  {
    "text": "This was attached from the project folder...",
    "map_bytes": 2410,
    "attached": [
      {
        "path": "src/refund.rs",
        "bytes": 1240,
        "size": 1240,
        "shown": "whole"
      }
    ],
    "files": ["src/money.rs", "src/refund.rs"],
    "seeds": [
      {
        "path": "src/refund.rs",
        "reason": "defines round_refund_cents"
      }
    ]
  }
  ```
  Notes:
  - `shown` is `"whole"`, `"parts"`, or `"start"`.
  - `seeds` is populated in `--agent` mode; `attached` is populated in default mode.

- **`wherein --list 5 --json`** returns a JSON array of `Ranked` objects:
  ```json
  [
    {
      "path": "src/refund.rs",
      "score": 78.42,
      "reason": "defines round_refund_cents"
    }
  ]
  ```

Example calling `wherein` from Python:

```python
import json, subprocess

def gather_context(repo_dir: str, question: str) -> dict:
    proc = subprocess.run(
        ["wherein", "-C", repo_dir, "--agent", "--json", "--", question],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)
```

#### 5. Foreground persistent sessions (`serve --stdio`)

For non-Rust coding-agent harnesses that issue repeated queries over a session, spawn `wherein serve --stdio` as a foreground child process and send newline-delimited JSON (NDJSON) requests over `stdin`/`stdout`:

```bash
wherein serve --stdio --root /path/to/repo --config ~/.config/wherein/work.toml
```

- **Foreground only, zero disk writes:** The process lives only as long as its `stdin` pipe is open, writes no cache files or sockets to disk, and spawns no background daemon.
- **Session pinning (`-C` / `--root <dir>`):** Optional startup flag that pins the session to one canonical repository root. When set, requests may omit `"root"` (defaulting to the pinned root) and requests naming any other directory are rejected.
- **Config loading (`--config <file>`):** Loaded once at startup; per-request `config_path` fields are rejected.
- **Freshness and watchers:** Keeps a compact, RAM-bounded in-memory inverted index (up to 8 repositories in LRU order, bounded by `WHEREIN_MAX_RAM_MIB`, default `512` MiB). On macOS (`kqueue`) and Linux (`inotify` via confined `openat` + `/proc/self/fd`), inline watchers drain synchronously before each query to catch edits, creates, deletes, renames, and symlink swaps; Windows, linked worktrees/external `.git` files, and repos above `WHEREIN_KQUEUE_BUDGET` (default `64000` macOS vnodes) fall back cleanly to parallel stat-validated reconciliation. Repos exceeding `WHEREIN_MAX_RAM_MIB` fall back to stateless cold scanning.
- **Input bounds:** Request lines are capped at `256 KiB` (oversized lines drain up to `64 MiB` looking for `\n`, closing the session cleanly on an unterminated stream). `focus` is capped at `1,024` entries of `4 KiB` each.

Request format (one JSON object per line):

```json
{"root": "/path/to/repo", "question": "where are refunds rounded", "mode": "agent", "json": false, "focus": ["src/billing"]}
```

- `root` (optional when `--root` was passed at startup): repository directory.
- `question`: query string (required, non-empty).
- `mode`: `"agent"` (default), `"ask"`, or `"list"`.
- `limit`: positive integer for `"list"` mode (default `10`).
- `json`: boolean (`false` by default).
- `focus`: optional array of project-relative paths.

Response format (one JSON object per line):

```json
{"ok": true, "stdout": "...", "summary": "wherein: 42 files, 3.1 KiB of text", "omitted_files": 0}
```

Set `WHEREIN_TRACE=1` to include a `"trace"` diagnostic line (cache hit/miss, watcher tier, file count, retained index RAM, elapsed time).

### Configuration file (`--config`)

By default, `wherein` uses zero config files and runs with its built-in filters and 76 redaction rules. All published performance numbers are measured under this default configuration.

When you want custom path exclusions or org-specific redaction rules, pass an explicit config file with `--config <file>`:

```bash
wherein --config ~/.config/wherein/work.toml "how does billing retry work"
```

#### Security guarantees for `--config`

- **Never auto-loaded from the target repository:** `wherein` ignores any `.wherein.toml` or `wherein.toml` sitting inside the scanned repo so an untrusted repository or pull request can never disable redaction or hide files.
- **Confined file open and size caps:** `--config` must point to a regular UTF-8 file no larger than `64 KiB` (symlinks, named pipes, and devices are refused). Each list is capped at 64 entries and each regex is bounded to `1 MiB` NFA/DFA during compilation.
- **Additive security:** `ignore_paths` and `ignore_regex` can only exclude additional files; they can never un-exclude built-in credential files (`.env`, `.pem`, `credentials.json`, etc.). Unknown or duplicate keys fail fast with a line number.
- **Exact-span `allow_redact`:** `allow_redact` accepts only exact literal strings (never regexes) and only skips redacting a match when the allowed literal completely encloses that match. Putting `"test"` in `allow_redact` will never exempt a real secret like `sk-test-0123456789abcdefghij`.

#### Config keys and examples

All five keys are optional arrays of strings. Use single-quoted strings (`'...'`) for regexes so backslashes do not need double escaping.

**Example 1: Exclude generated code, protobuf stubs, and test snapshots in a monorepo**

```toml
# ~/.config/wherein/monorepo.toml
ignore_paths = [
    "generated/",
    "vendor/legacy",
    "fixtures/huge_payload.json",
]
ignore_regex = [
    '.*_pb2\.py$',
    '.*\.pb\.go$',
    '(^|/)snapshots/',
]
```

**Example 2: Redact company-internal tokens and delimited blocks (greedy vs. non-greedy)**

- Use **greedy** quantifiers (`+`, `{16,}`) for single-token secrets so the entire secret is redacted rather than stopping early and leaving a suffix exposed.
- Use **non-greedy** quantifiers (`*?`) for delimited multi-line spans so two blocks in one file do not swallow the legitimate code between them.

```toml
# ~/.config/wherein/company-secrets.toml
redact_literals = [
    "ACME_STATIC_TEST_CANARY",
    "INTERNAL_SIGNING_SALT_V2",
]
redact_regex = [
    # Greedy: replaces the entire token, no matter how long it is
    '\bACME-[A-Z0-9]{16,}\b',
    # Non-greedy: replaces each custom block without eating code between blocks
    '(?s)-----BEGIN ACME CERT-----.*?-----END ACME CERT-----',
]
```

**Example 3: Allowlist known harmless documentation phrases or public example keys**

```toml
# ~/.config/wherein/allowlist.toml
allow_redact = [
    "credential: key",
    "AKIAIOSFODNN7EXAMPLE",
]
```

In this example, `"credential: key"` in a doc comment and the public AWS example key `AKIAIOSFODNN7EXAMPLE` stay readable, while any real `API_KEY=...` or other `AKIA...` key in the same file is still redacted.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (including `--help`, `--version`, and closed pipe such as piping to `head`). |
| `1` | Runtime error (for example, directory cannot be opened, `git` not found, or not inside a Git repository). |
| `2` | Invalid command-line arguments (unknown flag, conflicting flags such as `--agent -n 2`, `--list=0`, missing question, or non-UTF-8 arguments). |

### Freshness and disk usage

Both stateless CLI invocations and foreground `serve --stdio` sessions write nothing to disk. Cold CLI runs read the current saved files on every call; `serve --stdio` and `Workspace` validate live filesystem state (via inline OS watchers or `stat`) before answering each turn.

---

## Part 2: Rust Library Usage

### Adding the dependency and choosing features

In your `Cargo.toml`:

```toml
# Lean library only (no CLI binary, no serde/serde_json):
[dependencies]
wherein = { version = "0.1", default-features = false }

# Library with Serialize on Selection, Attached, Seed, Ranked, Shown:
[dependencies]
wherein = { version = "0.1", default-features = false, features = ["serde"] }
```

Available Cargo features:

- `default = ["cli"]`: includes the `wherein` binary, `serde`, and `serde_json`.
- `serde`: derives `serde::Serialize` on output structs (`Selection`, `Attached`, `Seed`, `Ranked`, `Shown`).
- `cli`: enables the `wherein` binary (implies `serde` and `serde_json`).

### 1. One-shot context gathering (`gather` and `rank`)

Use top-level `wherein::gather` and `wherein::rank` for single queries:

```rust
use std::path::Path;
use wherein::{Budget, Files};

fn build_prompt(repo: &Path, question: &str) -> Result<String, wherein::Error> {
    let selection = wherein::gather(repo, Files::Git, question, Budget::ASK)?;

    for file in selection.attached() {
        eprintln!(
            "attached {} ({:?}, {} of {} bytes)",
            file.path, file.shown, file.bytes, file.size
        );
    }

    Ok(format!("{}\n\n{question}", selection.text()))
}
```

To get only the ranked list of files with scores and reasons:

```rust
use std::path::Path;
use wherein::Files;

fn top_files(repo: &Path, question: &str) -> Result<(), wherein::Error> {
    let ranked = wherein::rank(repo, Files::Git, question)?;
    for item in ranked.iter().take(5) {
        println!(
            "{:6.2}  {}  ({})",
            item.score,
            item.path,
            item.reason.as_deref().unwrap_or("linked")
        );
    }
    Ok(())
}
```

### 2. Multi-turn agent sessions (`Workspace`)

If your harness asks many questions against the same repository, open a `wherein::Workspace` once and reuse it across turns:

```rust
use std::path::Path;
use wherein::{Budget, Files, Workspace};

fn run_agent_session(repo: &Path) -> Result<(), wherein::Error> {
    let mut ws = Workspace::open(repo)?
        .with_max_memory_bytes(256 * 1024 * 1024);

    // Turn 1: builds a compact, query-independent inverted index in memory (no raw file text).
    let turn1 = ws.gather(Files::Git, "where are refunds rounded", Budget::AGENT)?;
    println!("Turn 1 seeds: {:?}", turn1.seeds());

    // Turn 2: verifies file stamps via stat; unchanged files are never re-opened.
    // Any edited, added, deleted, or symlink-swapped file is detected immediately.
    let turn2 = ws.gather(Files::Git, "how does retry backoff work", Budget::ASK)?;
    println!("Turn 2 attached: {:?}", turn2.attached());

    // Optional inspection / reset:
    let _count = ws.cached_files();
    let _bytes = ws.memory_bytes();
    ws.clear();
    Ok(())
}
```

`Workspace` guarantees the same output as cold `wherein::gather` / `wherein::rank`, never stores raw file text in memory, and never writes anything to disk. When `with_max_memory_bytes` is set and an index build or compaction would exceed the limit, `Workspace` drops its cache and transparently falls back to stateless cold scanning.

### 3. Prioritizing specific files or folders (`gather_focused` and `rank_focused`)

When your harness already knows which files or directories the user is working in (for example, open editor tabs or files touched in a branch), pass them as `focus` paths (relative to the project root):

```rust
use std::path::Path;
use wherein::{Budget, Files};

let focus = vec!["crates/billing".to_owned(), "src/retry.rs".to_owned()];
let selection = wherein::gather_focused(
    Path::new("."),
    Files::Git,
    "update timeout handling",
    &focus,
    Budget::AGENT,
)?;
```

Files inside `focus` and files linked to them by shared definitions are prioritized. `Workspace::gather_focused` and `Workspace::rank_focused` provide the same behavior with caching. In large monorepos where multiple packages share similar filenames or symbols, use `focus` (in the library or `serve --stdio`) to prefer a target package while keeping cross-package siblings visible, or pass `-C packages/<name>` on the CLI to scope directly to one package while still reading the root `.git/index` (see [docs/COMPARISON.md](COMPARISON.md) for measured monorepo results).

### 4. Supplying your own file list (`Files::Listed`)

`Files::Git` reads tracked paths directly from `.git/index` while Git checks for unignored untracked files in parallel. If your harness already has a list of project-relative paths (or works outside Git), pass `Files::Listed(paths)`:

```rust
use std::path::Path;
use wherein::{Budget, Files};

let paths = vec![
    "src/lib.rs".to_owned(),
    "src/billing.rs".to_owned(),
];
let selection = wherein::gather(
    Path::new("."),
    Files::Listed(paths),
    "billing rounding",
    Budget::ASK,
)?;
```

Paths passed via `Files::Listed` still go through `wherein::project_files` (filtering out absolute paths, `..`, `.git/`, credential-like paths, lock files, and build/dependency folders) and still undergo symlink, folder-containment, and redaction checks.

### 5. Customizing budgets (`Budget`)

Two presets are built in:

- `Budget::ASK`: `map: 4 KiB`, `files: 10 KiB`, `per_file: 6 KiB`, `attached: 3`.
- `Budget::AGENT`: `map: 3 KiB`, `files: 0`, `per_file: 0`, `attached: 0`.

You can construct a custom `Budget` for larger or smaller model context windows:

```rust
use wherein::Budget;

let large_context = Budget {
    map: 8 * 1024,
    files: 32 * 1024,
    per_file: 12 * 1024,
    attached: 5,
};
```

`files` and `per_file` are upper limits, not targets. The best match may use all of `per_file`. A file with a lower score gets less, down to 1 KiB at half the best score or below, and what it gives up is left unused rather than passed to a weaker match. A question with one clear answer therefore sends much less than `files`. To send more of the weaker matches, raise `per_file`; to be sure of one file's place, name it in the question or in `focus`.

Note: When `attached == 0`, `gather` switches to agent layout (relevance-ordered map, file outlines, and `seeds`). When `attached > 0`, `gather` uses ask layout (alphabetical map and path-ordered attached files for prompt-prefix cache stability).

### 6. Explicit configuration in Rust (`Config`, `gather_with_config`, `Workspace::open_with_config`)

Load an explicit user-controlled config file (or parse TOML text in memory) and pass it to `gather_with_config`, `rank_with_config`, or `Workspace::open_with_config`:

```rust
use std::path::Path;
use wherein::{Budget, Config, Files, Workspace};

let config = Config::from_toml(
    r#"
    ignore_paths = ["generated/"]
    ignore_regex = ['.*_pb2\.py$']
    redact_literals = ["ACME_STATIC_CANARY"]
    redact_regex = ['\bACME-[A-Z0-9]{16,}\b']
    allow_redact = ["credential: key"]
    "#,
)?;

let selection = wherein::gather_with_config(
    Path::new("."),
    Files::Git,
    "billing retry",
    &[],
    Budget::ASK,
    &config,
)?;

let mut ws = Workspace::open_with_config(Path::new("."), config)?;
let turn1 = ws.gather(Files::Git, "billing retry", Budget::AGENT)?;
```

### 7. Reusable safety and utility primitives

Harnesses that also read or filter files on their own can call `wherein`'s exported helpers directly:

- `wherein::git_files(root)` lists Git tracked and unignored untracked paths relative to `root`.
- `wherein::project_files(paths)` filters, sorts, deduplicates, and caps a path iterator (removing unsafe paths, credentials, lock files, and build/dependency folders).
- `wherein::credential_like(path)` checks whether a path looks like a key, `.env`, cloud config, or secret file.
- `wherein::open_read(path)` opens a regular file safely without following symlinks/junctions or blocking on pipes.
- `wherein::has_link(text)` checks whether a user prompt contains a URL.
- `wherein::redact::secrets(text)` replaces credential-shaped values (private keys, cloud/git/API tokens, JWTs, Authorization headers, URL passwords, and sensitive key assignments) with `[redacted]`.
- `wherein::redact::fixed_shapes()` returns the fixed-format credential regexes (without the broad key-assignment rule) for callers that want to flag high-confidence secrets.

### 8. Error handling (`wherein::Error` and `wherein::ConfigError`)

`wherein::Error` is `#[non_exhaustive]` with three variants:

- `Error::Root`: the project directory does not exist or cannot be opened.
- `Error::GitUnavailable`: no `git` binary was found (only possible with `Files::Git` or `git_files`).
- `Error::NotARepository`: the directory is not inside a Git repository, or Git could not list it.

---

## Reminder on safety and limits

- `wherein` never makes network calls and never writes an index to disk.
- At most 250,000 files are indexed per call (prioritizing source code and balanced across folders when a repository exceeds the cap); if more eligible files exist, the map header, `Selection::omitted_files()`, `RankReport::omitted_files`, and a warning on CLI `stderr` report how many were skipped. Files larger than 256 KiB are listed without reading their contents; binary files containing a NUL byte are skipped (neither listed nor read). Every readable file up to 256 KiB is read in full while total bytes read stay within the 256 MiB budget.
- Credential filtering and secret redaction are best-effort pattern matching, not a security guarantee. Always review output before sending it to an external model or service.

See [How wherein builds context](DESIGN.md) for file limits, ranking and redaction caveats.
