# wherein

Find the files that answer a question about a Git repository. `wherein` is a Rust CLI and
library that gives a coding agent a ranked starting point or builds a size-limited prompt
for a model that can’t open files.

When you know the exact symbol, a text search is often enough. When you only know the
question, `wherein` uses file paths, definitions, text matches and links between files to
suggest where to look. It runs locally, includes saved edits and unignored new files, and
needs no background service or on-disk index.

## Try it

Install with Cargo (Rust 1.98 or later), then run inside a Git repository.

```sh
cargo install wherein
wherein --list 5 "How does secret redaction work?"
```

In this repository, the results include `src/redact/mod.rs (defines secrets)` and
`src/config.rs (defines merged_redaction_spans)`. Each match includes a score and a reason.

| Goal | Command | Output |
|---|---|---|
| Give an agent a starting point | `wherein --agent "How does secret redaction work?"` | A compact project map and suggested files |
| Prepare a prompt for a model | `wherein "How does secret redaction work?"` | A map and up to three files, with omitted line ranges marked |

The default budget allows 4 KiB for the map and 10 KiB of file content, up to 6 KiB per file. A file that matches the question clearly less well than the best one gets less than that, so weak matches do not cost tokens.
For repeated queries, use `wherein serve --stdio` or Rust’s `Workspace` to reuse an in-memory index.

For requests such as `inventory.reserve`, ranking gives extra weight to paths matching the namespace and reduces the influence of surrounding prose in long requests. Links and known file extensions are excluded from this signal. The same rules apply to one-off and cached queries.

## Performance

Median time for a fresh CLI process across 15 runs on native Linux x86-64 (Intel Core
i5-10210U, Rust 1.100.1), with a warm OS page cache and the default configuration (no `--config`).

| Synthetic repository | Default | Agent | Peak RSS |
|---|---:|---:|---:|
| 5,000 files · 46.9 MiB | 27.47 ms | 28.59 ms | 10.1 MiB |
| 2,000 dense files · 39.6 MiB | 38.64 ms | 37.88 ms | 12.6 MiB |

Real repositories with more distinct identifiers can take longer and use more memory.
See [benchmarks and comparisons](docs/COMPARISON.md) for real projects, macOS and Windows
results, warm queries and reproduction steps.

## Security

`wherein` skips common credential files, strips control sequences and redacts recognized
secrets in prompt text. On Unix it checks each parent directory and refuses symlinks
when opening files. Windows reparse-point checks are best effort during concurrent changes.
`wherein` reads a custom rules file only when you pass `--config`.

**Review output before sharing it.** Pattern matching can miss secrets. Paths in `--list`
and structured JSON path fields remain unredacted so tools can open them. Treat repository
content as untrusted, even after redaction.

## Disclaimer

Use `wherein` at your own risk. Under sections 7 and 8 of the [Apache License 2.0](LICENSE),
`wherein` is provided **"as is"**, without express or implied warranties, unless required
by law or agreed to in writing. To the extent permitted by the license and applicable law,
the authors and contributors disclaim liability for damages arising from its use, including
data loss, credential leaks, security incidents and unexpected model or API charges.

File exclusions and secret redaction are best-effort safeguards. Review the generated
context before sending it to a model or coding agent. If an agent uses that context,
review its proposed commands and file changes before approving them.

## Documentation

- [CLI and Rust guide](docs/USAGE.md) · JSON, stdin, custom budgets, configuration and sessions
- [How it works](docs/DESIGN.md) · ranking, scan limits, file exclusions and redaction gaps
- [Development](AGENTS.md) · build and test commands, including [Windows checks](docs/WINDOWS.md)
- [Security policy](SECURITY.md) · report a vulnerability privately

## Fuzzing

A `cargo-fuzz` harness for secret redaction, credential-path checks, and TOML configuration parsing lives under `fuzz/`:

```sh
cargo +nightly fuzz run redact_and_config
```

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
