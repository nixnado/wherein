# Changelog

## [0.2.5] — 2026-12-27

### Security

- Redact entire sensitive string literals, including triple-quoted, raw, prefixed, escaped and concatenated strings. Cover YAML block values, PGP private keys and more URL password formats.
- Recognize 16 additional provider token formats and more credentials in HTTP headers, command-line flags and curl commands. Some unquoted values still pass through. See the [redaction limits](docs/DESIGN.md).
- Exclude common credential backups, shell histories, `rclone.conf` and `.vault_pass` from file selection.

### Ranking and performance

- Give more weight to file and folder names in the question. Prefer source files over tests and snapshots unless the question asks about tests or names the file.
- Use a leading subject such as `fix(billing):` to narrow results when it matches a project path.
- Skip unnecessary regex compilation for isolated provider prefixes and reuse redacted reasons in agent maps.

[0.2.5]: https://github.com/nixnado/wherein/compare/v0.2.4...v0.2.5
