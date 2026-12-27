# How wherein builds context

The CLI and Rust library share the same file selection, ranking and rendering code.
See the [usage guide](USAGE.md) for arguments, configuration and Rust examples.

## Discovery and ranking

1. **Overlapped file discovery**: When possible, `Files::Git` reads the Git index while Git
   discovers unignored untracked files. When Git must supply the full listing, its status tags
   distinguish tracked source from untracked build output.
2. **Single-pass parallel indexing**: Files are read across worker threads without retaining the
   full text after indexing. Hand-written per-language line scanners extract definitions (functions, types,
   methods, headings, schemas, and keys) without compiling or invoking regexes or language parsers
   for Rust, TypeScript/JavaScript, Python, Go, Java, Kotlin, C#, C/C++, Swift, Ruby, PHP, Zig,
   Scala, Elixir, Lua, SQL, Protocol Buffers, GraphQL, Terraform/HCL, Shell, Nix, Markdown, TOML,
   and YAML (with full-text BM25 and window excerpts working on every other text language too).
3. **Tokenizing and scoring**: Query words are normalized and split into identifier terms
   (`tax_cents` → `tax_cent`, `tax`, `cent`; `read-only` → `read_only`) with URLs, stop words, and
   project extensions stripped. Files are scored on four signals: being named in the prompt, path
   and definition matches weighted by rarity, and full-text BM25. The raw byte scanner
   uses 3-byte prefix bitmasks and an L1-resident generation-stamped deduplication table to count
   query term frequencies and collect identifier fingerprints. For repetitive files, cold queries
   reuse counts for byte-identical lines within the same file. Every occurrence still contributes
   to ranking. A file or folder whose whole name is words of the question gains weight. Test files
   and snapshots weigh less unless the question is about tests or names the file, and a leading
   subject such as `zha:` or `fix(zha):` narrows the question when the project has that path.
   Two plain words in a row are also tried as one name, so "state machine" finds the definition of
   `StateMachine` or `state_machine`. That guess counts only for a definition with exactly that
   name, never for text, paths or questions about tests. A sentence that only says how to reply,
   such as "Answer in two sentences with the file path.", adds no terms.
4. **Active-set link propagation**: Files that define or reference rare names used by matching
   files receive a bounded neighbor boost computed strictly over the active matching set. Only
   files with direct evidence of their own are ever attached as file contents.

On a large repository the map sent with a question lists one line per top folder with the file
counts of its largest subfolders, instead of a line per nested folder, and says how much it leaves
out.

For example, a query about refund rounding can match a definition of
`round_refund_cents` and point to callers that use it. A conceptual question with no shared
vocabulary is harder to rank. On documentation-heavy projects, a design document can outrank
the implementation. Use [explicit configuration](USAGE.md#configuration-file---config) to
narrow the search when needed.

## File access and output safeguards

- **Credential and noise filtering**: Files that commonly hold secrets (`.env`, `*.env`, private
  keys, `.npmrc`, `.netrc`/`_netrc`, cloud and CLI configs (`.aws`, `.kube`, `kubeconfig.*`,
  `gh/hosts.yml`, `.m2`, `.terraformrc`, `.dev.vars`), keychains, `.tfvars`, `*.tfstate*`,
  shell histories, `rclone.conf`, backup copies of any of these (`server.pem.bak`, `.npmrc~`),
  service-account JSON like `*-sa.json` and `*adminsdk*.json`, token stores like `token.json`, and
  more), lock files, test snapshots (`.snap`), minified/compiled artifacts, and
  generated folders such as `node_modules`, `.venv`, `__pycache__`, `.next` and `.gradle`
  are excluded from context even if `.gitignore` misses them. In Git mode, `target`, `dist`,
  `coverage` and `venv` exclude untracked files while allowing tracked source such as
  `tests/target/fmt_case.rs`. Recognized build subtrees such as `target/debug` stay excluded.
- **Confined file reading**: Only regular files inside the project root supply file content.
  On Unix (macOS and Linux), the reader opens each candidate with `O_NOFOLLOW | O_NONBLOCK`
  and checks the descriptor with `fstat` before reading. It walks parent folders
  step-by-step via `openat(O_DIRECTORY | O_NOFOLLOW)` so a folder swapped for a symlink cannot lead
  outside the project. On Windows, parent directory reparse points are checked before opening the
  file (best-effort without Unix `openat` directory handles, so a concurrent directory swap race is
  not prevented).
- **Output redaction and prompt hygiene**: 76 built-in redaction rules (PEM and PGP private keys,
  AWS/GitHub/GitLab/OpenAI/Anthropic/Slack/Google/npm/Stripe/PyPI/Hugging Face/SendGrid/Vault/DigitalOcean/Shopify/Postman/Twilio/Atlassian/Grafana/Linear/Doppler/Docker/RubyGems/Tailscale/Groq/xAI/Perplexity/Notion/Figma/Sentry/Supabase/Databricks/Telegram/Replicate/New Relic/PlanetScale/EasyPost/Square/HubSpot/Fly.io/1Password/Bedrock/Typeform
  tokens, age identities, PuTTY private keys, Google OAuth tokens and client secrets, Stripe webhook secrets, JWTs, Slack and Discord webhooks,
  authorization headers, bare `Bearer` tokens, URL passwords, and code-aware sensitive values:
  assignments in snake, kebab, dotted, camelCase and PascalCase (`SECRET_KEY`, `dbPassword`,
  `AccountKey`, `pwd`), also private, nested, numbered and per environment (`_password`,
  `SMTP__PASSWORD`, `API_KEY_2`, `DB_PASSWORD_PROD`), Go `:=` and Ruby `||=`, `String::from("...")`, declarations with a type or
  a size (`API_KEY: &str = "..."`, `var token string = "..."`, `char password[] = "..."`),
  comparisons and hash entries, defaults (`${DB_PASSWORD:-...}`, `env.DB_PASSWORD || "..."`), calls
  (`setPassword("...")`), a name with its value (`name: DB_PASSWORD`, `value: ...`), SQL
  (`IDENTIFIED BY '...'`), C `#define`, Dockerfile `ENV`, `setx` and `setenv` lines, quoted keys in calls,
  hashes and subscripts (`define('DB_PASSWORD', '...')`, `os.environ["API_KEY"] = "..."`,
  `'password' => '...'`), YAML block scalars (`password: |`), and markup such as `<password>...</password>`; the whole
  string literal is replaced, including triple-quoted, prefixed, raw, escaped and `+`-joined strings and
  templates with text of their own (`` `secret${x}` ``, but not `` `${header}.${body}` ``),
  also when they go on over lines or an outline shows only their first line;
  bare `Authorization` and `Cookie` header values, `--password value`, `curl -u user:value`,
  `mysql -pvalue`, `docker login -p value`, `mongosh -p value`, `sqlcmd -P value`, `sshpass -p value`,
  `redis-cli -a value`, PowerShell `ConvertTo-SecureString "..."`, XML CDATA
  sections, and the `sig=` of a signed URL; commands also as `curl.exe` or a quoted path) replace matches with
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
  files in stable path order to help models reuse cached prompt prefixes.

## Redaction limits

Credential filters and redaction rules can miss unfamiliar formats and file names.
For example, a name that ends only in `key` (`STRIPE_KEY`, `cache_key`) is not treated as
sensitive, because most such names are not secrets. In Go and Ruby code only a quoted value after
`:=` or `||=` is redacted. Unquoted command-line values and header values, and strings that a
sensitive name is compared with, mapped to, falls back to or is called with (`token == "..."`,
`token || "..."`, `setToken("...")`), are redacted only when they look
generated (letters and digits together), so `--password letmein` passes through. An empty string, a
name left without a value, and a reference to another variable (`token = self.token`,
`connect(password=password)`) stay readable. Lists of secrets (`passwords = ["..."]`), Terraform
variable defaults and values on the line after `(` are not recognized. The
paths in `--list` and JSON path fields are printed as they are so tools can open them (the prompt
text redacts them).
You are solely responsible for reviewing any context produced by `wherein` before sending
it to a language model, agent, or third-party service.

## Scan limits and exclusions

- Up to 250,000 files are indexed per run. When a repository has more than 250,000 eligible files,
  `wherein` prioritizes production source code over tests/configs and docs/fixtures and balances
  across folder buckets (rather than dropping the end of the alphabet), and reports the exact
  omitted count in the project map header, `Selection::omitted_files()`, `RankReport::omitted_files`,
  and a warning on `stderr` in all CLI modes (including `--list`).
- Files larger than 256 KiB are listed without reading their contents. Files in which the reader
  detects a NUL byte are treated as binary and skipped. Every readable file up to 256 KiB is read in full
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

For private vulnerability reports, follow the [security policy](../SECURITY.md).
