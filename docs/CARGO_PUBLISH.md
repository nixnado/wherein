# How to publish `wherein` to crates.io and GitHub Releases

This guide explains, in plain steps, how to publish the first release and every future update of `wherein`.

---

## How GitHub and crates.io fit together

There are three separate places involved in a release, and order matters:

1. **GitHub `main` branch:** holds your code and runs automated checks (Linux, macOS, Windows, and security audit).
2. **crates.io (`cargo publish`):** holds the Rust package that people install with `cargo install wherein` or add to `Cargo.toml`. **Published versions are permanent.** Once `0.1.0` is uploaded, you can never edit or replace `0.1.0`; any fix must be a new version like `0.1.1`.
3. **GitHub Release tag (`v0.1.0`, `v0.1.1`, ...):** pushing a `v*` tag triggers the **Release** workflow on GitHub, which builds downloadable binaries for Linux, macOS, and Windows with SHA-256 checksums and build provenance attestations.

Always follow this order:

**Local checks -> Push to `main` -> Wait for GitHub CI to pass -> `cargo publish` -> Push `vX.Y.Z` tag -> Wait for GitHub Release to finish.**

---

## One-time setup (first publish only)

1. Go to `https://crates.io` and sign in with your GitHub account.
2. Open **Account Settings > Profile** and make sure your email address is verified. (crates.io will reject publishing until your email is verified.)
3. Open **Account Settings > API Tokens** (`https://crates.io/settings/tokens`) and click **New Token**:
   - **Name:** `wherein-publish`
   - **Expiration:** `30 days` or `90 days`
   - **Scopes:** check **only** `publish-new` and `publish-update` (leave all other boxes unchecked)
   - **Crates:** enter `wherein`
4. Click **Generate Token**, copy the token (keep it private), and run in your terminal:

```bash
cargo login
```

Paste the token when asked and press Enter. Cargo saves it in `~/.cargo/credentials.toml`.

After `0.1.0` is published, you can revoke this token and create a narrower one with only the `publish-update` scope for future releases.

---

## Publishing the first release (`v0.1.0`)

### 1. Check your repo locally

Make sure `Cargo.toml` has `version = "0.1.0"`, `README.md` shows `cargo install wherein`, and all local checks pass:

```bash
cargo fmt --all -- --check
make check
git status
```

Every command must exit cleanly, and `git status` should show no uncommitted changes.

### 2. Push to GitHub and wait for CI

```bash
git push origin main
```

Now open your repository on GitHub and go to the **Actions** tab. Click the latest **CI** run and **wait until all 5 jobs are green**:

- `ubuntu-latest (1.98.0)`
- `ubuntu-latest (stable)`
- `macos-latest (stable)`
- `windows-latest (stable)`
- `Security audit`

Do not run `cargo publish` while any job is still running or red.

### 3. Dry-run and publish with Cargo

Inspect the exact file list that will be uploaded and run a clean dry-run (no `--allow-dirty`):

```bash
cargo package --list --locked
cargo publish --dry-run --locked
```

Check that the file list only contains intended project files (no secrets, no `target/`, no `scripts/`) and that the dry-run ends with `warning: aborting upload due to dry run`.

Now publish for real:

```bash
cargo publish --locked
```

### 4. Tag the release on GitHub

Only after `cargo publish --locked` succeeds, create and push the matching Git tag:

```bash
git tag -a v0.1.0 -m "wherein v0.1.0"
git push origin v0.1.0
```

Go back to GitHub **Actions** and open the **Release** run triggered by `v0.1.0`. **Wait until all 5 jobs are green**:

- `Build x86_64-unknown-linux-gnu`
- `Build aarch64-apple-darwin`
- `Build x86_64-apple-darwin`
- `Build x86_64-pc-windows-msvc`
- `Publish release`

### 5. Verify the published release

1. Open `https://crates.io/crates/wherein` and check that the README, description, links, and license look right.
2. Open `https://docs.rs/wherein` (takes a few minutes to build automatically) and check that the library docs built cleanly.
3. Open your GitHub **Releases** page and check that `v0.1.0` has all four archives (`.tar.gz` / `.zip`) and `.sha256` checksum files attached.
4. Run a quick install smoke test into a temporary folder:

```bash
cargo install wherein --root /tmp/wherein-smoke-test
/tmp/wherein-smoke-test/bin/wherein --version
/tmp/wherein-smoke-test/bin/wherein --list 3 "where are secrets redacted"
rm -rf /tmp/wherein-smoke-test
```

---

## Publishing future changes (updates after `0.1.0`)

Whenever you make changes you want users to get from crates.io, follow these steps in order.

### 1. Choose the new version number

`wherein` follows standard Rust semantic versioning (`MAJOR.MINOR.PATCH`):

| What changed | Example bump |
|---|---|
| Bug fix, doc update, speed improvement, new redaction rule, or non-breaking CLI/library addition | `0.1.0` -> `0.1.1` |
| Breaking library API or CLI change (while still `0.x`) | `0.1.1` -> `0.2.0` |
| First stable 1.0 API guarantee | `0.x.y` -> `1.0.0` |

### 2. Bump the version and update `Cargo.lock`

1. Open `Cargo.toml` and change `version = "0.1.0"` to your new version (for example `version = "0.1.1"`).
2. Run `cargo check --all-features` so Cargo updates `Cargo.lock` with the new `wherein` version. (If you skip this, `--locked` commands in CI and `cargo publish --locked` will fail.)
3. If any security advisories were temporarily ignored in `.cargo/audit.toml`, check if `cargo update` can now resolve them and remove expired ignores.

### 3. Run full local checks

```bash
cargo fmt --all -- --check
make check
```

If you changed core Rust code or platform behavior, also run the locked Linux checks in [AGENTS.md](../AGENTS.md) before pushing. Run them directly on Linux or use Podman from macOS or Windows.

### 4. Commit and push to GitHub, then wait for CI

```bash
git status
git add -A
git commit -m "Release v0.1.1"
git push origin main
```

On GitHub:
- Open **Actions > CI** and **wait until all 5 jobs are green**.
- *(Optional, if you changed performance-sensitive code)* Open **Actions > Windows benchmark > Run workflow** to verify Windows performance has not regressed.

### 5. Dry-run and publish on Cargo

Once GitHub CI is green and `git status` is clean:

```bash
cargo publish --dry-run --locked
cargo publish --locked
```

### 6. Create and push the matching tag on GitHub

Use the exact same version number as `Cargo.toml`, prefixed with `v`:

```bash
git tag -a v0.1.1 -m "wherein v0.1.1"
git push origin v0.1.1
```

On GitHub, open **Actions > Release** and **wait until all build jobs and `Publish release` finish**. Then check `https://crates.io/crates/wherein`, `https://docs.rs/wherein`, and the GitHub **Releases** page.

---

## Common problems and how to handle them

- **Found a mistake BEFORE running `cargo publish`:**
  Fix it locally, run `make check`, commit, push to `main`, wait for CI to turn green, and then publish.
- **Found a mistake AFTER running `cargo publish`:**
  You cannot edit or delete a published version. Fix the problem on `main`, bump to the next patch version (for example `0.1.1`), wait for CI, and publish the fix. If the broken version has a serious bug or security issue, mark it so new installs skip it:
  ```bash
  cargo yank --version 0.1.0
  ```
- **`cargo publish --locked` says `Cargo.lock needs to be updated`:**
  You bumped `version` in `Cargo.toml` without updating `Cargo.lock`. Run `cargo check --all-features`, commit `Cargo.lock`, push, wait for CI, and re-run `cargo publish --locked`.
- **`cargo publish` complains about uncommitted files:**
  Run `git status`. Commit intended changes or remove stray local files so the working tree is clean. Never use `--allow-dirty` for a real publish.
- **`cargo publish` fails with authentication / expired token:**
  Go to `https://crates.io/settings/tokens`, generate a new `publish-update` token scoped to `wherein`, and run `cargo login`.
- **Never move a public Git tag:**
  Once a `vX.Y.Z` tag is published on GitHub, leave it alone. If something needs fixing, cut the next patch version instead.
