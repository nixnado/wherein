.DEFAULT_GOAL := help

# Optional overrides for `make run`:
#   make run Q="where are refunds rounded"
#   make run R=/path/to/repo Q="how does retry backoff work" ARGS="--agent"
R ?= .
Q ?= how does ranking work
ARGS ?=

.PHONY: help build release install run fmt lint test security doc package check clean

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-12s %s\n", $$1, $$2}'

build: ## Compile debug binary and library
	cargo build

release: ## Compile optimized release binary
	cargo build --release

install: ## Install the wherein CLI locally from this checkout
	cargo install --path .

run: release ## Run wherein (override Q="question", R=/path/to/repo, ARGS="--agent|--list|--json")
	./target/release/wherein -C "$(R)" $(ARGS) -- $(Q)

fmt: ## Format Rust source files
	cargo fmt

lint: ## Run Clippy (-D warnings) across all features and library-only mode
	cargo clippy --all-targets --all-features -- -D warnings
	cargo clippy --no-default-features -- -D warnings

test: ## Run unit, integration, and doc tests (all-features and library-only)
	cargo test --all-features
	cargo test --no-default-features

security: ## Run security checks (SPDX headers, unsafe-forbid, security tests, cargo-audit if present)
	@echo "==> Checking unsafe_code = forbid"
	@grep -q 'unsafe_code = "forbid"' Cargo.toml
	@echo "==> Checking SPDX-License-Identifier: Apache-2.0 across all .rs files"
	@for f in $$(find src tests -name '*.rs' | sort); do \
		head -n 1 "$$f" | grep -q '^// SPDX-License-Identifier: Apache-2.0$$' || { echo "Missing or wrong SPDX header in $$f"; exit 1; }; \
	done
	@echo "==> Checking zero-disk and zero-daemon invariants in non-test src/"
	@python3 -c 'import pathlib, re, sys; \
exec("""\ndef strip_cfg_test(src):\n if re.search(r"^#!\\[cfg\\(test\\)\\]", src, re.M):\n  return ""\n lines = src.splitlines(True)\n out, i, n = [], 0, len(lines)\n while i < n:\n  if re.match(r"\\s*#\\[cfg\\(test\\)\\]", lines[i]):\n   i += 1\n   while i < n and lines[i].lstrip().startswith("#["):\n    i += 1\n   depth = 0\n   seen_brace = False\n   while i < n:\n    ln = lines[i]\n    i += 1\n    if "{" in ln or "}" in ln:\n     depth += ln.count("{") - ln.count("}")\n     seen_brace = True\n    if seen_brace and depth <= 0:\n     break\n    if not seen_brace and ln.rstrip().endswith(";"):\n     break\n  else:\n   out.append(lines[i])\n   i += 1\n return "".join(out)\n"""); \
pats = [r"\bfs::write\b", r"\bFile::create\b", r"\.write\(true\)", r"\.create\(true\)", r"\.create_new\(true\)", r"\.append\(true\)", r"\.truncate\(true\)", r"\bfs::rename\b", r"\bfs::create_dir", r"\bUnixListener\b", r"\bUnixStream\b", r"OFlags::(?:CREATE|WRONLY|RDWR|TRUNC|APPEND)\b"]; \
files = [(str(p), strip_cfg_test(p.read_text())) for p in sorted(pathlib.Path("src").rglob("*.rs"))]; \
bad = [(f, pat) for f, t in files for pat in pats if re.search(pat, t)] + [(f, m.group(0)) for f, t in files for m in re.finditer(r"Command::new\(([^;\n]+)", t) if not re.match(r"^(?:\"git\"|program\(\)|crate::git::program\(\))\)", m.group(1).strip())]; \
sys.exit("Forbidden disk/daemon call in src/: " + str(bad)) if bad else print("zero-disk / zero-daemon check: OK")'
	@if [ "$$(uname -s)" = "Darwin" ] && [ -x ./target/release/wherein ]; then \
		echo "==> Checking macOS release binary links no CoreServices/CoreFoundation"; \
		! otool -L ./target/release/wherein | grep -E 'CoreServices|CoreFoundation'; \
	fi
	@echo "==> Running security and redaction tests"
	cargo test --all-features -- redact:: files:: config:: a_crafted_index a_tracked_folder_swapped workspace_rejects_folder workspace_never_exposes_credentials workspace_respects_max_memory_bytes stdio_session_ external_gitdir_and_commondir credentials_are_never outlines_and_reasons adversarial_inputs unignored_build file_fences_widen config_security_boundaries cli_config_flag cli_reads_multiline_prompt filename_fence_injection concurrent_folder_symlink_swap password_and_target
	@if command -v cargo-audit >/dev/null 2>&1; then \
		echo "==> Running cargo audit"; \
		cargo audit && ./scripts/check_audit_ignores.sh; \
	else \
		echo "==> Note: cargo-audit not installed (optional: cargo install cargo-audit)"; \
	fi

doc: ## Build Rustdoc with warnings treated as errors
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

package: ## Verify crate packaging and crates.io publish dry-run
	cargo package --allow-dirty --list
	cargo publish --dry-run --allow-dirty

check: lint test security doc package ## Mega wrapper: run lint, test, security, doc, and package checks

clean: ## Remove build artifacts
	cargo clean
