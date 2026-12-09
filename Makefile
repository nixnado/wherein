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
	@echo "==> Running security and redaction tests"
	cargo test --all-features -- redact:: files:: config:: a_crafted_index a_tracked_folder_swapped workspace_rejects_folder workspace_never_exposes_credentials credentials_are_never outlines_and_reasons adversarial_inputs unignored_build file_fences_widen config_security_boundaries cli_config_flag cli_reads_multiline_prompt filename_fence_injection concurrent_folder_symlink_swap password_and_target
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
