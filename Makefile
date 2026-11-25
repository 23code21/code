# ============================================================================
# Milo — top-level Makefile.
# ============================================================================
#
# Every command here is a shortcut for a command that exists in the
# repository. Nothing in this file introduces new behavior; it is a
# keyboard-saving layer.
#
# The canonical source of truth for each command is:
#
#   * .github/workflows/ci.yml   - the CI gate
#   * crates/core/xtask/       - the preflight and reconcile tools
#   * Cargo.toml                 - the build profiles
#
# Platform note (honest, 16.10.2026): `SHELL := /bin/bash` below means
# these targets need bash (Linux/macOS/WSL). On native Windows PowerShell
# use the equivalent scripts under `scripts/` instead
# (`run-full-verification.ps1` and friends); there is no PowerShell-native
# Makefile path in this build, and none is pretended.
#
# Run `make help` for the list.
# ============================================================================

SHELL := /bin/bash
.DEFAULT_GOAL := help

CARGO ?= cargo
XTASK := $(CARGO) run --manifest-path crates/core/xtask/Cargo.toml --

# ============================================================================
# Help
# ============================================================================

.PHONY: help
help: ## Show this help.
	@echo "Milo — make targets"
	@echo
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

# ============================================================================
# Preflight and reconciliation
# ============================================================================
#
# These targets do not require `milo-core` to compile. `xtask` is a
# standalone crate with its own `[workspace]` table.

.PHONY: preflight
preflight: ## Verify workspace structure without invoking the compiler.
	$(XTASK) preflight

.PHONY: reconcile
reconcile: ## Run cargo check and write a compact report to /tmp/milo-reconcile.md.
	$(XTASK) reconcile --output /tmp/milo-reconcile.md
	@echo
	@echo "Report written to /tmp/milo-reconcile.md"

# ============================================================================
# Build
# ============================================================================

.PHONY: check
check: ## cargo check --workspace --all-targets
	$(CARGO) check --workspace --all-targets

.PHONY: build
build: ## cargo build --workspace
	$(CARGO) build --workspace

.PHONY: dist
dist: ## cargo build --workspace --profile dist
	$(CARGO) build --workspace --profile dist

# ============================================================================
# Test
# ============================================================================

.PHONY: test
test: ## cargo test --workspace --all-features
	$(CARGO) test --workspace --all-features

.PHONY: test-slow
test-slow: ## Run the ignored (slow) tests too.
	$(CARGO) test --workspace --all-features -- --include-ignored

.PHONY: test-e2e
test-e2e: ## Run the Phase-1 E2E proof.
	$(CARGO) test --workspace --all-features -- --ignored phase1_e2e

.PHONY: test-pipeline
test-pipeline: ## Run the real-pipeline tests.
	$(CARGO) test --workspace --all-features -- --ignored real_pipeline

.PHONY: smoke
smoke: ## Run the smoke test suites.
	$(CARGO) test -p milo-core --locked -- smoke
	$(CARGO) test -p milo-cli --locked -- smoke

# ============================================================================
# Quality
# ============================================================================

.PHONY: fmt
fmt: ## cargo fmt --all
	$(CARGO) fmt --all

.PHONY: fmt-check
fmt-check: ## cargo fmt --all -- --check
	$(CARGO) fmt --all -- --check

.PHONY: clippy
clippy: ## cargo clippy --workspace --all-targets --all-features
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

.PHONY: audit
audit: ## cargo audit
	$(CARGO) audit --deny warnings

.PHONY: deny
deny: ## cargo deny check
	$(CARGO) deny --all-features check advisories bans licenses sources

# ============================================================================
# Aggregates
# ============================================================================

.PHONY: ci
ci: fmt-check clippy test ## What CI runs. Fails on the first failure.

.PHONY: all-checks
all-checks: preflight fmt-check check clippy test audit deny ## Everything.

.PHONY: clean
clean: ## cargo clean
	$(CARGO) clean

.PHONY: doctor
doctor: ## Run `milo doctor` (requires a built binary).
	./target/dist/milo doctor || ./target/debug/milo doctor || \
		$(CARGO) run -p milo-cli -- doctor