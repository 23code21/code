#!/usr/bin/env bash
# ============================================================================
# scripts/run-full-verification.sh
# ============================================================================
#
# WHAT THIS DOES
#   Runs the complete Phase-1 exit gate from the project documentation,
#   captures every stage's stdout, stderr, exit code, and wall-clock time,
#   and writes them into docs/verification/ so the evidence is a file you
#   can hand to an investor or a reviewer rather than a claim in a markdown
#   document.
#
# WHY A SCRIPT INSTEAD OF PIPING BY HAND
#   A piped command chain loses stderr, loses exit codes, and loses the
#   distinction between "the command failed" and "the command passed and
#   printed scary warnings". Every stage here is run in a subshell whose
#   stdout and stderr are captured to separate files, plus a .summary line
#   carrying the exit code and duration. When one stage fails, the later
#   stages still run where it is safe to continue, and a final verdict
#   distinguishes a hard failure from a warning-only failure.
#
# NOTE ON QUOTING
#   `run_stage` deliberately uses matching double quotes on separate lines.
#   An earlier revision of this function put `label="$1;` and `shift 3` on
#   one line, which opened a quote that was not closed until several lines
#   later and silently swallowed the following statements. Bash accepted it,
#   so the function "worked" while doing the wrong thing. It is spelled out
#   in full here to prevent that recurring.
#
# USAGE
#   ./scripts/run-full-verification.sh            # stdin-attached
#   ./scripts/run-full-verification.sh --quiet    # log tails only
#
# ENVIRONMENT
#   VERIFY_DIR   where evidence is written. Default docs/verification.
#   CARGO        cargo binary. Default: cargo
#
# EXIT CODE
#   0  every stage succeeded, including clippy -D warnings
#   1  at least one stage failed
#
# ============================================================================

set -u
set -o pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || { echo "FATAL: cannot cd to repo root" >&2; exit 1; }

VERIFY_DIR="${VERIFY_DIR:-docs/verification}"
CARGO_BIN="${CARGO:-cargo}"
QUIET=0
case "${1:-}" in
  --quiet) QUIET=1 ;;
  "") : ;;
  *) echo "usage: $0 [--quiet]" >&2; exit 1 ;;
esac

mkdir -p "$VERIFY_DIR"

# Timestamp, so two runs on the same day do not overwrite each other.
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
MANIFEST="$VERIFY_DIR/manifest-${STAMP}.txt"

# ---------------------------------------------------------------------------
# State tracking. A flat list of "label|exit" lines rather than associative
# arrays, so this runs under a POSIX sh as readily as bash.
# ---------------------------------------------------------------------------
RESULTS_FILE="$(mktemp)"
trap 'rm -f "$RESULTS_FILE"' EXIT

log() {
  if [ "$QUIET" -eq 0 ]; then printf '%s\n' "$*"; else printf '%s\n' "$*" >&2; fi
}

# run_stage "<label>" "<stdout file.rel>" "<stderr file.rel>" "<command...>"
# Captures stdout and stderr separately, records exit code, and appends
# "$label|$exit|$seconds" to RESULTS_FILE.
run_stage() {
  local label="$1"
  local outf="$2"
  local errf="$3"
  shift 3
  log ""
  log "=== STAGE: $label ==="
  local start
  start=$(date +%s)
  # Run in a subshell with stdout and stderr redirected to separate files,
  # so neither stream is lost and neither is mistaken for the other.
  (
    "$@"
  ) > "$VERIFY_DIR/$outf" 2> "$VERIFY_DIR/$errf"
  local rc=$?
  local stop
  stop=$(date +%s)
  local secs=$(( stop - start ))
  printf '%s|%s|%s\n' "$label" "$rc" "$secs" >> "$RESULTS_FILE"
  log "    exit=$rc  ${secs}s  ->  $outf"
  case "$rc" in
    0) log "    PASS" ;;
    *) log "    FAIL" ;;
  esac
  return 0
}

# ---------------------------------------------------------------------------
# Toolchain metadata. Without this a log is not reproducible evidence: two
# identical outputs from different compilers are not the same result.
# ---------------------------------------------------------------------------
{
  echo "Milo verification manifest"
  echo "=========================="
  echo "generated:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "repo root:   $REPO_ROOT"
  echo "script:      scripts/run-full-verification.sh"
  echo "stamp:       $STAMP"
  echo
  echo "toolchain"
  echo "---------"
  echo "uname:       $(uname -a 2>/dev/null || echo unknown)"
  echo "rustc:       $(rustc --version 2>&1 || echo MISSING)"
  echo "cargo:       $(cargo --version 2>&1 || echo MISSING)"
  echo "rustup:      $(rustup --version 2>&1 || echo 'absent (installed directly, not via rustup)')"
  echo "pinned by:   $(grep -E '^channel' rust-toolchain.toml 2>/dev/null || echo 'no rust-toolchain.toml')"
  echo
  echo "workspace"
  echo "---------"
  echo "workspace members:"
  if command -v jq >/dev/null 2>&1; then
    cargo metadata --locked --format-version 1 --no-deps 2>/dev/null \
      | jq -r '.workspace_members[]' | sed 's/^/  /'
  else
    # jq is not guaranteed on a CI image; the lockfile lists them anyway.
    grep -A 10 '^\[workspace\]' Cargo.toml | sed 's/^/  /'
  fi
  echo
  echo "source size"
  echo "-----------"
  echo "rs files:   $(find crates apps -name '*.rs' -not -path '*/target/*' | wc -l)"
  echo "rs lines:   $(find crates apps -name '*.rs' -not -path '*/target/*' -exec cat {} + | wc -l)"
  echo "target dir: $(du -sh target 2>/dev/null | cut -f1 || echo absent)"
} > "$MANIFEST"

log "Milo full verification"
log "evidence -> $VERIFY_DIR"
log "manifest -> $MANIFEST"
if [ "$QUIET" -eq 0 ]; then cat "$MANIFEST"; fi

# ---------------------------------------------------------------------------
# The gate. Stage order is deliberate: cheap checks first so a formatting
# error costs 3 seconds instead of 30 minutes of compilation.
# ---------------------------------------------------------------------------

log ""
log "############ 1/9  cargo metadata ############"
run_stage "cargo-metadata" "metadata.out" "metadata.err" \
  "$CARGO_BIN" metadata --locked --format-version 1 --no-deps

log ""
log "############ 2/9  node verification gates ############"
# The eight cargo stages are only half of this project's gate. The other
# half is the Node layer: the UI/IPC/CSP contracts, the audited unsafe
# allowlist, the module-surface ledger, the threat-model citations and the
# negative controls for the gates themselves. None of it is reachable from a
# cargo invocation, and this wrapper did not run any of it - so "run the
# full verification" silently meant "run the cargo half" and produced an
# evidence bundle that could be green with every Node gate red.
#
# The gate list is read from docs/verification/gates.txt by
# scripts/run-gates.sh, so this stage, the runner, the PowerShell twin and CI
# all agree on what the gate layer contains.
run_stage "node-gates" "node-gates.out" "node-gates.err" \
  "$REPO_ROOT/scripts/run-gates.sh"

log ""
log "############ 3/9  cargo fmt --check ############"
run_stage "cargo-fmt-check" "fmt-check.out" "fmt-check.err" \
  "$CARGO_BIN" fmt --all -- --check

log ""
log "############ 4/9  cargo check --workspace --all-targets --all-features --locked"
log "############     (the Phase-1 exit gate compiles the desktop too) ############"
run_stage "cargo-check-workspace" "check.out" "check.err" \
  "$CARGO_BIN" check --workspace --all-targets --all-features --locked

log ""
log "############ 5/9  cargo clippy --workspace --all-targets --all-features -D warnings ############"
run_stage "cargo-clippy" "clippy.out" "clippy.err" \
  "$CARGO_BIN" clippy --workspace --all-targets --all-features --locked -- -D warnings

log ""
log "############ 6/9  cargo test --workspace --all-targets --all-features --locked ############"
run_stage "cargo-test" "test.out" "test.err" \
  "$CARGO_BIN" test --workspace --all-targets --all-features --locked --no-fail-fast

log ""
log "############ 7/9  cargo test --workspace --doc --all-features --locked ############"
run_stage "cargo-test-doc" "test-doc.out" "test-doc.err" \
  "$CARGO_BIN" test --workspace --doc --all-features --locked

log ""
log "############ 8/9  cargo build --workspace --release --locked ############"
run_stage "cargo-build-release" "build-release.out" "build-release.err" \
  "$CARGO_BIN" build --workspace --release --locked

log ""
log "############ 9/9  ignored / slow tests ############"
# Tagged informational: a failure here does not fail the gate, because these
# are the long-running fault-injection suites that CI runs on a schedule.
run_stage "cargo-test-ignored" "test-ignored.out" "test-ignored.err" \
  "$CARGO_BIN" test --workspace --tests --all-features --locked -- --ignored --no-fail-fast

# ---------------------------------------------------------------------------
# Tally. Reading RESULTS_FILE rather than re-querying keeps a single source of
# truth for what happened.
# ---------------------------------------------------------------------------
TOTAL=0
FAILED=0
FAILED_LIST=""

log ""
log "############ VERDICT ############"
while IFS='|' read -r label rc secs; do
  TOTAL=$(( TOTAL + 1 ))
  printf '  %-32s %-6s %5ss\n' "$label" "$rc" "$secs"
  if [ "$rc" -ne 0 ]; then
    if [ "$label" != "cargo-test-ignored" ]; then
      FAILED=$(( FAILED + 1 ))
      FAILED_LIST="$FAILED_LIST $label"
    fi
  fi
done < "$RESULTS_FILE"

# Warning count. This is the cheapest honest signal of code health, so it is
# captured once from the log rather than recompiled.
if [ -f "$VERIFY_DIR/check.err" ] || [ -f "$VERIFY_DIR/check.out" ]; then
  W=$( { cat "$VERIFY_DIR/check.err" "$VERIFY_DIR/check.out" 2>/dev/null || true; } \
        | grep -c '^warning' || true )
  echo "  warnings emitted (check):     $W"
fi

{
  echo
  echo "stage results"
  echo "-------------"
  while IFS='|' read -r label rc secs; do
    printf '  %-32s exit=%-4s %ss\n' "$label" "$rc" "$secs"
  done < "$RESULTS_FILE"
  echo
  if [ "$FAILED" -eq 0 ]; then
    echo "RESULT: PASS"
  else
    echo "RESULT: FAIL ($FAILED of $TOTAL stages)"
    echo "failing:$FAILED_LIST"
  fi
} >> "$MANIFEST"

echo ""
if [ "$FAILED" -eq 0 ]; then
  echo "ALL STAGES PASSED. Evidence in $VERIFY_DIR"
  echo "Manifest: $MANIFEST"
  exit 0
fi

echo "FAILED STAGES:$FAILED_LIST" >&2
echo "See $VERIFY_DIR/*.err and $MANIFEST"
exit 1
