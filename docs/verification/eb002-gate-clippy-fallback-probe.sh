#!/usr/bin/env bash
# Faithful reproduction of the `cargo clippy` step in
# .github/workflows/phase1-exit-gate.yml (lines 173-196).
#
# The `run:` body is executed by GitHub Actions as
#   bash --noprofile --norc -eo pipefail {0}
# so `set -e` IS in effect. This harness uses the same flags.
#
# `cargo` is stubbed. The stub fails for the --all-features invocation
# and succeeds for the default-feature invocation, which is EXACTLY the
# situation the fallback exists for: a clippy diagnostic that only
# exists in a staged module (46 of them, all behind `mod-<name>`
# features that are only compiled with --all-features).
#
# Question under test: does the workflow step exit non-zero?

set -eo pipefail

GITHUB_OUTPUT=$(mktemp)
export GITHUB_OUTPUT

# ---- the stub -------------------------------------------------------------
cargo() {
  local all_features=0
  for a in "$@"; do
    [ "$a" = "--all-features" ] && all_features=1
  done
  if [ "$1" = "clippy" ] && [ "$all_features" = "1" ]; then
    echo "error: unused import: \`Path\`" >&2
    echo "error: clippy found 1 warning (staged module only)" >&2
    return 1
  fi
  return 0
}
export -f cargo

# ---- the step body, copied verbatim from the workflow ---------------------
if ! cargo clippy --version >/dev/null 2>&1; then
  echo "::error::cargo clippy is UNAVAILABLE on this runner"
  echo "status=unavailable" >> "$GITHUB_OUTPUT"
  exit 1
fi
if cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; then
  echo "clippy ran with --all-features"
else
  echo "::warning::clippy --all-features failed; falling back to default features"
  cargo clippy --workspace --all-targets --locked -- -D warnings
  echo "clippy ran with default features"
fi
echo "status=pass" >> "$GITHUB_OUTPUT"
# ---------------------------------------------------------------------------

STEP_EXIT=$?
echo "-----"
echo "step exit code      : $STEP_EXIT"
echo "GITHUB_OUTPUT       : $(cat "$GITHUB_OUTPUT")"

if [ "$STEP_EXIT" = "0" ]; then
  echo "VERDICT: FAIL-OPEN. A clippy error that exists ONLY in a staged"
  echo "         module is swallowed; the aggregator sees outcome=success"
  echo "         and the Phase-1 exit gate reports PASS."
  exit 1
else
  echo "VERDICT: fail-closed."
  exit 0
fi