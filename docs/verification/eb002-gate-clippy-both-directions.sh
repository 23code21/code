#!/usr/bin/env bash
# Negative + positive control for EB-002 (Phase-1 exit gate, clippy step).
#
# Runs the REPAIRED step body under the flags GitHub Actions uses
# (`bash --noprofile --norc -eo pipefail {0}`) and checks BOTH directions:
#
#   case 1 (negative): clippy --all-features FAILS -> step MUST exit non-zero
#   case 2 (positive): clippy --all-features PASSES -> step MUST exit 0
#
# Harness notes - each fixes a false result from an earlier draft:
#   * The step body runs as its OWN `bash -eo pipefail` process and the
#     harness reads THAT process's status. Running it inside `if fn; then`
#     would disable `set -e` inside the body - which is precisely the
#     mechanism the original workflow relied on, and precisely what must
#     not happen here.
#   * `RC=$?` uses a pre-declared variable; `local RC=$?` resets $? to 0.
#   * `cargo` is defined as a shell function INSIDE the body script. A PATH
#     shim named `cargo` is ignored on Windows, where the bare name
#     resolves to `cargo.exe`.

BODY_TEMPLATE=$(mktemp)
cat > "$BODY_TEMPLATE" <<'HEADER'
# ---- stub: stands in for the real cargo -------------------------------
cargo() {
  if [ "$1" = "clippy" ]; then
    for a in "$@"; do
      if [ "$a" = "--all-features" ] && [ "$MILO_STUB_FAIL" = "1" ]; then
        echo "error: clippy found 1 warning (lives only in a staged module)" >&2
        return 1
      fi
    done
  fi
  return 0
}
# -----------------------------------------------------------------------

# ---- the step body, copied verbatim from phase1-exit-gate.yml --------
HEADER

STEP_BODY='if ! cargo clippy --version >/dev/null 2>&1; then
  echo "::error::cargo clippy is UNAVAILABLE on this runner"
  echo "status=unavailable" >> "$GITHUB_OUTPUT"
  exit 1
fi
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
echo "clippy ran with --all-features"
echo "status=pass" >> "$GITHUB_OUTPUT"'

FAILURES=0

run_case() {
  MODE="$1"
  local script out
  script="$(mktemp)"
  out="$(mktemp)"
  printf '%s\n%s\n' "$HEADER_BODY" "$STEP_BODY" > "$script"
  MILO_STUB_FAIL="$MODE" GITHUB_OUTPUT="$out" \
    bash --noprofile --norc -eo pipefail "$script"
  RC=$?
  LAST_OUT="$(cat "$out")"
  return 0
}

HEADER_BODY=$(sed -n '/^# ---- stub/,/^# ---- the step body/p' "$BODY_TEMPLATE" \
              | sed '$d')

echo "=== case 1: --all-features clippy FAILS (the gate MUST refuse) ==="
run_case 1
echo "  step exit code : $RC"
echo "  GITHUB_OUTPUT  : '$LAST_OUT'"
if [ "$RC" -eq 0 ]; then
  echo "  -> FAIL-OPEN: the repair did not take."
  FAILURES=$((FAILURES + 1))
else
  echo "  -> gate correctly refuses; no status=pass was written."
fi

echo
echo "=== case 2: --all-features clippy PASSES (the gate MUST stay green) ==="
run_case 0
echo "  step exit code : $RC"
echo "  GITHUB_OUTPUT  : '$LAST_OUT'"
if [ "$RC" -ne 0 ]; then
  echo "  -> FAIL-CLOSED TOO HARD: this repair would break every green build."
  FAILURES=$((FAILURES + 1))
else
  echo "  -> gate correctly passes."
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: both directions correct."
  exit 0
fi
echo "RESULT: $FAILURES direction(s) wrong."
exit 1