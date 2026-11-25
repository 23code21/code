#!/usr/bin/env bash
# run-gates-timeboxed.sh — run docs/verification/gates.txt with a per-gate wall
# clock limit, and report a timeout as a FAILURE (never as a pass).
#
# Why this exists
# ---------------
# `scripts/run-gates.sh` is the real runner and is what the wrappers use.
# This variant adds one thing: a per-gate timeout.
#
# On a heavily loaded machine a Node gate can hang for minutes on I/O it is
# not going to get. Without a bound, one stalled gate swallows the whole run
# and the operator learns nothing about the other thirty-eight.
#
# A TIMEOUT IS REPORTED AS A FAILURE, deliberately. "The gate did not
# finish" is not evidence that the gate passed, and treating it as anything
# else is exactly the substitution this project forbids: a missing result
# silently promoted to a green one.
#
# Usage:  ./scripts/run-gates-timeboxed.sh [seconds-per-gate]
# Exit:   0 when every gate finished with exit 0; 1 otherwise.
# Default: 1200 s per gate. boundary-selftest.js invokes the real gate 26
# times and measured 563 s on a loaded Windows host; a 300 s bound reports
# a healthy gate as a timeout, which is the false-red this script exists to
# avoid. The bound still catches a genuinely hung gate.

set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

PER_GATE="${1:-1200}"
LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/milo-gates-tb-XXXXXX")"

echo "Milo gate run (timeboxed: ${PER_GATE}s per gate)"
echo "  logs : $LOG_DIR"
echo ""

TOTAL=0
FAILED=0

while IFS= read -r line || [ -n "$line" ]; do
  line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$line" in ''|'#'*) continue ;; esac

  script="${line%% *}"
  args="${line#* }"
  [ "$args" = "$script" ] && args=""
  base="$(basename "$script")"
  TOTAL=$((TOTAL + 1))

  printf '  [%2d] %-46s ' "$TOTAL" "$base"

  if command -v timeout >/dev/null 2>&1; then
    log_path="$LOG_DIR/${base%.js}.log"
    if [ -n "$args" ]; then
      # shellcheck disable=SC2086
      timeout "$PER_GATE" node "docs/verification/$script" $args > "$log_path" 2>&1
    else
      timeout "$PER_GATE" node "docs/verification/$script" > "$log_path" 2>&1
    fi
    rc=$?
  else
    echo "SKIP(no timeout(1))"
    FAILED=$((FAILED + 1))
    continue
  fi

  case "$rc" in
    0)   echo "PASS" ;;
    124) echo "TIMEOUT(${PER_GATE}s)"; FAILED=$((FAILED + 1)) ;;
    *)   echo "FAIL($rc)";        FAILED=$((FAILED + 1)) ;;
  esac
done < docs/verification/gates.txt

echo ""
echo "$((TOTAL - FAILED))/$TOTAL gate(s) passed. Logs: $LOG_DIR"
[ "$FAILED" -eq 0 ] && exit 0 || exit 1
