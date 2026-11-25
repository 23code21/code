#!/usr/bin/env bash
# ============================================================================
# scripts/run-gates.sh — run the project's Node verification gates on
# Linux / macOS and report the REAL process exit code of each.
#
# THE CANONICAL LIST IS docs/verification/gates.txt
# ------------------------------------------------------------------
# Not this file, and not the GitHub workflow. One rule, one list: the
# Windows runner (run-gates.ps1) and both verification wrappers read the
# same `gates.txt`, so a gate cannot exist in one of them and be missing
# from another.
#
# WHY `$?` AFTER A PIPELINE IS NOT USED
# -------------------------------------
# `node x.js | tee log` yields the exit code of the LAST command in the
# pipeline, not of `node`. A gate that fails would be reported as passing
# because a logger succeeded. Every gate is therefore run as a foreground
# command whose status is captured immediately, and its output is
# redirected to a file rather than piped.
#
# WHY EVERY GATE RUNS EVEN AFTER ONE FAILS
# -----------------------------------------
# `set -e` would stop at the first failure and hide the rest. A triage run
# that reports one finding when there are nine sends the next reader back
# for eight more round trips. Failures are collected and reported together.
#
# Usage:
#     ./scripts/run-gates.sh                 # all gates
#     ./scripts/run-gates.sh --quiet         # failures only
#     ./scripts/run-gates.sh --log-dir DIR  # where per-gate logs go
#     ./scripts/run-gates.sh rust-syntax     # only gates matching a substring
#
# Exit: 0 when every gate passed, 1 when any gate failed, 2 on usage error.
# ============================================================================

set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || { echo "FATAL: cannot cd to repo root" >&2; exit 2; }

GATE_LIST="docs/verification/gates.txt"
QUIET=0
FILTER=""
LOG_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --quiet)    QUIET=1; shift ;;
    --log-dir)  LOG_DIR="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '2,30p' "$0"
      exit 0
      ;;
    -*)
      echo "run-gates.sh: unknown option '$1'" >&2
      exit 2
      ;;
    *)  FILTER="$1"; shift ;;
  esac
done

if [ ! -f "$GATE_LIST" ]; then
  echo "FATAL: gate list not found: $GATE_LIST" >&2
  exit 2
fi

if ! command -v node >/dev/null 2>&1; then
  # A missing tool is not a passing test. Report it as a failure so the
  # verdict cannot be mistaken for green.
  echo "FATAL: node is not on PATH; the gate layer cannot run." >&2
  exit 1
fi

if [ -z "$LOG_DIR" ]; then
  LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/milo-gates-XXXXXX")"
else
  mkdir -p "$LOG_DIR"
fi

echo "Milo gate run"
echo "  repo : $REPO_ROOT"
echo "  list : $GATE_LIST"
echo "  logs : $LOG_DIR"
echo "  node : $(node --version)"
echo ""

TOTAL=0
FAILED=""
FAILED_COUNT=0

while IFS= read -r line || [ -n "$line" ]; do
  # Trim surrounding whitespace.
  line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$line" in
    ''|'#'*) continue ;;
  esac

  script="${line%% *}"
  args="${line#* }"
  [ "$args" = "$script" ] && args=""

  base="$(basename "$script")"
  if [ -n "$FILTER" ]; then
    case "$base" in
      *"$FILTER"*) : ;;
      *) continue ;;
    esac
  fi

  path="docs/verification/$script"
  if [ ! -f "$path" ]; then
    TOTAL=$((TOTAL + 1))
    FAILED_COUNT=$((FAILED_COUNT + 1))
    FAILED="$FAILED $base(missing)"
    printf '  %-46s MISSING\n' "$base"
    continue
  fi

  TOTAL=$((TOTAL + 1))
  printf '  [%2d] %-46s ' "$TOTAL" "$base"

  log_path="$LOG_DIR/${base%.js}.log"

  # Run in a subshell with both streams to the log file. `$?` is read on
  # the very next statement, before any other command can reset it.
  if [ -n "$args" ]; then
    # shellcheck disable=SC2086
    ( cd "$REPO_ROOT" && node "$path" $args ) > "$log_path" 2>&1
  else
    ( cd "$REPO_ROOT" && node "$path" ) > "$log_path" 2>&1
  fi
  rc=$?

  if [ "$rc" -eq 0 ]; then
    echo "PASS"
  else
    echo "FAIL($rc)"
    FAILED_COUNT=$((FAILED_COUNT + 1))
    FAILED="$FAILED $base"
    if [ "$QUIET" -eq 0 ]; then
      echo "  --- output ------------------------------------------------"
      sed -n '1,40p' "$log_path" | sed 's/^/  /'
      echo "  ------------------------------------------------------------"
    fi
  fi
done < "$GATE_LIST"

echo ""
if [ "$FAILED_COUNT" -eq 0 ]; then
  echo "All $TOTAL gate(s) passed."
  echo "Logs: $LOG_DIR"
  exit 0
fi

echo "FAILED ($FAILED_COUNT/$TOTAL):"
for f in $FAILED; do
  echo "  - $f"
done
echo "Logs: $LOG_DIR"
exit 1
