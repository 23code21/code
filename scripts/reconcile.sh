#!/usr/bin/env bash
# ============================================================================
# scripts/reconcile.sh
# ============================================================================
#
# Produce a compact report of every compile error in the Milo workspace,
# grouped by file and sorted by count.
#
# Why this script exists:
#
#   `cargo check --workspace --all-targets` on a tree with dozens of
#   uncompiled files emits thousands of lines. The signal — which file
#   has which error, and how many errors each file contributes — is
#   buried. This script extracts the signal.
#
# Requirements:
#
#   * bash (any version ≥ 3.2; the macOS default works)
#   * cargo on PATH
#   * standard Unix tools: awk, grep, sort, tail, head, mktemp
#
# No jq. No Python. No compiled helper. Everything is text.
#
# Usage:
#
#   ./scripts/reconcile.sh              # print the report to stdout
#   ./scripts/reconcile.sh --output P   # also write the report to path P
#   ./scripts/reconcile.sh --full       # keep the raw cargo log
#   ./scripts/reconcile.sh --help
#
# Exit codes:
#
#   0 — no errors
#   1 — errors found (report is on stdout)
#   2 — usage error or missing prerequisite
#
# Timeout:
#
#   A `cargo check` on a large workspace can take minutes. The script
#   does not impose a timeout; it inherits whatever the caller's
#   environment provides. If you want a bound, run it under `timeout`:
#
#       timeout 600 ./scripts/reconcile.sh
#
# ============================================================================

set -uo pipefail

# ---- Configuration ---------------------------------------------------------

# Maximum number of files to list per section. Beyond this the report
# truncates with a marker.
MAX_FILES=64

# Maximum number of errors to show per file. Beyond this the report
# truncates with a marker.
MAX_ERRORS_PER_FILE=8

# Output path (populated by --output).
OUTPUT_PATH=""

# Whether to keep the raw cargo log after the report is generated.
KEEP_FULL_LOG=0

# The raw cargo log path. Created under `mktemp -d`.
RAW_LOG=""

# ---- Colors (auto-detected) ------------------------------------------------

if [ -t 1 ] && [ "${NO_COLOR:-}" = "" ]; then
    RED=$'\033[31m'
    YELLOW=$'\033[33m'
    CYAN=$'\033[36m'
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    RESET=$'\033[0m'
else
    RED=""
    YELLOW=""
    CYAN=""
    BOLD=""
    DIM=""
    RESET=""
fi

# ---- Argument parsing ------------------------------------------------------

usage() {
    cat <<'USAGE'
scripts/reconcile.sh — milo reconcile

USAGE:
    ./scripts/reconcile.sh [options]

OPTIONS:
    --output <path>   Also write the markdown report to <path>.
    --full            Keep the raw cargo log and print its path.
    -h, --help        Print this help.

EXIT CODES:
    0    no errors
    1    errors found (the report is on stdout)
    2    usage error or missing prerequisite

EXAMPLE:
    ./scripts/reconcile.sh --output /tmp/milo-reconcile.md
    head -200 /tmp/milo-reconcile.md
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --output)
            if [ $# -lt 2 ]; then
                echo "scripts/reconcile.sh: --output requires a path" >&2
                exit 2
            fi
            OUTPUT_PATH="$2"
            shift 2
            ;;
        --output=*)
            OUTPUT_PATH="${1#--output=}"
            shift
            ;;
        --full)
            KEEP_FULL_LOG=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "scripts/reconcile.sh: unknown argument '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# ---- Prerequisite check ----------------------------------------------------

if ! command -v cargo >/dev/null 2>&1; then
    echo "scripts/reconcile.sh: cargo is not on PATH" >&2
    echo "  install Rust from https://rustup.rs" >&2
    exit 2
fi

# ---- Locate the workspace root ---------------------------------------------

# Walk up from the script's directory to the first `Cargo.toml` that
# contains `[workspace]` and `members`.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT=""
SEARCH_DIR="$SCRIPT_DIR"
for _ in $(seq 1 32); do
    if [ -f "$SEARCH_DIR/Cargo.toml" ]; then
        if grep -q '\[workspace\]' "$SEARCH_DIR/Cargo.toml" 2>/dev/null \
           && grep -q 'members' "$SEARCH_DIR/Cargo.toml" 2>/dev/null; then
            WORKSPACE_ROOT="$SEARCH_DIR"
            break
        fi
    fi
    parent="$(dirname "$SEARCH_DIR")"
    if [ "$parent" = "$SEARCH_DIR" ]; then
        break
    fi
    SEARCH_DIR="$parent"
done

if [ -z "$WORKSPACE_ROOT" ]; then
    echo "scripts/reconcile.sh: cannot find a Cargo workspace root" >&2
    echo "  searched upward from $SCRIPT_DIR" >&2
    exit 2
fi

# ---- Run cargo check -------------------------------------------------------

TMP_DIR="$(mktemp -d -t milo-reconcile.XXXXXX)" || {
    echo "scripts/reconcile.sh: mktemp failed" >&2
    exit 2
}
RAW_LOG="$TMP_DIR/cargo-check.log"
REPORT="$TMP_DIR/report.md"

cleanup() {
    if [ "$KEEP_FULL_LOG" -eq 0 ]; then
        rm -rf "$TMP_DIR"
    else
        echo "scripts/reconcile.sh: raw log kept at $RAW_LOG" >&2
    fi
}
trap cleanup EXIT

echo "${DIM}scripts/reconcile.sh: running cargo check in $WORKSPACE_ROOT${RESET}" >&2
echo "${DIM}  (this may take a minute on a cold workspace)${RESET}" >&2

# `--message-format=short` produces one line per error:
#     src/lib.rs:10:5: error[E0432]: unresolved import `crate::foo`
# That is far easier to parse than the JSON stream and produces
# roughly the same information.
#
# We `cd` into the workspace root so the paths in the diagnostic are
# already relative.
(
    cd "$WORKSPACE_ROOT" || exit 2
    cargo check \
        --workspace \
        --all-targets \
        --message-format=short \
        2>&1
) > "$RAW_LOG" 2>&1

CARGO_EXIT=$?

# ---- Aggregate -------------------------------------------------------------
#
# We produce three things:
#
#   1. A count of total errors and warnings.
#   2. A per-file count of errors, sorted by count descending, then path.
#   3. A per-file list of the first N errors.

TOTAL_ERRORS=0
TOTAL_WARNINGS=0
ERROR_FILES=0
WARNING_FILES=0

# The grep pattern for an error line:
#     path:LINE:COL: error[CODE]: message
# or:
#     path:LINE:COL: error: message
ERROR_LINE_RE=': error(\[[A-Za-z0-9]+\])?: '
WARNING_LINE_RE=': warning(\[[A-Za-z0-9]+\])?: '

TOTAL_ERRORS=$(grep -cE "$ERROR_LINE_RE" "$RAW_LOG" || true)
TOTAL_WARNINGS=$(grep -cE "$WARNING_LINE_RE" "$RAW_LOG" || true)

# Unique file paths that have at least one error.
ERROR_FILES=$(grep -E "$ERROR_LINE_RE" "$RAW_LOG" 2>/dev/null \
    | sed -E 's/^([^:]+):.*/\1/' \
    | sort -u \
    | wc -l \
    | tr -d ' ')

WARNING_FILES=$(grep -E "$WARNING_LINE_RE" "$RAW_LOG" 2>/dev/null \
    | sed -E 's/^([^:]+):.*/\1/' \
    | sort -u \
    | wc -l \
    | tr -d ' ')

# ---- Render the report -----------------------------------------------------

render_report() {
    echo "# milo reconcile report"
    echo
    echo "- Errors: **${TOTAL_ERRORS}**"
    echo "- Warnings: **${TOTAL_WARNINGS}**"
    echo "- Files with errors: **${ERROR_FILES}**"
    echo "- Files with warnings: **${WARNING_FILES}**"
    echo "- Workspace root: \`${WORKSPACE_ROOT}\`"
    echo "- Cargo exit code: \`${CARGO_EXIT}\`"
    echo

    if [ "$TOTAL_ERRORS" -eq 0 ]; then
        echo "## Result"
        echo
        echo "**No compile errors.** The workspace builds. Run:"
        echo
        echo '```'
        echo "cargo test --workspace --all-features"
        echo '```'
        return
    fi

    echo "## Files with errors"
    echo

    # Build a per-file count. Sort by count desc, then path asc.
    grep -E "$ERROR_LINE_RE" "$RAW_LOG" 2>/dev/null \
        | sed -E 's/^([^:]+):.*/\1/' \
        | sort \
        | uniq -c \
        | sort -k1,1nr -k2,2 \
        | head -n "$MAX_FILES" \
        | while read -r count file; do
            # Strip leading whitespace from `uniq -c`.
            count="${count#"${count%%[![:space:]]*}"}"
            echo "### \`${file}\` — ${count} error(s)"
            echo
            # Show the first N errors for this file.
            grep -E "$ERROR_LINE_RE" "$RAW_LOG" 2>/dev/null \
                | awk -v f="$file" -v max="$MAX_ERRORS_PER_FILE" '
                    {
                        # Find the line's file path (text before the
                        # first colon).
                        p = index($0, ":")
                        if (p == 0) next
                        this_file = substr($0, 1, p - 1)
                        if (this_file != f) next
                        shown++
                        if (shown > max) { next }
                        # Print as a markdown bullet.
                        msg = $0
                        gsub(/`/, "'"'"'", msg)
                        print "- " msg
                    }
                '
            # If we suppressed, say so.
            shown_for_file=$(grep -E "$ERROR_LINE_RE" "$RAW_LOG" 2>/dev/null \
                | awk -v f="$file" '
                    {
                        p = index($0, ":")
                        if (p == 0) next
                        this_file = substr($0, 1, p - 1)
                        if (this_file == f) c++
                    }
                    END { print c + 0 }
                ')
            suppressed=$((shown_for_file - MAX_ERRORS_PER_FILE))
            if [ "$suppressed" -gt 0 ]; then
                echo "- _…and ${suppressed} more error(s) in this file_"
            fi
            echo
        done

    total_files_with_errors="$ERROR_FILES"
    if [ "$total_files_with_errors" -gt "$MAX_FILES" ]; then
        echo "_…and $((total_files_with_errors - MAX_FILES)) more file(s) with errors._"
        echo
    fi

    if [ "$TOTAL_WARNINGS" -gt 0 ]; then
        echo "## Files with warnings"
        echo
        grep -E "$WARNING_LINE_RE" "$RAW_LOG" 2>/dev/null \
            | sed -E 's/^([^:]+):.*/\1/' \
            | sort \
            | uniq -c \
            | sort -k1,1nr -k2,2 \
            | head -n "$MAX_FILES" \
            | while read -r count file; do
                count="${count#"${count%%[![:space:]]*}"}"
                echo "- \`${file}\` — ${count} warning(s)"
            done
        echo
    fi

    echo "---"
    echo
    echo "Generated by \`scripts/reconcile.sh\`. Errors are grouped by file"
    echo "and sorted by count. Fix the highest-count files first."
}

render_report > "$REPORT"

# ---- Emit ----------------------------------------------------------------

cat "$REPORT"

if [ -n "$OUTPUT_PATH" ]; then
    cp "$REPORT" "$OUTPUT_PATH"
    echo
    echo "${DIM}Report written to ${OUTPUT_PATH}${RESET}" >&2
fi

# ---- Exit ----------------------------------------------------------------

if [ "$TOTAL_ERRORS" -gt 0 ]; then
    exit 1
fi
exit 0