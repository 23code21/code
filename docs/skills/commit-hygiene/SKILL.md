---
name: commit-hygiene
version: 1.0.0
description: Land commits that stay green: scoped diffs, fmt, check, conventional message.
---
# Commit Hygiene

Use this skill before every commit. No exceptions for "trivial"
changes — trivial changes break gates too.

## Rules

1. `git status` first. The diff must contain ONLY the task's files.
   Stray files (logs, temp output, IDE state) are never committed.
2. `cargo fmt -- <touched files>` must be clean for every file you
   touched. Never run a global `cargo fmt --all` to "fix" it —
   that rewrites files outside your task.
3. `cargo check` for the touched crates must exit 0 with no NEW
   warnings. Pre-existing warnings are documented, not yours to
   bulk-fix in a feature commit.
4. Run the touched modules' tests bounded (`--test-threads=4`
   on small boxes). Max 3 debug iterations per failure, then
   document-and-route-around per AGENTS.md — no blind retries.
5. Message format: `<area>: <what>` in 72 chars, body explains WHY
   when the what is surprising. Never `fix`, never `wip`, never
   empty.
6. Secrets check: `git diff --cached` must show no key, token, or
   `.env` content. A committed secret is a leak — rotate, don't
   just revert.

## Out of scope

Signing, pushing, and release tagging are release-posture
decisions (roadmap R5), not commit-time actions.
