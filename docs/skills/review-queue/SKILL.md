---
name: review-queue
version: 1.0.0
description: Drive parallel workstreams through the evidence-backed review queue.
---
# Review Queue

Use this skill when several agents work in isolated worktrees and
their output must be accepted, modified, or discarded with evidence.

## Rules

1. Every workstream under review gets exactly one PENDING item per
   `(worktree, branch)`. Resubmitting an undecided stream is a
   caller bug — check `pending()` first.
2. A decision needs evidence: link run ids, report hashes, or
   attestation refs in `evidence_refs`. Never decide on prose alone.
3. ACCEPT only when: build green, affected tests green, security
   scan clean, and the diff matches the mission. All four, no
   exceptions.
4. MODIFY when the direction is right but a concrete defect
   remains. The note must name the defect and the required fix —
   "looks mostly good" is not a modify note.
5. DISCARD when the approach is wrong, the evidence is missing, or
   the stream diverged from its mission. Say which one.
6. Terminal states are final. Reopening a decided item is
   forbidden — submit a new workstream instead.

## Scope honesty

Recording ACCEPT does NOT merge. Recording DISCARD does NOT delete
the worktree. Merging and cleanup are mutating operations for the
operator's authorized flows (`WorktreeManager`, git). The queue is
the decision record, not the execution engine.
