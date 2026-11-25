---
name: assumption-ledger
version: 1.0.0
description: Record every nontrivial assumption and check it before Done.
---
# Assumption Ledger

Use this skill when a plan, run, or review rests on anything not proven
by repository evidence, compiler output, or test results.

## Rules

1. Record FIRST, act second. Every nontrivial assumption gets a ledger
   entry (`record`) before the work that depends on it begins.
2. A `verify` needs a real evidence ref: run id, report hash, probe
   output, attestation ref. "Looks right" is not evidence — the call
   is rejected, by design.
3. `abandon` needs a reason that names why the assumption died
   (counter-evidence, superseded, out of scope). Empty reasons are
   rejected. Abandoned entries stay in history — never rewritten.
4. Terminal states are final. Re-verifying a decided entry is
   forbidden — record a new assumption instead.
5. The completion gate reads the ledger: any PENDING entry blocks
   Done (`evaluate_with_ledger`). No override flag exists. If the
   gate blocks, check the assumption or abandon it with reason —
   never bypass the ledger.

## Scope honesty

The ledger tracks assumption STATEMENTS, not plan nodes. It does not
execute checks itself — it records that a check happened and where
the proof lives. An entry without an evidence ref is a gap, and gaps
block Done.
