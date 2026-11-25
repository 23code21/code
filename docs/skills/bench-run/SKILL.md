---
name: bench-run
version: 1.0.0
description: Produce honest eval baselines: mock stack, real-agent stack, and what blocks each.
---
# Bench Run

Use this skill to produce Milo's OWN baselines (roadmap R2). There
are no competitor numbers here and none are claimed.

## Rules

1. Mock stack first: `milo bench --workspace .` — needs Ollama on
   `127.0.0.1:11434`. No Ollama, no run. Do NOT fake results.
2. Real-agent stack: `milo bench-real --limit 1` first (single
   task, bounded cost), then full. Every task costs real model
   calls — cloud providers need their `MILO_*_KEY`.
3. Reports land in `docs/verification/` with timestamps. A baseline
   without a stored report does not exist.
4. Hidden subsets stay sealed: never tune prompts, configs, or code
   against the grading set. Tuning against the test is benchmark
   gaming, and it invalidates the number.
5. Report four numbers or nothing: pass rate, cost per success,
   time-to-result (p50/p90), failure taxonomy. A single percentage
   without the other three is marketing.
6. Competitor runs follow the methodology in
   `docs/COMPETITIVE_EVAL.md` §1: same task, same repo, same
   constraints, same budget, same grading — or it is not a
   comparison.

## Environment checklist (all must hold before a run)

- `cargo check -p milo-cli` green (wiring intact).
- Exactly ONE suite runs at a time on small boxes (OOM lesson:
  STATUS.md, 14.10.2026) — bounded `--test-threads`.
- Keys present (existence only — never print values).
