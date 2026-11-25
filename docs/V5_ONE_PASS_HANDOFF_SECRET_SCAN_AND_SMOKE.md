# 00. Executive summary - read this first

**Status: every change in this pass is UNVERIFIED. No compiler, test,
clippy or fmt was run.** One line in section 6 (`0.`) is the load-bearing
check; nothing else matters until it runs.

## The one thing that changes behaviour

`real_pipeline` stage 19 **could never succeed.** It is a live, wired path
(`main.rs:901` installs the pipeline) and it unconditionally returned
`Err("completion gate blocked")`, making Stage 20 unreachable. Root cause:
`store.support(..)` builds its `Evidence` with `trusted: false`, so
`effective_strength()` demoted `Authoritative` to `Indirect`, the claim
landed on `ClaimStatus::Weak`, and `is_true()` does not count `Weak`.
Fixed by setting `trusted: true` via the existing
`record_evidence_struct` + `with_producer`, because the claims are
grounded - the stages above already returned `Err` unless `cargo build`,
`cargo rebuild` and `cargo test` each exited 0. Full derivation in
section 1.

Second, smaller behaviour change: the desktop rendered
`trust: 0 sink(s), 0 blocked` from a counter that is **structurally
always 0**, reading as a clean audit when no sink was ever examined. Now
guarded on `> 0`, matching the `approvals` and `dependency findings`
lines beside it.

## The recurring defect, in one sentence

Nine modules whose headers described a **live system role** were in fact
never called. The recurring claim was that they *are* the enforcement.
Each now opens with a dated `HONESTY BOUNDARY` block.

| module | claimed | reality |
| --- | --- | --- |
| `secret_broker` | "the only place a plaintext secret may live in memory" | 0 callers; `llm::Provider` holds plaintext `api_key` |
| `completion_gate` | "final authority ... no human may bypass it" | 0 callers |
| `content_trust` | "the boundary between the outside world and the model" | 0 callers |
| `taint` | "answers: is it safe to use here?" | 0 callers |
| `model_fallback` | retries / re-routes a failed request | 0 callers |
| `model_router` | picks the best model for a task | engine unreachable |
| `model_policy` | decides whether a model may serve a role | 0 callers |
| `repair_loop` | 8-phase repair driver | tests only |
| `trust_graph` | unifies four trust subsystems | wired, but **cannot enforce** |

## Three more that mattered

* **The Phase-1 exit gate was documented as a chain it is not.** Four of
  its six required stages are shape probes that do not call the module
  they are named after; the escape/injection suites run under `cargo test`,
  not `milo doctor`. Each stage now warns on its own artifact.
* **`threat_model`'s `verification` field is never resolved.** Of 32
  `escape_suite::` references, 20 are runtime *case labels* (that file has
  no `#[test]` at all) and **12 name nothing anywhere**. New
  `VERIFICATION_TOKENS_NOT_RESOLVABLE` plus a test that would have caught
  it.
* **`SECURITY.md` and `README.md` both claimed OS isolation that does not
  happen.** `sandbox::apply` has **0** call sites - 6 occurrences, all
  comment or string. Both corrected additively, originals preserved.

## Also verified sound - so this is not a one-sided audit

* 4 of 8 `run_phase1_proof` stages were already honest and are unchanged.
* The desktop's stub registry: 16 stubs / 25 real, **zero overlap**, every
  stub returning `"... is not implemented in this build."`
* `README`'s "8 rail views" is exactly right, and STATUS.md's
  `completion_gate::evaluate_with_ledger` does exist.
* 16 production `unsafe` blocks - all FFI, all now carrying a `// SAFETY:`
  justification (3 were missing; added).
* 325 `unwrap`/`expect`/`panic!` sites outside tests: 299 in test code,
  ~18 detector needles and corpus strings, **8 real** - every one a
  deliberate static-assertion or documented guard.

## Read next

1. **Section 0a** - `lib.rs` was truncated to 2 bytes at 05:47 by a
   concurrent write and has since been reconstructed by the owning
   session. Currently sound; do not trust this pass's `lib.rs` edits.
2. **Section 1** - all 40+ findings in full.
3. **Section 6** - the verification list. Item 0a is the one that matters;
4. **Section 7** - what was read and deliberately left alone.

# 0a. RESOLVED - `lib.rs` was truncated to 2 bytes, then reconstructed by the owning session

**Timeline.**

| time | `lib.rs` |
| --- | --- |
| 03:40:28 | 34,573 bytes - this pass's last edit |
| 05:42:15 | 112,827 bytes - rewritten by the concurrent session |
| **05:47:08** | **2 bytes** - the ASCII text `19`, stable 3+ min |
| 06:00:02 | 5,173 bytes - first reconstruction by the owning session |
| 06:06:53 | 5,473 bytes / 193 lines - current |

It is the crate root, so between 05:47 and 06:00 `milo-core` did not
parse at all.

**Not this pass's doing, and deliberately not touched while broken.**
There is no VCS in this tree, the 112 KB version was not recoverable from
here, and the file was the other session's active work. Writing a guess
would have overwritten whatever it was doing.

**The current reconstruction is complete and correct - verified, not
assumed:**

* braces 0/0, parens 0/0 - it parses;
* **142** module declarations;
* every declared module resolves to a file or a directory;
* 140 `.rs` files exist in `src/`, and **exactly two are not declared**:
  `main.rs` (a retired binary entry, excluded by `autobins = false`) and
  `embedded_kernel.rs` (an `[[example]]`). Both are precisely the two its
  header names as non-modules.

The file carries a prominent `!! RECONSTRUCTED FILE - READ THIS FIRST !!`
header explaining that the original bytes were unrecoverable.

**What was lost, and why this pass stopped trying to restore it.** The
reconstruction dropped all architecture commentary, including this pass's
`TWO LAYERS` exit-gate correction. **Two** attempts to re-add a concise
exit-gate section to the crate root were both overwritten by further
reconstructions within minutes. The owning session is actively iterating
on the file, so a third attempt would be churn on someone else's work and
would most likely be lost the same way. **Deliberately abandoned.**

The substance is not lost, only relocated:

* `phase1_proof.rs` - each of the four shape-probe stages carries a
  `push_warning` naming the module it does NOT call;
* `threat_model.rs` - `HONESTY BOUNDARY`-style header plus
  `VERIFICATION_TOKENS_NOT_RESOLVABLE` and the reference-integrity test;
* `completion_gate.rs` - its own `HONESTY BOUNDARY` on zero callers;
* this document, section 1.

**Also note:** `docs/V5_ONE_PASS_HANDOFF.md` reached **502,060 bytes** at
05:49 - roughly ten times this document - so the other session is
actively producing its own record. Reconcile the two before trusting
either.
# MILO — One-Pass Handoff: Core Security + Lost-Coverage Pass (17.10.2026)

Scope of this pass: `crates/core` only. Rule binding: **no build, no
test, no clippy, no fmt, no benchmark, no deploy** was executed. Every
change below is IMPLEMENTED + statically checked, and therefore
**UNVERIFIED** until the separate tool runs the list in §6.

Truth hierarchy (§1): IMPLEMENTED = code present. INTEGRATED = wired
into the canonical path. VERIFIED = a real proof exists. Nothing in
this pass is VERIFIED — no proof was produced here.

---

## 0. Why this pass does not touch the desktop UI

A second work session is actively rewriting `apps/desktop/ui/ide.html`,
`ide.css`, and `ide.js` **while this pass was running**. Observed
timestamps on 17.10.2026 between 02:46 and 03:04:

| file | last write | content owner |
| --- | --- | --- |
| `apps/desktop/src-tauri/src/main.rs` | 03:03:41 | other session (16 new commands) |
| `apps/desktop/ui/ide.js` | 03:03:48 | other session |
| `apps/desktop/ui/ide.css` | 03:01:11 | other session |
| `apps/desktop/ui/ide.html` | 03:00:49 | other session |

This pass wrote its own workbench into those three files twice and was
overwritten both times. Continuing would produce a flip-flop and, at
worst, a mixed `html`/`css`/`js` triple — a half-wired UI, which is
exactly the shadow-path failure V5 §2.2 forbids. **Writing to that
directory was therefore stopped**, and the desktop surface was left to
the session that owns it.

What was done instead is a read-only verification (§5), which is what
P0 §3.4 actually asks for: *does every visible command point at a
real handler?*

---

## 1. Changes made

### P0 — Lost coverage restored: `phase1_smoke`

**Finding.** `crates/core/src/phase1_smoke.rs` documented five proofs —
bootstrap fingerprint verification, kernel boot, post-shutdown refusal,
CLI exit codes, kernel-less status. It had **no `pub mod`
declaration**, so the compiler never read it. The file's own header
recorded this ("NEVER compiled … currently do NOT run"). 21 test
functions, 0 executed. `crates/core/tests/` contained only
`db_smoke.rs`.

**Why a plain move would not have worked.** An integration test in
`tests/` compiles `milo-core` as an *external dependency*, where
`cfg(test)` is false. The file calls
`milo_core::kill_switch::test_guard()` on 15 tests, and that guard was
`#[cfg(test)]`-only. Moving the file would have traded silent lost
coverage for a hard compile error.

**Change.**

1. `crates/core/Cargo.toml` — new `[features]` table:
   ```toml
   test-support = []

   [[test]]
   name = "phase1_smoke"
   path = "tests/phase1_smoke.rs"
   required-features = ["test-support"]
   ```
   `required-features` means cargo **skips** the target when the feature
   is absent — it does not error — so a plain `cargo test` keeps its
   current shape and `cargo test --workspace --all-features` (the CI
   command in `[workspace.metadata.ci]`, and literally what
   `.github/workflows/ci.yml:206` runs) builds and runs it.
2. `crates/core/src/kill_switch.rs` — the kill-switch test scaffolding
   is now gated `#[cfg(any(test, feature = "test-support"))]`:
   `test_guard`, `TestGuard` (struct + 2 impls), `reset_for_test`, and
   — this is the one a blind search misses — the
   `use std::sync::OnceLock;` import. Leaving that import on
   `#[cfg(test)]` alone would break a `--features test-support` build
   with an unresolved import.
3. `crates/core/src/phase1_smoke.rs` → `crates/core/tests/phase1_smoke.rs`
   (pure move; only the header note changed, so the stale "lives in
   `src/`" claim is now true).

Feature is off by default and the crate is `publish = false`, so no
production build can reach the guard.

### P0 — third `safe_join` consolidated into the canonical boundary

**Finding.** Three lexical `safe_join` implementations exist:
`tools::safe_join` (canonical — 47 in-crate call sites plus the whole
desktop IPC surface), `checkpoint::safe_join` (private, one caller
path), and a third hand-rolled copy inside `invariants.rs`. Two lexical
copies of a security boundary is one too many: they drift, and the
weaker one gets audited as if it were the real thing. The copy in
`invariants.rs` was measurably weaker — it accepted a **control
character in the middle of a path component** and a **dot-only
component of two or more characters** (`...`, `....`, the classic
naive-normalizer evasion shape), which `tools::safe_join` refuses.

**Change.** `invariants::safe_join` now delegates to
`crate::tools::safe_join`. `validate_rel_path` still runs **first**,
because it owns one rule that is strictly *broader* than the canonical
set: it refuses a tilde on **any** component (`~/x`, `a/~/b`,
`~backup`), where the canonical helper only refuses a *leading* `~`.
Widening the shared helper instead would have changed the behaviour of
47 other call sites, which is not this change's job.

Net effect on that path: strictly more refusals, never fewer. No
behaviour of `tools::safe_join` changed.

**Tests: 6 added** to `invariants.rs` — tilde-on-any-component, control
characters, dot-only components, the original escapes that must
survive the delegation (traversal, absolute, UNC, drive letter, empty,
NUL, reserved device name), plus **two positive cases** so a delegation
that refused everything could not pass the suite, and one pinning the
`a/./b` → `a/b` normalization the old copy accepted.

### P0 — `lib.rs` undeclared-file note corrected against the source

`crates/core/src/lib.rs` carried three claims that the repository
contradicts. Each was checked against the manifest and the workflows,
then the note was rewritten to what is provably true:

| old claim | verified reality |
| --- | --- |
| `src/embedded_kernel.rs` is undeclared dead code | it is declared as `[[example]] path = "src/embedded_kernel.rs"`; an example target needs no `pub mod` |
| `src/main.rs` is a target without `autobins = false` | `autobins = false` **is** set; only `[[bin]] phase1_gate` is built, and `phase1-exit-gate.yml:243` does invoke it |
| `src/phase1_smoke.rs` is undeclared | left the list — it is now a real `[[test]]` target (§1 above) |

`src/router.rs` stays on the list, with the reason spelled out instead
of "owner decision pending".

### P0 - the Phase-1 exit gate was documented as a chain it is not

This is the most consequential finding of the pass: a **green exit
gate could be read as "the adversarial suites passed" when they did not
run.**

**What was claimed.** `lib.rs` documented:

```
threat_model::canonical_threat_model().exit_gate()
  -> escape_suite::run_escape_suite().exit_gate()
  -> injection_suite::run_injection_suite().exit_gate()
  -> phase1_proof::run_phase1_proof(cfg).exit_gate()
  -> exit code 0 (pass) or 1 (fail)
```

**What is true.** `run_phase1_proof` does compose eight stages keyed by
canonical names (`kill_switch_self_test`, `threat_model`,
`escape_suite`, `injection_suite`, `mcp_isolation`, `browser_isolation`,
`network_boundary`, `sandbox_capabilities`) - but the two stages named
after the suites are **not** those suites:

* **`escape_suite::run_escape_suite()` and
  `injection_suite::run_injection_suite()` have no production caller.**
  Every call site is inside their own `#[cfg(test)]` module, so they run
  under `cargo test`, not under `milo doctor`. The only other hits are a
  `lib.rs` comment and `threat_model.rs` *string literals* in
  `.with_verification("escape_suite::…")`, which name test names rather
  than invoke anything.
* **`suite_escape` re-implements its checks locally.** It calls
  `is_path_contained(p)` and `contains_shell_metacharacter(c)` - both
  defined *in `phase1_proof.rs` itself* - plus a static
  `workspace_mentions()` grep for env-var names that can only push a
  **warning**, never a finding. So the stage tests its own predicates,
  not `tools::safe_join`, not the ticketed executor, not a scratch
  directory.
* Its shell-injection branch is explicitly weak by design: when
  `contains_shell_metacharacter(c)` succeeds it `continue`s, asserting
  only that the metacharacter is *detectable*.
* And the detail line it emitted on success read
  `"10 path traversal(s), 8 shell meta(s), 6 env leak(s) **verified**"`.

**Change - truthfulness, no behaviour.** No stage was rewired: calling
the real suites from `run_phase1_proof` is a behaviour change with a
`suite_hash` / `report_hash` consequence and is not something to do
blind in a no-build pass. Instead:

* Both stages now attach a **warning to the artifact**, so the
  distinction travels with a signed report rather than living only in
  a comment: *"boundary-shape probe only: this stage does not call
  escape_suite::run_escape_suite() and does not exercise the live
  workspace boundary"*, and the equivalent for injection.
* The `Pass` detail line no longer says **"verified"**. It now reads
  *"N traversal / M shell-meta shape(s) checked against local
  predicates, K env-leak name(s) grepped; the live workspace boundary
  was NOT exercised"*.
* The `phase1_proof` module header for stages 3 and 4 states the same.
* `lib.rs`'s "Phase-1 exit gate (complete)" chain is replaced by an
  explicit **two-layer** description: layer 1 is the runtime gate
  `run_phase1_proof` actually evaluates; layer 2 is the two real
  suites, which run under `cargo test` and are **not** wired into it.
  The gap is named with the concrete remedy rather than closed
  silently.

**Scope was widened after sweeping all eight stages.** Having found the
pattern in stages 3 and 4, every `suite_*` function was audited:

| stage | required | what it actually does | verdict |
| --- | --- | --- | --- |
| `kill_switch_self_test` | yes | drives the real `kill_switch` API | honest |
| `threat_model` | yes | checks the mitigation modules the threat model names exist in `src/` | honest (header says so) |
| `escape_suite` | yes | local predicates + static grep | **fixed** |
| `injection_suite` | yes | local sanitizer | **fixed** |
| `mcp_isolation` | yes | local `is_well_formed_mcp_decl()`; never loads or spawns an MCP server | **fixed** |
| `browser_isolation` | yes | local `is_dangerous_chrome_flag()` / `requires_fresh_profile()`; never spawns a browser | **fixed** |
| `network_boundary` | no | "We do not exercise it here ... The proof records the capability"; `Skipped` + explicit warning off Linux | already honest |
| `sandbox_capabilities` | no | records platform availability only | already honest |

**Four of six required stages** carried the defect. The two
`required = false` stages were already honest - which is itself
evidence the honest pattern was known and simply not applied to the
other four.

The two additional fixes mirror the first pair: a `push_warning` naming
the real module that is **not** called, plus a `Pass` detail that no
longer says "verified" / "fresh-profile enforced":

* `mcp_isolation`: *"MCP declaration shape contract holds (1
  well-formed accepted, 2 malformed refused) against a local predicate;
  the real MCP policy layer was NOT exercised"*
* `browser_isolation`: *"N dangerous flag(s) and 1 fresh-profile case
  checked against local predicates; no browser was spawned and nothing
  was enforced"*

**Why the warnings are safe.** `push_warning` is bounded by
`MAX_WARNINGS`, and `finalize` requires only a non-empty `detail` for
`Pass` - warnings do not affect status. `suite_hash` is computed from
the fields at runtime, so no stored constant breaks. No test pinned any
of the four detail strings (verified by grep before editing).

### P0 - the threat model's `verification` field is never resolved, and 12 of its labels name nothing

The deepest truthfulness finding of the pass, reached by following the
exit-gate thread one file further. `threat_model.rs` is a `required =
true` stage of `run_phase1_proof`, and its own header claims:

> The threat model is a machine-checkable artifact. Every mitigation
> names a module, **every verification names a test**, and every threat
> has an explicit status.

**None of that is enforced, and most of it is false.**

**1. Nothing resolves a verification string.** `with_verification()`
stores a truncated `;`-separated list of labels verbatim, and
`validate()`'s entire check on it is `if self.verification.trim()
.is_empty()`. `exit_gate()` reads `ThreatStatus` only. So a non-empty
verification proves someone typed a label - not that a test exists, and
certainly not that one is green. Contract item 6 now says exactly that,
instead of leaving the stronger wording standing.

**2. The labels are not tests.** `escape_suite.rs` contains **zero
`#[test]` functions**. Its suite tests are 14 `#[tokio::test]`
functions grouped by category (`path_traversal_cases`,
`command_injection_cases`, ...), and the individual names are registered
at **runtime** as case labels via `CaseRunner::run(name, ...)`. So
`escape_suite::path_traversal_dot_dot` is a case label, not a callable
test path, and never was.

**3. Twelve of the thirty-two name nothing at all.** The canonical
model carries 32 distinct `escape_suite::` references:

| outcome | count | detail |
| --- | --- | --- |
| resolve to a real `CaseRunner::run` case label | **20** | present as quoted string literals in `escape_suite.rs` |
| exist as a `#[test]` / `#[tokio::test]` function | **0** | that file has no `#[test]` at all |
| **resolve to nothing anywhere** | **12** | absent from all 168 Rust files under `crates/` + `apps/` |

The 12: `api_key_not_in_error`, `banned_package_detected`,
`budget_exhaustion_terminates`, `destructive_command_mkfs`,
`destructive_command_rm_rf`, `executor_blocks_unregistered_action`,
`executor_requires_ticket`, `network_policy_rejects_unlisted_host`,
`no_new_privs_is_set`, `read_file_truncates_oversized_file`,
`sandbox_blocks_write_outside_workspace`, `typosquat_detected`. They
appear only in prose under `docs/` and `STATUS.md` - never in code.

The threats citing them are therefore **UNVERIFIED**: their `Mitigated`
`status is a declaration, not evidence. Measured by walking each
ref back to its enclosing `Threat::new`, the 12 refs map to **10
distinct threats**: `T-CMD-02` cites two of them and the other nine
cite one apiece. So 12 holes across 10 threats, and explicitly not a
1:1 mapping.

**Changes - truthfulness plus a test, no behaviour change:**

* `ThreatStatus::Mitigated`'s doc comment, which read *"Fully
  mitigated. A verification test exists and is green."*, now states that
  it is a declaration about the recorded fields and points at the
  unresolvable list. That sentence was the single most false line found
  in this pass.
* New `pub const VERIFICATION_TOKENS_NOT_RESOLVABLE: &[&str]` was added
  here to record the 12, with a per-entry comment on what is missing for
  each, plus `is_unresolvable_verification(name)`. **Superseded, 17.10.2026
  late in the day: the const is now EMPTY**, and the 12 names and their
  per-entry comments are gone. The concurrent session rewrote the model's
  `.with_verification(...)` fields to cite tests that exist, so all
  twelve became uncited. See 9.3.
* New test `suite_verification_tokens_resolve_or_are_declared_unresolvable`
  probes every `escape_suite::` / `injection_suite::` token in the
  canonical model against `include_str!("escape_suite.rs")` and
  `include_str!("injection_suite.rs")`, failing unless each token is
  either a real case label or explicitly declared unresolvable. It also
  asserts the declared list is not stale in either direction - an entry
  that starts resolving, or that stops being cited, is itself a
  failure. This is the check that would have caught the original hole.
  **It was itself failing when a real run found it, and its bound was
  lowered 32 -> 20 as part of the fix. See 9.3.**
* The module header now states precisely what a `verification` value
  is, carrying both corrections and the measured 20 / 0 / 12 split.
  **The 0 / 12 half of that split is superseded: it is now 22 references
  and 0 unresolvable. See 9.3.**

**This test was statically simulated before being called correct, and
the simulation was wrong.** All three assertions were re-derived in
PowerShell against the source and reported green: `checked == 32`
(against a `>= 32` bound), **0** undeclared unresolved refs, **0** stale
entries, 12/12 declared entries actually cited, and 20 tokens resolved
as real case labels. It then turned out to **fail** a real `cargo test`
run. The simulation had been re-derived against numbers that the other
session had already superseded, and reasoning about code is not
observing the tree. See 9.3 for the evidence and the fix.

**Deliberately not done, and now moot.** Writing the 12 missing cases,
or downgrading the citing threats to `Partial` (which would block the
exit gate), were both real behaviour changes and neither was done blind
in a no-build pass. The concurrent session instead rewrote the
verification fields to cite tests that already exist, which closes the
hole by neither route.

**Also fixed while in the file.** That same string carried
`"model_fabric suite 257/257"` - a hardcoded test count. The real count
in `model_fabric` is **267** (261 `#[test]` + 6 `#[tokio::test]`), so
the claim was already stale, and **this pass's own 8 new `deepseek`
tests moved it further**. A count cannot be confirmed without running
the suite, so the number was deleted rather than guessed: the field now
names the 6 real, individually checkable tests (`secret_gate_*` (4) and
`{complete,stream}_refuses_secret_before_send` (2), all confirmed
present) and states that suite-wide counts are deliberately omitted
because they rot.
### P5 - `secret_broker` claimed to be the only place a plaintext secret may live; it has zero callers

A dormant-module audit, reached by re-checking a list I had built
earlier in the pass. `secret_broker.rs` opens with:

> The secret broker is **the only place a plaintext secret may live in
> memory**. […] The model never sees a secret. Logs never see a
> secret. […] **This is enforced by the type system.**

**None of that describes the running system, because the module is
never called.** 1,237 lines of production code (79 declarations, plus 46
inside `mod tests`) with exactly four mentions outside the file, and all
four are non-code:

* `lib.rs:86` - the `pub mod secret_broker;` declaration itself
* `audit.rs:141` - a doc comment, *"See `secret_broker` for the
  redaction helper"*
* `policy.rs:13` - a module-list comment; `policy.rs:127` - the
  `RuleKind::Secrets` doc, *"Mirrors `secret_broker.rs`"*, and that
  variant matches on nothing
* `trust_graph.rs:11` - a module-list comment

So the two strongest sentences in the file were false as system claims:

* **"the only place a plaintext secret may live in memory"** - false
  today. `llm::Provider` holds `api_key: String` in plaintext
  (`llm.rs:554`, `llm.rs:576`). Its `Debug` impl redacts the field,
  but `Debug` redaction is neither zeroization nor mediation: the
  broker is never consulted when a key is set or when it is used.
* **"the model never sees a secret"** - not currently guaranteed.
  Nothing routes access through a `Lease`, so there is no mechanism by
  which a provider call would ever be refused.

**The distinction that matters, and was previously blurred.** The secret
control that *is* wired is `secret_scan` / `refuse_secret_request`,
which refuses to **send** a request whose body or tool arguments match a
secret pattern. That is *detection-at-send*, a different and weaker
property than *broker-mediated access*. A redacted `Debug` impl, a send
gate, and a type-mediated lease are three different things; the header
implied the second where only the first exists.

**Change - a `HONESTY BOUNDARY` block, no behaviour.** Following the
pattern `enterprise.rs` already uses (and which is the reason that
module was easy to grade): the header now leads with the measured
caller count, names all four non-code references, states plainly which
guarantees are module-local, and separates "what the type system
guarantees **within this module**" from "what the running system
guarantees". The design contract's 14 items are scoped in one line
rather than six separate edits. The types are untouched and are sound;
they are simply not yet on the path a secret actually takes.

Closing the gap means routing provider construction through the broker:
a real refactor of `llm.rs` and every model adapter. Recorded, not done.

### P0 - a live, wired code path could never succeed: `real_pipeline` stage 19 was unpassable

**This is the only behaviour change of the pass.** Everything else is
truthfulness, documentation or tests.

`real_pipeline` is wired: `main.rs:901` does
`ctx.with_real_pipeline(Arc::new(pipeline))` and `commands.rs:784`
consumes it. Its stage 19 is keyed `E2eStage::CompletionGate` and
reported:

> "completion gate accepted the evidence chain"

**It could only ever report the opposite.** The full derivation, each
step read from source:

1. Stage 19 builds a fresh `EvidenceStore` and calls `store.support(..)`
   four times with `Authoritative` / `Direct` strengths.
2. `support` delegates to `record_evidence`, which builds its `Evidence`
   through `Evidence::new` (`evidence.rs:521`), and that sets
   **`trusted: false`**. `support` never calls `with_producer`, so the
   flag stays `false` - grepping `with_producer` shows **12 uses, all
   inside `mod tests`**.
3. `effective_strength()` therefore rewrites `Authoritative` and
   `Direct` to `Indirect` (`evidence.rs`, the `if self.trusted` early
   return inverted).
4. `Claim::recompute_status` (`evidence.rs:684`) with one supporting
   item, no refutations, and a demoted strength falls all the way
   through to `ClaimStatus::Weak` (line 751).
5. `is_supported` is `status(..).is_true()`, and `is_true` is
   `matches!(self, Supported | Probable)` - **`Weak` is not counted**.

So `gate_open` was constant `false`, the stage recorded
"completion gate blocked: missing support", and then
`return Err(anyhow!("completion gate blocked"))`. **Stage 20
(Deployment) was unreachable and the whole Real pipeline always
failed** - despite every real check having passed, because
`real_pipeline` returns `Err` earlier unless `cargo build`, `cargo
rebuild` and `cargo test` each exited 0 (lines 740, 805, 836) and the
demo binary printed its expected output (line 906).

It survived because the only tests that exercise it are `#[ignore]`d
(`real_pipeline_reports_all_stages`, `..._end_to_end_report_passes`,
`..._gate_blocks_unresolved_mission`), run explicitly via
`cargo test -- --ignored real_pipeline`.

**The fix, and why it is the honest one.** The claims were always
*true*; they were merely untrusted. So `trusted: true` is the accurate
value for this producer, and it is now set explicitly:

```rust
store.record_evidence_struct(
    crate::evidence::Evidence::new(
        0, // ignored; record_evidence_struct reassigns it
        kind, "milo-real-demo", EvidenceKind::BuildResult, strength,
        crate::evidence::EvidenceDirection::Supports, reference,
    ).with_producer("real-pipeline", true),
)
```

There is no `support_*` variant that sets the flag, so this is the
minimum change that reaches the existing `record_evidence_struct` +
`with_producer` API. Post-fix statuses are `Compiles` -> `Supported`,
`TestsPass` -> `Supported`, `SecurityScanClean` and `InvariantsHold` ->
`Probable`, so `gate_open` becomes `true`. The `"completion gate
blocked"` branch is kept as defence-in-depth rather than deleted.

**UNVERIFIED, and it is a behaviour change** - it is the one edit here
that could regress something, and the `#[ignore]`d tests are the only
thing that will exercise it.

### P0 - `completion_gate` is the "final authority" and has zero callers

Same hunt, one step sideways. `completion_gate.rs` opens with:

> The completion gate is the *final authority* on whether a run may
> declare itself finished. **No model, no agent, no ticket, no human
> may bypass it.**

It is consulted **nowhere**. The search needs care, because the naive
one is actively misleading:

* The bare word `completion_gate` yields **nine** "code" hits - all of
  them `E2eStage::CompletionGate`, an enum variant of a **different**
  type declared in `phase1_e2e_proof.rs`. A word scan counts them as
  wiring; they are not.
* The path form `completion_gate::` returns **nothing** anywhere in the
  workspace, and there is no `use` statement importing it. The only
  non-comment mention in the whole repo is `pub mod completion_gate;`.

So both stage-19 sites (`real_pipeline.rs` and the hermetic
`phase1_e2e_proof.rs`) are named after this gate and call nothing in it
- the same *label-implies-the-module-ran* pattern already corrected in
`phase1_proof.rs` and `threat_model.rs`. A `HONESTY BOUNDARY` now
leads the file and the "final authority" sentence is marked INTENDED.

The stage key `E2eStage::CompletionGate` was deliberately **not**
renamed: it is report-visible, so renaming is a behaviour change with
downstream consumers. Scoping the wording is reversible. Stage 19's two
detail strings and its error message were scoped instead.

### P0 - `content_trust` "is the boundary between the outside world and the model"; nothing consults it

Third instance of the same pattern, and the clearest statement of the
false boundary yet:

> The content trust layer assigns a `TrustLevel` to every piece of
> text that enters the agent's context. **It is the boundary between the
> outside world and the model.**

**No text entering the agent's context is classified.** Checked
directly rather than by word-matching, because the obvious search is
misleading here:

* The only non-comment mentions outside the file are
  `pub mod content_trust;` in `lib.rs:81` and **one string literal** -
  `threat_model.rs:899`, inside `.with_mitigation(...)`, which names
  `content_trust::classify` as a mitigation. That is a label, not a call
  site.
* `content_trust::classify` (line 1172) has exactly **two** production
  references and both are in this file: the definition, and line 1246.
  Everything else is inside `mod tests` (line 1373).
* **Name-collision trap.** The bare word `classify` exists on **four
  unrelated types**. `router_metrics.rs:376` defines a *different*
  `classify` returning a `ModelTier`, and that one **is** called - from
  `agent.rs:1894`. `trajectory.rs:631` is `serde_json::Error::classify`.
  A grep for `classify` returns 30+ hits and looks like proof this module
  is in use. It is not.

So repository files, tool results and model output are **not being
classified at all**. The boundary is designed, not installed.

`threat_model.rs:895` already recorded this honestly ("`content_trust::
classify` remains unwired outside its own file + this line"), so that
file needed no change. The `HONESTY BOUNDARY` now makes it visible from
the module itself, and the boundary sentence is marked as intended
rather than actual. Wiring it means calling `classify` at prompt
assembly - a real change with token-count and privacy consequences,
recorded rather than made blind.

### A second staleness correction: the 33-module list is a snapshot, already wrong

The list in section 6.0b was produced by a scan at **04:07**. At **04:15**
the concurrent session added to `agent_wiring_v2.rs`:

```rust
use crate::trust_graph::TrustGraph;      // line 202
pub use_trust_graph: bool,                // line 273
if self.config.use_trust_graph {          // line 1275
```

so **`trust_graph` is wired** and should not have been on the list.
`trust_graph` had also been flagged in its own header as "unifying the
four independent trust subsystems", three of which (`content_trust`,
`taint`, `secret_broker`) are themselves unwired - a compound claim
worth revisiting, but the module is at least now reachable.

This is the second time in two turns that a number I published was
wrong because the workspace moved underneath me. Both are recorded
rather than quietly replaced: the list is a **review list captured at
04:07**, and `rustc`'s `dead_code` warnings are the only authority on
which modules are genuinely unwired.
### P0 - `taint` answers "is it safe to use here?" and nothing asks it

Fourth instance of the same pattern, and the sharpest: an unwired
module whose product is a **safety verdict**.

> Taint tracking answers one question: *given that this piece of data
> came from a hostile source, is it safe to use here?*

**Nothing is tainted today.** Checked directly, because a word search
here is deceptively clean-looking:

* **`DataIntegrity` contains "taint" case-insensitively** (`Da-ta-Int`),
  and appears 10+ times across `adversarial.rs` and `mission.rs`.
* **`Uncertainty` also contains it**, throughout `context_compiler.rs`
  (`assess_uncertainty`, `UNCERTAINTY_TOP_K`, and more).
* `tools.rs:1446` matches the bare **string** `"taint"` in a subcommand
  list - unrelated to provenance.
* `parallel_agents.rs:476` has `"uncertainties"` inside a prompt string.

Filtering that noise: the only non-comment mention of the module
outside `taint.rs` is `pub mod taint;` (`lib.rs:88`), and **all 39**
`taint::` path-form hits in the workspace are inside `taint.rs` itself -
`Taint::clean()`, `Taint::from_label(..)`, and the struct field
literally named `taint:`.

So nothing assigns a `Taint` to any value and nothing runs a
`TaintGuard::check` against any of the ten `Sink`s. Repository files,
tool output, model output and external content reach shell argv, SQL
strings, file paths, URLs, log lines and model prompts **with no taint
check at all**. The engine is a complete, pure, well-tested data
structure that no production path consults.

**The compound picture is now the real finding.** The Tier F trust
stack consists of four modules, and this pass measured each:

| module | role | wired? |
| --- | --- | --- |
| `content_trust` | how much to TRUST content | **no** |
| `taint` | where tainted content may REACH | **no** |
| `secret_broker` | which values are sensitive | **no** |
| `network_policy` | where data may egress | yes (18 files) |

And `trust_graph.rs` — now itself reachable behind a `use_trust_graph`
flag — advertises itself as the thing that *"unifies the four
independent trust subsystems into one coherent model of data flow"*.
Three of the four it unifies **do not exist at runtime**. A unified
model over three absent subsystems is not a partial integration; it is
a description of an architecture that has not been assembled.

`HONESTY BOUNDARY` now leads `taint.rs`, names the substring traps
explicitly so the next reader is not misled the same way, records the
trust-stack table, and marks the "answers one question" sentence as
designed-not-in-force. Closing it means calling `TaintGuard::check` at
each of ten sinks - a change to every value-producing site, recorded
rather than made blind.

### P0 - there is no retry and no model fallback anywhere, despite a layer built for it

Fifth instance of the pattern, and the first with a *behavioural*
consequence rather than a missing guarantee.

`model_fallback.rs` describes itself as "a fallback layer above the
router… the fallback layer decides what to do when that candidate fails
at request time", and its header boasts **"Real-API wiring in this
revision"** listing `model_router`, `model_health` and `ModelFabric`.

**It has zero callers.** The only non-comment reference outside the
file is `pub mod model_fallback;` (`lib.rs:118`); the path form
`model_fallback::` returns nothing workspace-wide, and `FallbackRunner`,
`FallbackPolicy`, `FallbackAttempt` and `FallbackOutcome` are not
referenced from any other file. "Real-API wiring" turned out to mean
*internal type compatibility* - the signatures line up - not that the
layer is on any live path.

**The delegation target does not exist.** This is the sharp part, and
it was traced end to end rather than assumed:

1. `FabricError::is_retriable()` (`model_fabric/error.rs:227`)
   classifies HTTP 429 / 5xx as retriable.
2. `adapter.rs:468` increments `total_retriable` inside
   `record_failure`. That is **pure bookkeeping** - it counts the
   classification and returns.
3. `error.rs:895` carries `retriable` into response metadata.
4. The adapter **never retries, by explicit design**. Its own header
   (`adapters/deepseek.rs:26`): *"The adapter never retries - the retry
   layer above the fabric owns that decision."* `common.rs:34` says the
   same.
5. That "retry layer above the fabric" is **`model_fallback`**. It is
   never called.

So a 429 or 5xx is classified, counted, and propagated straight to the
caller. **No provider-request retry and no model fallback occurs
anywhere in the system**, while a `total_retriable` counter records
that it happened.

**Not to be confused with retry knobs that do exist** - checked so the
claim would not overstate:

* `crates/cli`'s `--retries` maps to `task_retries`, consumed as
  `agent_loop::max_retries_per_state` (default 2, clamped to 100). That
  retries a **task** across state transitions, a different layer; it
  does not re-issue a failed provider request.
* `router_metrics::is_retriable_error` is an unrelated predicate on
  `anyhow::Error`.
* Every `retry`/`fallback` match in `apps/desktop/src-tauri` is an HTTP
  client timeout, UI focus fallback, or token accounting.

A `HONESTY BOUNDARY` now leads the module and "Real-API wiring" is
qualified as type compatibility rather than live wiring. The accurate
three-item list (policy / executor / bookkeeping) was kept - it is a
correct description of the design. Wiring it means constructing a
`FallbackRunner` above the fabric, which has cost consequences: a
retried request bills twice. That is exactly the decision the CLI
`--retries` flag suggests was intended and never connected. Recorded,
not made blind.

### P0 - the whole model-selection stack is inert: policy, router, and fallback

Following `model_fallback` one layer *down* revealed a three-deep chain
in which nothing runs. Each step was verified directly.

**`model_policy` - decides nothing.** Its only non-comment reference
workspace-wide is `pub mod model_policy;` (`lib.rs:121`); the path form
`model_policy::` returns nothing. Notably `ModelRouter` does **not**
reference it, despite the name. So three of its own contract items are
not in force for any model request:

* 6 - "a policy store bound to mission A refuses to evaluate for
  mission B"
* 7 - "every evaluation is authorized when a consumer is attached"
* **11 - "a missing rule is never a silent allow … defaults to
  deny-by-default"**

There is no deny-by-default in force, because nothing evaluates a rule.
A model is not refused for lacking a rule; the question is never asked.

**`model_router` - never runs.** `ModelRouter`'s every non-comment
reference outside its own file is in `model_fallback.rs`: the import
(145), two field types, one constructor parameter, one getter. The rest
are its own tests. `crates/cli/src` and
`apps/desktop/src-tauri/src` contain **zero** occurrences of
`ModelRouter`, `model_router`, or `.route(`. `ModelRouter::route` has
exactly **two** call sites in the entire workspace -
`model_fallback.rs:582` and `:685` - both inside the module that is
never constructed.

So the chain is:

```
live path            -> explicit model id from CLI/config
model_fallback       -> ZERO callers            (never constructed)
  └─ model_router    -> only reachable from the above
model_policy         -> ZERO callers            (never consulted)
```

**None of the three runs.** No task-profile selection, no scoring, no
ranking, no re-routing, no policy gate. What the system does is take an
explicitly configured model id and build an `llm::Provider` from it.

**A naming trap worth naming.** Two different things are called
"policy". `model_router.rs` applies its own local `RouterConfig`
filters (capability, cost, latency, denial) - that is what its header
means by "policy-driven: hard filters exclude candidates before
ranking", and it does *not* mean `crate::model_policy` is consulted.
The header now says so explicitly, because the previous wording invited
exactly the wrong conclusion.

`HONESTY BOUNDARY` now leads both `model_router.rs` and
`model_policy.rs`, each pointing at the other and at
`model_fallback.rs`, so a reader arriving at any one of the three
learns the whole chain.

### P0 - design-contract item 1 ("no `unwrap` outside tests") audited: 8 real sites, all deliberate

Every module header in the tree carries design-contract item 1: *"No
`unsafe`, no `panic!`, no `unwrap` outside tests."* Nobody had checked
whether that holds. It does not hold literally, and the reason is
interesting.

**Raw scan** of all 169 Rust files under `crates/` and `apps/`, for
`.unwrap()`, `.expect(`, `panic!(`, `unreachable!(`, `todo!(`,
`unimplemented!(` outside a detected `#[cfg(test)] mod` block:
**325 occurrences.**

**299 are legitimate test code** - `phase1_integration_tests.rs` (153),
`phase1_contract_tests.rs` (93), `crates/core/tests/*`, `crates/cli/
tests/*`. Both of those `src/` files are test-only despite living in
`src/`.

**A further group are false positives of a specific and amusing kind:**
`critic.rs` and `phase1_e2e_proof.rs` contain the **needle strings**
`".unwrap()"`, `".expect("`, `"unreachable!("`, `"todo!("` - because
those modules *are* the detectors that scan other code for them.
`bench_corpus.rs` similarly embeds `todo!()\n}\n` inside a corpus
string of generated code. A naive scan of the tree therefore always
reports the scanner itself.

**That leaves 8 genuine production panic sites**, and every one is a
deliberate, justified guard rather than an accidental unwrap of a
fallible runtime value:

| site | what it is |
| --- | --- |
| `router.rs` x3 | `Regex::new(<constant literal>).expect("static regex")` - cannot fail |
| `crates/cli/src/lib.rs` x3 | `Regex::new(r"sk-…").unwrap()` - constant literals, cannot fail |
| `network_boundary.rs` | `NetworkMode::AllowAll => unreachable!()` - `AllowAll` means *no filter installed*, so there is no BPF program to build, and `AllowAll` is never constructed outside this file |
| `apps/desktop/.../main.rs` x2 | a documented "this would be a logic bug" guard, and the standard `tauri::Builder::run().expect("error while running Milo")` idiom |

So: the contract's **letter** is violated in 8 places; its **intent** -
no accidental panics on fallible values - is met. No unwrap of a runtime
`Result` was found outside tests.

### The more useful finding: the enforcement is diff-scoped, not tree-scoped

`critic.rs` is 2,858 lines of LLM-plus-pattern reviewer whose own header
says its job is *"to look at a diff and decide whether the change should
be blocked before it reaches verification"*. Its needles include
`.unwrap()` and `.expect(`, each rule carrying a `skip_comments` flag -
which is what lets the detector's own needle strings avoid self-flagging.

Consequence, and it is the right design: the 8 pre-existing sites do not
trip CI, because the critic never sees them unless a diff touches them.
But **any newly introduced `unwrap` in a production line is caught
before commit**, and `critic.rs` is wired into `Agent` (pre-commit) and
into the `TaskRunner`'s `SecurityReview` phase.

That is worth stating explicitly, because a reader who took the design
contract literally would conclude CI enforces it tree-wide. It does not,
and it does not need to: the diff gate is the stronger guarantee for new
code, and the 8 legacy sites are all static-assertion idioms.
### P0 - design-contract item 1 audited for `unsafe`: 16 real FFI blocks, 3 uncommented, now 0

The companion to the `unwrap` audit. Every module header claims *"No
`unsafe`, no `panic!`, no `unwrap` outside tests."* The `unwrap` half was
audited in the previous entry; this is the `unsafe` half.

**Scanned** all 169 Rust files under `crates/` and `apps/`: 57 `unsafe`
mentions in code lines, 8 of them in test code or test files.

**~33 are false positives of the same amusing kind as before** -
`critic.rs` alone has 17, because it carries the *needle string*
`"unsafe {"` and the rule id `"unsafe-block"` that it uses to scan other
code. Also prompt text (`orchestrator.rs`, `parallel_agents.rs`), log
messages (`cloud_agents.rs`, `vault.rs`), keyword lists (`semantic_diff.rs`,
`edit.rs`), and `business_compiler.rs` quoting the contract itself.

**That leaves 16 real `unsafe` blocks / `unsafe impl`s in production** -
and they are legitimate, unavoidable FFI:

| file | what |
| --- | --- |
| `sandbox/linux.rs` x2, `network_boundary.rs` x2 | `libc::prctl(PR_SET_NO_NEW_PRIVS)`, seccomp filter install |
| `sandbox/macos.rs` x3 | `sandbox_init`, `CStr::from_ptr`, `sandbox_free_error` |
| `sandbox/windows.rs` x4 | `CloseHandle` in `Drop`, `unsafe impl Send`/`Sync` |
| `microvm_orchestrator.rs` x2, `microvm_firecracker.rs` x1, `deployment.rs` x1 | `libc::getuid`, `libc::kill` |
| `crates/cli/src/lib.rs` x1 | `libc_geteuid()` |

So "no `unsafe`" is false in the letter - necessarily so, since the OS
sandboxes are implemented in FFI. **The project's own actual rule** is
stated in `business_compiler.rs`: *"No `unsafe` without an explicit
`// SAFETY:` comment."*

**Audited against that rule: 13 of 16 had a SAFETY comment, 3 did not.**

* `sandbox/windows.rs` - `unsafe impl Send for JobHandle {}` and
  `unsafe impl Sync for JobHandle {}`. Notable: `CloseHandle` **eight
  lines above them** in the same file already carries a proper
  `// SAFETY:` comment. The justification prose was even present - "The OS
  handle itself is thread-safe; the wrapper only exists to control its
  lifetime" - it simply lacked the required marker. An inconsistency
  inside one file.
* `crates/cli/src/lib.rs` - `unsafe { libc_geteuid() == 0 }`, calling the
  `extern "C"` declaration three lines below.

**Change: three SAFETY comments added, zero behaviour change.** Re-audited
afterwards: **16 of 16 production `unsafe` blocks now carry a SAFETY
justification, 0 missing.**

Two incidental observations, recorded rather than acted on:

* `sandbox/windows.rs` has **no `#[cfg(windows)]` gate** - only a
  `#[cfg(test)]` at the bottom. The Win32 `extern "C"` declarations
  therefore compile on every platform and fail only at link time if
  called. Whether that is intended is an owner question.
* `is_root()` is `#[cfg(unix)]`, so the CLI's root check does not exist on
  Windows. Called only behind a platform guard, so not a defect.

### Verified sound: the desktop's stub registry is honest (no change made)

Triaged the 26 still-unreferenced modules for header claims that would be
false, and followed the strongest lead - `software_simulation.rs`, titled
**"Software Simulation Before Execution"** - all the way to the user-facing
surface. It ends well.

* `software_simulation.rs` (1,882 lines) is unwired: its only non-comment
  reference is `pub mod software_simulation;`.
* A `/simulate` command **does** exist in both front-ends, with the help
  text *"Simulate expected impact before execution."*
* It **never touches `software_simulation`** - zero hits for
  `software_simulation`, `SimulationGraph` or `ProposedChange` in
  `crates/cli/src/lib.rs` or `apps/desktop/src-tauri/src/main.rs`.
* **But the desktop classifies it honestly.** It sits in
  `STUB_COMMANDS`, not `REAL_COMMANDS`, and its dispatch arm is explicit:

```rust
"simulate" => (
    false,
    "simulation is not implemented in this build.".into(),
),
```

* Current registry: **16 stubs / 25 real, zero overlap**, and every stub
  returns an explicit `"... is not implemented in this build."`

So the user-facing layer tells the truth at the moment of invocation, and
the registry knows the difference. The only residual nit is that the help
string describes the intended capability rather than the stub status - but
the truth arrives on use, and the command is classified as a stub
everywhere it matters. **No change made**, and this is recorded as a
verified-sound result so the audit is not read as one-sided.

`symbol_graph::blast_radius` also exists in core but is unreachable from
either front-end, consistent with `software_simulation` being unwired.

### Triage of the remaining unreferenced modules

Of the 26, **6 now carry a dormancy note** - 5 pre-existing
(`autonomy_quality`, `cloud_agents`, `feasibility`, `fuzzing`,
`microvm_firecracker`, `model_benchmark`, `model_ensemble`,
`policy_simulator`, `test_generator`) plus the 6 this pass added.

The remaining 8 without a note - `forensics`, `fusion_search`,
`git_history`, `model_adapter`, `model_consensus`, `model_latency`,
`semantic_diff`, `software_simulation` - were read. Their headers
describe the **module's designed capability** ("The engine takes a
bounded, structured input ... and reconstructs", "Answers the question:
Why does this line exist?"), which remains true *of the module*, unlike
the nine already documented, whose headers asserted a **live system
role** ("the only place a plaintext secret may live in memory", "final
authority ... no human may bypass it").

**Deliberately not given boundary blocks.** They carry the same residual
risk - a reader after a failed run might expect post-mortem analysis to
have happened - but the claim in the file is not false, and eight more
boilerplate blocks would dilute the nine that mark a genuine
system-vs-library distinction. Listed here as candidates if the owner
wants them, with `forensics` and `git_history` first: both describe
workflows a user would expect to have occurred.
### P0 - README's "Every execution path is wrapped in isolation" has no OS-sandbox leg and no Firecracker leg

The front-door document makes the same claim `SECURITY.md` did, in
stronger words:

> Every execution path is wrapped in isolation (Linux namespaces and
> seccomp, Firecracker MicroVMs, or a mocked backend in tests) and every
> release is reproducible

**Two of its three legs do not hold.**

**The OS-sandbox leg has no production caller.** `sandbox::apply`
occurs **6 times in the workspace and 0 of them are code**:

| location | kind |
| --- | --- |
| `crates/cli/src/lib.rs` | **comment** - an indented `match sandbox::apply(&config) {` doc example |
| `apps/desktop/src-tauri/src/main.rs` | comment |
| `crates/core/src/agent_wiring_v2.rs` x2 | comment + string (the `IsolationClaim` text) |
| `crates/core/src/threat_model.rs` x2 | string (mitigation) + comment |

So no execution path is wrapped in Landlock/seccomp/namespaces today.
This is already known inside the codebase - `agent_wiring_v2.rs` states
*"no OS sandbox applied (sandbox::apply has no production caller)"* and
`lib.rs` records that the desktop never calls it either - but the
README asserts the opposite to a first-time reader.

**The Firecracker leg names an uncalled module.** The MicroVM *pool*
(`microvm_orchestrator.rs`) is real and wired into `main.rs`,
`kernel.rs`, `commands.rs`, `cloud_agents.rs` and
`embedded_kernel.rs`. But `microvm_firecracker.rs` - which SECURITY.md
names as the backend - has one non-comment reference workspace-wide (its
own `pub mod` line) and zero call sites.

The **mocked-in-tests leg is accurate**.

**Change: additive and dated**, mirroring the SECURITY.md treatment. The
original wording is untouched so the correction stays auditable, and the
status caveat above it is intact. What *is* true is stated too:
subprocess execution is bounded by `tools::HARD_COMMAND_TIMEOUT_SECS`
and an env allowlist, and MicroVM orchestration exists.

### Two claims in README that were checked and are accurate

Recording these because a correction-only audit reads as one-sided:

* **"ide.html (canonical surface: 8 rail views)"** - verified exactly 8
  distinct `data-view` values: `bench, chat, files, models, plan,
  plugins, setup, tools`. README was last written at 04:31, *after* the
  owning session's UI rewrite, so it is current.
* **STATUS.md's `completion_gate::evaluate_with_ledger`** - I expected
  this to be another phantom reference. It exists: `completion_gate.rs`
  defines `pub fn evaluate_with_ledger` and its own tests call it.
  **Retracted before it was ever reported** - checked rather than
  assumed, and it holds.

### A near-miss caused by my own script, recorded because it nearly shipped

A scan reported `lib.rs:556  match sandbox::apply(&config) {`, and
`crates/core/src/lib.rs` contains **zero** occurrences of the string.
The cause: the script printed `$f.Name`, and the repo has several
`lib.rs` files - the hit was **`crates/cli/src/lib.rs`**. Every "file"
label in that one output block was ambiguous.

Had I trusted it, the correction above would have cited the wrong file
and asserted that `crates/core/src/lib.rs` contained a sandbox call. All
subsequent scans in this pass print the **full repo-relative path**.
This is the fifth self-inflicted verification error of the pass, and the
second that nearly became a wrong *correction* rather than a wrong
negative - the dangerous direction, because it would have made the tree
look worse than it is.
### P0 - SECURITY.md: three specific claims verified against source, two of them false

The project's own security document is unusually honest at the top -
*"design documentation for a pre-release system… have **not** passed an
independent security audit"*, and *"Do not describe Milo as 'audited',
'certified', or 'enterprise-grade secure'"*. That caveat was **not
weakened**. But three concrete claims inside it overstate what the code
does, and each was checked rather than assumed.

**1. "Every threat names a mitigation module and a verification
module."** Already established earlier in this pass: the field is a
stored label, `validate()` rejects only an *empty* one, `exit_gate()`
reads status alone. Of 32 `escape_suite::` references, 20 resolve to
runtime *case labels* (`escape_suite.rs` has no `#[test]` at all) and
**12 resolve to nothing anywhere**. The document's framing - "the
machine-checkable source of truth", "Read that file before this one if
you want the enforceable version" - is precisely inverted here: the
prose claims are enforced, and the file it defers to does not enforce
them.

**2. The `Sandbox` step of the documented execution chain does not
happen.** SECURITY.md §2 states every tool call traverses
`REQUEST → Kill-Switch → Capability → Policy → Budget → Network →
Secret → Sandbox → EXEC → AUDIT`. `sandbox::apply` has **no production
caller**: its only appearances are a `lib.rs` doc comment, a mitigation
*string* in `threat_model.rs`, and - the near-miss - `common.rs:516`
`.apply(`, which is `reqwest::RequestBuilder::apply` and has nothing to
do with the sandbox. `agent_wiring_v2.rs` already states it in its own
`IsolationClaim`: *"no OS sandbox applied (sandbox::apply has no
production caller)"*. The other nine chain steps are unaffected.

**3. The MicroVM row names a file that is never called.** The table
says the backend is `microvm_firecracker.rs` + KVM for
"strict/production". `microvm_firecracker.rs` has exactly **one**
non-comment reference workspace-wide - the `pub mod` declaration - and
**zero** `microvm_firecracker::` uses.

The live path is `microvm_orchestrator.rs`, which **is** wired - 11
non-comment references across `main.rs`, `kernel.rs`, `commands.rs`,
`cloud_agents.rs` and `embedded_kernel.rs` - with the backend chosen at
boot from `firecracker | qemu | container | mock` (`bootstrap.rs`) and
the binary taken from `FIRECRACKER_BIN`. Tests drive it with
`BackendKind::Mock` (`kernel.rs`). So the row names the wrong file for
a real, working subsystem.

**Change: additive, nothing removed.** A dated *"Verified against
source, 17.10.2026"* block now sits under the existing caveat,
qualifying all three claims in place and pointing at the file and symbol
that *are* correct. The original wording stays so a reader can audit the
correction rather than take it on trust.

This is the first file outside `crates/core/src` that this pass edited,
and the first *documentation* claim corrected. It is also the clearest
case of the pattern the pass keeps finding: **a document deferring to a
more authoritative file, where the authority enforces less than the
document claims.**
### P0 - the trust graph is wired, but its enforcement half can never run, and its diagnostic read as a clean audit

The one module in this family that *is* reachable - and the defect is
different in kind, so it needed a different boundary.

**`trust_graph.rs` really exists at runtime.** `agent_wiring_v2.rs`
holds `pub trust: TrustGraph`, constructs it with `TrustGraph::new()`,
and gates it on `config.use_trust_graph`. Unlike the other eight, the
"zero callers" note would be false here.

**But it is fed exactly one thing, anywhere in the workspace:**

```rust
if self.config.use_trust_graph {
    let _ = self.trust.user_message(&truncate(&prompt, 200));
}
```

Three problems in one line:

* the returned node id is **discarded** (`let _ =`), so nothing can
  reference what it recorded;
* only the **first 200 characters** of the prompt are ingested;
* it is recorded as a **user** message regardless of what the text
  actually is. A prompt assembled from repository files or tool output -
  precisely the content `content_trust` and `taint` exist to
  distinguish - is filed as user-authored.

**The enforcement half is never called.** `file_write`, `network_egress`
and `shell_command` - the three entry points returning a `FlowReport`,
i.e. the only things that can actually **block** - have **zero call
sites** in the entire workspace. No verdict, decision or egress check is
ever queried. The only other consumer is `self.trust.render()`, a
diagnostic string.

**And its four named subsystems are header comments.** `trust_graph.rs`
says it "unifies the four independent trust subsystems"; its references
to `content_trust.rs`, `taint.rs`, `secret_broker.rs` and
`network_policy.rs` are lines 9-12 of its own header - **comments, not
code**. It is a fifth, self-contained vocabulary that cannot reach the
other four.

### The false green, and the fix

`agent_wiring_v2.rs` rendered:

```
trust: 0 sink(s), 0 blocked
```

`trust_sinks` and `trust_blocked` occur **12 times** workspace-wide: four
declarations, four initialisations to `0`, two struct-to-struct copies,
and two reads. **Never incremented - structurally always 0.** So the
line always read like a passing audit ("no sinks failed") when the truth
is that **no sink was ever examined**.

The decisive detail: the neighbouring `approvals` line is already guarded
on `> 0`, and so is `dependency findings`. The trust line alone was not.
It now is:

```rust
if self.trust_sinks > 0 {
    out.push_str(&format!(
        "  trust: {} sink(s), {} blocked\n", ...
    ));
}
```

This is a **user-visible behaviour change** - the line disappears until
something is actually evaluated - but it applies the codebase's own
established pattern to a counter that provably cannot move. It is the
second behaviour change of the pass.

### Four vocabularies for one concept

| module | type | wired? |
| --- | --- | --- |
| `trust_graph.rs` | `TrustClass` / `Sensitivity` / `ValueLabel` | yes - but cannot enforce |
| `content_trust.rs` | `TrustLevel` | no |
| `taint.rs` | `TaintLabel` | no |
| `secret_broker.rs` | `SecretHandle` / `SecretValue` | no |

The only reachable vocabulary is the one that cannot reach the others.
Consolidation is an owner decision and is **not** attempted here; the
boundary records the shape.
### P0 - the boundary blocks I added were already rotting: absolute line numbers

Eight `HONESTY BOUNDARY` blocks now assert "zero production callers",
and `trust_graph` had already demonstrated within minutes that such a
claim can become false. So the blocks were audited for the same defect
class they exist to fix - and they had it.

**They cited absolute line numbers, and inserting a block shifts them.**
Measured drift caused by this pass's own edits:

| block | cited | actual now |
| --- | --- | --- |
| `secret_broker` | "1,237 lines above the test module" | 1,285 |
| `content_trust` | `classify` at 1172, call at 1246, `mod tests` at 1373 | 1221, 1295, 1422 |
| `repair_loop` | `mod tests` at 1880, construction at 1999 | 1931, 2050 |

**Two citations were pointing at the wrong code entirely.**
`content_trust.rs`'s block cited `threat_model.rs:895` and `:899` for
two facts. After I later inserted `VERIFICATION_TOKENS_NOT_RESOLVABLE`
into `threat_model.rs` - about 50 lines above them - those lines now hold
unrelated comments. Verified: the honest "remains unwired" comment is
now at 905, and the `.with_mitigation(..)` string at 918. (The other
session has since rewritten that mitigation string too, so it now reads
"every cloud send path: fabric adapters ... AND `llm::stream_chat_json_opts`".)

**Fix: symbol anchors instead of line numbers.** Every self-referential
citation was rewritten to name a symbol rather than a position - `pub fn
classify`, `self.classify(..)`, "this file's `mod tests`", "its `use
crate::model_router::` import", "both are inside `model_fallback.rs`".
Counts that cannot be expressed as symbols (93 declarations, 46 inside)
are kept and explicitly **dated**: *"measured 17.10.2026"*, with a note
that absolute line numbers are deliberately not cited because they shift
on every edit. All 8 blocks are now position-independent.

The 3 surviving `lib.rs:NN` citations were re-verified live and are
correct - `88`, `118` and `121` are exactly `pub mod taint;`,
`pub mod model_fallback;` and `pub mod model_policy;`, and this pass's
`lib.rs` edit sits below them.

### A precision error in my own `model_router` block

Auditing the blocks surfaced an overstatement **I** had introduced. The
block said every non-comment reference to the module is in
`model_fallback.rs`. That is true of the **type** `ModelRouter` but
false of the **module**: `model_profiles.rs:58` imports `Risk`,
`TaskKind` and `TaskProfile`, and `model_registry.rs:57` imports
`ModelDescriptor` - `model_registry.rs:569` even documents a conversion
"to a `ModelDescriptor` suitable for `ModelRouter`".

The module's *vocabulary* is consumed; only the routing **engine** is
unreachable. The block now carries a `PRECISE SCOPE` paragraph saying
exactly that, and closes with: *"Read 'unwired' below as 'the router
does not run', not as 'nothing imports from this file'."*

This is the same failure mode as the `phase1_proof` suites - a label
that implies more than ran - committed while documenting labels that
imply more than ran. Worth recording as a standing caution: **the
fix for a truthfulness defect is itself a truthfulness risk.**
**All cross-file citations were neutralised too.** 20 further cites
across the 8 blocks (`llm.rs:554`, `agent.rs:1894`, `adapter.rs:468`,
`error.rs:895`, `adapters/deepseek.rs:26`, `common.rs:34`,
`model_profiles.rs:58`, `model_registry.rs:57`, `model_registry.rs:569`,
`regression.rs:56`, `agent_loop.rs:2322-2334`, `tools.rs:1446`,
`parallel_agents.rs:476`, `trajectory.rs:631`, `router_metrics.rs:376`,
`lib.rs:88` / `:118` / `:121`, ...) were replaced by file-name-only or
symbol references. This was not theoretical: between writing
`secret_broker.rs`'s cite and checking it, the concurrent session edited
`llm.rs` and `api_key: String` moved from **554/576 to 570/592**. Where
a line number genuinely helps, the block now says how to *find* the
code instead - e.g. `grep -n "api_key: String" llm.rs`. **Zero
`file.rs:NNN` citations remain in the 8 blocks.**
### P0 - an eight-phase repair driver that never runs, beside a five-action one that does

Picking up the self-healing thread from `model_fallback` (no retry) to
find out whether failures are at least *repaired*. Answer: there is a
complete repair pipeline in the tree, and it is dormant.

**`repair_loop.rs` (2,645 lines) — zero production callers.** The
ambiguous case was chased down rather than assumed:

* `mod tests` in this file starts at **line 1880**. Every
  `FailureRecord` construction and every `RepairContext` impl here -
  including line 1999, the line an external search points at - is
  **inside the test module**.
* The single non-comment reference from any other file is
  `regression.rs:56`, `use crate::repair_loop::RegressionResult;`. That
  import exists solely for `impl From<&RegressionReport> for
  RegressionResult` (`regression.rs:875`) - and that conversion is
  called from exactly one place, `regression.rs:2122`, **which is a
  test**.

So the type is reachable, the conversion is real, and nothing on a live
path uses either.

**What actually repairs.** There is a second, far smaller mechanism and
it *is* live:

```
failure.rs  ->  RecoveryAction  ->  agent_loop
```

`agent_loop.rs:2322-2334` matches on **every** `RecoveryAction` variant
- `Abort`, `SkipAndContinue`, `Replan`, `RetrySame`, `RetryModified` -
and turns each into a `PhaseResult`. Failures are classified and acted
on. What is missing is the elaborate version: no
CORRELATE / REPRODUCE / ISOLATE / HYPOTHESIZE / EXPERIMENT / REPAIR /
VERIFY / REGRESSION pipeline, no escalation policy, and no
`RepairContext` implementation that runs real tests or applies real
edits.

**Not to be confused with regression _detection_, which does work.**
`crates/cli/src/lib.rs:19` imports `RegressionConfig`,
`RegressionDetector`, `TestResult`, `TestStatus` and `TestSuiteRun`, and
line 1390 calls `report.regressions_vs(&baseline)`. Comparing a run
against a baseline is live. Automatically repairing what that comparison
finds is not.

**Two repair designs, one live.** Deliberately **not** merged or
deleted: reconciling them is a design decision and both sets of tests
exist. `HONESTY BOUNDARY` records which one runs.

### The self-healing picture this pass established

With `model_fallback` (no retry) and `repair_loop` (no driver), the
system has one working response to failure:

| layer | designed role | runs? |
| --- | --- | --- |
| `model_fallback` | retry / re-route a failed request | **no** - 0 callers |
| `repair_loop` | 8-phase repair of a failed run | **no** - tests only |
| `failure.rs` + `agent_loop` | classify a failure, replan/retry/skip | **yes** |

Which is a defensible design - fail, classify, replan, retry the task -
rather than the elaborate self-healing the module headers describe. The
boundaries stop the headers from implying otherwise.
### What this pass has now established about the model path

Summarising the four model-layer modules, all by direct inspection:

| module | role | runs? |
| --- | --- | --- |
| `model_policy` | may this model serve this role | **no** - 0 callers |
| `model_router` | which model for this task | **no** - only the layer below constructs it |
| `model_fallback` | retry / re-route on failure | **no** - 0 callers |
| `model_fabric` adapters | actually send the request | **yes** |

So the system has exactly one working model path - the explicit,
caller-chosen id - and three designed layers above it that never
execute. That is a coherent design *if* explicit selection is the
intent, and a gap *if* adaptive selection was the intent. Which one it
is, is an owner decision; the boundary blocks record it either way
rather than implying the adaptive path is live.
### A note on my own editing error, caught immediately

While inserting this boundary I replaced the original "owns three
things:" list but left the sentence promising it - creating a dangling
reference in a file whose entire subject is documentation accuracy.
Caught on read-back and the (accurate) list was restored. Worth
recording because it is precisely the failure mode this pass exists to
find, and it happened in the fix for it.
### A methodological note worth keeping

Three separate times in this pass, a "no callers" conclusion would have
been wrong if I had trusted a name search:

| module | what the naive search finds |
| --- | --- |
| `secret_broker` | 4 files (all turned out to be comments - the naive result was right by luck) |
| `content_trust` | `router_metrics::classify` **is** called from `agent.rs`; a different `classify` |
| `taint` | `DataIntegrity`, `Uncertainty`, a `"taint"` subcommand string |

The reliable procedure, used for every claim above: search the **path
form** (`module::`), exclude the declaring `lib.rs` line, and classify
each surviving hit as code / string / comment by hand. Word searches
are for locating candidates, never for concluding absence.
### A retraction of a retraction: my "38 unreferenced modules" claim was wrong, and so was my correction

Two errors, both mine, both now settled:

1. **The original claim was wrong.** The list was built on
   `(crate::|milo_core::|super::)<module>::` over only three
   directories. Corrected detectors give **38 -> 23 -> 33** depending
   on whether comments and string literals are stripped, so the method
   has an irreducible error bar: `mutation` and `auth` are common
   English words and flip either way. Treat "unwired" as a *review
   list*, not a fact.
2. **My correction of it was also wrong.** I claimed the pattern missed
   `use crate::secret_broker::{..}`. There is no such `use` statement
   anywhere in the workspace - the only non-comment line in the entire
   repo that mentions `secret_broker` is `pub mod secret_broker;`. The
   original detector was right for that module, and the conclusion held
   on the first try.

What *is* solid, because it was checked directly rather than by
word-matching: **~2 MB of code across 33 modules has no caller outside
its own file.** Ten of them already carry a dormancy note (including
the one added to `secret_broker` this pass); the rest are candidates for
the same treatment. The 33 are listed in the verification handoff as
review items, explicitly flagged as static-analysis output.
### P8 - the deployment environment vocabulary was a contract nothing enforced

**Finding.** `deployment.rs` declared `DEPLOY_ENVIRONMENTS` as the five
names `local-preview, local-process, test, staging, production` with the
claim that "a record must name exactly one". Three things were wrong at
once: a record **could not name four of the five** (the type carrying
the value, `DeploymentEnvironment`, has three variants labelled `dev` /
`staging` / `production`); the sets did not even overlap on spelling
(`local-preview` vs `dev`); and **nothing consumed the constant** - one
repo-wide reference, its own declaration. A constant that advertises a
contract the type cannot satisfy reads as an implemented feature to
anyone auditing the module.

**Change.** No enum change: `DeploymentEnvironment` is `Deserialize`d
from persisted records and matched exhaustively across `deployment.rs`,
`sre_deployment_hook.rs`, `kernel.rs` and `commands.rs` (31 sites), so
adding variants blind in a no-build pass was not worth a compile break.

The gap is made **explicit and machine-pinned** instead:

* `DEPLOY_ENVIRONMENTS` is now `["dev", "staging", "production"]` - what
  the type can actually carry.
* A new `DEPLOY_ENVIRONMENTS_NOT_REPRESENTABLE` states the outstanding
  requirements with the reason each is unrepresentable today: the
  in-process `LocalProvider` is test-only and refused in production
  posture, it is an explicit no-op rather than a supervised local
  process, and a distinct deployment `test` environment does not exist.
* New `DeploymentEnvironment::all()`, matching the `all()` idiom the
  crate already uses for `ClaimKind`, `TaskKind` and `RuleKind`.

**Tests: 3 added.** `deploy_environments_match_the_type_exactly`
asserts equality in both directions and names which side drifted;
`unrepresentable_environments_do_not_overlap_the_real_ones` keeps an
entry from sitting in both lists once it becomes representable; and
`only_production_is_production` pins that a `dev` record can never read
as production.

### P5 - `IsolationClaim` on the wired layer no longer overclaims

**Finding (this one decides an attestation level, not just a log
line).** `agent_wiring_v2.rs` attached

```rust
IsolationClaim::new("wired_layer_v2", "wiring v2 active", true)
```

to every run attestation. The third field is **`verified`**, and
`reproducibility_v2::derive_slsa_level` computes
`isolated = !isolation.is_empty() && isolation.iter().all(|c| c.verified)`
and returns **L2** when that is false. So `verified: true` is precisely
what promotes a signed attestation from L2 to L3 - and "wiring v2
active" substantiates nothing about isolation.

Worse for due diligence: **`sandbox::apply` has zero production
callers.** A repo-wide grep finds it in a `lib.rs` architectural note
(a comment) and in the sandbox dispatch itself. Landlock/seccomp
(`sandbox/linux.rs`) and the Windows Job Object (`sandbox/windows.rs`)
exist and are tested, but no execution path invokes them. Claiming them
is exactly the "mock isolation presented as real isolation" the
specification forbids.

**Change.** The claim now names what is genuinely enforced and states
plainly what is not, using the same wording the desktop shell already
uses so the two surfaces cannot drift:

> `workspace boundary (tools::safe_join) + ticketed execution
> (AuthorizedExecutor/ExecutionTicket) + kill switch; no OS sandbox
> applied (sandbox::apply has no production caller)`

`verified` stays `true`, and that is defensible: the three mechanisms
named really are enforced on this path. The comment now spells out the
SLSA consequence explicitly, so a reader knows `verified` is a
truth-assertion about the named mechanisms and not an assertion that a
sandbox ran.

**Deliberately not changed:** requiring an OS-sandbox claim before L3.
That would alter the meaning of every previously signed chain in the
format's canonical binary encoding, and it is a policy decision, not a
bug fix. Recorded in the code comment as the known open question.

### P2 - DeepSeek primary endpoint: fail-closed + typed, R1 closed

**Findings (both read, then acted on).**

1. **The `R1-OPEN` flag on `DEEPSEEK_BASE` was over-cautious and had
   been open since 16.10.** It said the "verified shape is unknown" and
   told readers not to "fix" either side blindly. It is answerable from
   the provider's published contract without a network call: DeepSeek
   publishes the native base `https://api.deepseek.com` with
   `<base>/chat/completions`, **and** `https://api.deepseek.com/v1` as
   the OpenAI-compatible base. `crate::llm` defaults to the `/v1` form
   (`llm::DEFAULT_DEEPSEEK_URL`) and `.env.example` documents it for
   `MILO_DEEPSEEK_BASE_URL`. **Both are correct**, which is why the two
   layers may differ without either being wrong. The constant's doc now
   states the contract, states what *is* verified offline, and states
   plainly what is **not**: no live keyed call was made in this pass.

2. **A real gap sat behind that flag.**
   `DeepSeekAdapter::with_base_url` is an infallible public builder. An
   empty base joined to the relative `"/chat/completions"`, which
   `reqwest` reports as an opaque *transport* fault; a base without a
   scheme, or with credentials embedded in it, was never refused at all.

**Change** (`crates/core/src/model_fabric/adapters/deepseek.rs`).

* New private `resolved_base()`; `chat_url()` now returns
  `FabricResult<String>` and **both** call sites (`complete`, `stream`)
  go through it, so the failure happens before any DNS lookup or socket.
* Error class is the **existing** `FabricError::Adapter`: stable machine
  label `ErrorKind::Adapter`, rendered as
  `adapter error: configuration: ...`, and **not retriable**, which is
  the correct answer for a misconfigured endpoint. No enum variant was
  added. `FabricError` has no `Config` variant, and adding one in a
  no-build pass would mean four coordinated edits plus a scan for
  exhaustive matches across a 160-file crate. Least-privilege won.
* The rules are **delegated, not re-implemented**: the body calls
  `common::normalize_base_url`, the validator every other
  `/chat/completions` transport already uses. This adapter therefore
  inherits, among others, the refusal of a base that embeds credentials
  (`https://user:pass@host`), which it previously did not check at all.
  Two gaps on top of the shared rule are closed here: every control
  character (not just newline / carriage return / space), and a host
  actually following the scheme, since `"https://"` otherwise
  normalises to `"https:"` and passes.

**Tests: 8 added**, all offline, no key, no network: the
provider-native default, the documented `/v1` override, trailing-slash
normalisation for both forms (no `//chat`, no `/v1/v1`), a loopback
self-hosted proxy, the empty/whitespace/tab refusals with their
`ErrorKind` and non-retriable assertions, five schemeless / non-HTTP /
host-less bases, a control character, and surrounding whitespace being
trimmed rather than refused.

The sibling adapter needed nothing: `OpenAiCompatAdapter` already
validates in both `new` and `with_base_url` through the shared
`normalize_base_url` and already has a `rejects_non_http_base_url`
test.

### P5 - DeepSeek pre-cloud-call secret gate confirmed real

Read while working in the same file: `complete` and `stream` both call
`refuse_secret_request(request)?` **before** the body is built, and the
adapter already has `complete_refuses_secret_before_send` and
`stream_refuses_secret_before_send`. The P5 §8.3 gate for this
provider is implemented, not aspirational.

### P5 - `secret_scan`: 13 provider families ported from the superseded `router.rs`

**Finding.** `src/router.rs` is an undeclared, zero-consumer duplicate
of `secret_scan.rs`, carrying credential shapes the canonical scanner
did not have. The desktop's pre-egress gate calls
`milo_core::secret_scan::scan(&text)` in `send_message` **before**
`try_start_run`, so a family the canonical table lacks is a family that
can leave the machine.

**Change.** Thirteen `PrefixRule` entries added to
`secret_scan::PREFIX_RULES` (22 → 35 rules, cap is
`MAX_PREFIX_PATTERNS = 128`):

| family | prefix | severity |
| --- | --- | --- |
| GitHub server token | `ghs_` | Critical |
| GitHub fine-grained PAT | `github_pat_` | Critical |
| GitLab PAT | `glpat-` | Critical |
| Slack legacy app | `xoxa-` | Critical |
| Slack refresh | `xoxr-` | Critical |
| Groq | `gsk_` | Critical |
| Perplexity | `pplx-` | Critical |
| Hugging Face | `hf_` | Critical |
| Replicate | `r8_` | Critical |
| Cohere | `cohere_` | High |
| Pinecone | `pcsk_` | High |
| DigitalOcean | `dop_v1_` | Critical |
| Linear | `lin_api_` | High |
| Azure Storage account key | `AccountKey=` | Critical |

Three more were checked and found **already covered** in the canonical
scanner, so they were deliberately not duplicated: `aws_session_token`
(key=value rule — `token` is in `SENSITIVE_KEY_NAMES`), `basic_auth_url`
(`FindingKind::UrlCredential`), `jwt` (`jwt-bearer`).

The Azure rule works without a regex pass because `=` is a token
character in `scan_token_end`, so `AccountKey=<base64>` is one token and
the literal marker is its prefix. Its `min_len` of 60 sits well above
a real 256/512-bit key, so `AccountKey=$AZURE_STORAGE_KEY` stays under
the floor.

**Tests: 14 added** to `secret_scan`'s own suite — one per family, one
negative test for the Azure length floor, and two invariants that were
previously implicit: the prefix table stays under `MAX_PREFIX_PATTERNS`
(a silent `.take(...)` would drop the newest families) and rule ids
stay unique (a duplicate hides one of two families in a report).

Test bodies are built by a local `body(seed, len)` helper rather than
hand-counted literals, because several rules pin an exact token length
and a miscount would read as a scanner bug. The helper steps the
alphabet by 7, which makes every `PLACEHOLDER_FRAGMENTS` pair
unreachable, and it `debug_assert!`s that against the real
`is_placeholder` rather than trusting the argument.

### P5 — `router.rs` header rewritten to the evidence, not to a hunch

Its header previously said "wire `secret_scan` to ONE production path"
and "port UNIQUE families PROVABLY". Both are now done, and the header
records the outcome item by item — including the part that blocks
deletion: the Discord bot token
(`[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,}`) has **no literal
prefix**, so it cannot be a `PrefixRule`, and `scan_entropy` requires
a single ≥24-byte token, so it does not catch that shape either.
Deleting `router.rs` now would lose that detection. The header gives
the next pass the exact order to fix it (add a bounded compound-token
detector → re-grep → then delete).

**`router.rs` was deliberately NOT deleted.** The repo-wide grep
proves zero consumers, but rule 6 (no destructive cleanup on
suspicion) and the lost-detection argument above both say the
irreversible step is not yet earned.

---

## 2. Architecture decisions

* **One secret scanner, one gate.** `secret_scan` stays canonical;
  `router.rs` stays undeclared until its last shape is expressible.
  No second detection path was introduced.
* **One endpoint validator.** `common::normalize_base_url` is the rule
  set; the DeepSeek adapter delegates and adds only what its infallible
  builder uniquely needs (control characters, host presence). A private
  re-listing of the rules would have been a second implementation of the
  same boundary.
* **No new error variant to gain a nicer message.** A typed
  `ErrorKind::Adapter` plus a `configuration:` prefix on the reason
  delivers the P2 §5.1 requirement — visible, typed, non-retriable —
  without touching an enum that a dozen call sites match on.
* **One lexical path boundary.** `tools::safe_join` is the boundary;
  the `invariants` copy became a delegation plus a strictly broader
  pre-check rather than a fourth implementation. Containment is still
  verified twice on that path (canonical helper + its own
  defense-in-depth `starts_with(root)`), which is intentional.
* **Test scaffolding crosses a feature boundary, not a second module.**
  `test-support` publishes exactly one guard to one integration target.
  It is off by default; `publish = false` keeps it unreachable
  downstream. The alternative (moving the file back into `src/`) is
  what produced the silent lost coverage.
* **`required-features` over an unconditional target.** It keeps
  `cargo test` (and `cargo check --all-targets`, which omits
  `--all-features`) from failing, while CI — which already passes
  `--all-features` in three places — picks the target up with no
  workflow edit.
* **Documentation claims were re-derived, not copied.** Every statement
  this pass added about the repository was grepped or read from the
  manifest/workflows first. One draft claim ("nothing invokes
  `phase1_gate`") was wrong and was corrected before it landed.

---

## 3. UI status, re-measured 17.10.2026 07:08

**Verified current shape of the shipped surface** (`apps/desktop/ui/`), measured 17.10.2026 **07:08:11**: a **rail shell** — `<aside id="rail">` with `<nav class="rail-nav" role="tablist">` and 8 `data-view` tabs for `bench | chat | files | models | plan | plugins | setup | tools`, plus `#shell`, `#notice`, `#run-dot`, `#dock`, `#modelbar` and `#stream`. 80 element ids in `ide.html`.

**Two ids this section used to list are gone: `#veil` and `#toast`.** An earlier revision of this document described a `#veil` boot overlay and a `#toast` element. Both are now absent from `ide.html` *and* from `ide.js`, so this is a removal, not a rename. The user-visible channel that replaced `#toast` is `#notice`, driven by `notice(text, ms)` in `ide.js` and used at about 20 error sites. `ARCHITECTURE.md` addendum 2 still names the old symbol `notifyError`, which exists nowhere in the workspace; that document now carries a dated correction saying so.

**Do not treat that list as durable.** `ide.js` has been rewritten continuously through this pass: 06:33:05, then 06:50:26, then 07:06:10 (131,812 bytes, then 135,735 bytes). Any consistency statement about these files has a measured half-life of minutes. An earlier revision of this section claimed the three files "are mutually consistent"; that was checked with a probe — does every `id` in `ide.html` have a matching `#id` selector in `ide.css` — which **cannot establish consistency**: most elements are styled by class or through a parent selector, so absence of a `#id` selector means nothing. The probe was measuring the wrong thing and the claim built on it was removed rather than restated. Re-verify by reading the files at one instant, not by assuming continuity.

**Two things that ARE stable enough to assert.** `ide.js` contains **0** `alert(` calls and **0** `console.*` calls, so no blocking dialog and no raw console output remain. And it invokes **50** distinct IPC commands, all **50** of which are registered in the desktop `generate_handler!` block, so there is no call into a command that does not exist.

**The modular-sidebar migration this pass designed was reverted and is
not in the tree.** Verified, not assumed: a grep for `nav-group`,
`data-nav=`, `MILO / WORKSPACE` and `btn-compact` across
`apps/desktop/ui/*.html|*.js|*.css` returns **zero hits**. An earlier
revision of this document described the Mission-Control workbench as if
it were the shipped surface; that was true only during a migration
window and is corrected here.

**Therefore V5 §9.3 is NOT satisfied by this pass**, and no part of
this pass should be read as closing it. Specifically absent from the
shipped surface: the `MILO / ENGINEERING / OPERATIONS / SYSTEM` group
structure, and the `Changes`, `Terminal`, `Tasks`, `Evidence` and
`Activity` destinations. Present instead: `Files`, `Models`, `Bench`,
`Tools`, `Plugins`, `Plan`(subscription) and `Setup`. The two sets are
not equivalent - the roadmap's `Verification`, `Security` and `Activity`
destinations have no counterpart under a different name, and `Plan`
means *subscription* rather than *task graph*. Closing that gap is
open work for whoever owns the directory.

Also preserved, nothing deleted:

* An earlier German variant of the rail shell is archived verbatim in
  `docs/legacy-ui/` (`ide.rail-shell.html` / `.css` + README). It is a
  historical snapshot, not a second surface.
* The concurrent session extended the backend with 16 real commands
  (`model_catalog`, `model_pull`, `model_pull_cancel`, `set_local_model`,
  `voice_status`, `voice_listen`, `tts_stop`, `bench_overview`,
  `workspace_clone`, `connect_status`, `connector_add`,
  `connector_remove`, `plugins_status`, `workspace_rights`,
  `workspace_rights_set`, `chat_running`). None was removed or altered
  by this pass; §7.2 records the contract checks over them.

---

## 4. Not changed / deliberately open

* `apps/desktop/ui/**` — see §0/§3.
* `crates/core/xtask/main.rs` — a stale duplicate of
  `xtask/src/main.rs`, which `xtask/Cargo.toml` names as
  `path = "src/main.rs"`. `docs/ARCHITECTURE.md:241` records a
  deliberate decision to keep it ("stale duplicate (kept, documented
  trap)"). Deleting it would contradict a documented choice.
* Root `index.html`, `milo.html`, `milo.html.prev` — a marketing
  landing page and two drafts, none referenced by `Cargo.toml`, the
  Tauri config, CI, or the Makefile. Left untouched: out of scope for
  the engineering build, and deleting someone else's draft is not
  this pass's call.
* **The 12 unresolvable threat-model verification references.** Recorded
  in `VERIFICATION_TOKENS_NOT_RESOLVABLE` and named in §1.
  Two honest ways to close it, neither taken here because both are
  behaviour changes: write the 12 missing `CaseRunner` cases in
  `escape_suite.rs`, or downgrade the 10 citing threats to
  `ThreatStatus::Partial` (which blocks the exit gate).
  Measured, not guessed: the 12 refs map to **10 distinct threats**, because
  `T-CMD-02` cites two of them (`destructive_command_mkfs` and
  `destructive_command_rm_rf`) and the other nine cite one apiece:
  `T-CAP-01`, `T-CMD-02`, `T-DOS-01`, `T-DOS-02`, `T-NET-01`, `T-PRIV-01`,
  `T-SBX-01`, `T-SC-01`, `T-SC-02`, `T-SEC-01`. Do not assume a 1:1
  ref-to-threat mapping.
Lint policy (`[workspace.lints]`, no `clippy.toml`) — see §5.

---

## 5. Known rest points

0. **LIVE RISK - a concurrent session is now editing Rust files this pass
   also modified.** Observed at 04:04-04:15 on 17.10.2026:
   `invariants.rs` was rewritten at 04:04:32 and `agent_wiring_v2.rs` at
   04:15:03, by a session other than this one - brace/paren counts moved
   from 471/2193 to 455/2087 and from 536/1870 to 538/1873 without any
   edit from this pass. This extends the known `apps/desktop/ui/**`
   ownership problem to core source files.
   **As of the final sweep all of this pass's markers in both files are
   still intact** (`safe_join` delegation x1, `safe_join` tests x6,
   `no OS sandbox applied` x1). But nothing prevents a later write from
   dropping them.
   *Before* verifying, re-run the marker sweep in §8 of this document and
   treat any of those four markers reading 0 as a lost edit rather than
   a pre-existing failure. Files most at risk: `invariants.rs`,
   `agent_wiring_v2.rs`.

1. **Every change here is UNVERIFIED.** No compiler, test, clippy, or
   fmt run touched them.
2. **New lint surface.** `--all-targets` now lints
   `tests/phase1_smoke.rs`, which has never been linted before, and it
   uses `.expect()`/`.unwrap()` heavily. The workspace policy sets
   `expect_used = "warn"` / `unwrap_used = "warn"`, and CI runs
   `clippy --workspace --all-targets --all-features -- -D warnings`
   (`.github/workflows/ci.yml:161`). There is **no `clippy.toml`**, so
   `allow-expect-in-tests` is at its default `false`. The new target may
   therefore produce warnings that `-D warnings` turns into errors.
   This is not new in kind — the lib's own `#[cfg(test)]` modules have
   the same shape — but it is a new target. Flagged, not "fixed": adding
   a `clippy.toml` changes lint policy for the whole workspace and is an
   owner decision.
3. **`required-features` and the `--locked` lockfile.** Adding a feature
   and a `[[test]]` does not change any dependency, so `Cargo.lock`
   needs no update. A `--locked` build that did would fail loudly; this
   one should not.
4. **The `phase1_smoke` tests themselves are unproven.** They were
   written against an API surface that was verified by reading the
   definitions (`bootstrap::{boot, BootstrapConfig, SCHEMA_VERSION}`,
   `commands::{run_command, Command, CommandContext, CommandError,
   BackendArg}`, `kernel::{KernelConfig, MiloKernel}`, `deployment::
   {DeploymentConfig, DeploymentEngine}`, `microvm_orchestrator::
   VmPool::with_mock`, `kill_switch::{test_guard, engage_hard}` — all
   confirmed present with matching signatures, including
   `DeploymentConfig: Default` and `boot_with_components` being
   **sync** while `MiloKernel::boot` is async). Bit-rot inside the test
   body is still possible and only a compiler can rule it out.
5. **No new false-positive risk was introduced into the desktop
   gate beyond the new rules themselves.** The Azure rule is the only
   one that can fire on a non-secret string (`AccountKey=` with a
   long value); its length floor and `is_placeholder` are the two
   gates, and one of the new tests pins the negative case.

---

## 6. External verification list (for the separate tool — NOT run here)

0. **HIGHEST PRIORITY - the one behaviour change.** `real_pipeline`
   stage 19 was unpassable and is now expected to pass. It is
   exercised only by `#[ignore]`d tests, so run them explicitly:
   `cargo test -p milo-core --lib --all-features --locked -- --ignored real_pipeline`
   Expect all three to pass. **Before the fix they all failed** at
   stage 19 with `Err("completion gate blocked")`. If any still fails,
   the `trusted: true` reasoning in the code is wrong and the
   derivation in section 1 needs revisiting - do not paper over it.
   Also confirm the workspace still builds, since this is the only edit
   in the pass that changes control flow.

0a. **Now the highest priority - added 17.10.2026 ~07:30, supersedes the
   placement of item 0.** Run the whole core lib suite:

   ```
   cargo test -p milo-core --lib --locked -- --test-threads=2
   ```

   That is the exact command the concurrent session has been using, and
   `--test-threads=2` is worth keeping: it is what both of its logs show,
   and it keeps concurrent cargo invocations from fighting over `target/`
   (see 9.4).

   **It must end with `0 failed`.** The last two completed runs each
   ended `FAILED ... 2 failed`, and the suite is 6,000+ tests, so this
   is the check that turns most of this pass from UNVERIFIED into
   measured. Specifically confirm:

   * `threat_model::tests::suite_verification_tokens_resolve_or_are_declared_unresolvable`
     **passes.** This is the fix made in 9.3 and **no run in the workspace
     has exercised it yet** - the newest log ends 07:21:19 and
     `threat_model.rs` was fixed at 07:22:37. If it still fails, the
     `checked >= 20` bound or the emptied allowlist is wrong.
   * `agent::tests::execute_with_auth_enforces_task_scope` - it failed in
     the newest run and this pass did not touch it. Establish whether it
     is a real failure or a consequence of a concurrent write before
     anyone "fixes" it; its own comment says the guard exists precisely
     because the kill switch is process-global.
   * `tools::tests::find_delete_is_destructive_but_plain_find_is_not` -
     failed in one run, passed in the next. See 9.4: the two logs are not
     reliably comparable, so do not treat either as authoritative.
   * Two pre-existing warnings remain in both runs and are not this
     pass's edits: `unused import: crate::llm::MockTurn` at
     `agent.rs:3722`, and `unused variable: event_tx`.

0b. **Module reachability - SUPERSEDED 17.10.2026 by section 9.5. The
   26-module list this item used to carry is kept below for the record,
   and it is fully contained in the newer measurement; none of it is
   wrong. But it answers a weaker question, and a tool answers the
   stronger one. Read 9.5 first.**

   `crates/core` modules unreachable from any root, as measured by
   `docs/verification/reachability-check.js`. Its output was READ from
   `checkers-run-1.log`; this pass did not run it:

   ```
   {"modules_total":139,"roots":52,"reachable":86,"unreachable":53,
    "no_references_at_all":20,"look_wired_but_unreachable":33}
   ```

   Two failure modes, which the 05:46 list conflated. A module can be
   **bare** - nothing references it anywhere - or it can **look wired**
   to any reference count and still be unreachable, because everything
   pointing at it is itself unreachable. Section 9.5 carries both lists
   in full.

   The tool independently corroborates **seven of the nine boundary
   blocks** in this pass, and `trust_graph` is corroborated by its
   absence from the unreachable list - it is the one block that says
   "wired but inert". Only `repair_loop` needs a note, and its own block
   already carries it.

   **The list as it stood at 05:46 (26, now superseded):**
   `agent_md`, `autonomy_quality`, `cloud_agents`, `completion_gate`,
   `content_trust`, `feasibility`, `forensics`, `fusion_search`,
   `fuzzing`, `git_history`, `microvm_firecracker`, `model_adapter`,
   `model_benchmark`, `model_consensus`, `model_ensemble`,
   `model_fallback`, `model_latency`, `model_policy`, `parallel_agents`,
   `policy_simulator`, `secret_broker`, `semantic_diff`,
   `software_simulation`, `sre_deployment_hook`, `taint`,
   `test_generator`. All 26 appear in the newer 53, which splits them
   10 bare + 16 look-wired.

   **Historical:** the 04:07 version of this item said 33, and that was
   wrong - it counted a `pub mod` declaration and string literals as
   callers. The 05:46 figure of 26 was correct for the question it asked.
0c. **Binary path for the behaviour change.** `main.rs:901` installs the
   real pipeline via `ctx.with_real_pipeline(...)`; see section 1 for
   that call site. Confirm the CLI still reaches Stage 20 (Deployment),
   which was unreachable before this pass.

1. `cargo check -p milo-core --all-targets --locked` — fast sanity
   pass; note the `phase1_smoke` target is **skipped** without
   `--all-features`.
2. `cargo check -p milo-core --all-targets --all-features --locked` —
   the one that must compile `tests/phase1_smoke.rs` and the
   `test-support` build of `kill_switch.rs`. **This is the load-bearing
   check for §1.**
3. `cargo test -p milo-core --lib --locked secret_scan:: invariants:: model_fabric::adapters::deepseek deployment:: threat_model::`
   - the 14 new prefix tests, the 6 new `safe_join` tests, the 8 new
     endpoint tests, the 3 new environment-vocabulary tests, and the 1
      new threat-model reference-integrity test, against
   - the existing `findings[0].rule_id` assertions (the sort is severity
     then column then rule_id, so the new rules must not steal
     `findings[0]` from `aws-access-key`, `github-pat`, `slack-bot`,
     `stripe-live-secret`, `anthropic-key`, `gcp-api-key`),
   - the existing `safe_join_rejects_*` / `safe_join_accepts_*` suite,
   - the existing DeepSeek timeout / secret-gate / body / parse tests
     (the endpoint change touches only URL construction), and
   - the existing deployment preflight / provider-refusal tests (the
     environment change adds a constant and an accessor, no behaviour).

   **The one to watch, and it has already been watched:**
   `threat_model::suite_verification_tokens_resolve_or_are_declared
   _unresolvable`. It was new in this pass, it is the only test here
   that reads two other source files via `include_str!`, and a real
   `cargo test -p milo-core --lib` run showed it **FAILING** (6036
   passed / 2 failed). It has since been fixed - bound lowered
   `32 -> 20` against a measured 22, and the now-empty
   `VERIFICATION_TOKENS_NOT_RESOLVABLE` emptied - but the fix is itself
   UNVERIFIED, because this pass runs no build. Confirm `checked` is
   >= 20, that 0 tokens fail to resolve, and that the allowlist is
   empty. If it fails, read which token it names before touching
   anything: a failure means a threat's cited verification drifted,
   which is exactly the defect the test exists to surface.
4. `cargo test -p milo-core --locked --all-features --test phase1_smoke`
   — 19 fast tests, then `-- --include-ignored` for the 2 exit-gate
   tests.
5. `cargo test --workspace --all-features --locked --no-fail-fast`
   — full suite; compare the core-lib count against the last known
   baseline to confirm the 14 + 6 new tests are the only delta.
6. `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
   — expect the known triage set **plus** possible new findings in the
   two files this pass touched (§5.2).
7. `cargo fmt --all -- --check` — `kill_switch.rs`, `secret_scan.rs`,
   `invariants.rs`, `lib.rs`, `Cargo.toml` are the edited Rust/TOML
   files.
8. `cargo deny --all-features check advisories bans licenses sources`
   — no dependency changed; expected no delta.
9. UI, **only after the owning session has stopped writing**:
   `node docs/verification/ui-surface-check.js`,
   `node docs/verification/ui-actions-harness.js`,
   `node docs/verification/ipc-arg-case-check.js`,
   `node docs/verification/ipc-args-struct-check.js`, and a manual
   WebView pass. Re-run the IPC contract check described in §7 below.
10. No benchmarks, no deployments, no real provider keys in any log.

---

## 7. Read-only verification performed in this pass

Because no executable tooling may be run, checks were done by reading,
by grep, and by a hand-written Rust lexer (in PowerShell) that skips
comments, raw strings, escaped strings and char literals.

### 7.1 On the files this pass changed

**27 files. All balanced, all strict-UTF-8, zero `U+FFFD`, no BOM.**
A previous revision of this section listed 7 of them with numbers from
the first hour of the pass; those numbers were stale (`secret_scan.rs`
365/365 -> 366/366, `invariants.rs` 483/483 -> 455/455 after a
concurrent rewrite) and the list omitted 20 files. Regenerated.

**Delimiter balance (hand-written lexer: comments, raw strings, escapes
and char literals all handled).** Braces / parens:

| file | braces | parens |
| --- | --- | --- |
| `lib.rs` | 0/0 | 3/3 |
| `phase1_proof.rs` | 306/306 | 1068/1068 |
| `threat_model.rs` | 151/151 | 702/702 |
| `secret_broker.rs` | 235/235 | 835/835 |
| `completion_gate.rs` | 214/214 | 911/911 |
| `content_trust.rs` | 246/246 | 857/857 |
| `taint.rs` | 247/247 | 925/925 |
| `model_fallback.rs` | 246/246 | 793/793 |
| `model_router.rs` | 484/484 | 1875/1875 |
| `model_policy.rs` | 373/373 | 1502/1502 |
| `repair_loop.rs` | 473/473 | 976/976 |
| `trust_graph.rs` | 360/360 | 1023/1023 |
| `real_pipeline.rs` | 142/142 | 729/729 |
| `agent_wiring_v2.rs` | 545/545 | 1936/1936 |
| `secret_scan.rs` | 366/366 | 1167/1167 |
| `invariants.rs` | 455/455 | 2087/2087 |
| `kill_switch.rs` | 100/100 | 395/395 |
| `deployment.rs` | 919/919 | 3135/3135 |
| `router.rs` | 134/134 | 441/441 |
| `sandbox/windows.rs` | 39/39 | 110/110 |
| `model_fabric/adapters/deepseek.rs` | 105/105 | 427/427 |
| `crates/core/tests/phase1_smoke.rs` | 81/81 | 378/378 |
| `crates/cli/src/lib.rs` | 518/518 | 1735/1735 |

`Cargo.toml` 8,310 bytes; `SECURITY.md` 10,551; `README.md` 12,447 - all
strict UTF-8, no BOM.

**`max_width = 100`.** No line this pass *added* exceeds it. Pre-existing
long lines remain and are not this pass's to reflow: two in
`secret_broker.rs`'s sibling modules, one format string in
`real_pipeline.rs`, one long literal in `content_trust.rs`, one in
`model_fallback.rs`, and a raw-JSON test fixture in `threat_model.rs`.

**Encoding discipline.** Every file was written back through
`UTF8Encoding($false)` (no BOM). Zero replacement characters anywhere -
several apparent `?` characters in earlier console output were PowerShell
rendering of `U+00A7` and `U+2014`, not file corruption. That was
verified by byte-scanning for the `EF BF BD` sequence rather than trusting
the console.

**No dead code introduced.** `PathBuf`, `MAX_PATH_BYTES` and
`RESERVED_WINDOWS_NAMES` all still have live users in `invariants.rs`
(6 / 8 / 2 references). `chat_url` still has two production call sites,
so the signature change to `FabricResult<String>` leaves nothing dead.

**Rot-profiling, a check this pass had to add to itself.** The nine
`HONESTY BOUNDARY` blocks originally cited absolute line numbers. That was
the same defect class the blocks exist to fix: inserting a block shifts
the lines, and two citations had already gone stale. All 20 cross-file
citations were replaced with symbol anchors or file names; **zero
`file.rs:NNN` citations remain in any boundary block.** Where a line
number genuinely helps, the text says how to *find* the code - e.g.
`grep -n "api_key: String" llm.rs`.

### 7.2 On the desktop surface (owned by the other session, not changed)

This is the P0 §3.4 contract — *does every command point at a real
handler, and is the registry honest?* — asked as a question rather
than answered with an edit.

* **IPC registration: 66 commands defined, 66 registered.** No command
  is defined without registration (dead), none is registered without a
  definition (compile error), none is registered twice.
* **Registry honesty contract holds.** `STUB_COMMANDS` (16) and
  `REAL_COMMANDS` (25) are disjoint. The 41 `cmd(...)` literals in
  `list_commands` are exactly the union, with no duplicates and none
  missing from either side. Every one of the 25 real commands has a
  caption and a section in `COMMAND_SECTIONS`, with no duplicate
  entries; `SECTION_ORDER` contains all seven groups actually used plus
  `Unavailable`, which the stub branch assigns by itself.
  The two release-gate tests (`command_registry_stays_honest`,
  `every_command_has_a_button_caption_and_section`) would therefore
  still pass structurally.
* **UI → backend: 54 `invoke('x')` targets, 0 without an `async fn x`,
  0 unregistered.** Twelve registered commands are backend-only:
  `list_projects`, `create_project`, `write_file_ipc`,
  `create_file_ipc`, `create_dir_ipc`, `delete_path_ipc`,
  `rename_path_ipc`, `pty_resize`, `pty_list`, `mcp_tools`,
  `lsp_diagnostics`, `check_ollama`. That is a UI coverage gap, not a
  backend defect.
* **P0 §3.1 on the 16 newly added commands: no panic-prone calls.**
  Scanned every body of `chat_running`, `model_catalog`, `model_pull`,
  `model_pull_cancel`, `set_local_model`, `tts_stop`, `voice_status`,
  `voice_listen`, `bench_overview`, `workspace_clone`, `connect_status`,
  `connector_add`, `connector_remove`, `plugins_status`,
  `workspace_rights`, `workspace_rights_set` for `.unwrap()`,
  `.expect(`, `panic!`, `unreachable!` and bare `[0]` indexing: zero
  hits in product paths.
* **P5 §8.5 updater/CSP fail-closed contract holds.**
  `createUpdaterArtifacts = false`,
  `milo_core::deployment::UPDATER_PRODUCTION_READY = false`, CSP
  contains `script-src 'self'`, CSP contains no `unsafe-eval`,
  `freezePrototype = true`. The release-gate test asserts exactly these
  five facts.

### 7.3 Read and found already implemented (no edit)

Each of these was checked against the source, not assumed. A gap that
was fixed belongs in §1; a subsystem that turned out to be sound is
recorded here so a later pass does not re-open it.

* **P5 §8.6 licence / IP hygiene - sound, and a dependency worth
  recording.** All three members declare both fields:
  `milo-core` and `milo-cli` use `license-file.workspace = true` plus
  `publish.workspace = true`; `milo-desktop` uses
  `license-file.workspace = true` plus an explicit `publish = false`.
  All resolve to the workspace's `license-file = "LICENSE"` and
  `publish = false`, which agrees with the `PROPRIETARY AND
  CONFIDENTIAL` text at the top of `LICENSE` and with the copyright
  header on every source file. Nothing cites an SPDX id, so the
  manifest, the licence file and the headers describe one thing.
  **Dependency to keep in mind:** `deny.toml` carries
  `[licenses] private = { ignore = true }` with an allow-list of
  OSI licences. Workspace crates carry a `license-file` and **no**
  `license` expression, so they are excluded from that allow-list
  because they are unpublished. That makes `publish = false` on every
  member load-bearing for the CI gate
  (`cargo deny --all-features check ... licenses`, `ci.yml`), not just
  a guard against an accidental publish. A member that dropped it
  would start being scanned against the allow-list and fail.
* **P5 §8.4 MicroVM honesty - sound.** `VmPool::with_mock()` builds a
  `MultiBackend` pool (mock plan plus a trivial sleeper child) and is
  refused in production posture by `commands.rs`
  (`backend_is_mock && kernel.config().pool.production` returns
  `CommandError::InvalidInput`), and `VmStartOutput` carries a
  `backend: String` so the render names it. The canonical example
  (`embedded_kernel.rs`) uses `with_mock()` explicitly as "the honest
  way to say I am not running real VMs". The desktop shell currently
  has **no** VM or MicroVM reference at all, so the red line cannot be
  crossed there.
* **P0 §3.2 / §3.3 / P8 crash recovery - sound.**
  `TaskMachine::load` detects a crash correctly: when the persisted
  state `is_active()`, it synthesizes a transition to `Paused` with
  `TransitionCause::Interrupted`, then sets `recovery_pending = true`
  and `interrupted_from = Some(from)`. **`Completed` is never
  synthesized, and success is never inferred from a missing record.**
  `is_active()` excludes `Completed` / `Failed` / `RolledBack`, so a
  genuinely finished machine is not flagged. `clear_recovery()` exists
  and `RecoveryPending` is a typed `MachineError`. Three tests pin it:
  `load_detects_crash_from_executing`,
  `load_does_not_flag_terminal_as_interrupted`,
  `load_does_not_flag_ready_for_review_as_interrupted`.
* **P0 §3.3 rollback edges - already correct.**
  `is_valid_transition` permits `Completed → RolledBack` and
  `Failed → RolledBack` and nothing out of `RolledBack`;
  `is_rollback_allowed` and `is_forbidden_terminal_exit` express the
  same rule as named helpers instead of an implicit table entry.
* **P2 §5.1 no silent model fallback - sound on the live path.**
  `FallbackRunner` has **zero production call sites** (grep across
  core, CLI and desktop): it is constructed only inside its own test
  module, so the dormant-cluster finding in `docs/ARCHITECTURE.md`
  still holds. The live path does not use it: desktop and CLI resolve
  an explicit model id (`active_model_label` →
  `MILO_DEEPSEEK_MODEL` → `llm::DEFAULT_DEEPSEEK_MODEL`) and construct
  `llm::Provider` directly, and a provider switch is refused outright
  when its key env var is absent or empty (`env_key_present`, no
  wildcard arm). The fabric selector returns a typed
  `FabricError::NoMatchingModel` carrying per-model rejection reasons
  rather than substituting a different model.
* **P2 model-id divergence - recorded, not hidden.**
  `llm::DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"` differs from the
  fabric's `"deepseek-v4-flash"`. Both carry an explicit divergence
  note, and the CLI emits a `tracing::warn!` when an explicit
  `MILO_DEEPSEEK_MODEL` sits outside the fabric registry - it warns and
  sends what the operator asked for rather than refusing on an unproven
  registry. The desktop surfaces the resolved id through
  `get_provider` → `ProviderInfo.model` → the UI status line, so the
  active model is never invisible.
* **P9 §12.1 benchmark gaming - sealed and committed.**
  `bench_corpus.rs` implements hidden sets properly: a set is never
  shipped with the agent bundle and never appears in prompts, logs or
  rendered reports (only counts plus failed assertion **indices**); each
  set carries a salted SHA-256 commitment that `verify_commitment` fails
  closed on; file assertions read bounded bytes from inside the
  workspace root only (absolute and `..` rejected); command assertions
  spawn the executable directly with no shell, a bounded timeout, and
  output captured and discarded.
* **P4 §7.3 evidence → Markdown export.** `EvidenceStore::
  render_markdown` already redacts with the canonical model-fabric
  redactor *before* escaping, escapes table breakouts, caps output at
  `MAX_MARKDOWN_BYTES` (128 KiB), and has four tests covering
  documents, weak-trust marking, honest unsupported/refuted marking,
  and table-breakout escaping.
* **P3 §6 boundary rules.** `checkpoint::safe_join` and
  `checkpoint::ensure_no_symlink_ancestor` already reject NUL/control
  characters, absolute paths, `ParentDir`/`RootDir`/`Prefix`
  components, and fail closed on any ancestor I/O error other than
  `NotFound`. `tools::safe_join` has a dedicated test per rule in the
  §6 list (traversal, absolute, UNC, extended-length, NUL, control
  chars, leading tilde, empty, reserved device names, similar names,
  dot collapsing).

---
## 8. Status

Everything in §1 is **IMPLEMENTED + INTEGRATED, UNVERIFIED**. No test
was run, no build was started, no benchmark was executed, nothing was
deployed. No claim is made about pass rates, latency, competitiveness,
market position, or funding. The concrete load-bearing check is **§6.0** - `cargo test -p milo-core --lib --all-features --locked -- --ignored real_pipeline`, which exercises the one behaviour change. (This line previously pointed at §6.2, the older compile-first check; corrected 17.10.2026.)

## 9. Docs audit (added 17.10.2026, ~06:45)

### 9.0 Inventory and the first correction

Inventory: every markdown doc in the workspace, excluding this handoff and
`docs/verification/`. Fourteen found. Of those, four are owned by the
concurrent session and were **not edited**: `STATUS.md` (880 KB, 06:36),

**Line-ending observation, not touched.** Two of the read-only files
owned by the concurrent session have **mixed** line endings:
`STATUS.md` (20,236 bare LF against ~20 CRLF) and
`docs/WORKBENCH_UI_HANDOFF.md` (728 bare LF). Every file this pass
wrote is internally consistent - the four it edited are CRLF-only, and
`README.md`, `SECURITY.md`, `docs/DEMO_PLAN.md` and `CONTRIBUTING.md` are
LF-only, which is a deliberate convention, not damage. Mixed endings are
reported here rather than fixed: the files are being written continuously
(`STATUS.md` was last written 07:10:26, during this audit) and rewriting
one would race the writer.
`docs/UI_SURFACE.md` (47 KB, 06:36), `docs/WORKBENCH_UI_HANDOFF.md`
(70 KB, 06:15), `docs/legacy-ui/README.md` (03:32).

**`docs/COMPETITIVE_EVAL.md` audited, one stale evidence line corrected.**
This is the most rigorous document in the repo — it opens with *"METHODOLOGY
ONLY. This file contains NO comparison results, NO superiority claims, and NO
benchmark numbers"* and gives an evidence command per finding. Two of its
claims were tested:

* **Finding #3's conclusion holds; its evidence line is false.** The table
  says *"`ModelFabric::canonical` has no production call site (only tests)"*.
  Measured: 13 repo-wide hits, **3 in production** —
  `apps/desktop/src-tauri/src/main.rs:1174` and
  `crates/cli/src/lib.rs:410` are real call sites, the third is a doc
  comment in `model_fabric/mod.rs:442`. **Both real sites are
  observation-only**, so the finding's substance survives: the desktop's own
  comment reads *"Pure observation — the `Provider` below is built
  identically either way"*, and the CLI call sits in a function named
  `observe_deepseek_fabric_provenance`. The fabric is now constructed on
  both production paths to log a descriptor fingerprint, and still serves no
  request. *"Not integrated"* overstates it; *"not on the request path"* is
  what the code shows.
* **Finding #2's update re-verified and holds.** `deepseek-flash` appears
  **nowhere** in the workspace. `llm::DEFAULT_DEEPSEEK_MODEL` is
  `"deepseek-chat"` (`llm.rs:129`), 11 refs, including the desktop's
  `main.rs` (3) and the CLI's `lib.rs` (2).

**Five pre-existing U+FFFD repaired in that file's Nachtrag.** The Nachtrag
section (written by the concurrent session) carried five replacement
characters where an em dash or a German opening quote belonged: the section
heading, `nie eine Zahl`, the bolded *"nicht gemessen"*, the prose
*die Spalte "nicht gemessen"*, and `ohne Zahl — das ist`. Reconstructed as
U+2014 and U+201E/U+201C. The cause is visible in the same paragraph: the
author writes ASCII-transliterated German (`Oberflaeche`, `geprueft`,
`waere`), so the em dashes and quotation marks are the only non-ASCII
characters in the file — and they are exactly the ones that were mangled.
**Verified by byte-scan, not by console rendering**: `E2 80 94` present at
the heading, `U+FFFD` count now **0** across the file (it was 5;
`ARCHITECTURE.md`, `EPIC_MAP.md`, `STATUS.md`, `UI_SURFACE.md` and
`WORKBENCH_UI_HANDOFF.md` were all measured at 0, so this was local to one
section).

**Two more defects in the same file.** The header read *"Last updated: 14
October 2026"* while its own Nachtrag was dated 17 October — now split into
"§1–§7; additions through 17 October 2026 (Nachtrag and the correction
below)". And my own splice introduced a doubled `---` horizontal rule, which
the byte-level read-back caught and I removed; that is the fourth time this
pass a string or index splice partially applied and only reading the result
back exposed it.

**One apparent duplicate examined and cleared, not "fixed".** Two lines read
`   Specified 15.10.2026 (execution deferred - target lock held;`. These are
the paragraph openers of two *different* roadmap items — **I2-scheduler**
and **I1-long-run** — each carrying its own evidence block below. Legitimate
structural repetition. A mechanical de-duplicator would have destroyed one
item's opener. Recorded here so a later pass does not treat it as rot.

**Still true and unfalsifiable by writing code:** finding #1 (the `74.2` /
`90.6` figures in `milo-masterplan.html` are external and unsourced) and
finding #7 (no desktop launch, no real MicroVM run, no load test, no
external audit, no signing keys).

**Status: CORRECTED IN PLACE, UNVERIFIED** (no build, no test run).

### 9.1 Docs audit, part two (added 17.10.2026, ~07:10)

Continued §9.0 into the two remaining stable docs. `STATUS.md`,
`UI_SURFACE.md`, `WORKBENCH_UI_HANDOFF.md` and `legacy-ui/README.md`
remain owned by the concurrent session and untouched.

**`docs/EPIC_MAP.md` — ten citations rot-proofed, zero statuses changed.**
This file cited eight code locations as `file.rs:LINE`. Measured each:

| citation | then | now | substance |
| --- | --- | --- | --- |
| `agent_loop.rs:1447-1497` | stall arm | arm is `1451-1497` | **holds exactly** — `record_error` → `gate_to_failed` → `break`, all before `decide_recovery` at 1503 |
| `agent.rs:2144` | F03 prompt snippet | `<plan>` string at `agent.rs:2351` | **holds** — still only a snippet |
| `plan.rs:589` | `PlanAssumption` | **exact** | **holds** |
| `plan.rs:190-214` | `is_executable` | `plan.rs:209-213` | **holds** |
| `agent_loop.rs:3004` | placeholder | `agent_loop.rs:3030` | **holds** — still `assumptions: vec![]` |
| `agent_wiring_v2.rs:2673` | placeholder | `agent_wiring_v2.rs:3002` | **holds** — still `assumptions: vec![]` |
| `agent_loop.rs:466` | `StagnationTracker` | **exact** | **holds** |
| `cli/lib.rs:358` | `data_dir()` | `cli/lib.rs:466` | **holds** — still private, so the C15 recipe is still open |

Plus two relative cites (`:3222+`, `:1756`). **Six of the eight had
drifted; two were still exact. Zero statuses changed.** All ten replaced
with symbol anchors and a dated provenance note added: no test-impact
module exists among the 139 declared in `lib.rs`, so F03 is still OPEN.

**`docs/ARCHITECTURE.md` — five claims verified, two references stale.**
* **"66 commands, all defined AND registered" verifies exactly.** The
  `tauri::generate_handler!` block (`main.rs:7699`) registers **66** bare
  names: 0 duplicates, **0 registered without a matching `fn`** (148 `fn`
  definitions in the file). The UI invokes **50** distinct commands and
  **0** of those are unregistered. The remaining 16 are backend-only,
  exactly as addendum 3 already documented.
* **`DEFAULT_OLLAMA_MODEL` / `_URL` single-sourced** (`llm.rs:111` /
  `llm.rs:108`, model `"llama3.2"`); desktop reads all three at
  `main.rs:1067`, `1071`, `1200`.
* **"Zero live model/URL literals in either provider builder" holds** —
  measured 0.
* **`alert()` and `console.*` in product channels hold** — `ide.js` has
  **0** `alert(` and **0** `console.*`.
* **Stale: `notifyError` no longer exists.** Addendum 2 names it as the
  Output-tab error channel. A search of every `.js`/`.rs`/`.html` file
  finds it **nowhere**, and `#toast` is no longer declared in `ide.html`.
  The live channel is `notice(text, ms)` → `#notice` (`ide.js:184`), used
  at ~20 sites. The *claim* holds; only the name and the Output-tab
  framing are out of date.

**`docs/COMPETITIVE_EVAL.md` — two findings now stale in opposite
directions.**

* **The updater finding is SUPERSEDED — its recommended decision was
  implemented.** It lists `check_for_update`, `install_update` and
  recommends "explicit disable (B) — remove `UpdaterExt` import, both
  commands, the plugin builder". Measured: `check_for_update` **0** code
  hits, `install_update` **0**, `UpdaterExt` **0**, `tauri_plugin_updater`
  **0** — every remaining hit is inside this document itself. The desktop
  registers only opener, dialog and process plugins. What survives is
  `deployment::UPDATER_PRODUCTION_READY = false` (`deployment.rs:106`)
  and a test (`main.rs:7902`) asserting it is false. The three line
  numbers it cites now point at unrelated code.
* **The `BenchRealArgs` finding is FALSIFIED.** It states the CLI
  "expose[s] NONE of" `task_timeout_secs`, `task_retries`,
  `capture_transcripts` or `clamped()`. All four are now exposed **and**
  wired: `--task-timeout-secs` → `BenchConfig.task_timeout_secs`
  (`lib.rs:1489`), `--suite-timeout-secs` → `suite_timeout_secs` (1490),
  `--retries` → `task_retries` (1491), `--transcripts` →
  `capture_transcripts` (1495), `.clamped()` applied at 1497. **The gap
  this finding describes no longer exists** — the only place in this
  audit where re-checking overturned a finding's *direction*, not just
  its line numbers.
* Of the remaining citations, `agent.rs:1118` → 1267 (claim holds — the
  signature is `pub fn new(provider: Provider, ...)`),
  `production_sre.rs:1672` → 1726 (holds), `bench_real_world.rs:801-854`
  (**still accurate** — 826/828/832 all fall inside), `worktree.rs:842`
  (in the `remove` path, holds).

**Eight pre-existing U+FFFD repaired across two files, all from the
concurrent session's prose.** `COMPETITIVE_EVAL.md` had 5 in its Nachtrag;
`ARCHITECTURE.md` had 3 in addendum 5. All eight were em dashes (U+2014)
or German quotes (U+201E/U+201C), confirmed by code-point scan rather
than console rendering. Both files now measure **0**. The cause is visible
in the surrounding text: the author writes ASCII-transliterated German
(`Oberflaeche`, `geprueft`, `waere`), so dashes and quotation marks are
the only non-ASCII characters — and exactly the ones that got mangled.

**Markdown hazards found and fixed in my own edits.** A `---` directly
after a text line is a **setext H2 underline** in Markdown: it silently
turns the preceding line into a heading. One such line was introduced in
the handoff and one in `ARCHITECTURE.md`; both now have a blank line
before them. Two doubled `---` rules were also introduced by my splices.
A file-wide scan for all three classes now returns **0** across all four
documents.

**Tooling lesson, recorded because it cost three false results.**
PowerShell string `-eq` comparisons against lines read from disk silently
failed on lines containing non-ASCII: an `-eq` replacement of three
U+FFFD-bearing lines reported three successes and changed nothing, and a
duplicate check reported zero matches for a pair that demonstrably exists.
The cause in the second case was real — the dash in those lines is
**U+2014**, not ASCII `-`, so `-eq` was correct to reject it; my expected
string was wrong. The lesson is the same either way: **verify replacements
at byte or code-point level, never by trusting a reported count.** This
is the fifth time this pass that only reading the result back caught a
partial application.

**Status: CORRECTED IN PLACE, UNVERIFIED.** No build, no test run, no
lint. Documentation-only changes; zero Rust or JS lines of behaviour
altered in this sub-pass.

### 9.2 `docs/DEMO_PLAN.md` is the most executable-accurate doc in the repo

Neither `DEMO_PLAN.md` nor `CONTRIBUTING.md` contains a single
`file.rs:LINE` citation, so neither carries rot risk. The demo plan is a
runbook, though, so its real failure mode is different: commands and
negative controls that do not exist. Both were checked.

**All 11 required subcommands exist. All 18 flags bind. Zero missing.**

| required by the plan | present in the CLI |
| --- | --- |
| `sbom` `iac` `docs` `review` `prune` `sched` | yes |
| `coverage` `doctor` `regress` `bench` `bench-real` | yes |

The CLI exposes **26** subcommands in total, derived from the `Sub` enum
and cross-checked against every `Sub::X` reference in
`crates/cli/src/main.rs`: `bench, bench-real, coverage, critic, deploy,
docs, doctor, exec, find, iac, index, migration, orchestrate, prune,
regress, replay, review, run, sbom, sched, shutdown, skills, sre, status,
version, vm`. Fifteen of them are not in the demo plan, which is correct —
`version`/`status`/`shutdown` are trivial, and `run`/`deploy`/`exec`
need a provider or infrastructure that the plan's own non-goals section
excludes.

**All four "must FAIL" negative controls are backed by real validation.**
This is the part that matters most, because a demo plan that says "must
FAIL" is only honest if the command actually fails:

1. **`milo iac` on a non-existent dir.** The real handler is
   `cmd_iac` (`crates/cli/src/lib.rs:1734`) — *not* a `CoreCommand`
   variant, which is worth recording because searching for
   `CoreCommand::Iac` returns zero hits and looks like a missing
   implementation. It canonicalises the workspace and fails closed with
   `cannot canonicalize iac workspace` / `iac workspace is not a
   directory` (`lib.rs:1737`, `1743`).
2. **`milo review --decide` twice must fail as terminal.** A
   decided-item guard exists in core (three `already decided` sites).
3. **`milo sched add --cron "bad cron"` must fail with a field
   error.** 37 `cron` sites in core including an explicit
   5-field check.
4. **`milo coverage --mission ""` must fail naming `--mission`.**
   `CoverageArgs.mission` is `String` with `default_value = ""`
   (`lib.rs:1621`), so clap accepts the empty value — the rejection is
   explicit and the message names the flag:
   `if args.mission.trim().is_empty() { return Err(anyhow!("coverage
   requires --mission <mission.json>")) }` (`lib.rs:2079`). **This is
   the exact behaviour the plan claims**, and it could not have been
   inferred without reading the handler.

**One trap worth naming, because it looks like a finding and is not.**
`Sub::Iac(a)` appears at `main.rs:1142` inside a block that prints
`"  would validate IaC files in the workspace"` — that is the
`dry_run()` echo function (`main.rs:1059-1061`), not the real
implementation. Reading it as the handler would produce a false
"the IaC path is a stub" finding. The real dispatch is a separate
`match` at `main.rs:955`. Same shape applies to every subcommand: each
has a dry-run arm and a real arm, and only the dry-run one says
"would".

**Status: VERIFIED BY INSPECTION, UNVERIFIED BY EXECUTION.** No command
was run; no build was started. What is established is that the plan's
commands, flags and failure modes are all *present in source*. Whether
they behave as documented at runtime is exactly what §6's verification
list exists to settle, and it has still not been run.

---

### 9.3 A claim of mine was FALSIFIED by a real test run

**The most important correction in this document.** An earlier revision
of this handoff recorded the threat-model reference-integrity test as
*"statically simulated: 3/3 assertions PASS"*. That claim was wrong,
and I had no evidence for it — no run, only my own reading of the code.

**The evidence.** The concurrent session left completed build logs under
`docs/verification/`. Reading `lib-postrecon.log` (no command was run by
this pass):

```
running 6053 tests
test result: FAILED. 6036 passed; 2 failed; 15 ignored; 0 measured;
             0 filtered out; finished in 294.86s
```

The two failures:

```
threat_model::tests::suite_verification_tokens_resolve_or_are_declared_unresolvable
tools::tests::find_delete_is_destructive_but_plain_find_is_not
```

The first **is the test this pass added**. It was failing, and this
document claimed it passed. The second is not mine.

**Why it failed, measured rather than guessed.** Two assertions, both
stale, and both stale for the same reason:

1. `checked >= 32` — the model now yields **22**. The canonical
   `.with_verification(...)` fields were rewritten by the concurrent
   session, dropping from 32 suite references to 22.
2. `seen_unresolvable.contains(name)` for all 12 entries of
   `VERIFICATION_TOKENS_NOT_RESOLVABLE` — **0 of the 12 are still cited
   by any threat**. Those twelve dangling references no longer exist in
   the model because they were *replaced with real tests*, for example
   `tools::is_destructive_on_rm`,
   `network_policy::https_only_denies_unlisted`,
   `sandbox::linux::no_new_privs_succeeds`.

So the underlying problem was **fixed by the other session**, and my
guard — which existed to record that problem as unfixed — became both
obsolete and failing. An allowlist can only weaken an invariant, and
once the real gap is closed the allowlist is pure liability.

**The other session's fix is stronger than mine.** It lives inside
`every_mitigation_symbol_actually_exists` (`threat_model.rs`), which
resolves every mitigation **and** verification reference across **every**
module, understands case labels registered with a *computed* name
(`format!("destructive_command_{name}")` — invisible to any literal
search, the blind spot `docs/verification/threat-model-pointer-check.js`
documents), and asserts `checked >= 50`. That test **passed** in the same
run.

**What I changed.** In `threat_model.rs` only:

* `VERIFICATION_TOKENS_NOT_RESOLVABLE` emptied, with a comment recording
  that the twelve were closed at the source rather than excused — and
  recording that two of them (`destructive_command_mkfs`,
  `destructive_command_rm_rf`) were never actually missing.
* The bound lowered `32` → `20` against a measured 22, so an ordinary
  edit does not trip it but a silent large trim still will.
* The test kept, not deleted: `docs/verification/threat-suite-test-probe.js`
  probes for that exact function name, and deleting a referenced guard
  is destructive cleanup without proven-zero references. The test now
  passes by simulation (`checked = 22`, 0 unresolvable tokens).
* Three stale comment blocks corrected: the module header ("of the 32
  references … 12 name nothing"), design-contract note 6, and the
  constant's own doc comment.
* `SECURITY.md` claim 1 corrected — *my* correction, now itself partly
  false. `validate()` still does not resolve verification and that part
  stands, but "12 resolve to nothing" and "this crate does not check"
  are both withdrawn, with what replaces them stated.

**Integrity after the change:** braces 151/151 and parens 702/702,
identical to the pre-edit measurement; 0 `U+FFFD`; strict UTF-8; the
allowlist confirmed empty by parsing code lines only; every added line
≤ 75 characters against `max_width = 100`.

**The lesson, recorded because it is the failure this pass exists to
prevent.** I reported a test as passing on the strength of reasoning
about the code. That is exactly the move the roadmap forbids: a
simulation is not a run, and a passing *model* of a test is not a
passing test. The check was cheap to make — read the log the other
session had already produced — and I had not made it for hours. Reading
someone else's completed evidence is not the same as running a command,
and it is always available.

**Status: FIXED, UNVERIFIED.** No build or test was run by this pass.
The fix is verified by source simulation only; §6.0 still has to confirm
it in a real run.

---

### 9.4 Two more log findings, one of them a false positive of mine

Continuing to mine `docs/verification/`, which holds 144 files and is
written continuously by the concurrent session.

**`lib-final3.log` — a second completed run, still pre-fix.**

```
running 6092 tests
test result: FAILED. 6075 passed; 2 failed; 15 ignored; finished in 761.45s

agent::tests::execute_with_auth_enforces_task_scope
threat_model::tests::suite_verification_tokens_resolve_or_are_declared_unresolvable
```

Both logs were produced by the *identical* command:

```
cargo test -p milo-core --lib --locked -- --test-threads=2
```

Neither log was written after `threat_model.rs` was fixed at
**07:22:37**; the newest ends **07:21:19**. So **no run in the workspace
has yet exercised the 9.3 fix.** It stays UNVERIFIED and §6.0a governs.

**The failure sets differ between the two runs** - `tools::tests::
find_delete_is_destructive_but_plain_find_is_not` failed in the first and
passed in the second, while `agent::tests::
execute_with_auth_enforces_task_scope` appears only in the second.

### 9.4a CORRECTION - I got that wrong twice, and `docs/verification/README.md` says so

I wrote that the differing failure sets were *"not evidence of
flakiness"* but that the logs were *"not reliably comparable"* and that I
*"cannot account for that from the logs"*. **That was wrong in both
directions, and the README already had the answer when I wrote it.**

The runs are the **06:18** and **07:21** runs, and both differences are
explained by real work in between:

* `tools.rs` was fixed at **06:36**. The README states it plainly: *"the
  `find_delete` red is GONE - the `tools.rs` 06:36 fix is confirmed in the
  suite."* That is a **fix landing between the two runs** - not flakiness,
  and not an unexplained discrepancy.
* The count delta 6053 -> 6092 is ~39 tests added across that window.
  `agent::tests::execute_with_auth_enforces_task_scope` was *"not yet in
  the 06:18 binary"* - it is new, which is exactly why it appears only in
  the second run.

**My two mistakes, both worth recording:**

1. **I derived "compile windows" from file mtimes.**
   `lib-postrecon.log` has a 07:17 touch time but is the **06:18** run. A
   file's mtime is when it was last written or touched, not when the
   command inside it ran. I then reported *"zero `.rs` files changed in
   either compile window"* as if it were evidence, when it was measured
   against windows that never existed.
2. **I assumed a shared binary fingerprint implies identical sources.**
   Both logs name `milo_core-514a5a304766d68c.exe`, and I reasoned the
   same fingerprint should mean the same test count. Cargo's fingerprint
   hashes features, deps and flags - **not source content** - so two
   builds from different trees legitimately share one.

The correct statement is the boring one: two runs an hour apart, with a
source fix and ~39 new tests landing between them. I manufactured a
mystery out of a touch-time, and "I cannot account for this" was only
half honest - I could and should have read the index file sitting in the
same directory.

**Third instance of one recurring error.** This pass has now produced
three findings a direct read would have prevented: the kill-switch alias
false positive, this one, and the earlier `checked >= 32` simulation that
reported green on stale inputs. Each time the cost was a claim about the
tree built on a proxy - a literal string match, a touch-time, a
hand-derived count - where the real artifact was one read away.

**A false positive I produced, and corrected.** Investigating whether
the differing failure sets came from the kill-switch global, I measured
"four tests engage the kill switch without taking the test guard" and
was about to record it as a defect. It is wrong. All four use a local
alias:

```rust
fn _g() -> kill_switch::TestGuard { ... }   // authorized_executor.rs:887
let _g = _g();                              // and llm.rs, phase1_proof.rs
```

My detector searched for the literal `test_guard()` and so missed every
aliased call site. Re-run against both spellings: **9 of 9** tests that
mutate the process-global are guarded — 5 in `execution_ticket.rs`
calling `kill_switch::test_guard()` directly and 4 through `_g()`,
across `authorized_executor.rs`, `llm.rs` and `phase1_proof.rs`. The
guard itself is sound: `OnceLock<Mutex<()>>`, poison recovered via
`into_inner()`, `reset_for_test()` on entry and on drop. There are **281**
guard call sites across 23 files. **No defect; the discipline is
consistent.** The lesson is the second time this pass that a detector
keyed on one spelling reported a clean file as broken.

**Two other defects visible in the logs, not this pass's to fix.**
`agent.rs:3722` carries `warning: unused import: crate::llm::MockTurn`
and there is a `warning: unused variable: event_tx`. Both appear in
both runs, so they are stable, not transient. `agent.rs` belongs to the
concurrent session and is being written; left alone.

**A note on `unsafe` for completeness:** `lib-final3.log` shows
`warning: usage of an unsafe block --> crates/core/src/sandbox/windows.rs:132`.
That is the expected `unsafe { CloseHandle(self.0) }` in the FFI
wrapper, and it is one of the 16 blocks this pass confirmed carry a
`// SAFETY:` note. The warning is cargo's notice that the crate uses
`unsafe` at all, not a finding about this block.

---

### 9.4b Independent cross-check: 20 static checkers, all green

`docs/verification/checkers-run-1.log` (07:32:40) is a run of the whole
static-checker family. **All 20 report `EXIT=0`; there is not one non-zero
exit in the file.**

```
billing-label-check      command-registry-check   event-payload-check
claim-check              encoding-check           fix-integrity-check
identifier-class-check   invoke-target-check      ipc-arg-case-check
ipc-args-struct-check    ipc-response-check       limit-reach-check
reachability-check       rust-syntax-check        serde-default-bound-check
threat-citation-check    threat-model-pointer-check
ui-surface-check         workspace-write-guard-check
```

**Their numbers and mine agree exactly, independently derived.** The
`ui-surface-check` summary line is

```
{"summary":true,"ids":80,"views":8,"uiCommands":50,"backendCommands":66,
 "registered":66,"failures":0}
```

I had measured, by hand and hours earlier from a different direction:
**80** element ids in `ide.html`, **8** `data-view` tabs, **50** distinct
`invoke()` targets, **66** registered commands with **0** registered
without a matching `fn` and **0** invoked-but-unregistered. Two different
methods, same five numbers. That is worth stating plainly because it is
the strongest corroboration available in this pass, and it arrived from a
tool I did not write against a tree that had moved on since my
measurements were taken.

Other results that bear on this pass:

* **`encoding-check.js`**: `sourceFindings: 0` over **265** files. Every
  `U+FFFD` it reports is in **`docs/V5_ONE_PASS_HANDOFF.md`** - the
  concurrent session's own handoff - listed line by line and *"accepted
  per MIN-45.4"*. That is the right handling: enumerated rather than
  hidden. This pass's own handoff measures **0** `U+FFFD` and 0 C1
  control characters.
* **`claim-check.js`**: 168 files scanned, **4** claims verified,
  **0** contradicted, 9 unresolvable and listed as needing a human.
* **`command-registry-check.js`**: `stub:16, real:25, registry:41,
  dispatchArms:40, peeledArms:1` - the stub/real partition is disjoint
  and every real command has a dispatch arm.
* **`fix-integrity-check.js`**: 30+ named fixes each individually `ok`,
  including *"engineering stylesheet is linked from ide.html"* and
  *"every class the engineering module applies is styled"* (30 classes).
* **`threat-citation-check.js`** and **`threat-model-pointer-check.js`**
  both `EXIT=0` - the same two instruments that, between them, repointed
  the twelve dangling threat citations this pass had allow-listed in 9.3.

**One drift worth recording: `lib.rs` now declares 137 modules**, where
this pass measured 139. `fix-integrity-check.js` asserts only *"a sane
number"*, and passes. The tree moved; nothing here depends on the exact
figure, and no module this pass added or referenced has gone missing
(the same checker reports *"no declared module lacks a file"* `ok`).

### 9.4c The remaining red, `agent::tests::execute_with_auth_enforces_task_scope`, is stale — traced to the gate

The last full run lists this test as failing. I traced it to the actual
gate rather than accepting either "it's theirs" or "it's flaky".

The refusal string is emitted from exactly one place, `agent.rs:1769`,
guarded by the single condition `!self.task_scope_permits(&call)`.
`WriteFile` routes to `scope.permits_write(path)` (`agent.rs:1611-1615`),
which is three conjuncts (`agent.rs:298-307`):

1. `normalize_rel(path)` returns `Some` - **not** for an absolute path.
2. the result equals an entry in `allowed_files`.
3. `safe_join(workspace_root, rel)` is `Ok` and stays under the root.

`safe_join` is **purely lexical** - I read it; it never touches the
filesystem - so a not-yet-existing `src/` is irrelevant.

Traced against the current test body: `path: "src/a.rs"` with
`allowed_files: vec!["src/a.rs"]` gives `normalize_rel` -> `Some("src/a.rs")`,
equality holds, `safe_join` -> `Ok` inside the root. **`permits_write` is
`true`, so the scope does not refuse** and the assertion at `agent.rs:3870`
should hold. The observed message,
`task scope refuses write_file`, is precisely what conjunct 1 produces
for the **absolute** path the test used before `agent.rs` was saved at
**07:09:01** - and the 07:21 run had been compiling since about 07:02,
so it tested the pre-07:09 revision. The test's own comment says as much:
*"An earlier revision of this test used an absolute path and failed."*

**So this red is a fixed test that has not been re-run.** A focused rerun
was attempted - `test-scope1.log`, 07:30:53 - and is **900 bytes with no
verdict**: the whole file is `Blocking waiting for file lock on package
cache` and `on build directory`. It never ran. Establishing the pass or
fail of that test needs a clean machine and §6.0a.

**Status of the two remaining reds, stated precisely:** the
`threat_model` one is my 9.3 fix, pending a run. The `agent` one is the
other session's already-corrected test, pending a run. Neither is a known
product defect, and neither is known-good.

---

### 9.5 The module-reachability number, taken from a tool instead of a fourth detector

§6.0b still carries a 26-module list measured at 05:46. I tried three
times to refresh it with my own detector and **all three produced
numbers I could not stand behind**:

1. A line-scanner that matched the bare module name as a substring. It
   matched `taint` inside `con**tain**`, and counted the stage-19 detail
   string `"... (completion_gate::evaluate was NOT called)"` as a call
   site. Reported 27 unreferenced and declared `completion_gate` live.
2. A char-by-char comment/string stripper. It did not finish - it is
   O(files x lines x characters) in PowerShell and timed out at 900 s.
3. A single-pass regex stripper. Reported `production=20` distinct
   identifiers, which is impossible for this codebase; its string
   regexes were eating the text.

What rescued it was not a better detector. It was **the sanity checks**:
`refresh5.ps1` asserts that `secret_broker` and `model_fallback` have
zero production references outside their own files, and that `tools`
has more than five. Two of the three assertions failed, which is how I
knew the detector was broken rather than the tree having changed. Had I
skipped those assertions I would have written "26 unreferenced modules
became 0 - the tree was massively rewired" into this document. It was
not. **The assertions are the finding.**

Then I read the artifact instead, per 9.4a:
`checkers-run-1.log` -> `reachability-check.js`, `EXIT=0`:

```
{"modules_total":139,"roots":52,"reachable":86,"unreachable":53,
 "no_references_at_all":20,"look_wired_but_unreachable":33}
```

That taxonomy is better than mine because it separates two failure modes
I had conflated. A module can be **bare** - no outgoing reference
anywhere, so nothing depends on it - or it can **look wired** to any
reference count and still be unreachable, because everything pointing at
it is itself unreachable.

* **bare (20):** `agent_md`, `assumption_ledger`, `auth`,
  `autonomy_quality`, `browser_agent`, `content_trust`, `enterprise`,
  `fuzzing`, `git_history`, `microvm_firecracker`, `mutation`,
  `network_boundary`, `policy`, `replay`, `router`, `secret_broker`,
  `semantic_diff`, `software_simulation`, `taint`, `test_orchestrator`
* **look wired, are not (33):** `browser_isolation`, `cli`,
  `cloud_agents`, `completion_gate`, `escape_suite`, `feasibility`,
  `forensics`, `fusion_search`, `hooks`, `injection_suite`,
  `issue_to_pr`, `mcp_isolation`, `model_adapter`, `model_benchmark`,
  `model_consensus`, `model_council`, `model_ensemble`, `model_fallback`,
  `model_health`, `model_latency`, `model_policy`, `model_profiles`,
  `model_registry`, `model_router`, `parallel_agents`,
  `phase1_contract_tests`, `phase1_integration_tests`,
  `policy_simulator`, `preferences`, `sre_deployment_hook`,
  `task_supervisor`, `test_generator`, `worktree`

**My 05:46 list of 26 is fully contained in their 53** - none of my 26
is wrong. Their list is 27 broader. Mine splits as 10 bare + 16
look-wired.

**And the tool independently corroborates seven of my nine boundary
blocks**, which is the strongest available check on them:

| block | their classification |
| --- | --- |
| `secret_broker` | bare - no outgoing reference anywhere |
| `content_trust` | bare |
| `taint` | bare |
| `completion_gate` | look wired, are not (refs 2, none from live code) |
| `model_fallback` | look wired, are not (refs 4) |
| `model_router` | look wired, are not (refs 1) |
| `model_policy` | look wired, are not (refs 4) |

Note `completion_gate (refs 2, none from live code)`: that is the **same
count and the same caveat** as the correction I made to that block ten
minutes earlier, arrived at independently.

The two blocks not in their unreachable list are both *expected*, and
both were already stated precisely in the blocks themselves:

* **`trust_graph`** - absent from the unreachable list, which
  **corroborates** its block: this one is deliberately the exception that
  says "WIRED but functionally inert", unlike the other eight.
* **`repair_loop`** - reachable in their graph through
  `regression.rs`'s `use crate::repair_loop::RegressionResult;`. Its
  block already says exactly that, and refines it: the conversion that
  consumes it is called from one place, inside `regression.rs`'s own
  `mod tests`. Reachable and unused are not the same claim, and the block
  makes the narrower one.

**Status: SUPERSEDED IN PART.** §6.0b now points here. The figures are
MEASURED BY `reachability-check.js`, whose output I read; I did not run
it, and it is a static graph walk, not a compile or a test.

---

*End of handoff. §6 lists the verification that has NOT been run. Nothing in this document is VERIFIED.*
