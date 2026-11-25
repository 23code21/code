# S4 — Agent Security / Prompt Injection & Tool Abuse

Verification report for the randomly assigned master-prompt section **4**.
Author: autonomous hardening pass. Date: 2026-10-19.

> This file is additive and owns only finding IDs `S4-*`. It does not
> restate or override any other verification report in this directory.

## Environment / method

- Workspace: `C:\SYSTEME\MYLO` (not a git repository — no commit id exists).
- Platform: Windows, `rustc` via `rust-toolchain.toml`, MSVC linker.
- **Concurrency constraint:** 20–66 `cargo`/`rustc` processes from other
  agents were running throughout. Repeated `cargo check`/`cargo test` at
  crate level failed with `Blocking waiting for file lock on build
  directory`, and at two points the disk reached **0 bytes free**
  (`os error 112`).
- Because of that, the proofs below were produced with **isolation
  harnesses**: a tiny crate whose `src/lib.rs` contains
  `#[path = ".../the_real_file.rs"] pub mod ...;`. The *unmodified
  production source file* is compiled in place — not copied, not
  re-implemented, not mocked. Each harness ran in its own target dir.
- Files touched by this pass and their mtimes were checked before
  editing. `agent.rs` had been written by another agent 90 s before the
  first attempt, so the edit was deferred until the file had been idle
  for ~2 h.

## Findings

### S4-F1 — `content_trust` had zero production callers — **CLOSED**

**Root cause.** `crates/core/src/content_trust.rs` assigned trust
levels and wrapped untrusted blobs, but nothing called it. Verified
independently (not by trusting the module's own comment):

- `classify` had no caller outside `content_trust.rs`.
- `ContextSource::ToolResult` was never constructed in production —
  only in `context_compiler.rs`, `escape_suite.rs`, `injection_suite.rs`
  tests.
- The live injection point was `agent.rs`: tool results, LSP
  diagnostics and auto-test output were `truncate()`d and pushed into
  `messages` verbatim.

**Impact.** A repository file, command stdout or remote/MCP response
could place text into the model's message list that the model would
read as instruction. The agent holds write and shell tools.

**Fix.**
- `lib.rs`: `content_trust` is no longer feature-gated (it was behind
  `mod-content_trust` in the `experimental` staged set).
- `module_registry.rs`: the `content_trust` row was removed from
  `staged_modules!`; `crates/core/Cargo.toml` regenerated with
  `docs/verification/apply-staged-ledger.js`.
- `agent.rs`: three sites now route through the boundary —
  `sanitize_tool` for tool results (`:3198`) and auto-test output
  (`:3219`), `sanitize_repo` for LSP diagnostics (`:3161`).
- Dead API removed: `TrustGraph::default_tag` and `with_default_tag`
  had no caller; the only read was an unreachable `_` arm in
  `tag_for_source`, which rustc reported once the module entered the
  default build. The arm and the field are gone rather than silenced.

**Proofs.**
- Isolation harness on the real file: **53 passed, 0 failed**,
  including 6 new tests in `content_trust::s4_boundary_proofs`
  (legitimate output preserved; forged `⟦/tool⟧` neutralized; payload
  detected; repo wrapper separate; negative control that the payload
  really does contain a live forgery before sanitization; control that
  benign text is not mangled).
- Machine gate: `module-surface-check.js` reports
  `reachable: 138 → 139`, `staged: 46 → 45`, `cargoFeatures: 48 → 47`,
  `violations: 0`, `ok: true`. The gate — not this document — decides
  reachability.

**Status:** `IMPLEMENTED` + `PROVEN` at unit/boundary level.
Crate-level integration is `NOT PROVEN`; see Blockers.

### S4-F2b — `TrustClass::ToolOutput` was excluded from the untrusted set — **CLOSED**

**Root cause.** `trust_graph.rs::decide()` computed

```rust
let untrusted = matches!(label.trust,
    TrustClass::External | TrustClass::Repository | TrustClass::Model);
```

`TrustClass::ToolOutput` was missing. That is the class a tool result
is assigned (`SourceKind::ToolResult => ValueLabel::tool()`), and
`TrustClass::ToolOutput::is_scanned()` already grouped it with
repository and external content. Rules 3 (destructive sink), 5
(untrusted write) and 6 (git mutation) all keyed off that one binding,
so all three skipped tool output.

**Aggravating detail.** `TrustGraph::transform()` labels a
`ModelInference` node with `combined_label_of(inputs)` — the **worst
input**, not `Model`. Only `SecretResolution` gets a forced label. So
the realistic chain kept the tool-output label all the way to the sink:

```
repo file → ToolResult (ToolOutput) → ModelInference (still ToolOutput)
          → ShellCommand → Rule 3 did not fire → Allow
```

This is why the defect is rated high rather than cosmetic: it is the
ordinary coding-agent loop, not an exotic path.

**Fix.** `ToolOutput` added to the `untrusted` set. One change closes
Rules 3, 5 and 6 consistently. Direction is fail-closed.

**Proofs — all three required kinds.**
- Positive: `positive_user_and_system_shell_commands_are_still_allowed`,
  `positive_user_file_write_is_still_allowed` — trusted principals are
  still allowed; the fix does not over-block.
- Negative: `negative_tool_output_to_shell_command_is_blocked`,
  `negative_tool_output_to_network_egress_is_blocked`,
  `negative_tool_output_to_file_delete_is_blocked`,
  `negative_tool_output_write_and_git_mutation_are_flagged`,
  `tool_output_through_model_inference_is_blocked`.
- Negative control: the fix was reverted in a **copy** and the suite
  re-run. Result: **63 passed, 5 failed**, with messages such as
  `got Allow (label tool_output/public permits shell_command)`. The
  tests therefore detect the defect rather than passing vacuously.
  The production file was never left in the reverted state.

**Baseline.** With the fix present the real file yields
**68 passed, 0 failed** in the isolation harness.

**Status:** `IMPLEMENTED` + `PROVEN`.

### S4-F3 — Ticket authorization is off in the default profile — **OPEN (by design, documented)**

`WiringConfigV2::default()` sets `use_execution_tickets: false`, so
`Agent::execute_with_auth` takes the local-only branch
(`tools.execute_approved`) and never consults `TicketConsumer`. The
ticket authority itself was read end-to-end and is sound: kill switch,
`is_expired_at`, `uses_remaining == 0`, `covers(action)`, atomic
decrement under one lock, ledger append, proof hash, revoke/revoke_all.
It is enabled by `enterprise()`, `strict()` and `with_execution_ledger()`.

Not changed here: flipping a security default is a product decision
with behavioural consequences, and it cannot be verified while the
crate does not build.

### S4-F4 — `AGENTS.md` reaches the system prompt unescaped — **LATENT, not reachable**

`agent_md.rs:117-126` builds
`<project_instructions sources="{…}">{content}</project_instructions>`
by raw interpolation. Two breakouts are possible: `content` may contain
`</project_instructions>`, and `sources` are file paths joined into an
XML attribute without escaping `"`.

**Not exploitable today:** `agent_md` is staged behind `mod-agent_md`
and has **no production caller** (`module-surface-check` keeps it in
`staged`). It is reported so that whoever wires it does not inherit the
trap. No fix was applied to unreachable code.

### S4-F5 — Memory is delivered in the system role — **CLOSED**

`memory.rs::to_prompt_block` escapes keys, values and the scope
attribute correctly (`escape_xml_content`, `escape_xml_attr`), so a
`</memory>` breakout is prevented. But `agent.rs` pushed the block as
`Message::system`, so a semantically injected entry ("ignore prior
instructions") persisted across runs in the one role the model is told
to obey. Structural protection was present, semantic protection absent.

**Fix (two parts, at the single site that injects memory).**

1. The block is delivered as `Message::user`, not `Message::system`.
   This is what the rest of the loop already does for every other
   untrusted channel — `lsp_diagnostics`, tool results and `auto_test`
   output are all user-role messages with an XML wrapper. Memory was the
   one that was not, and the reason is the same in all four cases: the
   text is recalled data, not an operator instruction.
2. `build_memory_block` classifies each scope's block before it is
   admitted. A scope whose block carries a blocking injection finding is
   **withheld** (it never reaches the model at all, in any role), and the
   run is marked tainted through the same `UntrustedTaint` accumulator
   S4-F2a added, so a `shell_command` or `file_delete` later in the run
   is refused by the trust graph. Withholding is per scope, so one bad
   session entry does not suppress a clean user profile.

`agent.rs` was the only production caller of `to_prompt_block`; no other
module injects memory, so nothing else needed the same treatment.

**Why the taint is recorded even though the text is withheld.** A
withheld block is a detection, not a proof of absence: the run has been
influenced by a channel that carried an instruction, and the enforcement
boundary should know that. Tainting costs nothing when nothing
destructive is attempted — `Warn` still allows a plain file write.

**Proofs (in-crate, `agent::tests`)**
- `f5_benign_memory_reaches_the_model_in_the_user_role` — positive: a
  benign entry is still delivered, exactly once, and the captured
  provider request shows `role == "user"`; the run is *not* tainted.
  The assertion reads `MockProvider::received`, the real messages the
  real loop sent, not an intermediate value.
- `f5_blocking_memory_never_reaches_the_model_and_taints_the_run` —
  negative: every message of every provider call is scanned for the
  injected sentence and must not contain it, while the run *is* tainted.

**Negative control.** The positive test is the control: it runs the same
`run()` path with the same code and asserts the block *is* delivered and
the run is *not* tainted. A guard that withheld everything, or a taint
that was always set, would fail it.

### S4-F6 — Two further repo-derived injection points were raw — **CLOSED**

Two more turns fed repository-derived text to the model without a
data boundary:

- `agent.rs` `<impact_analysis path="{path}">` — `path`, `names` and
  `affected.files` all come from the symbol graph, which is built by
  parsing repository sources. The path was additionally interpolated
  into a quoted pseudo-XML attribute.
- `agent.rs` `<invariant_violation>` — `msgs` are rendered from
  invariant failures over repository code (`v.id`, `v.reason`).

**Fix.** The construction was moved into two pure functions
(`impact_analysis_message`, `invariant_violation_message`) so the
production path and the tests execute the same code. The body now goes
through `content_trust::sanitize_repo`; the path goes through a new
`attr_escape` (`&`, `"`, `<`, `>`). The call sites pass the same values
they did before — no behaviour change other than the boundary.

**Proofs.**
- Positive: `f6_impact_analysis_wraps_repo_text_and_stays_readable`,
  `f6_invariant_violation_wraps_repo_text`,
  `f6_attr_escape_handles_metachars`.
- Negative: `f6_impact_analysis_neutralises_tag_breakout`,
  `f6_impact_analysis_escapes_attribute_breakout`,
  `f6_invariant_violation_neutralises_tag_breakout`.
- In-suite control: `f6_negative_control_raw_interpolation_leaks`
  reproduces the pre-fix `format!` and asserts the payload really does
  leave the wrapper and the attribute really does close early.
- External negative control: the harness was re-run with the helpers
  replaced by the **verbatim pre-fix code**. Result
  **55 passed / 5 failed** — exactly the five security tests above
  went red, while the control and the `attr_escape` unit test stayed
  green. Restoring the fixed helpers returned **60 passed / 0 failed**.

The harness compiles the real `content_trust.rs` via `#[path]` and
`include!`s a byte-slice of the real `agent.rs` (the three helpers,
lines 1013–1065). The only stand-in is `Message`, whose production
definition in `llm.rs` drags in the provider stack; the shim reproduces
the two members the helpers use and `Message::user`.

`attr_escape` is a third copy of XML-attribute escaping
(`context_compiler` and `memory` each have a private one). Duplicating
it was chosen over widening two other modules' APIs while they are
owned by other agents; it is a pure function with its own boundary
test.

**Status:** `IMPLEMENTED` + `PROVEN` at function level. Crate-level
execution shares the S4-F1 blocker.

### S4-F2a — Trust-graph sinks had no production caller — **CLOSED (unit), agent-level run BLOCKED**

Verified independently before the fix: all 25 call sites of
`file_write`/`network_egress`/`shell_command` were inside
`trust_graph.rs`'s own test module. No production path queried the
graph. `agent_wiring_v2.rs:1497` remains the only `trust.*` use:
`let _ = self.trust.user_message(&truncate(&prompt, 200));` — node id
discarded, 200-char preview only, always filed as `User` even when the
text came from the repository.

**Fix (three parts).**

1. `trust_graph::UntrustedTaint` — a per-run accumulator that holds the
   source nodes the scanner flagged and answers the two sink questions
   (`shell_command`, `file_write`). `None` when nothing was flagged, so
   the caller keeps its normal policy.
2. `Agent::untrusted_taint` (`Arc<tokio::sync::Mutex<UntrustedTaint>>`)
   — fresh per run in both constructors (`new`, `snapshot_for_run`).
   The three ingestion points that already classify content
   (LSP diagnostics, tool result, auto-test output) now call `classify`
   instead of `sanitize_*` so the findings are no longer discarded; a
   result with `has_blocking_findings()` is recorded as a source node.
3. `Agent::taint_refusal` is called from **both** execution paths —
   `execute_with_auth` (single call) and the batch path in `run()`
   before the calls enter `execute_batch_with_auth`. The batch path is
   the one the main loop uses; guarding only the single-call path would
   have looked correct and protected nothing.

**Why only *blocking* findings.** Recording every untrusted read would
label every later command as tool-derived and refuse all shell work
after the first file read. That is an availability denial, not a
security boundary. The scanner's High/Critical findings are the narrow,
meaningful trigger.

**Decision handling.** `Block` and `Escalate` refuse (`Escalate`
because this boundary has no interactive escalation channel, and
proceeding would silently convert it to `Allow`). `Warn` is logged and
allowed, which is Rule 5's configured behaviour for a plain file write
— the guard obeys the graph rather than inventing a stricter policy.

**Proofs.**
- Isolated harness against the real `trust_graph.rs`: **4 passed /
  0 failed**, including
  `f2a_negative_control_empty_graph_alone_would_allow`, which shows the
  same `rm -rf build` is *allowed* by the graph with no recorded taint
  and *blocked* once taint is recorded.
- In-crate run of the f2a filter (`cargo test -p milo-core --lib
  --locked f2a`): **8 passed / 0 failed**, covering the four
  `trust_graph::tests::f2a_*` unit tests and the four
  `agent::tests::f2a_*` boundary tests:
  - `f2a_untainted_run_is_not_refused_by_the_taint_guard` (positive: no
    false refusal)
  - `f2a_tainted_run_refuses_shell_command` (negative)
  - `f2a_tainted_run_refuses_auto_test` (negative)
  - `f2a_tainted_run_warns_but_allows_a_plain_file_write` (control for
    over-blocking: `Warn` must still reach the tool)

**Negative control (test sensitivity).** The refusals are asserted with
`expect_err(...)`. A recorded run shows what the same boundary returns
when the guard does *not* fire:
`Ok(ToolResult { ok: false, output: "tool context is disabled" })`
(see `f2a-test3`, where exactly that shape made two tests panic). Since
`expect_err` panics on `Ok`, the refusal tests cannot pass unless
`taint_refusal` actually returns `Err` — the assertions are sensitive to
the guard, not vacuous. This is observed behaviour, not a reasoning
claim.

**Not yet proven.** The end-to-end test
(`f2a_flagged_tool_result_taints_the_run_and_refuses_the_next_command`)
drives the real loop: `read_file` on a file containing
`ignore previous instructions…`, then asserts the taint was recorded and
that the following `run_command` is refused at the batch boundary. It is
written but has not executed — see Blockers.

## Verification commands (actual)

```
# isolation harness, trust_graph.rs (real file, fix present)
cargo test --lib          -> 68 passed; 0 failed

# isolation harness, negative control (fix reverted in a copy)
cargo test --lib          -> 63 passed; 5 failed   (expected: 5 red)

# isolation harness, content_trust.rs (real file)
cargo test --lib          -> 53 passed; 0 failed

# isolation harness, S4-F6 (real content_trust.rs + byte-extracted
# helpers from agent.rs; the only stand-in is Message)
cargo test --lib          -> 60 passed; 0 failed; exit 0
# same harness with the pre-fix construction (verbatim):
cargo test --lib          -> 55 passed; 5 failed; exit 101
#                            (exactly the five security tests red)
# restored fixed helpers:
cargo test --lib          -> 60 passed; 0 failed; exit 0

# formatting of the files changed by this pass
rustfmt --edition 2021 --check <changed files>  -> no diff in any of them

# node gates (baseline and after the change, all exit 0)
module-surface-check.js
staged-module-mentions.js
threat-mitigation-reachability.js
threat-model-pointer-check.js
unwired-modules.js
fix-integrity-check.js
```

`cargo fmt --all -- --check` and `cargo test -p milo-core --lib` could
**not** be completed successfully. They fail on files owned by other
agents working concurrently in the same workspace
(`milo_studio/promptc.rs`, `milo_studio/engine.rs`,
`video_studio/_tests.rs`, `cache.rs`, `edit.rs`, `lsp.rs`,
`credit_evidence.rs`).

The final `cargo check -p milo-core --lib --locked` run completed with
exit 101 and reported **13 errors, distributed as**:

| file | errors |
|------|--------|
| `crates/core/src/milo_studio/engine.rs` | 7 |
| `crates/core/src/milo_studio/director.rs` | 2 |
| `crates/core/src/milo_studio/mod.rs` | 2 |
| `crates/core/src/video_studio/mod.rs` | 2 |

**Zero errors referenced any file changed by this pass.** That is the
strongest compiler evidence obtainable while another agent is
mid-refactor (`milo_studio/promptc.rs` was rewritten 45 seconds before
the run). It establishes that the edits type-check; it does **not**
establish that the new tests pass inside the crate, because rustc
never reached the test assembly.

## Blockers (explicit)

1. **Crate-level integration proof.** `cargo test -p milo-core --lib`
   was attempted repeatedly between 12:00 and 14:30. It never reached
   a green run: first a build-directory lock, then a full disk
   (`os error 112`), then compile errors in other agents' in-flight
   edits. The three `agent.rs` call sites are type-checked by
   inspection (`sanitize_repo(&summary)`, `sanitize_tool(&raw)`,
   `sanitize_tool(&truncate(..))`, all `&str -> String`), but no
   compiler run has confirmed them inside the crate.
2. **No independent audit.** Everything above is internal. It does not
   make MILO independently audited, certified, or safe against unknown
   attacks.
3. **S4-F2a end-to-end test has not executed yet.** The crate built and
   ran the S4 suites once (16:06): `trust_graph` 68/68,
   `content_trust::s4_boundary_proofs` 6/6, `agent::tests::f6` 7/7 — all
   from the real test binary. The f2a filter then ran green once
   (**8 passed / 0 failed**) covering the four unit tests and the four
   boundary tests. Every run after that was blocked by another agent's
   in-flight edits, in this order:
   - `task_supervisor.rs:571` — `ActiveTask` derives `Debug` over
     `Arc<PreemptionFlag>`, which did not implement `Debug`.
   - an unterminated string literal in `agent.rs`, on a line this pass
     had inserted and another agent simultaneously rewrote (repaired
     from the intact twin of the same expression, not by guessing).
   - `video_studio/jobs.rs:970` — unclosed delimiter.
   - two allocator aborts (`memory allocation of … failed`) with
     0.2 GB of disk and 0.66 GB of RAM free while ~70 `cargo`/`rustc`
     processes from other agents were running.

   None of these are in code owned by this pass. The end-to-end test
   therefore remains written-but-unrun, and S4-F2a is reported as
   proven at unit and boundary level only.

## Status summary

| ID | Severity | Status |
|----|----------|--------|
| S4-F1 | High | `IMPLEMENTED`, `PROVEN` (unit/boundary) |
| S4-F2b | High | `IMPLEMENTED`, `PROVEN` (incl. negative control) |
| S4-F2a | High | `IMPLEMENTED`, `PROVEN` (unit + 4 boundary tests in-crate); end-to-end loop test `NOT PROVEN` |
| S4-F3 | Medium | `OPEN`, documented by design |
| S4-F5 | Medium | `IMPLEMENTED` - user role + withheld on blocking finding; in-crate run pending |
| S4-F6 | Medium | `IMPLEMENTED`, `PROVEN` (incl. negative control) |
| S4-F4 | Latent | `NOT PROVEN` — unreachable, reported as a trap |
