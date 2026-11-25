# Handoff — per-tab execution backend + workbench UI

Status of the backend pass: **IMPLEMENTED / UNVERIFIED**.
Status of the UI: **see §3 — two implementations are racing for the
same three files.**

No `cargo` build, test, clippy, fmt or benchmark was executed. The only
tooling run was `node --check` on the frontend (a parse check, not a
build or a test) plus static cross-checks.

**Stand: Befehlszahl/Stubzahl/Oberflaeche geprueft am 22.10.2026 gegen
`crates/core/src/command_registry.rs`, `apps/desktop/ui/ide.js` und
`apps/desktop/ui/ide-engineering.js`.** Dieses Dokument ist ein
Sitzungsprotokoll; mehrere Stellen darin beschreiben einen Zwischenstand.
Die heute belegten Zahlen und Zustaende:

* **41 Slash-Befehle, davon 8 ehrliche Stubs, 33 lauffaehig.**
  `CommandId` (`command_registry.rs:189`–`242`), `SPECS`
  (`command_registry.rs:602`–`879`), ein Dispatch-Arm je Befehl
  (`main.rs:4996`–`6955`). Die acht Stubs: `/approve`
  (`command_registry.rs:442`), `/pause` (`:453`), `/resume` (`:464`),
  `/cancel` (`:467`), `/test` (`:477`), `/pr` (`:480`), `/handoff` (`:483`),
  `/voice` (`:486`). `/memory` ist lauffaehig (`:439`).
* **Es gibt keine Befehlsleiste.** Die Befehle laufen ueber die Palette
  (`Ctrl+K`, flache Launcher-Liste, Stubs fehlen) und das Slash-Menue
  (`/` im Composer, nach Sektionen gruppiert, Stubs abgedunkelt mit dem
  Backend-Grund als Tooltip). Das Engineering-Modul sagt das selbst in
  seinem Kopf (`ide-engineering.js:13`); die `.cmdbar`-Klassen in
  `ide-engineering.css` sind tote CSS — kein JavaScript rendert sie.
* **Der Engineering-Einbau ist an**, `MOUNT_ENGINEERING_VIEWS = true`
  (`ide.js:5866`), gewrappt in `try`/`catch` (`ide.js:6031`–`6049`). Das
  Modul rendert aber **keine** Befehlsleiste mehr: den Renderer gibt es
  dort nicht mehr, es liefert nur die sechs Panels und das Terminal.

---

## 0. READ FIRST — `crates/core/src/lib.rs` was destroyed and rebuilt

This is at the top because it changes what "verified" means for the
whole crate.

**What happened.** A cosmetic edit to `lib.rs` — it had 116 literal `?`
characters where an arrow belonged, from an earlier lossy conversion —
was applied through a throwaway PowerShell script that used one variable
for two purposes: `$lines2` was the array holding the rewritten file
*and* the counter in `$lines2++`. The increment replaced the array with an
integer, and the script wrote that integer to disk.
`crates/core/src/lib.rs` went from roughly 800 lines to **2 bytes**.

This pass is not permitted to run cargo, so nothing caught it at build
time. It was found by reading the file back.

**Recovery.** Every available path failed: the tree has no git;
OpenCode's nine bare-git snapshot stores cover other projects and do not
contain `crates/core/src/lib.rs`; VS Code local history has no entry;
the persisted tool-output directory holds 6 files, none relevant;
`opencode.db` is 186 MB but locked by the running session and there is
no `sqlite3` binary available.

The concurrent session rebuilt the file. It is now 5,173 bytes:
**136 `pub mod` declarations plus 2 `#[cfg(test)] mod`**.

**Verified afterwards, not assumed:**

* All 77 `milo_core::` references resolve — 40 in the desktop `main.rs`,
  31 and 6 in the two CLI entry points. Zero missing.
* Every file in `src/` has a declaration. The 139-file / 138-declaration
  difference is exactly the three the file's own header documents as
  deliberately absent (`main.rs`, `embedded_kernel.rs`, `router.rs`).
* Every module this pass's changes depend on is **ungated**:
  `agent_wiring_v2`, `task_state`, `team_policy`, `billing`,
  `model_fabric`, `ide_bridge`, `voice`, `llm`, `tools`, `benchmarks`,
  `mcp`.
* The single `#[cfg(unix)]` gate is `microvm_firecracker` alone and is
  correct — its transport is HTTP over a Unix domain socket. It was
  already in the unreferenced set of §1j, so no consumer is affected.
* Strict UTF-8 decode passes, no BOM, no U+FFFD.
* The rebuilt file declares no `pub use` re-exports, and no consumer
  uses the `use milo_core::{…}` brace form, so nothing depends on
  whatever the original may have re-exported.

**What was lost: the documentation.** The ~600 lines of architecture
narrative — module-layout notes, the mission-chain and
enforcement-chain diagrams, the preserved contract comments — did not
survive. The load-bearing `pub mod` declarations all did. The rebuilt
file says so in its own header and tells future editors to add a
missing module rather than let silence drop one.

**Two consequences for how this document should be read.** First, the
first `cargo check` is now the first real test of both this pass's
changes *and* the reconstruction — there is build evidence for neither.
Second, `lib.rs` is documentation-reconstructed, not
documentation-original; diff it against a real backup if the original
matters.

**The rule that would have prevented this.** Write a rewritten file to a
temp path, verify its size and first bytes, then move it into place. One
line, and it applies to any bulk edit of a file this large.

---

## 1. Backend — `apps/desktop/src-tauri/src/main.rs` (intact)

This part is mine and it is stable. Everything below is in place.

**Per-tab isolation.**

* `DesktopSession.running: bool` → `HashSet<ChatId>` with
  `try_start_run(chat)` / `end_run(chat)` / `is_chat_running(chat)`.
  A tab owns its run slot. `is_running()` (any chat busy) still gates
  the two genuinely global switches — `set_mode` and `set_local_model` —
  because both repoint the one shared session agent.
* `SendMessageArgs.chat_id` — the UI names its own tab, so a send never
  lands in whichever chat happened to be focused.
* Consent channels keyed by chat (`HashMap<ChatId, Sender>`). A decision
  in one tab can no longer answer another tab's gate.
* **Parked `/execute` confirmations keyed by chat** (`HashMap<ChatId,
  PendingExec>`). This was a real defect introduced by making tabs
  parallel: with the original single slot, tab B's `/execute`
  overwrote tab A's parked request, and tab A's confirmation then
  *consumed tab B's* — destroying a pending human gate with neither
  tab told. A confirmation now resolves only its own tab's slot, and a
  wrong or absent `chat_id` consumes nothing. `delete_chat` clears the
  slot so a parked request cannot outlive the workspace it was
  validated against.
* One run bridge per chat. `clear_for_run` wipes a bridge, so a shared
  one would make tab A display tab B's plan, task graph, evidence and
  attestation the moment B started. Boot-level warnings live in a
  separate bridge and are merged into every snapshot.
* `agent-event` payloads carry `chat_id` (the `AgentEvent` shape is
  otherwise unchanged). `agent-run-complete` and `exec-confirm-required`
  take the tab id too.
* `select_chat` no longer refuses while anything runs; it refuses to
  swap the bundle of a chat that is mid-run, because that run writes its
  result back into that exact bundle.
* `delete_chat`, `set_workspace`, `clear_workspace` scope their "busy"
  check to the chat they touch.

**New commands.** `chat_running`, `tts_stop` (a real interrupt:
aborting the task drops the `voice::speak` child, spawned with
`kill_on_drop`), `workspace_rights`, `workspace_rights_set`.

**Arg casing.** `SendMessageArgs` and `ConfirmExecArgs` gained
`#[serde(rename_all = "camelCase")]`, so the whole IPC surface is one
consistent camelCase scheme.

**Removed.** A `GitRepo::clone_remote` helper written earlier in this
pass was reverted: `workspace_clone` already is the canonical,
allowlisted, shallow-clone path, and a second clone implementation is
exactly the duplication the architecture rules forbid.

**Button surface over the command registry.** `list_commands` is now
one line — `milo_core::command_registry::entries()` — and every entry
carries the fields a button needs, so a button surface needs **no new
IPC** and no front-end knowledge of what a command does:

```json
{ "name": "/diff", "section": "Changes", "label": "Diff",
  "ok": true, "needsArg": false }
```

* `section` is one of `command_registry::Section` (`Session`, `Plan`,
  `Changes`, `Quality`, `Security`, `Inventory`, `System`,
  `Unavailable`). Iterate `Section::ORDER` — it is the render order.
* `label` is a single word without the slash: use it as the caption and
  keep `name` as the machine form.
* `ok` decides whether the control is live; `reason` is what to tell
  the user. **Never pattern-match the description text** to decide
  availability — a reword would silently re-enable the stub buttons.
* `needsArg: true` means the command wants input: focus the composer
  prefilled with `name + " "` instead of sending, or it will only bounce
  a usage error.
* Stubs always carry `section: "Unavailable"`, so one group going grey
  is a one-line diff rather than an audit.

The single source of truth is
`crates/core/src/command_registry.rs`. `list_commands` deliberately has
no literal, no availability-stamping pass and no sentence to keep in
sync: the row that reaches the palette is the row the table holds.

This closes the backend half of the "no button surface over the command
registry" gap listed in §3. The UI half (rendering `state.commands` as
buttons) is still open.
*(22.10.2026: the UI half was answered differently, not with buttons. The
surface renders `state.commands` in the palette (`Ctrl+K`, flat launcher
list, stubs omitted) and in the slash menu (`/`, grouped by the section
the row carries, stubs dimmed with the backend's reason as tooltip). No
per-view command bar exists — see §3.3.)*

**Already present before this pass** (found during the survey, not
written by it): `model_catalog`, `model_pull`, `model_pull_cancel`,
`set_local_model`, `voice_status`, `voice_listen`, `bench_overview`,
`workspace_clone`, `connect_status`, `connector_add`, `connector_remove`,
`plugins_status`. The backend was not the gap. The UI was.

## 1b. Panic fixes in `crates/core` (found by sweeping, then fixed)

Three places indexed a `str` at a byte offset that need not sit on a
character boundary. All three were reachable from ordinary input, and
one sat inside a security gate.

* **`audit.rs` — two sites.** `AuditEntry::validate()` and
  `AuditStore::append()` scanned for NUL with
  `self.payload[..payload.len().min(NUL_SCAN_BYTES)]`, `NUL_SCAN_BYTES`
  being 4096. An audit payload is free-form JSON, so a payload longer
  than 4 KiB whose byte 4096 falls inside a multi-byte character
  panicked — an umlaut in a command argument is enough. It now scans
  `payload.as_bytes()`, which cannot panic and is exactly equivalent
  (NUL is a byte, not a character). The old code also *claimed* a
  memory bound it never enforced: `output()`/the read buffer collects
  the whole value before the slice runs. That claim is gone.
* **`content_trust.rs` — prompt-injection scanner.** The role-override
  excerpt was cut at `pos + needle.len() + 32`, where `pos` is a byte
  offset from `find()`. A repository file carrying a multi-byte
  character at that offset crashed the whole scan. Fixed with this
  module's existing `floor_boundary`, which is already the
  boundary-safe truncation used for the line and content caps — so
  there is one implementation of that walk, not two.
* **`voice.rs` — speech recognizer output.** The same slice shape on
  the recognizer's stdout, with a comment asserting a bound that
  `output()` had already defeated. Any dictation longer than the cap
  had its last character split, and `from_utf8_lossy` inserted U+FFFD
  into the text the user then sent. Now decoded lossily in full; the
  real, character-aligned cap is `MAX_STT_CHARS` via `truncate_chars`.

Verified afterwards: all three files have balanced braces, no
production `unwrap`/`expect`, no BOM, no mojibake. Regression tests
added for all three (`audit.rs`: multibyte boundary, real NUL still
rejected, NUL past the window still not reported; `content_trust.rs`:
multibyte cut across every role marker, plus a check that the plain
ASCII marker is still detected so the fix cannot have blinded the
scanner). **Not executed** — they are written to be run by the
separate verification tool.

Swept the rest of the tree for the same shape: the other ~25
`&x[..x.len().min(16)]` sites all slice hex hashes, which are ASCII, so
their cut is always a boundary. `edit.rs` slices a `Vec<&str>` by a
range whose bounds the surrounding loops provably constrain — checked,
no fix needed.
## 1c. Workspace rights: turned from a placebo into enforcement

**The defect.** This pass added `workspace_rights_set` and a rights
panel. Tracing what the desktop actually did with the resolved policy
showed it was cosmetic: `resolve_effective_policy()` was called per run
and the result was used in exactly two places — pushed to the bridge
for display, and recorded into the attestation as a `policy_chain`
artifact. It was **never consulted**.

The reason is structural. The desktop drives `milo_core::agent::Agent`
directly (`agent.run(...)`) and never goes through `agent_wiring_v2`,
which is the *only* module that evaluates a
`team_policy::EffectivePolicy`. `policy_decision_for` had exactly one
caller — the wiring runner's bridge loop — and `use_team_policy`
defaults to `false` everywhere. So a rights panel that said "deny git"
would have been resolved, displayed and attested while the agent
happily ran git.

**The fix, not a workaround.** `policy_decision_for` and `PolicyDecision`
are now `pub`, so the desktop gates its own consent channel with the
*same* decision function the CLI runner uses — one policy decision
function in the workspace, not two. In the desktop's event pump, a
`ConsentRequired` event is evaluated *before* the card reaches the UI:

* `Allow` / `Deny` — the answer is sent on the agent's channel directly
  and no human dialog opens. A policy decision must not be dressed up
  as a click the user never made.
* `Route` — falls through to exactly the previous behaviour.
* No policy, an unmapped tool, or a send failure — also `Route`.

The decision is additionally pushed to the bridge timeline as
`policy allowed: …` / `policy denied: …`, so it appears in the Security
and Activity views as a real, attributable record.

**A second defect this exposed.** `policy_decision_for` is fail-closed:
it denies any call whose kind has no matching allow rule. The UI only
sent rules for the kinds a user had actually toggled, and its own code
comment claimed "unset means the resolver's system default applies".
There is no permissive default — unset meant **deny**. With
enforcement now live, toggling one kind would have hard-denied the other
seven and silently made the agent unable to do anything.

`workspace_rights_set` now writes an explicit `deny *` rule for every
kind the caller did not decide, reports the affected kinds back as
`defaulted_denied`, and records them in the audit entry. The stored
policy therefore states what it means, the Security view shows the real
denies, and the caller can tell the user which capabilities the publish
turned off — instead of the outcome being an accident of omission.

The UI comment claiming a permissive default is now wrong and should be
corrected by whoever owns `ide.js`.
## 1e. Task state: a machine that never moved, and a recovery path nothing can reach

Sweeping the roadmap's P8 contract ("laufende Task bei Neustart als
INTERRUPTED/RECOVERY_REQUIRED rekonstruieren") turned up two separate
defects. The first is fixed. The second is documented, not fixed, and
the reason it was left alone matters.

### 1e.1 The desktop's task machine never left `Discovering` (FIXED)

`TaskMachine::new` starts in `TaskState::Discovering`
(`task_state.rs:944`). The desktop created one per run
(`main.rs:5335`), pushed a snapshot to the bridge, then only ever called
`record_tool_calls` / `record_tokens` on it. **No transition was ever
recorded.** So for the whole run — and for every snapshot afterwards —
the machine reported `discovering`. The Tasks view showed a constant
that described nothing, and a run that died still looked like it had
merely started.

A chat run genuinely plans and then executes, and both edges are legal
(`Discovering -> Planning`, `Planning -> Executing`), so the run now
records them before the first bridge snapshot is published. A run that
failed is now marked `Failed` (`Executing -> Failed` is also legal).
Both transitions are fail-open: a rejected transition is logged with
`tracing::warn!` and the run continues untouched.

**A successful run is deliberately left in `executing`.**
`Executing -> Completed` is *not* a legal edge - the only route to
`Completed` runs through `Testing` / `Verifying` / `ReadyForReview`,
and the desktop performs none of those stages. The only way to reach a
green state would be to walk that chain and fabricate phases the run
never went through, which is precisely what the roadmap forbids
("niemals automatisch COMPLETED setzen").

#### Correction: the vocabulary was never the problem

This section previously concluded that a finished desktop run "has no
honest terminal state in this vocabulary", and recommended adding a
terminal state meaning "ran the loop, no formal verification". That
conclusion was wrong, and building the recommended state would have been
the wrong fix.

Checked before changing the enum: **`TaskRunner` already reaches
`Completed`**, and `agent_loop.rs:3622` asserts it -
`machine_state_agrees_with_outcome_on_success` requires
`outcome.final_state == TaskState::Completed`. The vocabulary is
complete, and `ReadyForReview -> Completed` is legal because the runner
really does pass through review. It also names the skips honestly rather
than hiding them (`PhaseResult::advance(TaskState::ReadyForReview,
"verify-disabled")`, `agent_loop.rs:2437`) - the opposite of fabricating.

Adding an enum variant would have meant touching a type with 131
references in `task_state.rs`, 90 in `agent_loop.rs`, 46 in
`agent_wiring_v2.rs` and 37 in `agent_timeline.rs`, across roughly seven
exhaustive `match` sites - blind, with no compiler available. A missed
arm is a build break, and shipping non-compiling code is a far worse
outcome than the one it fixes.

**The real defect was one level up, and it was a false claim on screen.**
`TaskMachine.state` is the last phase *entered*; it was being rendered as
the run's *status*. With the engineering views mounted, a finished run
displayed `Lauf: executing`, which reads as still running. Two facts, now
two rows:

* `renderTasks` reports the run from `snap.run.finished_at_unix` -
  `beendet` / `läuft` - and keeps the machine phase on its own row as
  `Letzte Phase`. A run that *did* reach a real terminal state still
  reports that state, because that is a measurement and not an inference.
* The base surface clears "working" on `finished_at_unix` as well as on a
  terminal machine state. Relying on the machine alone left the spinner up
  on exactly the runs that succeeded, since those are the ones that stay
  `executing`.

The backend behaviour is unchanged and still deliberate: the desktop does
not claim `Completed` for work it did not verify. What changed is that the
surface no longer dresses that as a live run.

### 1e.2 P8 crash recovery cannot trigger in any shipped path (NOT FIXED)

The recovery *logic* in `task_state.rs` is complete and correct:

* `TaskMachine::load` detects `state.is_active()` and records a
  synthetic `Interrupted -> Paused` transition, sets `resume_target`,
  and sets `recovery_pending = true` / `interrupted_from = Some(from)`
  (`task_state.rs:1905-1927`).
* `agent_loop` refuses to run while a recovery is pending
  (`agent_loop.rs:1145`).
* Invariant M-5 keeps the two flags in sync; `clear_recovery` refuses
  unless the machine is `Paused`.
* Roughly a dozen unit tests cover the round trip.

What does not exist is the persistence that would trigger it. Traced
end to end:

* `TaskMachine::load` has **zero production callers** — every call site
  is inside a `#[cfg(test)] mod tests`.
* `RunnerConfig::checkpoint_dir` defaults to `None`, and the only place
  it is set to `Some` is `agent_loop.rs:3828`, inside the test module.
  `with_checkpoint_dir` has no callers at all.
* The one production `RunnerConfig` is
  `RunnerConfig::default().with_mission_gate_required(false)`
  (`real_pipeline.rs:678`, reached from the CLI).
* `save_checkpoint` opens with
  `let Some(dir) = &self.config.checkpoint_dir else { return; }`, so it
  returns on its first statement and writes nothing.
* `bootstrap.rs` does read `MILO_CHECKPOINT_DIR` and validate it as an
  absolute path, but the resolved value is only used for config
  printing and the config hash — never handed to `with_checkpoint_dir`.

So in a shipped binary: nothing is written, nothing is read, and
`recovery_pending` can never be true. A desktop crash mid-run leaves no
record at all; on restart the run is simply absent.

**There is a second, independent gate, and it is the one that matters for
the desktop.** `main.rs` contains **zero** references to `TaskRunner` or
`RunnerConfig`: the desktop builds its own `TaskMachine` and drives the
agent directly. So even if `with_checkpoint_dir` were wired tomorrow, no
desktop run would checkpoint, because the save lives inside `TaskRunner`,
not in the machine. `TaskRunner` is constructed only from `real_pipeline.rs`
(6 references) and `crates/cli/src/main.rs` (1) - the CLI path, which also
leaves `checkpoint_dir` at `None`.

That makes this two closed gates rather than one, and it is why the fix is
not "set `checkpoint_dir` somewhere". Reaching a desktop checkpoint means
the desktop has to persist its own machine across the run, which is a
feature rather than a wiring change: it needs a path, a write cadence, a
retention policy, and a decision about what a restored `executing` machine
means to a run that has since been edited underneath. None of that can be
written blind and none of it can be tested here.

**Scope, stated precisely: nothing claims this works.** Searched all three
UI surfaces for `Absturz`, `Wiederherstell`, `crash`, `resume`, `Checkpoint`
- **zero hits**. The recovery machinery is built, correct, and unwired; no
shipped surface advertises it. That makes this a maintenance liability in
the same family as the 53 unreachable modules in §1j, not a false claim to
a user.

**Why this was not wired.** Setting `checkpoint_dir` without also
adding a boot-time loader would be a new kind of placebo: files on disk
that look like persistence while recovery still never fires, which is
worse than writing nothing. Doing it properly needs three parts — set
the directory, save at run boundaries, and add a boot-time scan that
loads each checkpoint and surfaces pending recoveries. That touches the
run path and the boot path, which cannot be compiled or tested in this
pass, and a loader that wrongly reports a pending recovery would block
every subsequent run. It is left as a documented, precisely located gap.

The good news is that the design is already correct end to end and only
needs the wiring: once checkpoints exist, `load()` does the right thing
with no changes, and it cannot invent `Completed` — `Completed` is
terminal and `is_active()` excludes it, so a finished run is never
reported as interrupted.
## 1f. The credit system grants credits and never spends them

The 5% fee the product promises is real and exact. The *metering* that
would make credits mean anything does not exist.

**What works.** `CREDIT_FEE_BPS = 500` (5.00%), applied as
`(base_cents * 500).div_ceil(10_000)` — integer euro-cents, no float.
For every pack the fee lands on a whole cent (25/50/125/250/500). The
checkout uses Stripe `price_data` with an integer `unit_amount`, so the
charged amount cannot drift from the label. `confirm_and_grant` verifies
the live session is `paid`, derives the grant from the **known**
`Plan`/`CreditPack` rather than from session metadata (metadata is only
cross-checked, and a mismatch is refused rather than paid out), and
guards the grant with an idempotency check on `stripe:{session_id}`
taken under a mutation lock, with the network call deliberately outside
that lock.

**What is missing.** `billing::consume` exists at `billing.rs:430` and
is fully implemented — it bounds the amount, requires a reason, takes
the mutation lock, refuses when the balance is insufficient, and records
a transaction. It has **zero call sites in the workspace**. The only
occurrences of the word are its own definition and three comments that
describe the intended design ("`consume` (metered run)").

The desktop's only billing touch points are `billing_status` (read and
display), `billing_checkout`, `billing_confirm`, and one slash-command
handler. No run path reads `credits_micros` at all.

So a user can buy a pack, watch the balance appear in the footer, and it
never moves. Run cost *is* measured — the task machine tracks
`max_cost_micros` and the pump records `counters.cost_micros` — but that
number is never connected to the balance.

**Why it was not wired here.** `BillingState::default()` sets
`credits_micros: 0`, and `consume` is fail-closed. Wiring it into the
run path as designed would therefore block **every** run for every user
who has not bought credits — the app would be unusable out of the box.
Making it non-fail-closed instead lets a balance go negative, which is a
different product decision, not a bug fix. Which of those two is
correct is a product call, not one to make silently inside an
unverifiable pass.

Three coherent options, none of which is a free fix:

1. **Meter post-hoc, allow negative.** Charge `counters.cost_micros`
   after each run; the footer drifts down and can go below zero. Simple,
   no blocking, and it can owe money.
2. **Pre-flight gate with a grace balance.** Allow runs while
   `credits_micros` is under some floor, refuse above it. Needs a number
   chosen deliberately, and needs the floor surfaced in the UI.
3. **Free tier by default.** Give every account a starting balance so
   fail-closed metering does not brick a fresh install, then meter.

Whatever is chosen, `consume`'s contract ("the caller must surface the
error and stop the run") means the run path has to decide what
"stopping" looks like, and that decision belongs to whoever owns the
product.

**What was fixed, without choosing any of the three.** Metering stays
unwired, because that is a product call. But two *claims* about it were
false on screen, and those needed no decision:

* The `usage` event comment claimed the displayed cost "is the same figure
  the credits view charges" and that showing it "makes the number on the
  invoice checkable". There is no invoice and no charge — `consume` has
  no caller — so the comment asserted a mechanism that does not exist. It
  now says the figure is metered from real token and tool counts, is *not*
  billed, and does not reduce the balance.
* The credits view showed a balance a user has every reason to expect to
  fall as they run things, with nothing indicating that it only ever rises.
  It now carries one line: *"Der Guthabenstand wird durch Käufe verändert,
  nicht durch Läufe: eine Abrechnung pro Ausführung ist nicht verdrahtet."*

The second is the one that mattered. A measurement shown without saying it
is unbilled is not a neutral fact — next to a purchased balance it reads as
a deduction that has not happened yet.

Both are pinned by `fix-integrity-check.js`, which also walks every `.rs`
file in `crates/` and `apps/` and asserts there is still **no** caller of
`billing::consume` — so the moment someone wires metering, the check
fails and the wording has to be revisited rather than left to rot.
`fix-integrity-selftest.js` proves that guard fires on a synthetic caller,
and separately proves it does *not* fire on `reader.consume` or
`billing::grant`, which are not spends.
## 1g. Benchmarks: honest by construction, with one ordering bug (FIXED)

The benchmarks tab is the place most at risk of shipping invented
numbers, because a benchmark screen that shows nothing looks broken. It
does not take that shortcut. Audited, and it holds up:

* **Curated priors are separated from measurements at every level.** The
  backend returns `priors` (registry `coding_score` / `reasoning_score` /
  `security_score`) and `records` (real `BenchReport::load` from
  `.milo/bench/*.json`) as distinct keys.
* **The UI labels each one.** A model with no record renders
  `nicht gemessen`; a model's prior scores render with the caption
  `Prior aus dem Modellregister`; the footer states how many of N models
  have their own report.
* **Measured records sort above priors**, so the list cannot be led by an
  estimate.
* **Competitors are names only.** `BENCH_COMPETITORS` is
  `["cursor", "claude", "chatgpt", "grok"]` — plain strings, no score
  field exists to ship — documented as "no score is ever shipped for a
  system Milo did not run itself", and the payload carries
  `competitors_measured: false`. The UI renders each as `nicht gemessen`
  with the reason `Milo führt dazu keinen eigenen Lauf`, plus a hint that
  a comparison only becomes valid after a run with the same task,
  repository and budget.
* **The suite is shown without results**, so "which benchmark?" stays
  answerable without a single invented number.
* **Record-to-model matching is exact** (`r.model === model`), not
  substring, so a report can never be attributed to a neighbouring model.

### The bug that was there

Ordering. `bench_overview` returned records in whatever order they were
pushed, and the UI picks the **last** match for a model id. Those two
pushes come from different places: per-model files arrive sorted by
*filename*, and `.milo/bench_last.json` is appended afterwards
regardless of age. So `bench_last` won purely by being appended. In a
workspace holding both `gpt-5.6.json` and a `bench_last.json`, if the
per-model report was the newer of the two, the tab displayed the older
number as the result for that model.

`recorded_at` was present on every record the whole time. Nothing
ordered by it.

Fixed in the backend rather than the UI: `records` is now sorted by
`(recorded_at, model, source)` ascending before it is returned, which
makes "last match for this id" mean "newest measurement" as a documented
invariant of the collection instead of an accident of readdir order. The
UI is unchanged and needs no change; any future consumer of this command
gets the sane ordering for free.

### Latent oddity — since closed

An earlier revision of this file recorded that the UI ignored
`competitors_measured` and hardcoded `nicht gemessen`. That is no longer
true: the comparison block now reads the flag —
`data.competitors_measured ? 'siehe Report' : 'nicht gemessen'` — with
the reasoning recorded in the source: "A score for a system Milo did not
run itself would have to come from somewhere - reading the flag keeps the
claim owned by whoever can actually produce the evidence." The backend
already shipped the flag, so no backend change was needed.

The same split was applied more broadly: the bench view now separates
`Gemessen` (a real report, with its source and a
`recorded_at` timestamp), `Registerwerte` (each row captioned
`Prior aus dem Modellregister`), and `Nicht im Register` (orphan reports
listed under the id they were recorded with rather than dropped — e.g. an
overridden `MILO_DEEPSEEK_MODEL`). No section is called a leaderboard or
a ranking.

### The field rename that emptied every command bar (FOUND AND FIXED)

Recorded separately because it is the most consequential thing found late,
and because it was introduced by a good change.

The registry was extracted into `crates/core/src/command_registry.rs` and
reshaped from a string table into a typed one. `CommandEntry` is
`#[serde(rename_all = "camelCase")]` and carries:

    name, args, help, section, label, ok, reason?, needsArg

The UI still read `c.group` and keyed availability off the string
`"Unavailable"`. Since the rename `c.group` has been `undefined`, and it
failed in the two worst possible ways:

* `sectionsFor` groups by `c.group`, so no group ever matches,
  `orderedSections` returns nothing, and **`commandBarFor` returns null on
  every view** — every command bar on the surface rendered empty. No error,
  no warning, no failing check.
* `isStub` / `isStubCommand` were `c.group === 'Unavailable'`, so always
  false — the sixteen unavailable commands would have appeared in Ctrl+K
  as ordinary, enabled entries that answer `ok = false`.

The first is a feature that silently does nothing. The second is the exact
false capability claim this whole pass exists to remove.

**Why nothing caught it.** Every existing UI checker passed. They verify
invoke targets (`invoke-target-check.js`), argument casing, event payload
shapes, IPC response types. None of them looks at a registry field name,
because until now no field had been renamed.

**What the new contract makes better, not just different.** `section` is
the command's *real* home (`section: id.section().label()`) and
availability is a separate `ok` flag with a backend-owned `reason`. So a
stub now carries its natural section and is shown disabled **where it
belongs** — which is what an earlier comment in this document claimed and
could not deliver, because the old code overwrote the section with a magic
value and kept no record of the original. The `.cmd.off` rendering path,
previously unreachable, is now live. The UI follows:

    const isStub = (c) => !!c && c.ok === false;
    const g = c && c.section;
    // title and refusal notice both read c.reason, not c.help

`help` describes what a command *would* do; `reason` says why it will not
run, and the backend owns that sentence so the registry and the terminal
cannot disagree.

The palette and the command bars now deliberately differ, from one marking:
the palette omits an unavailable command (sixteen disabled rows are noise,
and `/help` names them), the bars show it disabled (a bar that silently
drops one looks complete when it is not). Both read `c.ok === false`.

*Superseded 22.10.2026.* There are no command bars any more — the
renderer is not in `ide-engineering.js` any more either. The two command
surfaces are the palette and the slash menu, and they still differ from
one marking: the palette omits an unavailable command (`ide.js:4775`), the
slash menu shows it dimmed with the backend's reason as its tooltip
(`ide.js:1201`–`1202`).

**`docs/verification/command-bar-check.js` guards the behaviour, not the
spelling.** A substring check would only prove the rename was typed. It
extracts the real source of `isStub`, `orderedSections`, `sectionsFor`,
`VIEW_SECTIONS` and `KNOWN_SECTION_ORDER` from the file, evaluates them,
and runs a registry shaped exactly like the serialised `CommandEntry` —
13 assertions covering routing, ordering, and that an unavailable command
lands in its own section disabled rather than vanishing. It includes a
**regression witness**: fed the old `group`-shaped registry it must produce
zero groups, which is the precise shape of the bug.

Proven non-vacuous by reverting `c.section` to `c.group` in the real file
(hash-verified round trip): the check fails with `chat gets groups <- []`.
An earlier version of it passed while being broken — `KNOWN_SECTION_ORDER`
had to be pulled in too, or `orderedSections` throws a `ReferenceError`
instead of returning a wrong answer, and a crash reads as "detected" if
nobody checks the assertion names.

**An earlier version of it passed while being broken** — `KNOWN_SECTION_ORDER`
had to be pulled in too, or `orderedSections` throws a `ReferenceError`
instead of returning a wrong answer, and a crash reads as "detected" if
nobody checks the assertion names.

Three false alarms were produced and caught in this pass, all by reading
the context rather than trusting a count:

* *"67 defined / 66 registered"* — `#[tauri::command]` appears in a
  **comment** at `main.rs:2366`, in prose explaining why `list_commands` is
  async. All 66 commands were defined and all 66 registered, exactly. The
  guard now pairs each attribute with the `fn` it decorates, which a
  mention in prose cannot satisfy. `productionSection` from
  `lib/rustsrc.js` was tried first and is the wrong tool: it left that
  comment intact *and* mangled `https://api.stripe.com`, so it is neither
  complete nor safe on this file.
* *"no module file lacks a declaration: command_registry"* — true at the
  time, in-progress work in another session, resolved without intervention
  (§ below).
* *"the module claims a stub gets a button it never gets"* — a real false
  comment, since corrected.

`fix-integrity-check.js` additionally pins the contract across the
language boundary in seven guards, because the failure mode is a silent
one on both sides.

## 1h. The Plugins tab reports extension capabilities that never take effect`plugins_status` is honest about what it reads — real
`SkillRegistry` from `.milo/skills`, real `ExtensionRegistry` from
`.milo/extensions`, real counts, versions, warnings and `dirs_scanned`.
The problem is one level down: what a manifest *declares* is never
applied to a run.

**Skills are inventory only.** `SkillRegistry::load` is called from two
places: the `/skills` slash command (`main.rs:4812`, which lists packs)
and `plugins_status`. No skill body is ever injected. The agent's
system prompt comes from `default_system_prompt()` or the context
compiler (`agent.rs:1258`, `agent_wiring_v2.rs:1711`); nothing in either
path consults a skill registry. A skill pack is listed, never used.

**Extensions are declared but unenforced.** `extension.rs` is one of the
most carefully validated files in the workspace — `extra_writable` is
rejected for traversal, absolute paths, UNC, drive letters and reserved
device names; `extra_commands` must be a bare name, never a path or a
shell string; there are per-field length caps, count caps and dedup. All
of that validation runs. None of it is consumed:

* `ExtensionRegistry::extra_commands()` and `.extra_writable()` are
  called only from `extension.rs` itself.
* `hooks::specs_from_manifest` — the one bridge from a manifest to a
  runnable `HookSpec` — has **zero callers in the workspace**.
* No `HookRunner` is ever constructed. `hooks.rs` has **no reference at
  all from outside itself**; the whole subsystem is fully built and
  completely unwired.
* The only external consumer of `extra_writable` is
  `sandbox/macos.rs:255`, which is a test.

**What the user sees.** The Plugins tab renders each extension as
`version · N Regeln · hooks · author`, where `hooks` is true whenever the
manifest declares a `before_write`, `after_write` or `before_commit`
hook. So the tab tells the user their extension has hooks — and no hook
can ever fire. That is a false capability claim, and the roadmap's rule
about placeholders applies to claims as much as to buttons.

**Fixed in the backend, not the UI.** `plugins_status` now also returns
`hooks_enforced: false` beside `hooks`. The two are different facts and
belong in different fields: `hooks` means *declared*, `hooks_enforced`
means *actually wired*. The flag is additive, so the current UI is
unaffected — it ignores a field it does not read.

**Adopted in the UI, and symmetric with the rule count.** `renderPlugins`
now reads:

```js
if (e.rules) bits.push(e.rules + ' Regeln' + (e.rules_enforced ? '' : ' (nicht aktiv)'));
if (e.hooks) bits.push('hooks' + (e.hooks_enforced ? '' : ' (nicht aktiv)'));
```

Note the shape of the first line versus the obvious one. The earlier code
was `if (e.hooks_enforced) bits.push('hooks')` — it printed `hooks` only
when they *worked*, which satisfies the letter of "do not claim an inert
capability" by making the claim **disappear** instead. A user whose
extension declares hooks then sees no mention of them at all, which is a
different kind of false statement: it hides a capability their manifest
asked for and reports nothing about it. Gating on *declared* and marking
*inert* is the honest form, and it matches how the rule count already reads.

`docs/verification/fix-integrity-check.js` pins the exact line, and
`fix-integrity-selftest.js` mutates it back to the disappearing form to
prove the guard fires.

**Verified, not assumed.** All 13 `HookRunner::new` call sites are inside
`hooks.rs`'s test module. `main.rs` mentions the subsystem on exactly two
lines, both of them the comment explaining that it is unwired. So "no
`HookRunner` is ever constructed" is still true after this pass.

**Why the subsystem was not wired here.** Turning this on means running
extension-authored subprocesses at file-write time — `HookRunner::run`
spawns each spec through a shared permit budget with a timeout and a
captured exit code. That is a security change to the write path, the one
place where this product's guarantees live, and it cannot be compiled or
tested in this pass. A hook that fires where it should not, or fails to
fire where it should, is worse than an obviously inert feature. The safe
order is: label it honestly first (done), then wire it behind tests.

`extra_commands` and `extra_writable` are returned by the backend but
not rendered by the current UI, so they make no visible claim yet. They
are listed here because the day they *are* rendered they must say the
same thing `hooks` now says.
## 1i. MCP tools are real, consent-gated, and policy-gated — with one subtlety worth knowing

Audited because it was the next likely placebo: the Tools tab lists MCP
servers, and `ToolContext` has no MCP field in it. That looked like a
dead end. It is not. Two wrong inferences later, the integration is
sound:

* **The agent really holds the manager.** `agent.mcp` is set at
  `main.rs:1355`, and `agent.rs:1888` appends `to_tool_defs(&mcp_tools)`
  to the tool list sent to the model. The model is therefore *told* the
  tools exist, and can emit calls for them.
* **A model call really dispatches.** `agent.rs:2302` turns a matching
  call into `CallKind::Mcp { name, args }`, and `agent.rs:2681` calls
  `McpManager::call`, which is a real request to the real server.
* **Consent happens first.** Before the call is queued, `agent.rs:2232`
  checks `self.policy.exec`; in `AutoDeny` it records a
  `ConsentAutoDenied`, otherwise it emits `ConsentRequired` and blocks on
  `wait_for_consent`. A denial becomes `CallKind::Denied` and never
  reaches the server. Malformed arguments become `TranslateError`
  rather than a dispatched `{}` call — an explicit fail-closed note.

### The subtlety: every MCP tool collapses to one policy value

MCP calls are surfaced to the consent and policy layers as a **synthetic**
`ToolCall::RunCommand { cmd: "mcp", args: [tool_name] }`. That is what
makes them gateable at all — `policy_decision_for` takes a `&ToolCall` —
but it has a consequence for the rights editor.

`tool_policy_target` maps `RunCommand { cmd }` to
`(RuleKind::Commands, cmd)`. For an MCP call the `cmd` is always the
literal string `"mcp"`, whatever the tool is called. So:

* Denying `commands` denies **every** MCP tool at once. There is no way
  to deny one MCP tool and allow another.
* Allowing `commands` with a narrow pattern — say only `cargo` — denies
  **all** MCP tools, because the value being matched is `"mcp"`, which
  `cargo` does not match.
* The per-tool name is visible in `args`, but `tool_policy_target`
  discards it.

The same collapsing applies to `RunTest`, which is mapped to
`(Commands, "test")` — so a test run needs the commands pattern `test`,
not `commands`.

None of this is a bug; it is the honest consequence of representing an
MCP call as a command. But it is the kind of thing a user will read as
a bug, so it belongs here. If per-tool MCP rights are ever wanted, the
change is to give `tool_policy_target` a real MCP arm and to stop
collapsing the name into `"mcp"` — which means adding an MCP variant to
`ToolCall` and keeping the real name through consent.
## 1j. 1.8 MB of core is declared public and reaches no product path

Found by generalising the two "built but unwired" findings above
(§1h hooks, §1i-adjacent extension capabilities) into a systematic sweep:
every module in `crates/core/src`, counted for external references.

**28 modules totalling 1,769 KB — 18.8% of `crates/core/src` — have
zero references from any other file in the workspace.** They are all
`pub mod` in `lib.rs`, all compile, all ship in the crate. By size:

`cloud_agents` 136 KB, `forensics` 96, `autonomy_quality` 90,
`microvm_firecracker` 88, `semantic_diff` 87, `replay` 85, `model_policy`
79, `preferences` 75, `enterprise` 75, `fuzzing` 74, `model_fallback`
71, `model_ensemble` 69, `model_adapter` 68, `taint` 65,
`software_simulation` 64, `fusion_search` 56, `secret_broker` 56,
`git_history` 54, `model_consensus` 51, `parallel_agents` 49,
`browser_isolation` 47, `mcp_isolation` 47, `model_benchmark` 44,
`test_generator` 38, `sre_deployment_hook` 32, `model_latency` 31,
`network_boundary` 22, `policy_simulator` 21.

Nearby but *not* in the set, because they do have a consumer:
`business_compiler` 152 KB (`main.rs`), `invariants` 117 KB
(`agent.rs`), `task_supervisor` 105 KB, `repair_loop` 88 KB,
`model_registry` 84 KB, `memory` 81 KB (`agent.rs`).

The scan was validated against a control group — `team_policy` 28 refs,
`task_state` 18, `memory` 1, `invariants` 2 — so a zero is a real zero
and not a matching bug.

### Correction: this list was incomplete, and why

The repository's own tooling — `docs/verification/unwired-modules.js` —
reports **34** unreachable modules and **21%** of `crates/core/src` by
volume, with 1,619 public items inside them. That is the authoritative
number; the 28-module list first written here was my own sweep and it
**under-reported by six**: `hooks`, `policy`, `agent_md`, `auth`,
`feasibility`, `router`. All six verified at zero case-sensitive,
comment-excluded code references.

The cause was mine, twice over:

* PowerShell's regex is **case-insensitive by default**. The sweep
  searched for ``\bhooks::`` and `extension.rs:333`'s `Hooks::default()`
  matched it, so `hooks` scored one reference and was classified wired.
* The sweep counted **my own explanatory comment** in `main.rs`, which
  names `hooks::specs_from_manifest` precisely to warn that nothing calls
  it. Documentation of an absence is not a use of the thing.

Neither is exotic, and both were invisible because the result was
*plausible* rather than absurd. The independent tool found them; the
lesson is to prefer the repo's own verifier over an ad-hoc sweep, and to
match case-sensitively.

`hooks` matters beyond the count. It means §1h's finding is stronger than
stated: the extension hook subsystem is not merely unwired *from the
extension loader* — it is referenced by nothing at all. `HookRunner` has
no constructor call anywhere in the workspace.
### The direct-reference count is not the real number: 53, not 34

`docs/verification/reachability-check.js` (added in this pass) walks
the module graph instead of counting references, and the number is
considerably worse than §1j's 28 or `unwired-modules.js`'s 34:

    139 modules, 52 roots, 86 reachable, 53 unreachable

Of those 53, **20 reference nothing at all**, and **33 have outgoing
references and are still unreachable**. That second group is the
important one: a module like `model_registry` has four real
`model_registry::` references, all inside `model_adapter` — which nothing
in production reaches. A per-file reference count sees four references and
calls it wired. Nothing reachable points at it, so it is dead at two hops
out. The same holds for `model_consensus`, `issue_to_pr`, `injection_suite`,
`completion_gate`, `escape_suite`, `worktree`, `task_supervisor` and 25
others.

This is a category neither the earlier sweep nor the repo's script
computes, and it is the one that survives review: a module with
references is not obviously a module nobody uses.

**The tool is validated, not asserted.** Spot-checking `content_trust`
against reality: outside its own file the only hits are the `lib.rs`
declaration and comments — including `threat_model.rs:988`, which states
that `content_trust::classify` "remains unwired outside its own" module.
The codebase already knew. The graph agrees.

Its own limits are documented in the file and they bias the result toward
calling things **alive**: `cfg` attributes are not evaluated, and macros
are not expanded. So 53 is a conservative floor for dead code, not a
ceiling. Two methodology bugs were found and fixed while writing it —
most importantly, treating every `pub mod X;` in `lib.rs` as a root, which
makes every module reachable and the analysis vacuous. Declaring a module
is not using it.

**A consequence for this pass's own work.** `content_trust` is
unreachable, so the UTF-8 boundary-panic fix described in §1b protects
no production path today. It is still correct and still worth keeping —
dead code that is wrong is still wrong, and the module is clearly meant
to be wired — but its user-facing value is currently zero, and anyone
reading §1b as a shipped safety fix should know that.
### Cross-validation: the two tools agree, mine finds 19 more

`unwired-modules.js` reports 21% unreachable. Measuring its own 34
listed modules by volume gives **19.2%** — the missing 1.8 points are the
four entries its own output truncates as "and 4 more". So that script's
number is sound.

The graph walk gives **31.4%**. The difference is exactly the **19
modules a direct-reference count cannot see**, and they account for
precisely the 12.3-point gap:

    assumption_ledger, browser_agent, cli, completion_gate, content_trust,
    escape_suite, injection_suite, issue_to_pr, model_council, model_health,
    model_profiles, model_registry, model_router, mutation, network_boundary,
    preferences, task_supervisor, test_orchestrator, worktree

Two independently-written tools, same conclusion, and the delta is fully
accounted for — which is the only reason to believe either. It also
states the scope honestly: the direct count is *not wrong*, it answers a
narrower question. Neither figure is a defect count; they are the size
of the direct and the transitive problem.
### The 53 are a maintenance problem, not a truthfulness problem

Worth separating, because the two call for different responses.

Cross-checking all 53 against `ide.js`, `ide.html` and
`ide-engineering.js`: **none is surfaced.** A first pass produced six
apparent hits — `auth`, `cli`, `hooks`, `mutation`, `policy`, `router` —
and every one is a substring artefact. `cli` matched **"click" forty
times** in DOM event handlers; `auth` matched "Author" and
"authorization_refused"; `hooks` matched this pass's own
`hooks_enforced` field name; `router` and `mutation` appear in English
comments. Matching a module name as a bare substring against arbitrary
source is worthless — the correction is to read the context.

So no shipped surface advertises a capability the graph shows is
unreachable. The 53 are dead weight in the build and a maintenance
liability — they cost compile time, invite edits nothing tests, and make
"is this wired?" harder to answer — but they are not a false claim to a
user. That is a materially better position than the placebo findings in
§1c to §1h, and it is worth stating precisely rather than letting the raw
count imply otherwise.
### Why nobody noticed

Every one of these modules carries its own substantial test suite:
`autonomy_quality` 78 tests, `cloud_agents` 77, `semantic_diff` 66,
`model_adapter` 61, `taint` 62, `model_policy` 58, `preferences` 57,
`fuzzing` 48, `model_ensemble` 46, `forensics` 45, `secret_broker` 44,
`replay` 49, `enterprise` 35, `model_fallback` 33,
`microvm_firecracker` 31, `model_benchmark` 18. Several hundred tests,
all green, all exercising the module against itself.

This is the same failure mode as the crash-recovery gap in §1e.2: the
`task_state` recovery tests write their own temp file, which is precisely
the step production never performs. A module that tests itself in
isolation cannot detect that nothing calls it. **A green `cargo test`
is not evidence of integration.**

### What this does *not* mean

It is not a false claim, and the honest checks came back clean:

* **Not advertised in the UI.** None of the 28 appears in `ide.js`.
* **Not falsely claimed in `STATUS.md`.** All 25 that are named are
  described descriptively (module inventories, a `cargo test` filter
  list, "Trajectory-Replay bewusst roh"). No `PROVEN` claim attaches to
  any of them.
* **`lib.rs` does not present them as pipeline stages.** It describes
  them in place, e.g. `microvm_firecracker.rs` "is the Firecracker API
  client that drives the process spawned by `microvm_orchestrator.rs`".

A library legitimately holds surface it does not yet expose. The problem
is narrower and worth writing down: **`pub mod` is not evidence of
integration**, and a future contributor who builds a UI over
`milo_core::forensics` or `milo_core::enterprise` will find a complete,
well-tested API that no product path calls. Either wire it or say it is
unwired — the one thing to avoid is a panel that renders its output and
implies the rest of the system uses it.

### One name collision worth knowing

`replay` means two unrelated things. The CLI's `/replay` subcommand
(`cmd_replay`, `cli/src/lib.rs:2654`) is real and wired, and replays the
**trajectory log** via `TrajectoryLog::replay()` against `trajectory.db`.
It does **not** touch `core/src/replay.rs` — the 85 KB deterministic
engine-replay module, which is unwired. `STATUS.md`'s "agent surfaces
wired: … replay" refers to the CLI subcommand, which is accurate. Do not
read it as evidence that `core/src/replay.rs` ships.
## 1k. Regression tests added for the two newest fixes (not executed)

Both fixes were extraction-friendly, so each now carries coverage of the
property it rests on. **Neither has been run** — this pass is not
permitted to execute cargo — so they are written, not verified.

**Capability honesty** (`crates/core/src/agent.rs`, 3 tests):

* `unconfigured_capabilities_are_reported` — the shape a shipped surface
  builds yields exactly `who_calls`, `impact_of`, `memory_write`.
* `reported_capabilities_are_real_advertised_tool_names` — pins those
  names against `standard_tools()`. If the advertised list is ever
  renamed, the filter would silently stop matching and the original
  defect would return with no test failing.
* `filter_removes_exactly_the_unavailable_tools` — the fail-safe
  property: the filter must *partition* the advertised list, remove each
  blocked name exactly once, and keep `read_file`, `write_file`,
  `git_status` and `run_command`. A bug here would hide a working tool.

**Fail-closed rights** (`apps/desktop/src-tauri/src/main.rs`, 4 tests):
the deny-building loop was extracted from `workspace_rights_set` into
`rights_default_denies(covered) -> (labels, rules)` purely so this could
be tested directly; the command's behaviour is unchanged and `defaulted`
still feeds the rule cap, the audit entry and the `defaulted_denied`
response field.

* `rights_default_denies_covers_every_unset_kind` — nothing configured
  yields one deny per kind.
* `rights_default_denies_excludes_what_was_chosen` — a kind the user
  chose is never overridden by a default.
* `rights_default_denies_is_a_partition` — for **every** subset size,
  covered + defaulted equals the full kind set with no duplicates. This
  is the property that catches both a missing deny and a doubled one.
* `rights_default_denies_are_deny_not_allow` — direction matters as much
  as coverage: a default that accidentally read `Allow` would hand out
  every capability the user did not grant.

Run with:

```powershell
cargo test -p milo-core --locked capabilities
cargo test -p milo-desktop --locked rights_default_denies
```
## 1l. Compile-risk review of this pass's own changes

Nothing here has been compiled. The closest available substitute is
checking that every type, derive and signature the new code touches
actually exists with the shape the code assumes. Every item below was
verified by reading the declaration, not inferred.

**`rights_default_denies` and its four tests**

* `RuleKind::all() -> &'static [RuleKind]` (`team_policy.rs:240`) — so
  `.to_vec()` in the tests and `for kind in RuleKind::all()` both hold,
  and the iterator yields `&'static RuleKind`.
* `RuleKind::label() -> &'static str` (`team_policy.rs:227`). Worth
  noting there are three `label()` methods in that file with different
  return types (`String` at 118, `&'static str` at 161 and 201 and 227);
  the function returns `Vec<&'static str>`, so it has to be the 227 one.
  Confirmed by reading the enclosing `impl RuleKind`.
* `RuleKind` derives `Debug, Clone, Copy, PartialEq, Eq, Ord` — covers
  `*kind`, `assert_ne!`, and `.copied()`.
* `RuleEffect` derives `Debug, Clone, Copy, PartialEq, Eq` — covers
  `assert_eq!(r.effect, RuleEffect::Deny)`.
* `Rule` exposes `pub kind` and `pub effect`, so the tests can read them.
* `Rule::new(id, kind, effect, pattern)` takes `impl Into<String>` for
  id and pattern; the call passes a `String` and `RIGHTS_CATCH_ALL`.

**`unavailable_capabilities`, the tool filter and the prompt note**

* `&self` method called from `run(&mut self)` reborrows immutably and the
  returned `Vec<&'static str>` owns nothing borrowed from `self`, so no
  borrow spans the closure passed to `Vec::retain`.
* `blocked.iter().any(|b| b == n)` compares `&&'static str` against
  `&String` — this is the one comparison I would have got wrong by
  inspection, so it is written as `n: &str` from `as_str()` and matched
  with `*b == name` rather than relying on `PartialEq` across types.
* `Message::system(format!(...))` — `format!` yields `String`, and the
  constructor takes `impl Into<String>`.

**No conflict with the concurrent session.** `main.rs` was rewritten by
the other session at 05:40 after these edits; all ten of this pass's
`main.rs` changes are still present and the extracted
`rights_default_denies` is intact and still called.

This is static review, not compilation. It narrows the risk; it does not
close it.
## 2. Backend verification performed (static only)

* 66 commands defined, 66 registered, none orphaned.
* Brace, paren and bracket counts balanced across the whole file.
* Every `invoke('…')` in both frontend files resolves to a registered
  command (51 targets).
* Both frontend files parse.

### Added in this stretch

* `main.rs`: 1483/1483 braces, 4615/4615 parens, BOM-free, zero
  mojibake, 66/66 commands.
* `tracing::warn!` — the new transition-failure logs use the
  fully-qualified form, matching all 11 existing log sites in the file.
  A bare `warn!` would not have compiled here, which `node`-style
  syntax balance checks do not catch.
* The task-machine transitions were checked against
  `is_valid_transition` before being written: `Discovering -> Planning`,
  `Planning -> Executing` and `Executing -> Failed` are all permitted.
  `Executing -> Completed` is **not**, which is why a successful run is
  left in `executing` on purpose.
* Checked that a transition with an empty `TicketRef` is safe:
  invariant M-6 (`task_state.rs:1361`) explicitly `continue`s on
  `t.ticket.is_empty()`, so an unticketed transition neither trips the
  invariant suite now nor would it on a future reload.
* `agent_wiring_v2` balanced after making the decision function public.
* Benchmark record ordering fixed in `bench_overview` (see §1g).
* **The default system prompt instructed the model to call tools that do
  not exist** (fixed). `default_system_prompt()` makes four capability
  claims. Two are false on every shipped surface:

  | Claim | True? |
  |---|---|
  | "Before editing a symbol, use `who_calls` / `impact_of`" | **No** — needs `symbol_graph`, never set |
  | "Use `memory_write` to record decisions, constraints, and preferences" | **No** — needs `memory`, never set |
  | "After every file write or edit, the system runs the project's test runner" | Yes — `auto_test` defaults `true`, and `snapshot_for_run` preserves it |
  | "After every file write or edit, the system asks the language server for diagnostics" | Yes — the desktop sets `agent.lsp` |

  The first is phrased as a **mandatory step** ("Before editing a
  symbol, use …"), which is the worst case: it actively induces the call
  the agent then refuses. Filtering the tool list alone would have left
  the prompt still demanding them, so both halves are fixed together.

  `unavailable_capabilities()` is now the single source: `run` appends a
  short system block naming the absent tools and telling the model not to
  call them, and `tools_json.retain` drops their definitions. One list, so
  the advertisement and the instruction cannot drift apart. Execution
  behaviour is untouched — a call that still arrives fails loudly with a
  typed error.
* **The agent advertised three tools that cannot work on any surface.**
  `standard_tools()` (`llm.rs:813`) is a static list of all 22 tools the
  protocol knows, sent to the model unconditionally
  (`agent.rs:1973`). Three of them are backed by optional fields that no
  shipped surface ever sets: `memory_write` needs `Agent.memory`,
  `impact_of` and `who_calls` need `Agent.symbol_graph`. The builders
  `with_memory` and `with_symbol_graph` exist, and **neither is called
  from the desktop or the CLI** — the only `with_symbol_graph` callers are
  inside `fusion_search.rs`, which is itself one of the unwired modules
  in §1j. (The other `with_memory` hits are unrelated: a subprocess
  memory-MiB limit in `commands.rs` and `cloud_agents.rs`.)

  The result was that every run told the model it could remember
  something and trace symbol references, and every such call could only
  return `"memory not configured"` or `"symbol graph not available"`.
  The agent then burned turns rediscovering that on each run.

  Execution already failed loudly and correctly; that behaviour is
  unchanged. What was wrong was the advertisement — a false statement
  about this agent's capabilities. `tools_json` is now filtered by the
  agent's own configured fields before it is sent, so the model is only
  offered what it can actually do. Fail-safe by construction: an
  unrecognised entry is left in place, so a mistake here degrades to
  today's behaviour (a tool that errors at call time) and can never make
  a working tool disappear. The filter is per-agent-instance, so a
  surface that later wires memory or the symbol graph gets the tools back
  automatically. It also makes `tools_json.len()` — which feeds
  `Router::classify` — an honest count.
* TTS slot race fixed in `tts_speak`. Cancel-then-store used to be two
  separate lock acquisitions: `tts_stop_inner().await`, then
  `*voice_slot().lock().await = Some(handle)`. Two runs completing at
  once — which the per-tab parallel work in §3.4 makes ordinary — could
  both stop the empty slot, both spawn a child, and both store, the
  second overwriting the first's handle. Both would then speak while
  `tts_stop` only knew the last one, so the speaker control could not
  silence the other. Abort, spawn and store now happen under a single
  `voice_slot` guard. Verified no re-entrancy: `tts_stop_inner` is only
  called from the empty-payload branch (before the guard is taken) and
  from the separate `tts_stop` command.

### Audited and found already correct — no change made

Recording these because "no bug found" is a result worth having:

* **Review API (roadmap P0).** `REVIEW_FILE_NAME` is defined exactly
  once, in `crates/core/src/review.rs`. `canonical_queue_path()` is the
  single path convention, used at 17 call sites across core, CLI and
  the desktop shell. The only inlined `"reviews.json"` strings are in
  `tempfile` tests writing a flat temp file, which is not a workspace
  path. `ReviewArgs`/`cmd_review` are a thin CLI shim;
  `confirm_review_exec` is the same dispatcher. `review_api_contract()`
  states the rule in code. No second queue implementation exists.
* **Path-traversal boundary (roadmap P3).** All eight file-touching IPC
  handlers (`read`/`write`/`create_file`/`create_dir`/`delete`/
  `rename`/`list_dir_tree`/`lsp_diagnostics`) route through
  `tools::safe_join`, which refuses NUL, control characters, tilde
  expansion, absolute paths, UNC, `\\?\` extended-length, drive
  letters, `..`, dot-only components (`...`, `....`) and reserved
  Windows device names — then re-checks containment as defence in
  depth. Every one of them *also* calls the symlink guard, because
  `safe_join` is purely lexical and a planted symlink defeats it.
* **Voice (roadmap: dictation and speech out).** Audited, and real on
  every platform. `speak` normalises, truncates to `MAX_TTS_CHARS` and
  runs under a wall-clock timeout; Windows drives
  `System.Speech` through a single-quoted PowerShell script, macOS uses
  `say`, Linux picks between espeak-ng / espeak / spd-say / festival /
  flite, and anything else returns a typed error. Every backend is
  spawned with `kill_on_drop(true)`, which is what makes `tts_stop`'s
  `abort()` genuinely kill the child rather than merely detach it.
  `ps_quote` doubles single quotes and deliberately leaves `$` and
  backtick alone, with a regression test for the earlier bug where they
  were escaped and the spoken text was corrupted.
  Input is honest too: macOS `probe_input()` returns `false` and
  `listen()` returns a typed "no offline recognizer is bundled" error
  instead of pretending; `listen()` never returns an empty string as a
  success. One concurrency bug found and fixed — see §2.
* **MCP (Tools tab).** Real and gated — audited in §1i. Tools are
  advertised to the model, dispatched to the live server, consent-gated
  before dispatch, and decided by team policy through the synthetic
  `RunCommand{cmd:"mcp"}` the agent uses to represent them. Note that
  every MCP tool collapses to the single policy value `"mcp"`, so
  commands rights cannot distinguish one MCP tool from another.
* **Command registry honesty (roadmap P0/P6).** Audited end to end and
  it holds. The registry now lives in
  `crates/core/src/command_registry.rs` as one table with an explicit
  `ok` + `reason` per entry, and `list_commands` returns it verbatim —
  no literal, no stamping pass. A stub lands in the `Unavailable`
  section and keeps its caption so it stays findable without implying it
  can run. Availability travels as **data**, not as a suffix in the help
  text, so rewording a description cannot silently re-enable a stub.
  `command_registry_stays_honest` asserts the partition (41 declared =
  33 real + 8 stub) and fails if the lists drift;
  `every_stub_carries_its_own_reason` and
  `every_live_command_belongs_to_a_routed_section` cover the two ways a
  row could otherwise lie.

  A static cross-check corroborated it: every one of the **33 real
  commands has a dispatch path**, so no button is a no-op. Commands that
  take an argument are dispatched by `strip_prefix` rather than a `=>`
  arm — `/model` is the clearest case, handled at `main.rs:5006` — so a
  naive "`=>` arm" search reports a false gap there.

  The 8 stubs *do* have dispatch arms, and that is the design rather than
  a stale marker: they are dispatched precisely so they can answer
  `ok = false` with a reason, instead of being absent and silently
  unknown. (The counts here were 25 real + 16 stub when this pass ran;
  `/memory` was promoted since — `command_registry.rs:439`.)
* **Benchmarks (roadmap: no invented numbers).** Audited end to end in
  §1g and found honest by construction — priors and measurements are
  separate keys, the UI labels each, competitors are names only with
  `competitors_measured: false`, and the suite ships without results. One
  ordering bug was found and fixed there.
* **Credit economics (roadmap: 5% fee).** `CREDIT_FEE_BPS = 500` applied
  as `(base_cents * 500).div_ceil(10_000)`, integer euro-cents; every
  pack's fee is a whole cent. Stripe `price_data` uses an integer
  `unit_amount`, so the charged amount cannot drift from the label.
  `confirm_and_grant` derives the grant from the known pack rather than
  session metadata and refuses on mismatch. The *metering* is missing —
  see §1f.
* **State machine (roadmap P0 §3.3).** `is_valid_transition` allows
  `Completed -> RolledBack` and `Failed -> RolledBack` as the only
  terminal exits; `RolledBack` admits nothing; every other terminal
  exit returns `MachineError::TerminalState`. `is_rollback_allowed` and
  `is_forbidden_terminal_exit` name the rule explicitly.
* **`unwrap`/`expect` policy.** The desktop shell has exactly one in
  production code: `.expect("error while running Milo")` on Tauri's
  `Builder::run`, which is the standard idiom and cannot be recovered
  from. Every other one is inside `#[cfg(test)]`.
* **Encoding.** A PowerShell `Get-Content`/`Set-Content` round-trip in
  this pass read the UTF-8 frontend as CP1252 and wrote it back,
  mangling all 54 umlauts and adding a BOM — while `node --check`
  still passed, because the damage was in string content. Reversed
  deterministically and verified byte-level. **Worth knowing:
  `node --check` does not catch encoding damage.** All touched files
  are now BOM-free with zero mojibake.

## 3. The UI

### 3.1 A second session is active on this repository

`apps/desktop/ui/ide.{html,css,js}` are being written by **more than one
agent**. Four complete UI implementations from this pass were overwritten
within minutes; at one point all three files, including the JS, were
replaced. Process inspection shows several `OpenCode` processes and
**active `cargo`/`rustc` builds** (started 02:45, 03:00, 03:06, 03:11 —
during this pass).

That last point matters independently: this run was explicitly told not
to execute cargo build/test, and another session is doing exactly that
concurrently. Two cargo invocations against one `target/` contend on the
lock at best and interleave stale artefacts at worst.

The other session is not hostile — it adopted this pass's backend
contract wholesale (`chatId` on every call, `reviewId` casing, the
per-chat run slot, `chat_running`, `tts_stop`, `workspace_rights_set`).
It is building on the same target with a different visual design.

**One implementation has to win before the UI can be finished.**

### 3.2 What landed regardless

Because a rewrite loses the race, the additions were made in a **new
file that nothing else touches**:

* `apps/desktop/ui/ide-engineering.js` — a self-contained module holding
  the command-bar renderer, five read-only run views (Aufgaben,
  Änderungen, Prüfung, Nachweise, Sicherheit) and the terminal.
  `ide.js` hooks it in with three lines.
  *(22.10.2026: the command-bar renderer is no longer in this file — it
  renders panels only; see the Stand note at the top of this document.)*

If the other session's rewrite lands, `ide-engineering.js` survives and
re-hooking is a one-line change.

### 3.3 Command buttons ("buttons instead of commands")

**Superseded 22.10.2026 — read this as history.** The section described a
state that no longer exists in two ways. The flag was flipped long ago
(`MOUNT_ENGINEERING_VIEWS = true`, `ide.js:5866`), and the module is
mounted inside a `try`/`catch` (`ide.js:6031`–`6049`). And the
command-bar renderer itself is gone from `ide-engineering.js` — the module
renders panels, and it says so in its own header (`ide-engineering.js:13`):
"There is no command bar. The commands are reached from the palette
(Ctrl+K) and from the slash menu (/) in the composer." The `.cmdbar`
classes in `ide-engineering.css` are dead CSS; no JavaScript renders
them.

So the requirement "buttons instead of commands" is met a different way
than the table below proposes: not as a per-view button bar, but as the
two surfaces that exist — the palette (`Ctrl+K`, a flat launcher list of
the 33 live commands plus the views and actions) and the slash menu (`/`,
grouped by the section the backend sent, with the 8 stubs dimmed and
carrying the backend's reason as their tooltip). There is deliberately no
row of buttons across the top of a page: a strip of controls on a page
that has nothing to do with them was the loudest of three ways to reach
the same commands, and it was removed rather than kept.

What follows is what the section said while the renderer was still being
written; it is kept because it records how the decision was reached.

**These are built and NOT switched on.** The requirement is therefore
still unmet, and the live UI still forces you to remember slash commands
through the Ctrl+K palette. Read this section as a description of what is
ready to mount, not as a description of the running product.

`list_commands` is consumed in exactly two places: the Ctrl+K palette,
and — once mounted — a per-view button bar generated from the same
registry, filtered by the registry's own `group`:

| View | Sections |
|---|---|
| Chat | Session, Plan, Changes, Quality, Security |
| Aufgaben | Session, Quality |
| Änderungen | Changes |
| Dateien | Inventory |
| Prüfung / Nachweise | Quality |
| Sicherheit | Security |
| Setup | System, Inventory |
| Modelle | System |

Commands needing an argument prefill the composer instead of opening a
second editor. Commands marked `(unavailable in this build)` render
disabled and struck through with the backend's own reason as the title
— visible, never silently dropped.
*(22.10.2026: the `(unavailable in this build)` suffix is gone; availability
is the `ok` field with the `reason` the backend owns, and the slash menu
dims the stub and puts the reason in its tooltip - `ide.js:1201`–`1202`.)*

**To switch it on, one character:**

```js
// apps/desktop/ui/ide.js:2671
const MOUNT_ENGINEERING_VIEWS = true;
```

That flag is a deliberate decision of whoever owns `ide.js`, carrying a
comment explaining the trade-off, and that file was being rewritten
while this section was written. It was left alone rather than edited
underneath an active writer.

**What was done so the flag is safe to flip.** The module was verified
to be mountable rather than assumed to be:

* Parses as an ES module (`node --check` on a `.mjs` copy — exit 0).
* All 5 `invoke` targets resolve to registered commands; none missing.
* **All 25 CSS classes it applies are now defined**, in a new
  `apps/desktop/ui/ide-engineering.css`. They had been appended to
  `ide.css` earlier and were removed by a later `ide.css` rewrite, so
  the module was rendering unstyled. The stylesheet lives in its own
  file precisely so no further `ide.css` rewrite can drop it again.
* **Zero selector collisions with `ide.css`** — verified by diffing the
  two class sets. The engineering classes are namespaced (`.cmdbar`,
  `.ev-row`, `.term-out`) and deliberately do not reuse `.row-item`.
* `ide-engineering.css` is linked from `ide.html` and loads
  unconditionally, so it is present the moment the flag flips. It
  no-ops until then. `ide.html` is allowed to hold a `<link>` because
  `style-src 'self'` permits same-origin stylesheets, but the same CSP
  has no `'unsafe-inline'`, so the module cannot inject its own
  `<style>`; that is why a real file was necessary.

Not verified: none of it has been loaded by a browser.

**The mount is now guarded.** `installEngineeringViews()` was called
unguarded, so if it threw during `boot()` the whole workbench would come
up with no rail, no views and no chat — and the cause would be six extra
destinations rather than anything the user did. An optional add-on must
not be able to stop the app from starting. The call is now wrapped in
`try`/`catch`: a failure sets `state.eng = null` and leaves the
eight-destination product decision intact.

The guard was later refined in `ide.js` to report through the surface's
own `notice()` channel in German (`Zusatzansichten nicht geladen: …`)
instead of `console.error`, on the grounds that this surface does not use
console calls — which is the better version: a mount failure is now
visible to the user rather than invisible in a devtools pane.

Worth recording as a method lesson: a verification of mine regressed to
`CHECK` on that refinement, because the check matched the *exact* error
string I had written and the comment had been reworded. The code never
regressed. Checks over someone else's actively-edited file should match
structure — `try {` … `installEngineeringViews` … `catch` — not literals.

**The flag was deliberately left at `false`.** With the guard in place
the downside of flipping it is now cosmetic rather than fatal, but the
module has still never executed, so mounting it is a product decision
rather than a mechanical one.

Call contract verified statically — the module reads 12 keys off `ctx`
(`VIEWS`, `state`, `els`, `invoke`, `el`, `$`, `button`, `svgIcon`,
`microsEuro`, `setView`, `addSystem`, `notice`, `autosize`) and the
call site supplies all 12, plus `listen` and `blank`.

Two more checks that decide whether mounting could do anything useful:

* **The module builds its own DOM.** It does not expect the containers to
  exist. `install()` creates `<section class="view" id="view-<id>">` as
  siblings of `#view-chat` and appends matching
  `<button class="nav-btn" id="tab-<id>">` into `.rail-nav`, pushing the
  new ids into `VIEWS` itself. Both anchors exist in `ide.html`
  (`#view-chat` at line 98, `.rail-nav` at line 33). The insert uses
  `afterend` rather than `append` for a stated reason worth keeping:
  the composer lives *inside* `#view-chat`, so appending would drop the
  panels below the footer.
* **The shared helpers tolerate how the module calls them.** The module
  builds a label with `el('span', null, v.label)`; `el` in `ide.js` is
  `if (cls) n.className = cls`, and it guards `text !== undefined &&
  text !== null` as well. `svgIcon([v.icon])` matches the real
  `svgIcon(paths)`, which iterates.

So: parses, invokes only registered commands, fully styled, no selector
collisions, complete context, valid DOM anchors, compatible helper
signatures — and a guard so a runtime surprise degrades to eight views
instead of a dead app.

### 3.4 Per-tab parallel execution

The backend was already per-chat; the UI was not. A global
`state.isRunning` flag blocked `activateTab`, `newChat`, `closeTab` and
`removeChat`, so "two projects at once" could not actually happen. Now:

* `activateTab` never blocks — the run slot, the consent channel and the
  bridge are per chat, so a run in tab A keeps writing to tab A.
* `state.isRunning` mirrors the **focused** tab, not the process.
* `closeTab` / `removeChat` block only the specific running tab.
* Switching tabs kills the PTY, so sessions cannot pile up against the
  backend's PTY cap.

### 3.5 Two things to know before touching the UI again

* **`node --check apps/desktop/ui/ide.js` now reports a false error.**
  Once `ide.js` carries a top-level `import` (it does — it imports
  `ide-engineering.js`), `node --check` still parses the file as
  CommonJS, where `import` is a syntax error. The file loads as
  `<script type="module">`, so it is correct. Check it as a module:

  ```powershell
  Copy-Item apps\desktop\ui\ide.js $env:TEMP\m.mjs; node --check $env:TEMP\m.mjs; Remove-Item $env:TEMP\m.mjs
  ```

  `node --check apps\desktop\ui\ide-engineering.js` is likewise a
  CommonJS parse and will report the same false error for its
  `export`.

* **The engineering views are imported but NOT mounted.** The session
  editing `ide.js` kept the import and put the mount behind an explicit
  flag:

  ```js
  const MOUNT_ENGINEERING_VIEWS = false;
  ```

  with the comment that eight rail destinations is a product decision
  and that flipping it to `true` adds changes/tasks/verify/evidence/
  security/terminal plus a per-view command bar. That is a deliberate,
  documented choice by whoever owns that file, so it was left alone
  rather than overridden.

  **Consequence:** until that flag is `true`, the command-button surface
  and the six engineering views in `ide-engineering.js` are loaded but
  inactive — i.e. the "buttons instead of commands" requirement is
  satisfied by that code but not yet switched on. Flipping it is one
  character.

  *(22.10.2026: the flag is `true` — `ide.js:5866` — and the mount is
  wrapped in a `try`/`catch` (`ide.js:6031`–`6049`). The six views ship.
  The "per-view command bar" the flag was supposed to bring with it does
  not exist any more: the renderer is not in `ide-engineering.js`, and the
  module's header says there is no command bar
  (`ide-engineering.js:13`). The command surfaces are the palette and the
  slash menu — see §3.3.)*
### 3.6 Honest gaps that remain

* **The button surface does not exist in the running product.** The
  requirement "buttons instead of commands" is unmet while
  `MOUNT_ENGINEERING_VIEWS` is `false`. See §3.3 for the one-character
  change and for what was verified to make it safe.
  *(22.10.2026: the flag is `true` and the six views ship, but there is
  still no per-view button bar — there is none in the module at all. The
  commands are reached from the palette and the slash menu, so the
  requirement is answered by those two surfaces rather than by a bar.
  What remains open is not "switch the flag on" but "decide whether a
  per-view button bar should exist at all" — a design question, not a
  one-character edit.)*
* Copy is German throughout; the visual design is the other session's.
* There is no markdown renderer — chat text is `textContent` on purpose
  (`script-src 'self'`, no HTML injection). It costs formatting.
* Voice out speaks on run completion for the focused tab only.
* A finished desktop run ends in `executing`, not a terminal state, and
  nothing is persisted, so crash recovery is inert. See §1e.
* **Credits are granted but never spent.** `billing::consume` has zero
  call sites, so the balance in the footer never moves. The 5% fee on
  purchase is real; the metering is absent. See §1f.
* **The Plugins tab renders extension capabilities that never fire.**
  `hooks::specs_from_manifest` has no caller and no `HookRunner` is ever
  constructed; skills are listed but never injected into a prompt. The
  backend now says so via `hooks_enforced: false`, but the UI still
  shows a bare `· hooks`. See §1h.

## 4. What to do next

1. Stop the other session, then pick one implementation.
2. Keep this session's design: the requirements mapping and view set are
   in the previous revision of this file, the backend contract in §1.
3. Keep the design now on disk. `ide-engineering.js` is imported, parsed,
   style-complete and collision-free; `ide-engineering.css` is linked
   from `ide.html`. It is **inert** until `MOUNT_ENGINEERING_VIEWS` in
   `ide.js` is flipped to `true` — one character, see §3.3.
   *(22.10.2026: done — `ide.js:5866` is `true` and the module is mounted
   under a `try`/`catch`. The command-bar renderer it was supposed to
   bring is not in the file; the palette and the slash menu are the
   command surfaces.)*
4. Settle whether concurrent `cargo` runs are intended. They are not safe
   against one `target/`.
5. Correct the stale comment in `ide.js` that claims an unset rights kind
   means "the resolver's system default applies". Unset means deny; see
   §1c.
6. Decide on the P8 checkpoint wiring in §1e.2. It needs all three parts
   (set the directory, save at run boundaries, add a boot-time loader)
   or it will look like persistence while recovering nothing.
7. Close the vocabulary gap in §1e.1: a chat run that finishes cleanly
   has no honest terminal state. Add one, or accept `executing` as the
   resting state and say so in the UI.
8. Decide how credits are metered (§1f). The default balance is 0 and
   `consume` is fail-closed, so wiring it as-is would make the app
   unusable for anyone who has not bought credits. Pick post-hoc,
   pre-flight-with-floor, or a free starting balance first.
9. Render `hooks_enforced` in `renderPlugins` (§1h) so an extension's
   inert hooks stop being advertised as working. Then decide whether to
   actually wire the hook subsystem — it runs subprocesses at write time,
   so that belongs behind tests, not inside an unverifiable pass.

## 5. Known rough edges in the backend

* Two tabs share one approval engine and one MCP manager. Per-tab runs
  are isolated for plan/tasks/evidence/attestation; MCP servers are
  started per workspace and the last one wins.
* A run's result is written back to the shared session agent, exactly as
  before this pass. Making the bundle mutable is the next step for full
  per-tab conversation continuity.
* Chat text is rendered with `textContent`. No markdown renderer, on
  purpose: `script-src 'self'` plus no HTML injection is the safer
  default, and it costs formatting.
* Dictation depends on a host recogniser. `voice_status` reports that
  honestly and the control is disabled with a reason when absent.
* Voice out speaks on run completion for the focused tab only.
* A successful desktop run ends in `executing`, not a terminal state.
  Deliberate — see §1e.1.
* Nothing about a run is persisted, so crash recovery is inert. See
  §1e.2.
* The CLI gates team policy on `MILO_TEAM_POLICY` being set; the desktop
  gates whenever a policy resolves, which is every run once rights have
  been published once. Intentional and arguably better, but it is an
  asymmetry between the two surfaces.
* **Two different `PolicyDecision` types share one name in `milo_core`.**
  `agent_wiring_v2::PolicyDecision` is the `Allow / Deny / Route` enum the
  policy gate returns; `model_policy::PolicyDecision` is a recorded
  decision struct carrying `schema`, `policy_version`, query
  `fingerprint`, `content_hash`, `outcome` and `reason`. They are
  unrelated. Nothing imports both unqualified today — the desktop gate
  spells out `milo_core::agent_wiring_v2::PolicyDecision::…` in full —
  so it does not bite, but a future import that pulls in both would have
  to be qualified at every use. Renaming either one is churn in files
  this pass does not own, so it is recorded rather than changed.
* Workspace binding validates at bind time (`exists`, `is_dir`,
  `canonicalize`) and containment *within* the root is enforced per
  consumer by `safe_join` + the symlink guard. The root itself is the
  user's own folder, deliberately unrestricted. `workspace_for`'s
  comment names both mechanisms and — to its credit — states plainly
  that `pty_spawn` confines only the starting directory, so `cwd`
  containment is not a sandbox.

## 6. External verification list (not run here)

### 6.0 Static checks — runnable right now, no toolchain

These need only `node`, and they are the only checks in this document that
can be executed without cargo. All five exit 0 as of this pass.

```powershell
cd C:\SYSTEME\MYLO
node docs/verification/fix-integrity-check.js     # 60 guards over every fix described in §1
node docs/verification/fix-integrity-selftest.js  # proves each guard actually fires
node docs/verification/command-bar-check.js       # checks the slash menu against the real registry
node docs/verification/reachability-check.js      # transitive dead-module analysis
node docs/verification/ipc-response-fields-check.js # fields the UI reads off an IPC result exist on the struct
node docs/verification/unwired-modules.js         # the repo's own tool, direct-reference count
node docs/verification/encoding-check.js          # UTF-8 integrity
```

`node docs/verification/run-gates.js` runs **69** of them in one command
(the roster size counted from the `GATES` array in `run-gates.js` on
22.10.2026; the green/expected-non-zero split of that day was **26 green,
1 expected non-zero** — `check-c08-reachability.js`, which exists to prove
C08 is unreachable — and has not been re-measured for this note).
`fix-integrity-check.js`, `command-bar-check.js`,
`ipc-response-fields-check.js` and `event-payload-check.js` were added to
that list in this pass; the last was a pre-existing gap, since it is a gate
and not a selftest.

### The gap behind that bug, and the checker that closes it

The registry rename was one instance of a whole class: **the backend
serialises a field, the frontend reads a different one, and nothing in the
repository notices.** That was verified, not assumed — injecting a read of a
field no backend sends into `ide-engineering.js` left the whole gate suite
green (22 gates at the time of the experiment; 26 at the time of this
pass; the roster has grown since — see §6.0). They verify invoke
*targets*, argument casing and event payload shapes; none of them looks at a
response's field names.

`docs/verification/ipc-response-fields-check.js` closes that for every
command whose `Result<T, String>` resolves to a struct: it enumerates the
fields that struct can serialise (applying `rename_all`, per-field
`rename`, and `skip_serializing_if`), then reports any field the UI reads
that the struct cannot send.

It also follows the three shapes a `serde_json::Value` payload takes, which
is where the bug actually lived before `CommandEntry` existed: an inline
`Ok(json!({...}))` literal, a value forwarded from a helper
(`workspace_rights` is one line — `workspace_rights_json(...).await`) plus
any keys inserted into it, and a struct handed to `to_value`. Current
state: **51 commands checked, 214 field reads confirmed, 0 findings**
(`ipc-response-fields-check.js` on 22.10.2026, exit 0; it reports
"108 commands, 5 live UI modules, 98 commands the UI invokes"), plus
one named silent hole and one stated interprocedural limit. The rise is not
more checking of the same thing — it is four hand-off paths that previously
reported *zero* reads while counting as covered, a Rust struct parser that had
been dropping the fields behind half the findings it produced, a struct table
that had been resolving 81 duplicated names by the order of a directory
listing, and nine commands that were not in `main.rs` at all.

Reaching the current figure took three more passes over how the UI holds a
result, and all three were blind spots rather than defects:

* **`Promise.all`.** `refreshPlan` fetches two commands together and
  assigns by index — `const [ , ] = await Promise.all([invoke(...),
  invoke(...)])`, then `state.account = pair[0]`. Neither result is bound
  next to its `invoke`, so the per-line pass saw neither, and the account
  header and the whole credits view went unchecked. The commands are
  recoverable from the array literal and the targets from the `pair[n]`
  assignments.
* **One-hop aliasing.** The renderer does not read `state.billing`
  directly; it does `const bill = state.billing` in a *different function*
  and reads `bill.credits_label` there. Reads are now collected through a
  single alias hop. Deeper chains are not followed — that needs real dataflow,
  and a wrong answer here invents findings.
* **A receiver on the call.** The engineering module receives `invoke`
  through its mount context and calls `ctx.invoke(...)`, so requiring a
  bare `invoke(` skipped exactly the three commands whose results it reads:
  `ide_snapshot`, `send_message` and `pty_spawn`. That is where the 42
  number came from — and part of it was wrong, because the scope rule in
  use at the time over-collected. Tightening the scope (below) took
  confirmed reads back to **31** with two more commands covered. 31 is the
  honest figure; 42 was inflated by reads that belonged to other blocks.

The remaining unchecked commands are listed with which of the three reasons
applies: `result discarded` (the call's value is thrown away, so there is
nothing to read), a unit or scalar return, `no type named …` for a type
imported from elsewhere in the crate, and the two `serde_json::Value`
cases below. "Result discarded" and "bound but unresolved" are distinguished
on purpose: the first is not a gap, and a reader who thinks it is will go
looking for one.

The two `serde_json::Value` gaps are named with their reason, not a shrug:

* `ide_snapshot` — handed to `to_value`, but the method name `snapshot`
  exists in several modules (`IdeSnapshot`, `RegistrySnapshot`,
  `EvidenceSnapshot`). Taking the first match would compare the UI against
  the wrong struct and invent findings that look exactly like real ones, so
  an ambiguous method is reported as unresolved. That is the right
  trade: a gap is visible, a wrong binding is invisible.
* `connect_status` — the payload is assembled across statements rather than
  one literal.

**Every step of that took at least one wrong turn, and each was found by
running the checker rather than by reading it:**

* Struct bodies found with a non-greedy regex end at the first `}`, so a
  nested block truncates the type — and a truncated type is
  indistinguishable from a missing one. Fifty-three structs were collected
  and then all reported "unresolved". Brace matching fixed it.
* Field matching required a leading `pub`; most response structs declare
  plain private fields, which serde serializes identically.
* Reads were collected file-wide, so one `const out =
  await invoke('billing_checkout')` inherited every unrelated `out.` in
  ide.js — 26 findings that were one mistake. Scoping is now the enclosing
  function, found by scanning for a column-zero `}`. The first attempt
  compared `lines[i] === '}'`, which is never true in a CRLF file, so every
  scope silently fell through to the whole file.
* The character class `[A-Za-z0-9$]*` was missing the underscore, so
  `session_id` read as `session`.
* Splitting a `json!` literal by looking ahead and rewriting the
  accumulator mis-split every literal containing a quoted value. Replaced
  with an explicit in-string flag.
* `forwardedKeys` searched for the first `let x = helper(` in the body,
  which in `workspace_rights_set` is `let workspace = workspace_for(` —
  not the `out` the function actually returns. The binding is now looked
  up by the variable the function returns.

Proven non-vacuous three times, all hash-verified round trips: injecting
`out.no_such_field` beside a real `out.url`; injecting `r.defaulted_kinds`
beside a real `r.kinds` (the second names the payload as forwarded and
enumerates all ten keys it does send); and injecting `bill.credits_per_ever`
through the alias, which is caught against both `billing_status` and
`billing_confirm` with the seven fields `BillingStatusOut` really sends.

### A guard that failed because the code got stronger

`fix-integrity-check.js` went red on one of this pass's own fixes:
`confirm takes only the confirming chat's slot`. The code had not regressed.
It had been tightened — the `.or(focused)` fallback was removed outright, so
`chat_id` is now required:

    // The fallback is gone: `chat_id` is required, so the slot consumed is
    // provably this dialog's slot.
    let confirming = args.chat_id;
    let pending = state.pending_exec.lock().await.remove(&confirming);

The guard read `let confirming = match args.chat_id.or(focused)`, which is
the *old* spelling. So the check would have failed a strictly safer
implementation — and the natural reaction, "the check is wrong or the code
regressed", is the worst possible response to that signal.

The fix is to assert the property, scoped to the function, rather than the
spelling:

* `confirm_review_exec` exists and its body binds `confirming` from
  `args.chat_id` **with no fallback to the focused tab**;
* that body removes `&confirming` from the per-chat map.

Verified by re-introducing the fallback in the real file (hash-verified round
trip): the guard fires. `fix-integrity-selftest.js` grew the same mutation,
so it stays pinned — 43 assertions.

This is the third distinct way a guard here has been wrong, and each has a
different lesson:

* **counted prose** — `#[tauri::command]` inside a comment inflated the
  command count by one;
* **scoped too wide** — a local's reads collected file-wide, inventing 26
  findings that were one mistake, then too narrow in a different way;
* **pinned to a literal** — this one, where the *correct* evolution of the
  code is what the check rejected.

The third is the dangerous one, because the failure looks like a regression
and the reflex is to change the code back.

### A comment that described a defect which no longer exists

`ide-engineering.js` carried this above its terminal geometry code:

    // `pty_resize` was implemented, correctly scoped and registered, with no
    // caller: a terminal spawned at a fixed 28x110 and never told otherwise.

The first sentence was true when written and false by the time this was
read: the module now has `fitTo`, which reads the rendered box, derives the
grid from the measured metrics of one character cell, clamps rows, cols and
the total cell count, skips when nothing changed, and sends `chatId` so the
backend's ownership rule applies. The function that disproved the comment
was forty lines below it.

A comment that names a defect is still a claim, and this is the same failure
as §1h's `a stub gets a disabled button where it belongs`: the code says
one thing and the prose says another, and a reader who trusts the prose
re-derives work that is already done. The paragraph is kept and marked
CLOSED rather than deleted, because the reason the command was unreachable
is the reason the measurement exists.

That prompted a sweep of every "no caller" claim in the two live UI files.
Four were found and all four were checked rather than assumed:

* `billing::consume` — **still true**, and machine-checked (the
  "nothing spends credits" guard walks every `.rs` file in `crates` and
  `apps`).
* `combined_rules()` — **still true**. The definition is at
  `extension.rs:273`; the only *calls* are at 963 and 975, and the
  `#[cfg(test)]` module starts at 635. The occurrences at 29 and 37 are
  comments.
* "a capability with no caller is not a feature" — a general principle, not
  a claim about the tree.
* `pty_resize` — **was false**, now corrected.

Three new guards keep them from rotting: `combined_rules` must keep having
no production caller, `pty_resize` must keep having one, and the CLOSED
note must stay. Two selftest mutations prove all three fire; the selftest is
now 45 assertions.

The general lesson, and the third time it has applied in this pass: a
guard that checks prose is checking a claim, and a claim needs a machine
check against the thing it claims about — not a second copy of the same
sentence somewhere else.

### CRLF, nine times, and four of them in one file

`connect_status` was the last `serde_json::Value` gap that was not the
`ide_snapshot` ambiguity. Its payload is a plain `Ok(json!({...}))` literal
with **ten** keys — and the checker could not read it. The cause was a
comment *inside the literal*:

    // The count *before* the cap, and whether the cap bit. Without
    // these the surface can only report what arrived, and "60 von
    // 200 Werkzeugen" reads as a claim that 200 is the total - a

That quoted string in prose made the in-string flag toggle at something that
is not code, so the depth counting desynchronised and the literal came back
"not statically complete".

Stripping comments before reading structure was the fix, and it did not
work — because the strip itself was the bug:

    l.replace(/\/\/.*$/, '')

`/\/\/.*$/` **never matches in a CRLF file**. `.` does not match `\r` — a
line terminator in JavaScript regex — so `.*` stops there, and `$` anchors
only at end-of-string or before a final `\n`. With `\r` left over the match
fails. The strip silently did nothing while reading exactly like code that
worked. `/\/\/[^\n]*/` matches regardless of line ending.

That is the sixth CRLF assumption to fail in this codebase and the second in
this one file. The first, `lines[i] === '}'`, failed for the same reason one
character over: `split('\n')` leaves the `\r`.

Three more arrived in this file afterwards, which is four out of nine:

* `HOLDER` anchored with `[ \t]*$` and so never matched a single hand-off —
  which is why a pass that reported thirteen of them found none. `[ \t\r]*$`.
* `/^[ \t]*\/\/[^\n]*/` was needed for the same reason in a *third* place:
  the doc-comment strip. It had been written, believed fixed, and was inert,
  because the version before it was `/^\s*\/\/.*$/gm`. That one had been
  silently dropping the fields behind every false finding.
* The very first probe of this pass used `lines[i] === '}'` — the exact line
  the first one was. It is a habit, not a slip of the pen.

The general rule, which costs nothing to follow and has now been worth five
separate debugging sessions: **never test or anchor against a line ending**.
If code reads line-oriented, compare with `trimEnd()`, anchor with `[^\n]*`
or `[ \t\r]*`, or normalise once at the top. Every one of these was a check
that looked correct and reported nothing.

`connect_status` is now checked — 24 commands — and its reads are verified,
including `tools_total`, the field that comment exists to justify. Proven
non-vacuous by injecting `s.tools_cap` (hash-verified round trip).

### The checker was manufacturing the finding it exists to detect

This is the most important thing in this section, and it was found by
reading a *failure* rather than by reading the code.

The checker reported:

    FAIL list_chats: ide.js:594 reads state.chats.length
         - ChatRow has no such field (sends: id, project_id, sealed, title,
           workspace_path)

`state.chats` is an **array** of `ChatRow`. `.length` is `Array.prototype`,
and there was never a `ChatRow` without a `length` field — the *checker*
could not read a Rust struct.

`ConnectorMutateOut` has `reload: String`, documented two lines above it, and
the checker had been reporting `out.reload` as a field that cannot exist. It
had even written a comment about it:

    //   /// The UI runs this canonical command next.
    //   reload: String,
    //
    // arrives starting with `///`, and an attribute on its own line makes
    // the item start with `#[`. `reload` was dropped that way and reported
    // as a field the UI reads but the backend cannot send - which is the
    // exact shape of bug this checker exists to find, manufactured by the
    // checker.

That comment records the bug *and the fix*. The fix did not work.

Two independent causes, both the same lesson as the CRLF section above:

* `raw.replace(/^\s*\/\/.*$/gm, ' ')` — the anchored form that never matches
  in a CRLF file. The doc comments were never stripped, so every field with
  one arrived starting with `///` and was dropped by an anchored regex.
* `splitTopLevel` split on commas **inside** those doc comments, so
  `/// Argument template, `""` when none.` cut the item in half and the half
  carrying `pub args` began with the tail of the prose.

Fixing the second one then exposed the first in a new form: the `//` branch
consumed the newline, joining the comment and the field it documents onto one
line, so the line-strip removed both. Eight of nine `CommandEntry` fields
vanished and the struct claimed to send exactly one.

There was a third, in the same family: `rename_all` was read with

    /\brename_all\s*=\s*"([a-z_]+)"/

`camelCase` has a capital `C`, so the class stopped at `camel`, failed the
closing quote, and the attribute was never found. Every `rename_all` struct
reported snake_case while the wire carries camelCase — so a UI read of
`c.sectionOrder` would have been reported as a field that cannot exist.

**32 commands, 103 field reads, 0 findings** after the repairs, up from 25
commands and 31 reads. Every path added was proven by injection with a
hash-verified round trip: a bogus `c.args`, a bogus `data.serversx`, a bogus
`c.sectionOrder`, a bogus `c.secton` inside the cross-module hop.

The lesson generalises past this file. A checker's *first* output deserves
more suspicion than its hundredth green run. A failure that can be explained
by a defect is not yet evidence of a defect — and here the explanation was
the defect.

### What counts as a read of a payload

Closing those false positives meant answering a question the checker had
been avoiding: *where is a payload's field actually read?* The answer turned
out to be four hops from the `invoke` call, and each hop is a way the old
scoping silently found nothing.

    const q = await invoke('video_quote');        // the direct binding
    S.quote = q;                                  // hand-off into a holder
    const all = Array.isArray(registry) ? registry : [];   // guarded default
    for (const c of all) c.section;               // element binding

* **Hand-offs.** `state.tools = data;` puts the payload in module state that
  a *different function* reads — `renderTools` does `const data =
  state.tools`. The binding's own scope contains no reads at all, so the
  command counted as covered with nothing compared. `state.*` is now
  followed, file-wide, because `state` is module-level. A holder written from
  more than one command is left alone: its reads would be ambiguous.
* **Guarded defaults.** `Array.isArray(x) ? x : []` is a rename, not a
  projection — the value *is* the payload. It is only treated as one when
  the local appears without a following `.`, so `registry.title` on the
  right of the `=` cannot masquerade as the payload.
* **Element bindings.** For a `Vec<T>` the bound variable is the array, so
  its own reads are `Array.prototype` and the fields live on the callback
  parameter or the `for..of` variable. Reading the array as if it were the
  struct is exactly what produced the four `state.chats.length` findings.
* **One hop across files.** The mounted module gets the same `state` object
  as its mount context, so `checkUnroutedSections(ctx.state.commands)` in
  `ide-engineering.js` reads what `state.commands` holds in `ide.js`. That is
  where `c.sectionOrder`, `c.needsArg` and `c.ok` are read. One hop is
  followed and verified by injection.

It stops at one hop, and says so in its own output:

    not followed (a limit, measured, not a guess):
      Reads ONE hop from a holder are checked ... Beyond one hop it stops.
      `registry` -> `orderedSections(rows)` -> `c.sectionOrder`, and the
      element passed on to a helper (`c` -> `isStub(c)` -> `c.ok`), are NOT
      checked.

That boundary was measured, not assumed: injecting `c.secton` at hop 1 is
caught; injecting `c.sectionOrderZ` at hop 2 is not. A walker that followed
some of the chain would report zero reads as confidently as one that follows
all of it, so the honest move is to stop at a line that can be drawn and say
where it is.

### A green command that could never fail

Nine commands resolved their type and found a binding, then reported zero
reads — and the summary counted them as checked. `ide_snapshot`, the most-read
payload in the UI, was one: it was resolved by type, bound inside a `try`,
read after the `catch`, and the innermost-block scope found nothing at all.

A silent hole that reports green is the exact failure this file exists to
prevent, so it is counted and named now:

    checked, but NO field reads could be collected (a silent hole):
      A command here can never fail. Its type resolved and its binding was
      found, so it reads as covered - but nothing about it is actually
      compared, and the count above counts it.
        - select_chat -> Message

One remains. `select_chat`'s result is passed into `makeTab(...)` and stored
as `tab.messages`, which is dataflow two steps past the walker — and naming
it is worth more than a partial guess that reports coverage it does not have.

### `snapshot` resolves by type, not by name

`ide_snapshot` was the last payload the checker could not resolve, because
`snapshot` answers to **18** methods across the crate. Binding the first
would compare the UI against the wrong struct and invent findings
indistinguishable from real ones, so the answer was "unresolved" — correct,
and not very useful.

Both receivers are resolvable without guessing:

    let snap = state.bridge_for(id).await.snapshot().await;
    let boot = state.boot_bridge.snapshot().await;

`bridge_for` has a declared return type (`-> IdeBridge`) and `boot_bridge` is
a field with a declared type. So the receiver is resolved to a type, and the
method is looked up **inside that type's own `impl` block**. That is
type-directed resolution, not a first-match heuristic, and it required every
call site in the body to agree — otherwise the answer is still null.

### Scope, by brace depth rather than by indentation

`readsOf` scopes a binding's field reads to the block that contains it.
Two earlier rules were wrong in opposite directions: "the whole file" gave
one `const out = await invoke('billing_checkout')` every unrelated `out.` in
`ide.js` (26 findings, one mistake), and "to the next column-zero `}`" gave
`startPty`'s `r` the `r.width` and `r.height` measured on a DOMRect inside
`cellSize` three functions later — because `ide-engineering.js` nests its
functions inside `build(ctx)`, so there is no column-zero brace between
them.

The remaining limit is stated in the function: two sibling blocks at the
same depth cannot be separated without real dataflow, so a read of a
same-named local in a *following* sibling is missed. Missing is the safe
direction. Inventing findings is how a harness gets ignored.

`boundary-selftest.js` takes **303 seconds**. It is the repository's own
selftest and it is not stuck. An aggregate "run everything" command looks
identical to a hang at the default command timeout, and two were burned on
that before the timings were measured. Recorded so the next pass does not
pay for it: `run-gates.js` ~57s, `gate-selftest` ~23s,
`hardening-gate-selftest` ~26s, `threat-mitigation-reachability-selftest`
~27s, everything else single-digit.

**Its limits are stated in its own output, and three of them were bugs in
the checker itself:**

* A struct body found with a non-greedy regex ends at the first closing
  brace, so a nested block truncates the type — and a truncated type is
  indistinguishable from a missing one. Fifty-three structs were being
  collected and then all reported as "unresolved". Brace matching, as
  `command-bar-check.js` already used, fixes it.
* Field matching required a leading `pub`. Most response structs here
  declare plain private fields, which serde serializes identically —
  `pub` is a visibility question, not a serialization one. Those structs
  resolved to zero fields, which was reported with the same word as "type
  not found".
* Reads were collected from the whole file, so `const out =
  await invoke('billing_checkout')` inherited every unrelated `out.` in
  `ide.js` — twenty-six findings that were one mistake. Scoping is now the
  enclosing function, found by scanning for a column-zero `}`. The first
  attempt compared `lines[i] === '}'`, which is never true in a CRLF file,
  so every scope silently fell through to the whole file.
* The character class `[A-Za-z0-9$]*` was missing the underscore, so
  `session_id` read as `session`.

Each was found by running the checker and reading what it said, not by
reviewing the code. None would have been caught by the selftest, because
the selftest tests *guarantees about fixes*; these are the guarantees the
checker itself makes.

### Adapting to a concurrent refactor rather than reverting it

While this checker was being written, `ide-engineering.js` lost
`KNOWN_SECTION_ORDER` — the hardcoded second copy of `SECTION_ORDER` — and
`orderedSections` changed to a pure fold over the rows using a new
`sectionOrder` field the registry ships.

That broke two gates: mine, which extracted the deleted constant, and the
repository's own `test-sections.js`, which asserted `the order hint is a
named constant`. Both were asserting a *declaration*, and the declaration
was removed on purpose.

Neither was reverted. `test-sections.js` now asserts the property that
replaced it — `const KNOWN_SECTION_ORDER` is gone as a declaration, and
`orderedSections` reads `sectionOrder` from the rows — and its ordering
tests were rewritten for the row-based signature, including the fallback
the module's comment promises: a missing or non-numeric `sectionOrder`
sorts last rather than becoming `NaN`. `command-bar-check.js` follows the
same route and grew two assertions for that fallback.

One line in the rewritten check initially matched the word
`KNOWN_SECTION_ORDER` inside the comment explaining its removal, and
failed. That is the prose-as-code mistake this pass has now made three
times, and the fix each time was to narrow the match to the declaration.

Current state: **26 gates, 26 green**, 1 expected non-zero
(`check-c08-reachability.js`, which exists to prove C08 unreachable),
9 selftests green.

`event-payload-check.js` went red with:

```
t2: pty-data: handler calls tyData(e.payload) but no function tyData exists
```

`tyData` does not exist anywhere. The real code is
`state.eng.ptyData(e.payload)` — a method on the mounted module's
returned object, where `ptyData` *is* a defined, exported function. So the
checker was reporting a real defect that did not exist.

The cause was a guard one character short. The two-hop regex that finds
`fn(e.payload)` calls had been given `(?:^|[^.\w$])` so that `a.b(...)`
would not read as a call to a bare `b` — but in the file it was
`[^.w$]`, which excludes only `.`, the letter `w`, and `$`. The letter `p`
passed the guard, so `ptyData` was read as a call to the name `tyData`.

Finding it took longer than it should have, and the reason is worth
recording: the *same* regex, written by hand into a scratch file, did not
reproduce it. That is what forced printing the checker's own
`hopRe.source` at runtime instead of reasoning about what the pattern
"obviously" did — the file and the reproduction differed by exactly one
backslash. Backslash counting through nested quoting is not something to
do by eye, and the fix was written with `String.fromCharCode(92)` so the
count could not be misjudged again.

The lesson generalises past this checker: a regex that inspects code must
be verified against the *running* pattern, not against a retyped copy of
it. Two of this pass's false alarms (`67 defined / 66 registered`, and
this one) came from text that looked right and was not.

`fix-integrity-selftest.js` is the one worth running first and trusting
least. A checker that only ever passes is decoration, so it builds a
throwaway tree under `%TEMP%`, copies the two checkers into it, and proves
each guard fails when its property is broken — **28 mutations** covering
every fix, plus two *inverse* mutations that must **not** raise a false
alarm (`reader.consume` and `billing::grant` are not credit spends). 33
assertions in total. It writes only under the temp directory; an earlier
version of this work mutated the real source to run the same negative
test, which is how a file was destroyed once.

### Two more checker bugs found the same way

A guard that encodes a wrong assumption is worse than no guard, because it
turns into a change-detector for something that was never broken. Two
arrived that way and are worth recording:

* *"The run cost must not be described as billed"* originally matched the
  bare phrase `the credits view charges`. The **corrected** comment contains
  that phrase — inside a negation — so the guard flagged its own fix as
  the defect. It now matches the two false sentences specifically and
  requires the corrected one to be present.
* *"Nothing spends credits"* walked every `.rs` file and passed absolute
  paths to a helper that joins a repo root. It only ever ran against the
  real repository, where the paths happened to work; the moment the
  selftest pointed it at a temp tree it threw `ENOENT` on a doubled path.

Both were found by the selftest, neither by running the checker.

Running it is also how four bugs in the checkers themselves were found:
a fixture that overwrote its own markers, a `run()` that discarded stdout
on success, a guard that matched a phrase inside its own negation, and a
file walker that passed an absolute path to a function expecting a relative
one. None of those would have shown up in the checker running against the
repository.

### 6.1 Rights enforcement — the check that matters most

Adds to §6, and is the one check that matters most for this section:

```powershell
# Publish rights allowing ONLY filesystem in a scratch workspace, then
# confirm every other capability is reported as denied-by-default and
# that a RunCommand is hard-denied without opening a dialog.
# Then allow `commands` and confirm a command runs.
#   Expect: `defaulted_denied` names the seven other kinds,
#   the Security view lists them, and the audit entry repeats them.
cargo test -p milo-desktop --locked rights
```

There is no automated test for this yet: it needs a live run with a
tool call, which this pass is not permitted to perform. It is the first
thing the separate tool should check.

### 6.2 Task state and crash recovery

```powershell
# 1. State advances. Start a desktop run and watch the Tasks view.
#    Expect: `planning` then `executing`, NOT a permanent `discovering`.
# 2. Failure is recorded. Force a provider error mid-run.
#    Expect: state `failed`, transition cause `give_up`, no dialog stuck.
# 3. No fabricated success. Let a run finish cleanly.
#    Expect: state stays `executing` - by design, see 1e.1.
# 4. The recovery gap is still real. Crash the app mid-run, restart.
#    Expect: NOTHING is recovered. No checkpoint file is written, so
#    there is no INTERRUPTED/RECOVERY_REQUIRED marker. This is 1e.2,
#    documented-not-fixed; do not sign it off as working.
cargo test -p milo-core --locked task_state
```

Tests 1-4 need a live run and are not automated. The existing
`task_state` unit tests all pass against an in-process save/load cycle,
which is exactly why they did not surface 1e.2: they write their own
temp file, so they never depend on production code persisting one.

### 6.3 Everything else in this pass

```powershell
# 1. Frontend parse + CSP hygiene
node --check apps\desktop\ui\ide.js
Select-String -Path apps\desktop\ui\ide.js,apps\desktop\ui\ide.html -Pattern 'style="|onclick="|javascript:'

# 2. Workspace compile
cargo check --workspace --all-targets --locked

# 3. Tests
cargo test --workspace --all-targets --locked --no-fail-fast
cargo test --workspace --doc --locked

# 4. Lint / format
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check

# 5. Release gates (updater must stay fail-closed)
cargo build --workspace --release --locked
powershell -File scripts\verify-icons.ps1

# 6. Desktop runtime, by hand
#    - vault create / unlock / lock
#    - two tabs, two folders, both running at once
#    - mic with and without a recogniser
#    - speaker mute + interrupt
#    - model download, cancel, select
#    - rights publish, then confirm the policy shows under Security
#    - add / remove an MCP server, reload
#    - start a run, confirm the Tasks view leaves `discovering` (1e.1)
```

## 7. Truth labels

Everything in §1 and §2 is **IMPLEMENTED**. Nothing in this pass is
**VERIFIED**. Earlier `PROVEN` entries in `STATUS.md` describe earlier
sessions and are not claims about this pass. No benchmark, comparison,
latency or competitive claim is made anywhere.

The five defects fixed here (`pending_exec` cross-tab consumption, the
three `crates/core` UTF-8 boundary panics, and the `voice.rs`
mis-declared bound) were found by reading the source. Finding a bug in
the source is not the same as proving the fix: the regression tests are
written but never executed, `ide-engineering.js` has never been loaded
by a browser, and no binary has been built.

Since that paragraph was written, two more defects were found and fixed
by the same means, and they deserve the same discount:

* **§1c, workspace rights were a placebo.** The rights panel resolved,
  displayed and attested a policy that nothing consulted. It is now
  enforced at the desktop's consent gate using the same
  `policy_decision_for` the CLI runner uses. This changes runtime
  behaviour of the run path, so it is the single highest-risk change in
  this pass — every failure path falls back to asking the human, but
  that is reasoning, not evidence.
* **§1e.1, the desktop's task machine never moved.** It reported
  `discovering` for the whole run. Now it advances to `executing`, and
  to `failed` when the run fails. Fail-open: a rejected transition is
  logged and the run continues.

And one defect was found and deliberately **not** fixed: **§1e.2, crash
recovery cannot trigger in any shipped path**, because nothing persists
a task machine and `TaskMachine::load` has no production caller. The
logic is correct and well tested; the persistence it depends on is not
wired. Do not read the passing `task_state` tests as evidence that
recovery works — they write their own temp file, which is exactly the
step production never performs.

### The engineering views are now mounted, which changes the risk

`MOUNT_ENGINEERING_VIEWS` was `false` for this entire pass. It is now
`true`, so the six engineering views are in the
shipped surface — and that is a change of risk profile, not a cosmetic
one. It should not be glossed:

* While it was off, "the module has never been loaded by a browser" cost
  nothing, because nothing could reach it. Now it renders on every boot.
* The mount is **guarded**: `installEngineeringViews` runs inside a
  `try`/`catch`, and a throw degrades to the eight-destination surface
  with a `notice()` rather than aborting boot. That bounds the damage but
  does not make the module correct.
* Before flipping it, the stated blocker was checked rather than assumed.
  A concurrent session had left the flag off with a reason: the module's
  stylesheet block had been removed from `ide.css`, so mounting would
  render classes nothing defined. That reason was **substantively right
  and numerically wrong** — of the classes the module applies, exactly one
  (`.term-in`, the terminal command form) was defined in neither
  stylesheet, not twenty-one. Defining it closed the gap; 31 classes
  applied, 0 orphans.
* What is still unverified: that these views *look* right. The guard set
  proves every class is defined. Nothing proves the result is not ugly.
  Open the workbench and look before trusting it.

What the flag does **not** change: the module still calls only five
tauri commands — `ide_snapshot`, `pty_spawn`, `pty_write`, `pty_kill`,
`send_message` — and all five were verified defined and registered
exactly once before the flip.

### Three host-side surfaces that only fit eight destinations

Flipping the flag is not one edit. Three things in the host were written
against an eight-destination rail and stayed literally correct after
mounting while no longer being true. Each was found by asking "what else
assumes eight?" rather than by testing.

* **Ctrl+K could open 8 of 14.** `viewItems()` was a literal array of the
  eight base views. It is now those eight plus whatever a mounted add-on
  registers, via a `registerViewItems` callback the host passes in and the
  module calls with its six `EXTRA_VIEWS`. A palette that omits six real
  destinations under-reports in the opposite direction to the rest of this
  pass, and was still a control that misleads.
* **The rail could not scroll.** `#rail` is a flex column with no
  `overflow-y`, and `.rail-foot` is positioned by `margin-top: auto`. At
  fourteen buttons a short window clips the last ones and takes the footer
  with them, with nothing to scroll to. `.rail-nav` now carries
  `min-height: 0` and `overflow-y: auto`, which is the standard flex
  shrink fix and is why the eight-button case never needed it.
  *(22.10.2026: the rail has sixteen buttons today — nine from the
  markup, six engineering, one Video Studio — and the rule still holds.)*
* **Digit tooltips.** The module already asks the host via
  `ctx.viewShortcut(v.id)` rather than counting `VIEWS` — counting produced
  "Strg+9".."Strg+14" for six views past the last bound digit, i.e. six
  tooltips for chords the key handler never sees. `viewShortcut` returns
  `0` past `VIEW_KEY_MAX = 9` and the tooltip then carries no chord at all.
  That one was already right; it is listed because it is the same class of
  defect as the other two and needed no change.

All three are pinned by `fix-integrity-check.js`, and
`fix-integrity-selftest.js` mutates each one back to the broken form.

### The module was loaded in a real browser, and what that proved

This section previously said the engineering module "has never been loaded
by a browser". That is no longer true, and the result is worth recording
precisely — including what it did *not* settle.

The browser tool rejects `file://`, and `ide.js:15` throws
`Error: Milo UI requires the Tauri shell` unless `window.__TAURI__` exists.
Both guards are correct: this is a desktop app, and a page that quietly
half-worked outside its shell would be worse than one that refuses. So the
check ran against a throwaway localhost server that rewrote one route in
memory — nothing written to the repository — injecting a stub `__TAURI__`
whose `invoke` returns empty-but-valid shapes.

**Verified, by observation in the page:**

* **The module mounts.** 14 rail buttons (8 base + 6 engineering), all six
  `section.view` panels and all six `*-body` containers created, **zero
  console errors**. The engineering panels are inserted directly after
  `#view-chat`, as the code intends.
* **The digit design works.** `tab-tasks` carries `Aufgaben (Strg+9)` — the
  one engineering view inside `VIEW_KEY_MAX` — and the other five carry
  **no chord at all**. That is `viewShortcut` returning `0` past the bound
  range, observed rather than assumed: six tooltips for chords the key
  handler never sees do not exist.
* **The rail-scroll fix applies.** Computed `overflow-y` on `.rail-nav` is
  `auto`. A CSS change surviving brace balance is not the same as a rule
  the browser adopted.
* **A boot failure is visible, not silent.** When the stub returned a shape
  the code dereferenced, the surface did not go quietly blank — the notice
  element received the message, via the existing `unhandledrejection` and
  `error` listeners.

**Not settled, and stated as such:**

* **No command bar was rendered** (`.cmdbar` count 0). This is *not* a
  defect: the stub answered `list_commands` with `[]`, and
  `commandBarFor` returns `null` when `sectionsFor(view, registry)` is
  empty, so no bar is inserted for any view. It was confirmed by reading
  the code rather than by re-running with a populated registry, which the
  flaky browser connection prevented.
* **Nothing was rendered with data.** Every view showed its empty state,
  because the stub has no backend. Layout, contrast, spacing and the
  fourteen-button rail on a short window are all still unlooked-at.
* `node --check` remains a parse check. This run makes the *mount* claim
  evidence-based; it does not make any runtime-behaviour claim evidence-based.

The honest summary: the flag flip is no longer a change of faith, and it is
also not yet a change that has been seen.

### A checker that verifies other checkers must not be able to break them

The four bugs above were each found by hand, once. That is a snapshot: it
does not run again, and it says nothing about whether a later edit to the
*scoping* broke a path that was working. So the discovery machinery now has
its own harness, and the harness has its own harness.

`ipc-response-fields-selftest.js` runs the real checker as a child process
against synthetic sources — 24 assertions over fixtures — and asserts on
verdicts, **including the verdicts that must be no finding**. A guard that
only ever asserts "green" cannot tell a working check from a checker that
stopped checking, which is the failure that actually happened here.

`ipc-response-fields-revert-matrix.js` then reverts each of the twelve fixes
one at a time and requires the selftest to go red:

    12 of 12 mutations caught

Two things about how it runs are the point:

* **It mutates a copy.** The first version wrote the mutation into the real
  checker and restored it in a `finally`. That is correct until the process
  is killed — and a matrix that runs twelve selftests is exactly what a
  command timeout kills. It did: an interrupted run left `rename_all` read
  with `[a-z_]+` and the file-wide line mapping off by one, and the next
  clean run reported twenty findings against `bench_overview` that had been
  false for hours. A guard that verifies other guards must not be able to
  break them.
* **A missing anchor is a failure, not a skip.** Two mutations initially
  "passed" because their anchor string matched a *different* site —
  `(?:^|` appears seven times in the file. If an anchor misses, the mutation
  never happened and the matrix proves nothing, so that is reported as a
  failure.

The selftest also sweeps its own stale fixture trees. Every selftest here
builds a temp tree and several copy the repository into it; a killed run
leaves the tree behind because `finally` is exactly the thing that does not
run. On this machine that had reached **762 directories and 15 GB**, on a
drive that hit zero free — which is how a passing matrix turned into
"Es steht nicht genügend Speicherplatz". Freeing them recovered 15.3 GB.

### The same class, found again by looking for it

The task-machine guard was found by accident. So the question became: how
many more are there? `guard-fragility-check.js` answers it for the guards
this session owns.

An earlier attempt at that scan reported **1,623** formatting-sensitive
literals and was useless — almost all of them were output column headers and
prose, which are arbitrary by nature and cannot fail a gate. The decidable
subset is a literal passed to `.includes(...)` or `.test(...)`, i.e. one being
*compared against something*. That is 21 in the six guarded files.

Of those, two were genuinely fragile, and both were fixed the same way:

    const beFlat = be.replace(/\s+/g, ' ');
    beFlat.includes('pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>')

The comma rule carries a 45-character floor, and the floor is the difference
between a check and noise. `rustfmt` does not break inside `(a, b)` or a
closure's `|a, b|` unless the construct is long enough to need it, so a
26-character call is stable and flagging it buries the findings that matter.

**Then the check itself was wrong in the exact way it exists to catch.** Its
normaliser group was written `(?:\.replace\(...\))?` — non-capturing — and
the code read `m[3]`. There is no group 3, so `literalFlat` was *always*
false, the mismatched-normalisation rule never ran, and the check reported
zero for a reason that had nothing to do with the code being clean. It
looked correct and was silent: the third time in this pass, after the `$`
anchor that never matched in CRLF and the `splitTopLevel` comma inside a doc
comment.

Proven non-vacuous by reverting `aflat.includes` to `aw.includes`, which now
reports the precise diagnosis rather than a generic one:

    FAIL fix-integrity-check.js:71 - the literal is whitespace-normalised but
    `aw` is not - the two sides no longer share a whitespace model

That second row is the rule the check actually teaches: **normalise both
sides or neither.** Normalising only the literal is a different bug that
looks like the fix.

### A guard pinned to a line break

`fix-integrity-check.js` guards that the task machine advances out of
`Discovering`:

    be.includes('(TaskState::Planning, "prompt"), (TaskState::Executing, "model")')

A concurrent session reformatted those two transitions from one line into a
two-line array. The code did not change; the guard went red, and a correct
implementation was reported as the defect the guard exists to prevent.

Both edges have to be present. Their adjacency, and how `rustfmt` chose to
lay them out, are not part of the claim:

    const beFlat = be.replace(/\s+/g, ' ');
    check('task machine advances out of Discovering',
      beFlat.includes('(TaskState::Planning, "prompt")')
      && beFlat.includes('(TaskState::Executing, "model")'));

This is the same lesson as the substring match on a negated sentence, one
layer up: **assert the structure, not the typography.** Every other guard in
that file that spans more than a token was checked for the same shape; this
was the only one, and `guard-fragility-check.js` now keeps it that way.

### One checker failure appeared mid-pass, and it resolved itself

`fix-integrity-check.js` reported **53 guards, 1 failure** for a while:

```
{"check":"no module file lacks a declaration","ok":false,"detail":"command_registry"}
```

`crates/core/src/command_registry.rs` existed (41 KB) with **no**
`pub mod` in `lib.rs`. Another session was extracting the slash-command
registry out of `main.rs` into its own module — the file's own header
describes exactly that, and names the four prior string representations
it is meant to replace.

**It was recorded rather than fixed, and that was the right call.**
Adding `pub mod command_registry;` blind would have meant an
unverifiable edit to a file another session was actively writing, and it
would have declared a 41 KB module whose contents had never been compiled.
It also could not have broken the build either way: Rust compiles only
what is reachable from `mod`, so an undeclared file is simply not part of
the crate. Nothing referenced it — the two `command_registry` hits in
`main.rs` were a comment and the name of the release-gate test
`command_registry_stays_honest`.

**Resolved without intervention.** `lib.rs` gained the declaration
(141 `pub mod`), and the checker now reports **53 guards, 0 failures**.
The wait-and-see was not a lucky guess dressed up as a principle: the
checker's job was to name the condition, and it did, accurately, at the
moment it was true.

**The same condition recurred, and again the answer was not to act.**
At the end of the following pass `fix-integrity-check.js` reported one
failure again, and the module name had *moved*:

    {"check":"no module file lacks a declaration","ok":false,"detail":"test_graph"}
    ... later, the same guard on "test_impact"

`crates/core/src/test_graph.rs` appeared (95 KB) during the pass, described
in its own header as "the fourth pillar of the Software World Model", and
`lib.rs` was rewritten within minutes — it now declares it behind
`#[cfg(feature = "mod-test_graph")]`. A second module, `test_impact`,
arrived still undeclared.

A guard that reports a *different* module name ten minutes later is not
tracking a defect; it is tracking someone else's work in progress. Declaring
either by hand would have been an unverifiable edit to a file being written
concurrently, and for `test_graph` it would also have been **wrong**: the
declaration that eventually appeared is feature-gated, which is not
something to guess at.

So: recorded, not fixed, same as the first time. The other red gate,
`module-surface-check.js`, reports the same fact from the other direction.
`ipc-response-fields-check.js` likewise now has one finding —
`video_quote` reads `q.issues`, which `VideoQuoteOut` does not send — in
`video-studio.js`, a UI module created minutes earlier by the same session.
Three red gates, one cause, none of them this pass's work.

**The spread widened as the pass went on, and stayed the same shape.**
At the end: `autofilm` and `studio` undeclared in `lib.rs`, an
`milo_core::autofilm` reference with nothing behind it, 84 commands defined
against 85 registered, a dangling `open_milo_studios_window` registration,
four new `FileType::is_symlink()` sites for `link-rule-check` to list, and
four U+FFFD in `video_studio/provider.rs`. Six gates red, one cause, none of
it mine. `autofilm` resolved on its own during the pass — the guard's name
moved from `test_graph` to `autofilm` to `studio`, which is the signature of
a session mid-build rather than a defect.

One guard in that set *was* mine, and is written up separately: the task
machine's, which the concurrent session's reformatting turned red. That one
was fixed, because the fix was mine.

### A finding in the studio window — raised, and no longer standing

The first **product** defect in a long stretch of checker defects.

    FAIL milo_studio_project_get: milo-studios.js:500 reads view.errorMessage
         - ProjectWire has no such field (sends: activity, aspectRatio,
           autonomy, bibleVersion, blockedReason, budgetCeilingMicros, ...)

Verified against the source rather than believed:

* `apps/desktop/src-tauri/src/studio.rs` `ProjectWire` has `blocked_reason`
  (wire: `blockedReason`) and **no** `error_message`. Confirmed by reading
  the whole struct.
* `ShotWire` **does** have `error_message`, wire `errorMessage`. So
  `shot.errorMessage` at line 1153 is correct, and `p.errorMessage` at 406.

Two sites read it off the *project* document and can only ever see `undefined`:

    function fingerprint(v) {          // called as fingerprint(view)
      ... v.blockedReason, v.errorMessage, v.canRun, v.canExport, ...
    }

    function renderProgress() {
      const v = S.view;               // the project document
      if (v.errorMessage) host.appendChild(note(v.errorMessage, 'Fehler: '));
    }

The second one is the visible half: **the error note in the progress station
never renders.** The first is quieter — the change fingerprint cannot see an
error state, so `reopen()`'s "did anything move?" test is blind to it. The
file's own honesty block is explicit that a `null` progress must draw an
indeterminate bar rather than a made-up number; the error path is the one
place that quietly reads a field the backend does not send.

Root cause is a conflation, not a typo: `ShotWire` has the field and
`ProjectWire` does not, and the same name was used on both.

**Not fixed here.** `milo-studios.js` and `studio.rs` are the concurrent
session's, written within the hour, and a one-line "fix" to their in-flight
surface is the same mistake as declaring their module. The harness names the
condition and stays out of the edit.

**Resolved, twenty minutes later, by whoever owns the code.**
`ProjectWire` gained

    //   `error_message` is the RAW failure, absent when nothing failed.
    error_message: Option<String>,

and the checker is green again at **45 commands, 170 field reads, 0
findings**. There is no evidence here that this report caused that — the
concurrent session cannot see a note being written, and the field may have
been on its way. What the sequence does show is the checker doing the one
thing it is for: a UI reading a field the backend could not send, named, with
the exact lines, and gone when the backend sent it.

The transience is worth recording too. One run during the write reported the
finding and one after it reported clean, and the checker reads a tree that
another session is editing. A finding on a shared tree should be confirmed by
re-running before anyone acts on it — which is the same advice this document
gives about every other finding in it.

### Four ways to reach a field, and three of them were invisible

Getting to that finding took three new discovery paths, each of which had
been reporting *zero* reads while the command counted as covered:

* **Commands outside `main.rs`.** `studio.rs` defines
  `milo_studio_overview` and eight siblings; `main.rs` registers them as
  `studio::…` inside `generate_handler!`. Nine of them were invisible.
* **Reads through a key-indexing helper.** `function pick(obj, keys)` does
  `obj[k]`, so `pick(view, 'id')` reads `view.id` with no dot anywhere. The
  studio window touches every project field that way — 39 calls. Detected by
  the helper's *shape* (first parameter indexed with `[`), not by its name, so
  an unrelated function called `pick` is not mistaken for one.
* **One hop from a plain local.** `const v = await invoke(...); adopt(v);`
  The holder walk only knew `state.X`, because that is module-level and
  provably unambiguous. A local is not, so this is bounded twice: the calls
  are searched only inside the binding's own function, and a callee with more
  than one declaration is skipped.

**45 commands, 170 field reads, 0 findings.** One silent hole left
(`video_assets`), one named limit (`select_chat`, two hops), and one
unresolved type.

The thing that surfaced all of it was a four-line assertion added for its own
sake:

    t('every invoked command is accounted for', unaccounted.length === 0, ...)

38 checked + 42 listed + 1 hole did not add up to 87, and nothing in the
output said where the other eight had gone. **A checker that silently skips
input is the worst state it can be in, because the summary still reads "0
findings" and the counts still look plausible.**

### The struct table was keyed by the wrong thing

Closing the qualified-path gap turned up something worse than the gap.

`structs` is a `Map` keyed by the **bare** struct name, and 81 of the 1,191
structs in this crate are declared more than once:

    JobRecord        crates/core/src/cloud_agents.rs
                     crates/core/src/video_studio/store.rs
    StudioOverview   crates/core/src/milo_studio/engine.rs
                     crates/core/src/video_studio/mod.rs
    Quote            crates/core/src/metering.rs
                     crates/core/src/video_studio/pricing.rs

The two `JobRecord`s have nothing in common — `job, status, submitted_at_unix,
vm_id, outcome, last_error` against `id, project_id, state, request, quote,
reserved_micros, progress, asset_id, error_code` — and `video_cancel` returns
the second one by the bare name `JobRecord`.

A `Map` keeps whichever was written last and drops the other without a word.
Which one that was depended on the **order of a directory listing**: the
checker was reading the video-studio struct because `video_studio/` happens to
be walked after `cloud_agents.rs`, and it has been reporting clean for that
reason rather than because the fields line up. One new file at the top level
would have flipped it, and the failure would have been a dozen invented
findings against a payload nobody had changed.

So the table now records **every** declaration, marks a duplicated name
ambiguous, and refuses to resolve it. Refusing is not the end of it, because
the source says which module the name came from:

    use milo_core::video_studio::{
        capabilities::GenerationRequest, chat, jobs, media, store,
        AssetKind, AssetRecord, JobRecord, StudioOverview, ...
    };

The import is parsed, and among the declarations of a duplicated name exactly
one has to live under that module directory. `JobRecord` resolves to
`video_studio/store.rs` — by the import, not by luck.

Proven in both directions, because "it resolves to *a* struct of that name" is
not the claim:

* reading `j.asset_id` (video-studio only) — accepted;
* reading `j.vm_id` (cloud-agents only) — **rejected**, with the video field
  list in the message.

Hash-verified round trip on both.

The same pass had a regression of its own worth recording: stripping the
module path also turned `serde_json::Value` into `Value`, which is not a type
the checker knows, and **nine commands quietly left the checked set** —
35 → 28 checked, 115 → 83 reads, all still reporting clean. A payload class
disappearing from a summary that only ever prints "0 findings" is invisible
unless the counts are watched. The path strip now runs after the
`serde_json::Value` test.

**38 commands, 126 field reads, 0 findings.** One unresolved type remains:
`create_chat -> no type named ChatId`, which is an alias, not a struct.

### Three wrong conclusions from one flaky harness

The revert matrix reported 12/12, then 11/12, then 9/12 on identical bytes.
The same three mutations missed on different runs, and the baseline —
which is the *unmutated* checker — was sometimes red. A selftest that fails
its own baseline is not a measurement.

Each cause was a way of being wrong that produced a *confident* wrong
answer, which is the only kind worth writing down:

**The sweep deleted live trees.** The selftest cleans up after itself, and
the cleanup swept every `milo-ipc-*` directory in temp. The revert matrix
runs it thirteen times, so one invocation's sweep removed a tree another
invocation was still reading, and the checker died with an fs error rather
than a verdict. The fix is not "sweep less often", it is "only sweep what
is provably dead": every tree carries the owning PID and only trees whose
owner is not running are removed. **A cleanup that can delete a live tree is
a new bug, not a fix** — and this one was introduced *by* the fix for the
15 GB of leaked fixtures.

**The check read a group that does not exist.** `guard-fragility-check.js`
wrote its normaliser as `(?:\.replace\(...\))?` — non-capturing — and then
read `m[3]`. There is no group 3, so `literalFlat` was always false, the
mismatched-normalisation rule never ran, and the check reported zero for a
reason unrelated to the code being clean. Third time in this pass of a check
that looks correct and is silent, after the `$` anchor that never matched in
CRLF and the `splitTopLevel` comma inside a doc comment.

**The work copy was written and immediately read.** `writeFileSync` returns
when the syscall returns, not when another process can read the file. On
Windows a newly created `.js` is routinely held for a moment by the
defender's scanner, and a child that opens it in that window dies in
`node:internal/modules/cjs/loader` before running a line. The fix is to read
the file back until it matches what was written, and to treat a copy that
never reads back as a reason to trust nothing from that run.

The last one is worth generalising: **handing a freshly written file to a
process is an operation that can fail silently**, and the cheap defence is
read-back verification. Without it this produced three different wrong
conclusions — a red baseline, a mutation reported as un-caught that does
reproduce by hand, and an occasional 12/12.

Two smaller rules came out of it. A harness that verifies other harnesses
must **verify its own mutation landed** before trusting a result. And a red
baseline must **print what the child said** — "BASELINE RED" on its own sent
me looking in the wrong place for an hour; the loader error was in the
output the whole time.

And a fourth, which only showed up once the first three were fixed. The work
copy lived in `docs/verification`, because that is where the file it copies
lives. That directory is not storage: **131 scripts sit in it and some of
them enumerate or load their siblings.** A killed run left a mutated copy
behind, and the next gate to walk the directory picked it up as if it were a
real script and died trying to run it — reported as *that gate's* failure,
which had nothing to do with it. Scratch files belong where scratch files do
not get collected; the copy now lives in `%TEMP%`, named with the owning
PID, and stale ones are swept only when that PID is dead.

### A gate that proves a defect and exits zero

`check-c08-reachability.js` prints

    FINDING: replan_permitted(.., self.stagnation.is_stagnant()) is
             UNREACHABLE at the recovery decision.

and exits **0**. `run-gates.js` expects the opposite, and says so:

    what: 'proves C08 is UNREACHABLE, so a non-zero exit is the correct
           answer today',
    expectFail: true,

so the runner reports it under `PROBLEMS` with "the defect may be fixed".
The defect has not been fixed. The disagreement is in the gate:

    ok('the Stagnant arm exits before decide_recovery, as documented',
       unreachable, ...);
    ...
    if (fails.length) { process.exitCode = 1; } else { 'reachability established' }

`unreachable` is the *finding*. It is passed as the **ok** condition, so a
PASS means "the analysis held", and every check passing means the defect is
still there — which is exactly when the gate exits zero. Its own header
asks "is C08's new disjunct reachable at all?", and answering "no" is the
result, not a pass.

Two ways to make the pair agree, both one-line:

* exit non-zero when `unreachable` holds — the gate's description and the
  runner's expectation, and the reading that matches "this gate proves a
  defect"; or
* drop `expectFail` and let the note move to the gate's own output — the
  reading that matches "this gate is an analysis, and a clean analysis is a
  success".

**Recorded, left alone — and then fixed, a day later.** When this was first
written, `check-c08-reachability.js` had been modified at 12:57 and
`run-gates.js` at 14:02, both during this pass. Editing the polarity of
someone else's gate while they are mid-edit is the same mistake as declaring
their module, so it was recorded with the line and the reasoning instead.

That condition expired. The gate's last write was 19 hours earlier, the
concurrent session had moved on to other work, and the mismatch was putting a
false signal — "the defect may be fixed" — into the authoritative gate
summary on every run. The first reading was taken, because it was the right
call *then*, and it was written down so that reversing it later is visible
rather than silent:

    if (fails.length) { ... process.exitCode = 1; }
    else {
      console.log('reachability established (' + pass + ' checks)');
      // A gate that PROVES a defect has to fail while the defect is there.
      if (unreachable) process.exitCode = 1;
    }

The nine reachability checks stay PASS — they are an analysis, and passing
means the analysis held. Only the exit code changes, because the exit code is
the verdict, and the verdict is "C08 is unreachable".

A recorded decision is not a permanent one. What matters is that changing it
says why the condition changed.

This is recorded at length because it is the cleanest example in the pass
of a finding that a checker should surface and a person should *not* act
on.
