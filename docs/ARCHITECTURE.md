# MILO Architecture (as built — no aspirations)

> This file describes the system as it exists in this tree. Every
> enforcement claim names the module that implements it. Proof
> state lives in `STATUS.md`; reproduction in `docs/DEMO_PLAN.md`.
> Items changed in the current one-pass session without a
> green run are marked UNVERIFIED — same rule as everywhere.
>
> **Stand: Befehlszahl/Stubzahl geprueft am 22.10.2026 gegen
> `crates/core/src/command_registry.rs`.** Zwei Zahlen, die in diesem
> Dokument historisch festgeschrieben sind und heute anders lauten:
>
> * **Slash-Befehlsregister: 41 Befehle, davon 8 Stubs, 33 lauffaehig.**
>   `CommandId` (`command_registry.rs:189`–`242`), `SPECS`
>   (`command_registry.rs:602`–`879`) und die Desktop-Dispatch
>   (`main.rs:4996`–`6955`, ein Arm je `CommandId`). Die acht Stubs sind
>   `/approve` (`command_registry.rs:442`), `/pause` (`:453`), `/resume`
>   (`:464`), `/cancel` (`:467`), `/test` (`:477`), `/pr` (`:480`),
>   `/handoff` (`:483`), `/voice` (`:486`); `/memory` ist lauffaehig
>   (`:439`).
> * **Desktop-IPC-Oberflaeche: 109 registrierte Kommandos, 0 Duplikate, 0
>   ohne Definition.** Aus dem `generate_handler!`-Block in `main.rs`
>   gezaehlt: 93 `#[tauri::command]`-Funktionen in `main.rs` plus 16 in
>   `studio.rs` = 109. Die geladenen UI-Module rufen **98** verschiedene
>   davon auf, alle registriert; **11** sind backend-only. (Nur `ide.js`
>   gezaehlt sind es 66 — so zaehlt es `ui-surface-check.js`; die Zahlen 66
>   und die 50/16-Aufteilung in den Addenda stammen vom 17.10.2026 und
>   bleiben dort als Historie stehen.)

>
> **Addenda 2-5 re-verified 17.10.2026, 06:56.** Every checkable claim
> was re-measured against source. **No status changed; five claims verify
> exactly, two references are stale.** The two stale ones are in addendum 2's
> UI-truth bullet and name a symbol and an element that the concurrent
> session has since removed from the desktop surface.
>
> **Verified true, measured:**
>
> * **`DEFAULT_OLLAMA_MODEL` / `DEFAULT_OLLAMA_URL` exist and are
>   single-sourced** (`llm.rs:111` / `llm.rs:108`; the model constant is
>   `"llama3.2"`, matching what addendum 3 says the UI always promised). The
>   desktop reads all three - `DEFAULT_OLLAMA_MODEL` and
>   `DEFAULT_OLLAMA_URL` at `main.rs:1067` and `main.rs:1071`,
>   `DEFAULT_DEEPSEEK_URL` at `main.rs:1200`.
> * **"Zero live model/URL literals in either provider builder" holds.**
>   Measured across `llm.rs`'s provider builders: **0** model-name or base-URL
>   literals outside comments.
> * **"`alert()` ... in Produktkanäle" holds.** `ide.js` contains **0**
>   `alert(` calls and **0** `console.*` calls.
> * **"66 commands, all defined AND registered" holds exactly.** The
>   `tauri::generate_handler!` block (`main.rs:7699`) registers **66** bare
>   command names: **0 duplicates**, and **0 registered names without a
>   matching `fn` definition** (148 `fn` definitions in the file). The UI
>   invokes **50** distinct commands and **0** of those are unregistered.
>   The remaining **16** are backend-only, which is exactly what addendum 3
>   already documented ("registered in `generate_handler!`, retained - no
>   deletion on suspicion").
>
> **Stale - the symbol addendum 2 names no longer exists.** Addendum 2 says
> the 9 blocking errors were moved to "a non-invasive Output-tab channel
> (`notifyError`)". A workspace-wide search of every `.js`, `.rs` and
> `.html` file (excluding `target/` and `node_modules/`) finds
> **`notifyError` nowhere**. The element that channel was built around is
> gone too: **`#toast` is no longer declared in `ide.html`**. The live
> channel is **`notice(text, ms)` writing to `#notice`** - `ide.js:184` -
> which is what the surviving error paths now call (`notice(String(e))` at
> ~20 sites, plus `addSystem('error: ' + e)` for transcript-level errors).
>
> So the *claim* the addendum makes - no blocking dialogs, everything
> through a product channel - is true and verified. Only the *name* it
> gives that channel, and the Output-tab framing, are out of date.
>
> **Half-life warning.** This subsection describes a surface the concurrent
> session is actively rewriting: `ide.css` at 06:49:01, `ide.js` at
> 06:50:26, `ide.html` at 06:33:10 as measured. Treat the two stale
> references above as accurate **only as of 06:56**, and re-check before
> relying on them. The four Rust-side claims in this subsection have no
> such caveat - `llm.rs`, `main.rs` and the command registry are not being
> rewritten at this rate.

## Layout

```text
crates/core          milo-core — the engine (all logic, all gates)
crates/cli           milo-cli (lib) + milo binary (thin dispatch)
apps/desktop/src-tauri
                     milo-desktop — Tauri shell (IPC, PTY, vault)
apps/desktop/ui      static frontend (ide.html/ide.js/ide.css; no build step)
docs/                methodology, epic map, demo plan, verification bundles
```

No other service processes, no second pipeline, no extra
frameworks. `target/` is a build cache, never a source.

## The enforcement chain (single path)

```text
intent
  → mission.rs (MissionCompiler) / business_compiler.rs
  → mission_gate.rs (PlanningTicket; RequiresHumanDecision blocks)
  → plan_search.rs → task_dag.rs (TaskDag, transactional)
  → execution_ticket.rs (ExecutionTicket: scoped, single-use,
     time-bounded, revocable)
  → authorized_executor.rs (AuthorizedExecutor::execute)
  → tools.rs (ToolContext::execute / execute_approved)
```

Rules, all fail-closed:

* Kill switch is checked FIRST, everywhere (executor, ticket
  consumer, supervisor, batch paths).
* `ExecutorPolicy::Strict` (production): mutating calls need a
  live ticket; read-only calls pass through. `ReadOnly` refuses
  all mutations. `Disabled` refuses everything.
* There is no second mutation path: `agent.rs` (single +
  batch), `agent_loop.rs`, `orchestrator.rs`, `issue_to_pr.rs`,
  `review_exec.rs` all go through `AuthorizedExecutor` or a
  documented local-only equivalent (see below).
* `ToolContext::execute` fails closed on refused paths
  (`ToolResult::error`, no mutation). No caller may fall back to
  a raw join on refusal (swept repo-wide; zero remaining sites).

## Consent (desktop runs)

* Default policy: read `Always`, write/exec `Ask`, destructive
  escalation on. Every `Ask` raises a dialog; deny/Esc/timeout/
  closed-channel all deny. "Remember" binds the decision.
* Sub-agents: `Always` policy BUT `AutoDeny` consent mode plus
  `escalate_destructive` — writes in scope proceed, exec/destructive
  refuse without a human.
* Desktop attaches NO `AuthorizedExecutor` and mints NO tickets:
  runs are consent-gated local-only agents. Ticketed execution
  exists only in `review_exec` (review decisions) and
  `agent_wiring_v2` pipelines.

## Filesystem boundary (one rule, many call sites)

* `tools::safe_join` (absolute/`..`/UNC/drive-letter/NUL/
  control/tilde/device-name/dot-only refusal + containment) is
  used by: tool calls, the symbol editor (`edit.rs`, plus
  symlink refusal shared with checkpoints), checkpoint
  restore, worktree create/remove, desktop file IPC, agent
  undo/provenance/LSP bookkeeping (`undo_path_for`), PTY cwd.
* Symlinks: refused as edit targets, as ancestors on restore,
  and in `lsp::did_change` (second layer; exfiltration to the
  language server).
* Atomic writes (tmp + fsync + rename) with per-target temp
  names (no same-stem collision under parallel tasks).
* Rollback (checkpoints, undo stacks, task states) only touches
  product-managed paths; untracked user files are preserved by
  default (`preserve_untracked`, truncated-checkpoint refusal).

## Edit transactions (19.10.2026)

`crates/core/src/edit_transaction.rs`. It sits between `edit.rs` and the
filesystem: `Editor::edit_symbol`, `delete_symbol`, `add_after_symbol`
and `rename_identifier` no longer call a write primitive. They call
`commit_through_transaction` -> `edit_transaction::commit_edit_rebased`,
which is a one-entry transaction whether or not a caller asked for one.
That is deliberate - a transaction layer that only runs on request is
off exactly when a host forgets, and the property it advertises is then
a claim.

* **Commit protocol.** PREPARE (content into a `create_new` temp file,
  fsynced) -> write-ahead journal -> APPLY (rename + parent fsync).
  Nothing is renamed until every temp is ready, so a failure on the
  second file of ten cannot leave the first applied.
* **State machine.** `TransactionState::allows` is the whole
  enforcement; every move goes through `Transaction::transition`. It
  and the guards in `rollback`/`commit` are not allowed to disagree -
  they did once, and the probe caught it (below).
* **Base hash (E04).** The caller declares the hash its change was
  computed against, and the transaction re-checks it at prepare time.
  That second check is the one that matters: it closes the window
  between "read the file" and "rename onto it", which is where a lost
  update actually happens.
* **Rebase.** If the file moved, the change is merged onto the current
  content at symbol granularity via the existing `edit::semantic_merge`
  rather than discarded. A merge that does not decide is REFUSED
  (`semantic_conflict`): conflict markers are never written to a source
  file, because that is not a merge, it is a syntax error with a good
  reputation.
* **Minimality (E07).** BOM drop/add, whole-file line-ending flip, and
  introducing mixed line endings are refused; so is rewriting more than
  90 % of a file at least 64 KiB long. A trailing-newline change is
  reported but NOT refused - a guard that refuses a legitimate change
  gets switched off.
* **Generated code (E08).** Header marker / name pattern / lockfile.
  Default is a warning on the entry, not a refusal.
* **Leases (E06).** TTL, owner, renew, reap, per workspace root.
* **Journal.** `.milo/edit-journal/` (already covered by `.gitignore`).
  Retention is `MAX_RETAINED_COMMITS`; `prune_commits` orders by file
  mtime and reads a record's content only when it is about to delete
  it, because a retained record carries its pre-images and parsing them
  on every edit would read the whole retention window per keystroke.
* **Rollback / undo.** `Transaction::rollback` and `undo_committed`
  restore a pre-image only while the file still hashes to what this
  module wrote. A file that moved since is reported and left alone -
  overwriting it would destroy a change this module never saw.
* **Recovery.** `recover_pending` runs once per root per process,
  before the first transaction, and UNDOES a half-finished commit. It
  never rolls forward: the staged content lives in a temp file a crash
  may have removed, so undo is the only honest choice.

**What it does NOT do** (the boundaries, not the marketing):

* Multi-file atomicity against an external writer. `rename` is atomic
  per file and no filesystem primitive covers several; the journal
  makes a crash reconcilable, not impossible.
* Cross-process leases. The table is per process. Two `milo` instances
  will not see each other's leases; the base-hash check is what stops
  the write that gets through from clobbering.
* A VCS. No three-way merge against a remote, no patch application.
* It is a second transaction layer beside `edit_tx.rs`, which arrived
  separately and covers E03/E04/E05/E06. They compose (outer wrapper
  around inner write) but they duplicate the same property and keep two
  journals and two lease protocols for one file. Unifying them is an
  ownership decision, not a line of work.

**Runtime evidence, not just compilation.** `cargo check` passed this
module and every static gate in the repo while three defects were live:
`Editor::edit_symbol` wrote the caller's text as the **whole file** (so
editing one symbol deleted every other symbol in it); `allows` had no
`Committed -> RollingBack` edge, so every undo returned
`invalid_transition`; and `begin` never built the journal handle, so the
write-ahead log never ran on the production path at all. None is visible
to a type checker. The probe that found them lives in
`docs/verification/edit-transaction-probe/` (61 scenarios, 0 failures on
19.10.2026, running the real `edit.rs` and `edit_transaction.rs`) and
its README states exactly which helpers are shimmed.

`EditResult::transaction_id` is the correlation handle from an edit to
the journal record that makes it reversible. It is `None` on the paths
that return without writing, because a no-op has no transaction.

## Secrets

* `secret_broker` holds plaintext; handles elsewhere. Keys
  never in logs, Debug output (`Provider`, `VaultKey` redacted),
  UI, Markdown exports (redacted before escaping), or telemetry.
* Desktop provider switching checks key presence AND
  non-emptiness, fails closed with typed errors, never falls
  back silently. Model-id overrides outside the fabric registry
  warn (all providers, all binaries) but send as asked.
* Crash reports: local-first, no upload, no env, no secrets.

## Models (DeepSeek Chat primary) — R1

* **One construction path.** `crates/core/src/provider_build.rs` is
  the only place that turns an environment into an `llm::Provider`.
  The CLI (`milo_cli::build_provider`) and the desktop shell
  (`build_provider`) both call it; neither builds a `Provider` struct
  inline any more. A provider change lands on both surfaces at once.
* **The registry performs the request.** `Provider::fabric` carries a
  `ModelHandle` — a `ModelDescriptor` plus its live adapter — obtained
  from `ModelFabric::canonical`. The registry's context windows,
  capability flags and `CostProfile`s therefore govern a live run, and
  `validate_request` refuses a request the descriptor cannot serve
  *before* a socket opens.
* **One id contract.** `model_fabric::DEFAULT_MODEL_ID` and
  `llm::DEFAULT_DEEPSEEK_MODEL` are the same string, `deepseek-chat` —
  DeepSeek's documented API id, which the registry now carries a
  descriptor for (alongside `deepseek-reasoner`). Before R1 they were
  `deepseek-v4-flash` and `deepseek-chat` and nothing noticed, because
  no production path bound a descriptor to a request.
* **Fail-closed, no fallback.** An id outside the registry is refused
  when the provider is built, with the ids that do resolve listed in the
  error. There is no hand-written-transport fallback: a silent
  substitution would meter the run at a price the operator did not
  configure.
* Native DeepSeek transport (`reasoning_content` preserved);
  OpenAI-compatible transport for Spark/Moonshot/Free. Ollama keeps
  the hand-written native `/api/chat` transport — that protocol is not a
  `/chat/completions` wire, so the fabric has no adapter for it.
* Selection is capability- AND data-class-gated at the router
  (secret content routes local-only). No silent downgrade or
  substitution anywhere; unknown providers/keys are typed errors.
* Cost: tracked where reported, shown as unknown otherwise —
  never zero. Desktop runs carry no cost ceiling (open product
  decision, see STATUS).
* **Not proven:** no live keyed call has been recorded, so DeepSeek's
  real API behaviour is unverified. The registry entries come from
  DeepSeek's published contract, not from an observed response.

## Isolation (honest tiers)

**Single enforcement point: `crates/core/src/isolation.rs`.**

`IsolationEnforcer::enforce` / `enforce_once` is the only code in the
workspace that applies OS-level isolation. The CLI
(`crates/cli/src/lib.rs::enforce_isolation`), the desktop shell
(`apps/desktop/src-tauri/src/main.rs::enforce_desktop_isolation`) and
the wired agent (`agent_wiring_v2::WiredAgentV2::run`) all route
through it. `sandbox::apply` has no other production caller, and
`microvm_firecracker` now has one (the Firecracker tier's API client).

### The ladder

| rank | tier          | what is actually in force |
|-----:|---------------|---------------------------|
| 0    | `in_process`  | `tools::safe_join` + `AuthorizedExecutor`. No kernel confinement. |
| 1    | `os_sandbox`  | Landlock + seccomp (Linux), `sandbox_init` (macOS), Job Object (Windows). |
| 2    | `container`   | Linux namespaces + cgroups. |
| 3    | `microvm`     | QEMU microVM. |
| 4    | `firecracker` | KVM microVM driven over the Firecracker HTTP/UDS API. |

`milo isolation` prints the ladder for a host, the reason any tier is
unavailable, and the proof for the process (or says plainly that none
has been established yet).

### The contract

* **Fail-closed, decided once.** The platform backends are always
  called with `strict = false` so the enforcer receives a *complete*
  report of every layer attempted, installed or skipped. The
  fail-closed decision then lives in exactly one place
  (`IsolationEnforcer::decide`), against a declared
  `IsolationPolicy { minimum_tier, allow_degraded }`. A refusal
  returns `Err` and the run does not start.
* **No silent fallback.** A degradation is recorded in the proof
  (`degraded`, `degradation_reason`), and `IsolationProof::is_verified`
  is then `false`. A degraded run cannot sign an attestation that
  reads as isolated.
* **SLSA consequence.** `IsolationProof::as_claims` emits one claim per
  mechanism with `verified = mechanism.installed`, plus a headline
  claim. `derive_slsa_level` requires *all* claims verified for L3, so
  a single skipped layer caps the chain at L2. That coupling is pinned
  by `a_degraded_proof_caps_slsa_at_l2`.
* **Process-global, memoised.** OS isolation is a property of the
  process, not of a run, so `enforce_once` memoises the proof and
  re-validates it against each caller's policy. `enforce` is the
  explicit, un-cached primitive.
* **Windows honesty.** A Job Object bounds processes and memory; it
  does not confine the filesystem. `sandbox/windows.rs` records
  `windows_fs_isolation` as *not installed*, so that gap is inside the
  signature rather than in a stderr line nobody reads.
* **Landlock "partial" is not "enforced".** `sandbox/linux.rs` records a
  partially-enforced ruleset with `installed: false`.

### What lands where

| surface | file | change |
|---|---|---|
| proof | `agent_wiring_v2.rs` | `run()` enforces first; `outcome.isolation`; attestation claims from the proof |
| proof | `apps/desktop/.../main.rs` | PRE-FLIGHT enforces before the agent exists; attestation claims from the proof |
| proof | `crates/cli/src/lib.rs` | `enforce_isolation` before the provider is built; the proof is handed to `WiredAgentV2` |
| evidence | `evidence.rs` | `ClaimKind::IsolationEnforced` — `Critical`, `must_be_supported()`; a degraded run also emits `Refutes` evidence |
| report | `commands.rs` | `milo isolation` / `CommandOutput::Isolation` |
| backends | `sandbox/{linux,macos,windows,stub}.rs` | `SandboxReport::layer_outcomes: Vec<LayerOutcome>` — structured, per-layer, installed-or-not |

### Prior state (for comparison)

Before this module, `sandbox::apply` had exactly one production caller
(the CLI `--sandbox` flag) and `microvm_firecracker` had zero. Both
run surfaces attested a hardcoded claim reading "no OS sandbox
applied" with `verified: true`. That was an accurate description of a
product that did not isolate, signed.

## Evidence and truth states

* Claim statuses are DERIVED (`Supported/Probable/Weak/
  Unsupported/Refuted`), never asserted. Missing proof reads
  UNVERIFIED (UI + CLI + reports), never green.
* `EvidenceStore::requirement_coverage` joins Mission
  requirement ids to claim statuses (`milo coverage` CLI).
* SBOM (CycloneDX, deterministic), governance Markdown bundle,
  trajectory log, SLSA-style attestation chain, hash-chained
  audit. Reports are bounded and injection-escaped.

## What is NOT wired (no fiction controls)

* Run-control plane (`/pause/resume/cancel`), task→checkpoint coupling,
  cost gates,
  scheduler daemon, updater/signing, SSO/RBAC depth, cloud
  deploy/scale, model live calls, benchmarks. Each is either
  absent from the UI or an explicit honest stub (`ok=false`).
* **`/rollback` is no longer in that list.** It is a live command
  (`command_registry.rs:439`): it writes the previous content of the
  files the agent changed back into the workspace, through the same
  workspace-write gate as the file view. `/pause`, `/resume` and
  `/cancel` are still honest stubs, with the reasons the registry names
  (`command_registry.rs:453`, `:464`, `:467`).
* Ghost mode quiets streaming output only; Pair is API-only
  (`set_mode` accepts it, no UI control offers it — undiscoverable by
  design, not a fake button). Disabled UI controls say why.

## V5 addendum (15.10.2026 — all UNVERIFIED, no runtime proof in this pass)

* Review: `review_api_contract()` names the single queue
  (`ReviewQueue::load` + `REVIEW_FILE_NAME`) and its thin shims
  (CLI `ReviewArgs/cmd_review`, IPC `confirm_review_exec`).
  `ReviewItem::render` redigiert Freitext display-seitig
  (`redact_secrets`); Fingerprint hasht RAW.
* States: `is_rollback_allowed/is_forbidden_terminal_exit`
  (`Failed/Completed→RolledBack` only); crash recovery stays
  INTERRUPTED/RECOVERY_REQUIRED via `recover_interrupted()`.
* Gate: order REQUEST→…→AUDIT with observable `GateStage`;
  single path `AuthorizedExecutor::execute`; IPC `SCHEMA_VERSION=1`.
* Mission: `needs_review_summary()` (non-committed ids, ≤64);
  single entry `MissionCompiler::compile` → `MissionGate`.
* Evidence: `RequirementMatrixRow/build_requirement_matrix/
  matrix_coverage` (green only if verified==total>0).
* Tasks: `TaskConstraints`, `presence()` (real slot only),
  `replan_scope()` (node + `descendants()`, unknown = empty).
* Models: `PRIMARY_MODEL_CONTRACT`, `ModelDecisionProvenance`
  (cost None = unknown), `SELECTABLE_PROVIDERS` (5 ids),
  single CLI builder (`build_provider`), `single_candidate()`
  for the primary path, retry discipline (transient only).
* Safety: `safe_join` boundary (UNC/extended/tilde/drive/
  dot-only/control/device + containment); `MigrationPlanReport`,
  `ReversibilityStatement` (always non-reversible, no DOWN script);
  `IacReport::provenance()` (heuristic only);
  `DeploymentPreflight::check` (offline blockers);
  `RollbackPlan::validate` (user edits preserved);
  `EvalManifest` (`EVAL_HARNESS_VERSION=1`, no hidden content).
* UI: sidebar toggle + `aria-current`, honest terminal
  (spawn id+dims, exit code; PID/started-at via `pty_list`-IPC
  verfügbar, UI ruft es derzeit nicht auf — CWD nicht exponiert,
  dokumentiert statt erfunden),
  banners dismissible, updater banner force-hidden.
  (Superseded 10/2026: minimal chat surface ohne Terminal-Panel;
  PTY-IPCs + `/agents`-Snapshot bestehen backendseitig.)

## V5 addendum 2 (16.10.2026 — all UNVERIFIED, no builds/tests in this pass)

* Models: desktop `deepseek-flash` default eliminated — `build_provider`
  plus both `ProviderInfo` labels use `llm::DEFAULT_DEEPSEEK_MODEL`
  (same default the CLI twins already used); two-layer id contract
  documented in README §7 (transport warn-and-send vs fabric
  fail-closed). Bench baselines spanning this change are incomparable
  until re-recorded (STATUS.md Block BW).
* Registry: `/status` added to `list_commands` (was dispatched +
  advertised but palette-unknown); dispatch/help/registry triangle
  verified complete (30/30 IPC, 8/8 events).
* No-silent-substitution: `set_mode` rejects unknown modes with a
  typed error instead of falling back to Normal.
* UI truth: provider switches start disabled until the backend
  confirms (titlebar + Settings + initial markup); ghost palette
  action is a real toggle; mode buttons/autonomy select follow only
  successful `set_mode`; all 9 blocking `alert()` errors moved to a
  non-invasive Output-tab channel (`notifyError`); `index.html` shim
  lost its inline script (CSP `script-src 'self'` clean).
* INCOMPLETE (documented, not fixed — each needs compiler proof):
  lexical-only containment lets in-workspace symlinks escape on
  read/write (STATUS.md Block BS); `secret_scan`/`content_trust`
  have no production caller and outbound prompts are unscreened
  (Block BT); `content_trust` lattice unconsumed by context merge
  (Block BO). SECURITY.md §§5–6 and the model contract above now
  state these boundaries instead of implying coverage.

## V5 addendum 3 (16.10.2026 — all UNVERIFIED, no builds/tests in this pass)

* Defaults single-sourced: desktop local model/URL → `llm::`
  `DEFAULT_OLLAMA_MODEL/_URL` (was `qwen3.6:27b`, UI promised
  Llama 3.2); Moonshot base/model → fabric consts (CLI twin too);
  DeepSeek base URL → `llm::DEFAULT_DEEPSEEK_URL`. Zero live
  model/URL literals remain in either provider builder (STATUS.md
  Blocks AW/CI/CJ/CK/CL/GF/GG).
* Provenance mirrored: desktop Turbo logs fabric descriptor
  read-only like the CLI twin; `ModelDecisionProvenance` producer
  corrected (CLI, not zero); dead-binding comments on
  `SELECTABLE_PROVIDERS`/`PRIMARY_MODEL_CONTRACT` defused.
* Hashes domain-separated in desktop (`milo-desktop-*-v1`);
  `with_usage` cost-0 convention documented (unmetered, not free).
* Attestation fiction removed: desktop isolation claim no longer
  says "process sandbox" (never applied there); desktop sandbox
  gap named as follow-up (STATUS.md Blocks GV–GX).
* Desktop `lsp_diagnostics` through `safe_join` (was raw join);
  provider `set_mode`/unknown-mode typed errors; no wildcard
  key-name fallback in `/model`; unknown agent-event types log
  instead of vanishing; consent failures keep dialog for retry.
* UI safety: dirty-tab close guard + beforeunload guard; modal
  focus on safe defaults; tree/session/palette keyboard roles;
  errors out of `console.*` into product channels; workspace and
  health unknowns distinguished from absent.
* Config: `deny.toml` duplicate `[graph]` merged (was unparsable);
  all manifests + Tauri JSON + env template dup-scanned clean;
  inert cargo configs (root `config.toml`, `.cargo/Cargo.toml`)
  documented, not moved (no VCS rollback available).
* Updater option (B) verified done in-tree (R5 note corrected);
  toolchain/dist/dependabot pins consistent; eval workflow honest
  (`|| true` pre-baseline, loud regressions).
* Removed 20.10.2026 (cleanup, no source impact): `milo_tree.txt`,
  `desktop.ini` and the strategy/marketing artifacts (pitch deck,
  landing pages, `CONTENT3`, `fonts/`, `assets/`) were unreferenced
  by code or CI; they were moved to a quarantine folder outside the
  repository. Still kept: `reconcile.sh` vs xtask (xtask canonical);
  root `xtask/main.rs` stale duplicate (kept, documented trap).
* Dormant governance cluster (STATUS.md Blocks IG–IT, Grep-belegt):
  top-level `model_*` (adapter/cost/ensemble/consensus/policy/
  benchmark/latency/fallback/health) implementiert + getestet, aber
  ohne Produktionsaufrufer; Querverweise nur cluster-intern.
  Verdrahtet sind Fabric-Transport + Router-Metriken. R1-Umfang
  damit groesser als formuliert (Transport ersetzen oder Schichten
  zusammenfuehren, mit Compiler + Suite als Gate).

## V5 addendum 4 (16.10.2026 — all UNVERIFIED, no builds/tests in this pass)

* Single-substitution: `set_mode` + CLI-Dispatch + Model-Switch
  ohne Wildcards (unbekannt = typisierter Fehler statt stiller
  Default); `/status` ins `list_commands`-Register; unbekannte
  Agent-Events loggen statt zu verschwinden; CLI-`emit_event`
  exhaustiv (neue Variante = Compile-Fehler).
* UI-Wahrheit: Provider-Switches disabled bis Backend-Antwort
  (Markup + JS + Settings-Spiegel); Ghost-Toggle echt; Modus- und
  Chat-State folgen nur Backend-Erfolg (tote Single-Slots wie
  `activeFileMeta` entfernt — mtime lebt pro Datei-Eintrag);
  Consent-Fehler behalten Dialog für Retry; alle `alert()` und
  `console.*` in Produktkanäle; Workspace-/Health-Unbekannt vs.
  Abwesend getrennt; Missions-Kontext am zentralen Trichter.
* UI-Sicherheit: Vault-Erstellung im kanonischen UI (war nur
  Unlock), Start-Hinweis, Dirty-Close + Beforeunload-Guards,
  Modal-Fokus auf Ablehnung, Tree-/Row-/Palette-Tastatur mit
  Rollen, Ctrl+N belebt, Backdrop nur für Auswahl-UI.
* P6-IA: Projekt-Switcher (Liste/Filter/Anlegen, Palette-Aktionen,
  Demo-Plan aktualisiert); alle ~120 Element-IDs und alle
  dynamischen CSS-Klassen beidseitig geschlossen; alle
  innerHTML-Stellen einzeln auf Escape geprüft.
* Config: `deny.toml`-Doppel-`[graph]` gemergt (war unparsbar);
  Desktop übernimmt Workspace-Lints + `publish = false`;
  alle Manifeste/JSON/Env dup-scanniert sauber (ein Scanner-
  Fehlalarm dokumentiert); inerte Cargo-Konfigs + fehlendes VCS
  + Xtask-Lock + Root-Dubletten als Operator-Follow-ups benannt.
* Doku-Wahrheit: `SELECTABLE_PROVIDERS`/Kontrakt-Kommentare
  entwaffnet (mit einer Korrektur meinerseits: CLI baut
  Provenance doch — Desktop spiegelt sie jetzt auch);
  SECURITY §§5/8/10 feldgenau (Pre-Send-Lücke, SBOM, Record-Typen,
  Attestation ohne Toolchain/Env-Felder); Pair/API-only richtig;
  tote Flagge `--no-capabilities` markiert + zur Laufzeit
  angesagt (Regress-Muster); Root-Dubletten + Legacy-Köpfe
  dokumentiert statt gelöscht.
* Echte Bugs (alle minimal, alle mit externem Proof offen):
  LSP-Traversal via `safe_join`, Seal-`unwrap_or(false)`→`true`,
  Attestations-„process sandbox"-Fiktion entfernt, Hash-Domänen
  getrennt, Vault-`MIN_PASSWORD_LEN` exportiert, Redactor-Union
  (mit selbst gefundenem Fast-Path-Fehler), `print_redacted_json`
  + Coverage-Renders auf Union.

## V5 addendum 5 (17.10.2026 — all UNVERIFIED, no builds/tests in this pass)

### Desktop IPC surface (109 commands today; 66 as of 17.10.2026, all defined AND registered)

The shell exposes one command per capability. `ui-surface-check.js`
asserts the partition mechanically: a definition that is not in
`generate_handler!` is unreachable code and fails the check, and so does
a registration without a definition.

Surface added or consolidated in this pass:

| Command | What it is |
|---|---|
| `model_catalog` | The one model list. Built from `model_fabric::ModelRegistry::builtin()`; computes `free` (zero cost profile), `downloadable` (provider `ollama`), `installed` (live daemon), `key_present` (presence only, never the value) |
| `model_pull` / `model_pull_cancel` | Real `ollama pull <tag>` child, `kill_on_drop`, streamed as `model-pull-progress`. Tag must be a known `ollama` descriptor and pass a charset check |
| `set_local_model` | Selects the installed local model. Closes a real gap: `AppState::active_local_model` was initialised, documented and never written |
| `voice_status` / `voice_listen` | Per-direction probe and one dictation pass |
| `bench_overview` | Suite + registry priors + only the reports present on disk |
| `workspace_clone` | `git clone --depth 1` from an allowlisted `https://github.com/<owner>/<repo>`, argv form, app-owned destination |
| `connect_status` | MCP servers + live tools of the bound workspace |
| `connector_add` / `connector_remove` | The only writers of the MCP config. Re-parse after write, restore the previous bytes on failure, audit, gitignore warning |
| `plugins_status` | Skills (`.milo/skills`) and extensions (`.milo/extensions`) as they exist on disk |
| `workspace_rights` / `workspace_rights_set` | Read/publish the workspace-scoped `team_policy::PolicyStore` policy the run path resolves. Every save publishes a NEW version and audits it |
| `chat_running` / `tts_stop` | Per-tab run truth; real playback stop |

`check_ollama` and `model_catalog` now share one daemon probe
(`ollama_installed_models`) instead of two.

### Voice, both directions (`crates/core/src/voice.rs`)

Follows the same host-OS contract the TTS path already used, and the
same honesty rule:

* Windows — `System.Speech.Recognition` via PowerShell, offline, default
  input device, `DictationGrammar`.
* macOS / Linux / other — `input_available()` is `false` and `listen()`
  returns a typed error. No bundled recognizer is declared, so none is
  claimed.

`input_available()` is a real probe of an installed recognizer. It is
never optimistic, which is what lets the UI disable its microphone with
a reason instead of faking a transcript. Output stays on the existing
TTS path and muting calls `tts_stop`, which aborts the task and reaps the
child.

### Rights are one mechanism, not two

`set_mode` (normal/ghost/pair) only changes how much Milo narrates. It is
deliberately NOT a permission model. "What may Milo do here?" is answered
solely by the workspace-scoped `team_policy::PolicyStore`, read through
`workspace_rights` and written through `workspace_rights_set`, so a
saved policy is the same object the run path resolves. A UI-only
permission model would have been a second truth with no effect.

### Verification tooling

`docs/verification/ui-surface-check.js` was rewritten: the old heuristics
reported 46 false "unreferenced id" findings against the current
markup, which is worse than no check because it trains you to ignore it.
It now verifies DOM lookups (including ids built from the `VIEWS`
list), the rail/markup correspondence, backend existence AND
registration, CSS balance, and the CSP-relevant properties. It runs as
the new `desktop-surface` CI job (no Rust toolchain, ~5 s).
