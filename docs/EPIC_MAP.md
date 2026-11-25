# Epic-Map — Revolution Roadmap v2, kalter Status

> **Stand: Belegzahlen des Epic-Maps geprueft am 22.10.2026 gegen
> `docs/verification/check-epic-evidence-points.js` (die Zeilen selbst aus
> `docs/EPIC_MAP.md` gezaehlt, nicht aus dem Kopf).** Heute: **121**
> Epic-Zeilen, **62** Dateiverweise, **8** Beweis-/Config-Verweise, **44**
> Symbolverweise — die Zahlen, die das Skript beim Lauf ausgibt. Die
> Befehlszahl des Produkts steht in `docs/UI_SURFACE.md` und in
> `crates/core/src/command_registry.rs` (41 Befehle, 8 Stubs, 33
> lauffaehig; geprueft am 22.10.2026).
>
> **Evidence note re-verified 17.10.2026 (second pass).** An earlier
> revision replaced `file.rs:LINE` citations with symbol anchors, because
> a line number in a file still being edited is a claim with a half-life
> of hours. That was the right call and this pass keeps it. What changed
> since: three of the eight re-checked claims no longer hold, and all
> three are corrected below rather than quietly dropped. **No status in
> any epic table changed** - what moved were three sentences of evidence.
>
> Re-verified and still true: `PlanAssumption` and
> `EpistemicStatus::is_executable` exist in `plan.rs`;
> `pub struct StagnationTracker` exists and its `Stagnant` arm still ends
> in `break`; `fn data_dir()` in `crates/cli/src/lib.rs` is still private.
>
> **SUPERSEDED 19.10.2026 — F13 is no longer OPEN.** The row below used
> to read `| F13 | Proof threshold | OPEN | kein Treffer 15.10. |`, which
> was a grep result from 15.10., not a statement about intent. It is
> false now: `crates/core/src/proof_threshold.rs` exists, is declared in
> `lib.rs`, and is reachable from the terminal via
> `milo threshold --evidence <snapshot>`, which exits non-zero when the
> bar is not met. The gap it closes is real and specific:
> `evidence::Claim::recompute_status` counts evidence ROWS, so three
> copies of one CI log read as `Supported`; the threshold counts
> INDEPENDENT units, collapsing entries that share a producer and a
> content identity. The bar itself is an explicit, hashable value
> (`ThresholdPolicy::digest`) rather than an implication of whichever
> consumer asks, and reports carry that digest.
>
> Scope limit stated in the module header and repeated here so the row is
> not read as more than it is: `threshold` ADVISES, it does not gate.
> No run path calls it to refuse work, and the completion gate still has
> zero callers, so "the threshold was enforced" is not yet a true
> sentence about this system. Status is IMPLEMENTED, not PROVEN — the
> proof claim needs the test run recorded in §8, not this row.
>
> **SUPERSEDED 18.10.2026 — F03 is no longer OPEN.** The clause above
> used to end "no test-impact module exists among the modules declared in
> `lib.rs`, so F03 is still OPEN". That was true when it was written and
> is false now: `test_impact.rs` exists, is declared in `lib.rs`, and is
> reachable from `crates/cli/src/lib.rs`, which builds the test plan from
> `test_graph::{TestGraph, TestGraphConfig}`. The gate that enforced the
> old claim (`check-epic-evidence.js`, "no test-impact module exists")
> turned red on the day the module landed, which is the correct direction:
> a roadmap that keeps claiming OPEN after the feature ships is a
> roadmap nobody reads. The claim, the row and the gate were updated
> together.
>
> Corrected, claim by claim:
>
> * **"the `assumptions: vec![]` placeholder is still present in both
>   `agent_loop.rs` and `agent_wiring_v2.rs`"** - the literals are still
>   there, but calling them *placeholders* was wrong. Both sit inside
>   `fn mk_ready_mission()`, a test fixture. They are empty vectors
>   because the test does not exercise assumptions, not because something
>   is missing. Presence is not meaning, and this sentence was the
>   roadmap's evidence for C15 being open.
> * **"its `Stagnant` arm still ends in `break` before
>   `decide_recovery`"** - still true, and this pass worked out *why that
>   matters*: it is the reason C08 cannot be closed the way the recipe
>   describes. The arm gates to failed and leaves the loop, so the
>   recovery decision is only ever reached with `stagnant == false`.
>   See C08.
> * **"among the 139 declared in `lib.rs`"** - the number was wrong, and
>   is now gone rather than corrected. An earlier revision replaced
>   `file.rs:LINE` citations because a line number has a half-life of
>   hours; a module *count* has the same problem. It measured 137 during
>   this pass and 138 minutes later, without anyone editing it
>   deliberately. `check-epic-evidence.js` counts the declarations itself
>   and prints the number, so the reader gets a live figure and this
>   note cannot rot.
>
> The promise "Kein Eintrag ohne Beleg" is now enforced mechanically for
> the 121 epic rows rather than kept by care:
> `check-epic-evidence-points.js` resolves every Beleg that names a file
> (62 file references plus 8 proof-log/config citations) or a symbol (44),
> checks that no row lost its Beleg or
> left the declared status vocabulary, and fails if any citation stops
> resolving. Six classes of defect are proven by planting each one. Its
> one stated limit: a symbol check cannot tell a definition from a use,
> so a symbol renamed in its own module but still called elsewhere would
> pass - that needs a compiler, not a grep.
>
> Each of these is checked mechanically by `check-epic-evidence.js`,
> which also verifies the owner function of the two `assumptions` lines
> rather than their presence, and fails if this note goes stale again.

## Epic A — Foundation

| ID | Item | Status | Beleg |
|---|---|---|---|
| A01 | Module names | IMPLEMENTED | `agent_md`/`lib.rs`-Deklaration konsistent (V4 §0) |
| A02 | Cargo.lock | PROVEN | committed; `--locked`-Jobs laufen |
| A03 | Repository metadata | PARTIAL | URLs in `Cargo.toml` gesetzt, Remote unverifiziert |
| A04 | Exact toolchain | IMPLEMENTED | `rust-toolchain.toml` → `1.99.0` |
| A05 | Clean-room build | PARTIAL | Release-Build grün 14.10.; Clean-Room/CI-Matrix offen |
| A06 | Clippy zero warnings | OPEN | ~44+ Lib-Warnungen, Triage läuft |
| A07 | Cross-platform tests | PARTIAL | Suite `cross-platform` existiert; Matrix-Beweis offen |
| A08 | Docs build | PARTIAL | `cargo test --doc` läuft via Verifikations-Skripte (grün 14.10., 0 laufende Doctests); kein CI-Doc-Job, kein mdbook |
| A09 | Release smoke | OPEN | kein Smoke-Job mit Artefakt-Beleg |
| A10 | SBOM | IMPLEMENTED | `export_sbom` + `milo sbom`, echte Artefakte |
| A11 | Dependency policy | IMPLEMENTED | `deny.toml` + Audit-Module |
| A12 | Signed releases | OPEN | keine Keys/Endpoints (R5) |
| A13 | Updater key | IMPLEMENTED | explizit deaktiviert statt Key-Provisorium (B-Entscheidung, PROVEN `proof-cycle-1515f.log`); Reaktivierung nur mit Keys/Rollout |
| A14 | Rollback | PARTIAL | SRE-/Deployment-Rollbackpfade da, Release-Rollback unbelegt |
| A15 | Crash reporting | PROVEN | `crash_report.rs` 6/6 + fmt sauber (`proof-cycle-1515d.log`); Verdrahtung CLI **und** Desktop seit 17.10. (`install_hook` in `crates/cli/src/lib.rs` und in `main.rs`) - davor war nur der CLI verdrahtet. Der Hook verkettet jetzt auf den vorherigen Panic-Hook, statt ihn zu ersetzen; siehe A15 in den Slice-Rezepten |

## Epic B — Security Boundary

| ID | Item | Status | Beleg |
|---|---|---|---|
| B01 | Threat model | IMPLEMENTED | `threat_model.rs`, `canonical_threat_model` (Desktop nutzt es) |
| B02/B03 | Capability schema/issuance | IMPLEMENTED | `capability.rs`, `execution_ticket.rs`, `authorized_executor.rs` |
| B04 | Broker process | IMPLEMENTED | Secret-Broker-Modul vorhanden |
| B05 | Secret injection | PARTIAL | Broker da, kurzlebige Job-Credentials unbelegt |
| B06 | VM network gateway | OPEN | Policy in-process (`network_policy.rs`); kein Gateway-Pfad |
| B07 | DNS/IP enforcement | PARTIAL | IP-Klassen-Checks da (Fail `permissive`-Debatte dokumentiert) |
| B08 | Filesystem mounts | PARTIAL | Worktree-Parent-Checks da; RO-Base/Ephemeral-Overlay nein |
| B09 | OS policy | PARTIAL | `sandbox/{linux,windows,macos}.rs` da, Vertrags-Beweis offen |
| B10 | Escape suite | IMPLEMENTED | `escape_suite.rs` grün |
| B11 | Injection suite | IMPLEMENTED | `injection_suite.rs` grün |
| B12 | MCP isolation | IMPLEMENTED | `mcp_isolation.rs` |
| B13 | Browser isolation | IMPLEMENTED | `browser_isolation.rs` |
| B14 | Tamper-evident audit | PARTIAL | `audit.rs` da, Tamper-Evidenz-Beweis offen |
| B15 | Kill switch | IMPLEMENTED | `kill_switch.rs` (+ Kette `REQUEST→…→EXEC`) |
| B16 | Policy simulator | IMPLEMENTED | `policy_simulator.rs` vorhanden (15.10. verifiziert) |

## Epic C — Agent

| ID | Item | Status | Beleg |
|---|---|---|---|
| C01 | Typed task state | IMPLEMENTED | `task_state.rs`, Terminal-Rollback-Fix |
| C02 | Dynamic DAG | PARTIAL | `task_dag.rs` + Supervisor da; Runtime-Replan unbelegt |
| C03 | Subagent contracts | PARTIAL | Sub-Agents mit Policy; typisierte Contracts offen |
| C04 | Spawn policy | PARTIAL | `parallel_agents.rs` da, Policy-Beweis offen |
| C05 | Plan alternatives | IMPLEMENTED | `plan_search.rs` (A/B/C) vorhanden |
| C06 | Feasibility preflight | PROVEN | `feasibility.rs` 7/7 + fmt sauber (`proof-cycle-1515b.log`) |
| C07 | Progress estimator | PROVEN | 90/90 task_dag grün (`proof-cycle-1515c.log`), fmt sauber |
| C08 | Stall detector | IMPLEMENTED | `StagnationTracker` + Tests; Stagnant → Record + `gate_to_failed` + Break VOR `decide_recovery` (`agent_loop.rs`: `StagnationSignal::Stagnant` arm, then `record_error`, then `gate_to_failed`, then `break` - all of it before `decide_recovery`) — stuck terminiert fail-closed statt weiterzuprompten; Replan-Zwang bewusst NICHT (wäre mehr Autonomie ohne Proof, 15.10.) |
| C09 | Replanning | IMPLEMENTED | `try_replan`, `RecoveryDecision::Replan` (`agent_loop.rs`) |
| C10 | Escalation | IMPLEMENTED | Cost-Kaskade + `escalate_destructive`-Tests |
| C11 | Checkpoint | IMPLEMENTED | `checkpoint.rs` (2 Win-Fails getriagt+gefixt) |
| C12 | Resume | PARTIAL | Checkpoint da, Resume-Beweis offen |
| C13 | Cancellation | PARTIAL | Abbruchpfade da, Hard-Cancel über alle Ebenen unbelegt |
| C14 | Scope guard | PARTIAL | `mission_gate.rs` da, Guard-Vollständigkeit offen |
| C15 | Assumption ledger | PROVEN | `assumption_ledger.rs` 9/9 + Gate-Bindung 45/45 grün (`proof-cycle-1515a.log`) |

## Epic D — Context

| ID | Item | Status | Beleg |
|---|---|---|---|
| D01 | Unified repo graph | PARTIAL | `index`/`symbol_graph`/`knowledge_graph` separat da, kein Unified-Graph |
| D02/D03 | Dependency/call/type graph | PARTIAL | Symbol-/Call-Kanten da (`symbol_graph`), Vollständigkeit offen |
| D04 | Test graph | IMPLEMENTED | `test_graph.rs` - `TestGraph::{build,refresh,staleness,save,load}`, `ImpactAnalyzer` laeuft darueber; CLI `milo tests build\|verify\|show\|stale`; Design-Doku `docs/TEST_GRAPH.md`; `affected_tests` in `test_orchestrator.rs` loest nicht mehr per Dateinamen, sondern ueber `TestGraph::tests_touching` |
| D05 | History signals | PARTIAL | `git_history.rs` da, Signal-Nutzung offen |
| D06 | Retrieval fusion | IMPLEMENTED | `fusion_search.rs` (Recall-Bug 14.10. gefixt) |
| D07–D10 | Utility scorer, negative retrieval, diversity, uncertainty | IMPLEMENTED | `context_compiler.rs` +740 Zeilen 14.10. (`UncertaintyReport`) |
| D11 | Stale invalidation | IMPLEMENTED | `content_address.rs` (`capture_revision`, `FileStamp`, `relative_key`) + `cache.rs` (`invalidate_path`, `refresh_revision`, `VerifyLevel`); Drei-Layer-Fence in `agent.rs` (`targeted_invalidation_path`), live verdrahtet via `with_result_cache` (CLI `result_cache_for`), beobachtbar in `commands.rs` (`cache_policy`). TYPPRUEFUNG PROVEN (`scripts/replay-typecheck.ps1`, 0 Fehler in allen sechs beruehrten Dateien, mit Negativkontrolle) |
| D12 | Content-addressed cache | IMPLEMENTED | `content_address.rs` (`BlobStore`, `Blob`, `sha256_hex`, `digest_file`); `cache.rs` (`CacheStats`, `verify_integrity`, `invalidate_all`) — Payloads liegen content-adressiert, Index-Drop invalidiert nicht die Blobs. TYPPRUEFUNG PROVEN; Tests NICHT ausgefuehrt |
| D13 | Benchmark context utility | OPEN | kein Treffer 15.10. |

## Epic E — Editing

| ID | Item | Status | Beleg |
|---|---|---|---|
| E01 | AST operations | IMPLEMENTED | `edit.rs` (tree-sitter); `edit_symbol` splittet seit 19.10. wirklich in `start_byte..end_byte` statt die Datei zu ueberschreiben (Datenverlust, siehe Laufzeit-Beweis unten) |
| E02 | 3-way merge | IMPLEMENTED | semantischer Per-Symbol-Merge 14.10. |
| E03 | Transactions | IMPLEMENTED | `edit_tx.rs`: `EditTransaction` (adopt → stage → lease_all → prepare → commit, mit `rollback` als Uncommit); Crash-sicher über `Journal` (hash-verkettetes `Begin`…`Applied`…`Committed`) und `TransactionStore::recover`; verdrahtet in `tools.rs` (`run_transactional`) für alle fünf mutierenden Tools plus CLI `milo tx status|show|journal|leases|rollback|recover|recover --force|rebase|commit|gc`; `recover` fasst eine Transaktion mit gueltigem Lease nicht an (der Lease IST das Lebenszeichen) - `milo tx recover --force` ist die bewusste Ausnahme, und der Halter traegt die Prozess-ID |
| E04 | Base hash | IMPLEMENTED | `ContentDigest` (domänenseparierter SHA-256) in `edit_tx.rs`; beim ersten Anfassen eingefroren, in `prepare()` und erneut direkt vor jedem Write in `commit()` geprüft — Abweichung ist `TxError::StaleBase`, kein stilles Überschreiben |
| E05 | Semantic conflicts | IMPLEMENTED | `ConflictReport` + `EditTransaction::rebase` in `edit_tx.rs`; ein `StaleBase`-Fehler traegt jetzt den Symbol-Drei-Wege-Merge (`edit::semantic_merge`) statt nur zweier Digests, und `TxError::conflict()` liefert ihn; `rebase` verweigert sich, wenn der Merge nicht entscheidet (`TxError::Conflicted`); CLI `milo tx rebase` + `milo tx commit` (der Merge-Halbs und der Schreib-Halbs); der Merge haengt den Datei-Abschluss nicht mehr ans letzte Symbol (sonst meldete er Falschkonflikte, wenn jemand eine Funktion ans Ende haengte) |
| E06 | File leases | IMPLEMENTED | `LeaseTable` + `LeaseStore` in `edit_tx.rs` (dauerhaft unter `.milo/edit-tx/`, geschrieben von `LeaseStore::open`, TTL `MIN`/`MAX_LEASE_TTL_SECS`, monoton steigende Fencing-Token pro Pfad, `release_tx`); `EditTransaction::lease_all` fordert den Lease vor jedem Commit; CLI `milo tx leases` |
| E07 | Minimal diff | IMPLEMENTED | `edit_transaction.rs`: `Invariants`, `InvariantViolation`, `MinimalityReport::compare`, `MinimalityPolicy`. Blocking: `ByteOrderMarkDropped`, `ByteOrderMarkAdded`, `LineEndingFlipped`, `MixedLineEndingsIntroduced` plus `blast_radius_exceeded` (nur ab `BLAST_RADIUS_MIN_FILE_BYTES`, sonst feuert der Guard auf jeder Klein-Datei). `TrailingNewlineChanged` ist bewusst NICHT blocking |
| E08 | Generated-code detection | IMPLEMENTED | `edit_transaction.rs`: `GeneratedSignal::{HeaderMarker,NamePattern,Lockfile}`, `GeneratedFilePolicy::detect` (liest nur die ersten `MAX_MARKER_SCAN_BYTES`, sonst flaggt "auto-generated" haeufig Handschriftliches weiter unten). Default = Warnung auf dem Entry, `GeneratedFilePolicy::strict` = `generated_refused` |
| E09 | Rollback | PARTIAL | `edit_transaction.rs`: `Transaction::rollback` (Pre-Image nur solange die Datei auf `after_hash` hasht, sonst `RollbackBlocked`) und `recover_pending` fuer den Absturzfall. Neu: `undo_committed` macht Commits rueckgaengig, mit `MAX_RETAINED_COMMITS` + `prune_commits` als Retention, weil ein Journal ohne Pre-Image zwar beschreiben aber nicht ruecknehmen kann. **Neu 19.10.: der automatische Ausloeser fuer den Fehlerpfad existiert** - `tools.rs::run_transactional` nimmt die Datei, wenn der Schreibvorgang scheitert, auf das Before-Image zurueck (`revert` + `abort`) und meldet den Grund; `milo tx recover` macht dasselbe fuer einen Absturz. **Offen bleibt nur der automatische Absturzpfad**: `TransactionStore::recover()` laeuft beim Start nicht von selbst, sondern wird vom Operator gerufen. |
| E10 | Provenance | IMPLEMENTED | `provenance.rs` |

## Epic F — Verification

| ID | Item | Status | Beleg |
|---|---|---|---|
| F01 | Acceptance schema | OPEN | kein Treffer 15.10. |
| F02 | Evidence graph | IMPLEMENTED | `evidence.rs` + `render_markdown` (15.10.: Secret-Redaction via Fabric-Redactor; `requirement_coverage`-Matrix + `milo coverage`-CLI, Proof pending — STATUS 15.10.) |
| F03 | Test impact analysis | IMPLEMENTED | `test_impact.rs` - `ImpactAnalyzer::analyze`, `Confidence` (u16-Basispunkte, kein Float), `FullRunReason`-Ladder (UnknownChangedFile/GraphStale/DepthLimit/SelectionLimit/...), `TestPlan` liefert ARGV pro Harness (Cargo `--`/`-k`/`--testNamePattern`/`-run`); CLI `milo impact <file>...`, exit 1 bei FULL RUN; `cochange_from_git`; Pfadvalidierung gegen `..`/absolut/NUL; `ImpactReport::verify` |
| F04 | Differential tests | IMPLEMENTED | `CheckKind::Differential` 14.10. |
| F05 | Property tests | IMPLEMENTED | `fuzzing.rs`, `test_generator.rs` |
| F06 | Mutation tests | IMPLEMENTED | `mutation.rs` |
| F07 | Security scan | PARTIAL | Secret/Dependency-Audit da, Security-Scan als Modul offen |
| F08 | Secret scan | IMPLEMENTED | `secret_scan` |
| F09 | Taint | IMPLEMENTED | `taint.rs` (Phase 1, Tier F) |
| F10 | Browser verification | PARTIAL | `browser_agent.rs` da, Verifikations-Loop offen |
| F11 | Visual regression | OPEN | kein Treffer 15.10. |
| F12 | Migration verification | IMPLEMENTED | `run_migration` (up/seed/down-Beweis) |
| F13 | Proof threshold | IMPLEMENTED | `proof_threshold.rs` — `ThresholdPolicy` (min_independent / min_strength / require_trusted / refutation_vetoes) mit `digest()` und `for_severity()`; `evaluate`/`evaluate_store` liefern `ThresholdVerdict` mit vollständiger Gap-Liste; Unabhängigkeit wird über (producer, content-identity) dedupliziert, damit 3 Kopien desselben Logs nicht als 3 Quellen zählen. CLI `milo threshold --evidence E [--policy standard\|advisory\|severity]`, **exit != 0 bei nicht erfüllter Schwelle** (bewusst anders als `coverage`, das Inventar ist und immer 0 exitet). Advisory: das Modul berät, es gated nicht — kein Run-Path ruft es auf. |
| F14 | Evidence expiry | OPEN | kein Treffer 15.10. |
| F15 | Replay | IMPLEMENTED | Trajectory-Log + `milo replay` |

## Epic G — Workers/Cloud

| ID | Item | Status | Beleg |
|---|---|---|---|
| G01 | Real VM backend | OPEN | nur Mock/Namespaces belegt; kein KVM-Beweis (STATUS §5) |
| G02 | Guest protocol | OPEN | kein Treffer 15.10. (nur Run-Attestation, keine Worker-Att.) |
| G03/G05/G06 | Images/leases/reaper/quotas | PARTIAL | Orchestrator-Struktur da, KVM-Proof fehlt |
| G04/G12 | Lease/TTL/warm pool | PARTIAL | Warm-Pool (claim-once, destroy-on-release) 14.10.; Pool-Hangs ignoriert |
| G07 | Network modes | PARTIAL | Policy-Modi da, Gateway-Enforcement nein (B06) |
| G08 | Artifacts | PARTIAL | Evidence-Artefakte da, Cloud-Artifact-Store offen |
| G09 | Durable events | PARTIAL | Trajectory-Log (lokal) da; Cloud-Control-Plane-Log nein |
| G10/G11 | Crash recovery/takeover | PARTIAL | Checkpoint/Resume-Struktur, Cloud-Recovery unbelegt |
| G13–G15 | Autoscaling/multi-repo/PR | OPEN | keine Treffer/Belege |

## Epic H — Models

| ID | Item | Status | Beleg |
|---|---|---|---|
| H01 | Native adapters | IMPLEMENTED | DeepSeek nativ + OpenAI-kompatibel (Spark/Moonshot/Free) |
| H02 | Capability registry | IMPLEMENTED | `model_capabilities.rs`, Deskriptoren mit Profilen |
| H03 | Router dataset | OPEN | kein Treffer 15.10. |
| H04 | Benchmark router | PARTIAL | `model_benchmark.rs` da, Router-Kalibrierung offen |
| H05/H06 | Provider health/fallbacks | IMPLEMENTED | `model_health.rs`, `model_fallback.rs` |
| H07 | Prompt registry | OPEN | Hashes in Provenance-Records, kein Registry |
| H08 | Model regression | OPEN | kein Treffer 15.10. |
| H09/H10 | Cost/latency routing | IMPLEMENTED | Ledger + `RoutingWeights`, Fallback-Cost-Gate |
| H11 | Role selection | IMPLEMENTED | `Role::Explorer`, Critic-Unabhängigkeit (14.10.) |

## Epic I — Browser/Computer

| ID | Item | Status | Beleg |
|---|---|---|---|
| I01 | Browser VM | OPEN | kein VM-Backend (G01) |
| I02 | DOM/a11y/screenshot | PARTIAL | `navigate`/`click_css`/`screenshot` da (`browser_agent.rs`), a11y-Tree offen |
| I03 | Typed computer actions | PARTIAL | CSS-Click/Navigate da, Tastatur/Maus-Typisierung offen |
| I04 | Visual grounding | OPEN | kein Treffer/Beleg |
| I05 | Console/network capture | PARTIAL | Agent liest Console/Network (V4), Capture-Vollständigkeit offen |
| I06 | Replay | OPEN | Browser-Replay unbelegt (nur Trajectory-Replay) |
| I07 | UI acceptance | OPEN | kein Acceptance-Loop-Beleg |
| I08 | Screenshot/video artifacts | PARTIAL | Screenshots ja, Video/Artefakt-Store offen |
| I09 | Injection defense | IMPLEMENTED | Isolation-Suite + Proof-Sanitizer |

## Epic J — Memory/Knowledge
| ID | Item | Status | Beleg |
|---|---|---|---|
| J01–J03/J05 | Repo/task/evidence memory | PARTIAL | `memory.rs` (Entry/Stats/Config) + `provenance.rs` da, Kopplung offen |
| J04 | Negative memory | OPEN | kein Treffer 15.10. |
| J06/J07 | Invalidation/compaction | OPEN | kein Treffer in `memory.rs` 15.10. |
| J08 | Trust graph | PARTIAL | `trust_graph.rs` + `content_trust.rs` da, Kalibrierung offen |
| J09 | Confidence calibration | OPEN | kein Treffer 15.10. |

## Epic K — Product

| ID | Item | Status | Beleg |
|---|---|---|---|
| K01–K03/K05/K07 | Mission board/fleet/task-graph/gallery/takeover | OPEN | kein Treffer 15.10. (nur `/fleet`-Statustext, kein Board) |
| K04 | Approval center | PARTIAL | `human_approval.rs` da, Center-UX offen |
| K06 | Semantic diff | PARTIAL | `semantic_diff.rs` da, Viewer-UX offen |
| K08 | Global search | PARTIAL | `/search` + `milo find` da, Repo-übergreifend offen |
| K09 | Command palette | PARTIAL | Ctrl+K-Palette in `apps/desktop/ui/ide.js` (`viewItems()` 8 Basis-Ansichten + Studios + 6 Engineering-Ansichten + Video Studio, `actionItems()` 9 Aktionen, 33 lauffaehige Registry-Befehle); Slash-Menue datengetrieben aus `state.commands` (`ide.js:1130`), Stubs abgedunkelt mit Backend-Grund |
| K10/K11 | Accessibility/i18n | OPEN | kein Treffer/Beleg |
| K12 | Voice controls | PARTIAL | `voice.rs` da, Stub im Desktop, Parität offen |

## Epic L — Enterprise

| ID | Item | Status | Beleg |
|---|---|---|---|
| L01/L04 | RBAC/org-policy | PARTIAL | `Role`/`Permission`/`roles_grant` da, Durchsetzung unbelegt |
| L02 | SSO | OPEN | nur Doc-Erwähnung, keine Strukturen 15.10. |
| L03 | SCIM | PARTIAL | `ScimUser`/`ScimGroup`/`ScimApplyReport`-Typen da, Provisionierung offen |
| L05/L06 | Secret scopes/network policy | PARTIAL | Broker + `network_policy.rs` da, Scope-Vollständigkeit offen |
| L07/L08 | Audit export/retention | PARTIAL | `AuditExport`-Permission + `RetentionPolicy`-Typ da, Export-Fn offen |
| L09/L10 | Residency/quotas | OPEN | kein Treffer 15.10. |
| L11 | Admin kill switch | PARTIAL | Kill-Switch da, Admin-Bindung offen |
| L12 | Policy-as-code | PARTIAL | Policy-Module + Dry-Run-CLI da, Versionierungs-Beweis offen |

## Epic M — Evaluation

| ID | Item | Status | Beleg |
|---|---|---|---|
| M01/M02 | Benchmark repos/task schema | PARTIAL | `BenchCorpus` + `BenchSuite` da, Frozen-Repos offen |
| M03 | Hidden tests | IMPLEMENTED | versiegelt + gesalzen (`bench_corpus.rs`) |
| M04 | Baseline runner | PARTIAL | Runner da, keine Baseline (env-blockiert) |
| M05/M06 | Repeated trials/statistics | OPEN | kein Treffer 15.10. |
| M07 | Adversarial suite | IMPLEMENTED | Escape + Injection grün |
| M08 | Long-horizon suite | PARTIAL | Kategorie + Budgets + Qualitäts-Dimension da, kein Run |
| M09 | Browser suite | OPEN | kein Suite-Beleg |
| M10 | Security escape suite | IMPLEMENTED | `escape_suite.rs` |
| M11 | Cost/latency suite | PARTIAL | `BenchReport` cost/time-to-result da, Suite-Lauf offen |
| M12 | Regression gate | PARTIAL | `regression.rs` da, Gate-Verdrahtung offen |

## Epic N — Scale

| ID | Item | Status | Beleg |
|---|---|---|---|
| N01/N03 | Scheduler/warm pool | PARTIAL | SRE-Tick + Warm-Pool da, Skalierungs-Beweis offen |
| N02/N04 | Backpressure/autoscaling | OPEN | kein Treffer 15.10. |
| N05 | Artifact storage | PARTIAL | Evidence-Artefakte da, Store-SLO offen |
| N06 | Multi-tenant isolation | OPEN | Tenant-Typen da (L), Isolations-Beweis offen |
| N07 | Observability | PARTIAL | Tracing/Metrics da, SLO-Dashboards offen |
| N08 | SLOs | OPEN | kein SLO-Beleg |
| N09/N10 | Disaster recovery/chaos | OPEN | kein Treffer 15.10. |

---

## Slice-Rezepte (spezifiziert, Implementierung auf ruhiger Box)

### Laufzeit-Beweis statt Compile-Beweis (19.10.2026)

`cargo check` beweist, dass ein Modul kompiliert, nicht dass es sich
richtig verhaelt. Fuer dieses Modul ist der Unterschied real: **drei
Defekte haben `cargo check` und saemtliche statischen Gates dieser
Karte passiert und wurden erst beim Ausfuehren gefunden.**

1. **`Editor::edit_symbol` hat die ganze Datei ueberschrieben.** Der
   Closure an `edit_at` ignorierte Symbol *und* Quelle und gab den
   Text des Aufrufers zurueck, den `edit_at` dann als neuen
   Dateiinhalt nahm. **Jedes Geschwister-Symbol wurde geloescht** -
   `alpha` in einer Datei mit zwei Symbolen bearbeiten liess nur
   `alpha` uebrig. Das ist das Hauptbearbeitungswerkzeug des Produkts.
   Unsichtbar, weil jeder eigene Test eine Datei mit genau einem Symbol
   bearbeitete, und weil `delete_symbol`/`add_after_symbol` beide
   `start_byte`/`end_byte` beachten - der Defekt sah also aus wie eine
   bewusste Ganzdatei-Ersetzung, obwohl der eigene Doc-Kommentar das
   Gegenteil sagt.
2. `TransactionState::allows` hatte keine Kante
   `(Committed, RollingBack)`. `rollback()` prueft in seiner Guard auf
   `state == Committed` und ruft dann `transition()` - den
   Durchsetzungspunkt - der die Bewegung verweigerte. Jedes "letzten
   Edit rueckgaengig machen" endete in `invalid_transition`.
2. `Transaction::begin` hat das Journal-Handle nie gebaut: `policy.
   journal_dir` war gesetzt, `self.journal` blieb `None`, und nur
   `with_policy` befuellt es - `edit.rs` oeffnet eine Transaktion aber
   allein mit `begin`. Auf dem Produktionspfad lief das
   Write-Ahead-Journal also nie: Recovery hatte nichts zu reconciliieren
   und `undo_committed` nichts zu lesen.

Keiner dieser Defekte sieht ein Typpruefer. Genau darum existiert das
Verzeichnis.

Beleg: `docs/verification/edit-transaction-probe/` (Probe-Quelle,
README mit der ausdruecklichen Shim-Liste und 19.10.-Log:
**61 passed, 0 failed**). Ab Szenario s16 laeuft die **echte**
`edit.rs` mit, damit die Verdrahtung `Editor -> commit_through_transaction
-> Transaction` und das echte symbolweise `semantic_merge` ausgefuehrt
werden und nicht ein Ersatz. Der Probe ist kein zweiter Testlauf und
haengt an keinem CI-Schritt; er existiert, weil `milo-core` auf dieser
Maschine **nicht gebaut** werden kann (`libgit2-sys`/`libsqlite3-sys`
sind unbedingte Abhaengigkeiten und ihre C-Uebersetzung schlaegt hier
fehl), `cargo test` also nicht laeuft.

### E07 + E08 - Minimal diff und Generated-Code (18.10.2026, implementiert)

**Ausgangslage.** E03/E04/E06 waren zu Beginn dieses Slices `OPEN` und
sind inzwischen von einer parallelen Arbeit ueber
`crates/core/src/edit_tx.rs` geliefert worden (hash-verkettetes
Journal, `ContentDigest`, `LeaseTable` mit Fencing-Token, CLI
`milo tx ...`). Deren Beleg steht weiterhin dort, und diese Zeilen
werden hier **nicht** beansprucht - sie zu einem zweiten Modul
umzuschreiben waere genau die Art Doppelspur, die C06/C07/C15 als
offen fuehrt.

**Was dieser Slice tatsaechlich schliesst.** Geprueft per Grep ueber
`edit_tx.rs`: `minimal`, `Minimal`, `generated`, `Generated`, `blast`,
`line_ending`, `BOM` - **null Treffer**. E07 und E08 waren also nicht
nicht implementiert, sie waren schlicht nicht angefasst. Genau die
beiden Zeilen sind hier geliefert, in
`crates/core/src/edit_transaction.rs`.

**E05 ist inzwischen doppelt geliefert, und das ist dokumentiert, nicht
weggeregelt.** `edit_tx.rs` hat `ConflictReport` + `EditTransaction::rebase`
(CLI `milo tx rebase`), unabhaengig davon hat dieser Slice
`Transaction::stage_rebased`. Beide kommen zum selben Schluss -
Symbol-Segment-Drei-Wege-Merge ueber `edit::semantic_merge`, verweigern
wenn der Merge nicht entscheidet -, nur mit unterschiedlicher
Reichweite: `stage_rebased` sitzt im Schreibpfad von `edit.rs` und
laeuft fuer jeden Edit, `edit_tx::rebase` ist ein expliziter CLI-Befehl
und eine API. Die Zeile gehoert `edit_tx.rs`; sie wird hier nicht
beansprucht.

**E07 - Minimal diff.** `MinimalityReport::compare` misst vorher und
nachher `Invariants` (BOM, CRLF-/LF-Zaehlung, gemischte Endungen,
abschliessender Zeilenumbruch) und daraus `InvariantViolation`.
Blockierend sind `ByteOrderMarkDropped`, `ByteOrderMarkAdded`,
`LineEndingFlipped`, `MixedLineEndingsIntroduced` sowie
`blast_radius_exceeded`. `TrailingNewlineChanged` ist **nicht**
blockierend - ein Guard, der eine berechtigte Aenderung verweigert,
wird abgeschaltet, und das ist der teuerste Fehler, den ein Guard
machen kann.

Der zweite Fehler, den dieser Guard fast hatte: die Aenderung wurde
zunaechst als `prefix + suffix` gezaehlt, mit unueberlappenden
Annahmen. Bei zwei identischen Dateien ergibt das 3 + 3 = 6
geaenderte Bytes fuer eine 3-Byte-Datei, also "100 % umgeschrieben"
fuer eine Datei, die niemand angefasst hat. `common_edges` begrenzt
den Suffix deshalb auf `min_len - prefix`.

**E08 - Generated-Code.** `GeneratedFilePolicy::detect` liefert
`HeaderMarker` (acht Marker-Phrasen), `NamePattern` (acht Suffixe)
oder `Lockfile` (zehn Namen). Gelesen werden nur die ersten
`MAX_MARKER_SCAN_BYTES`: der Marker steht im Kopf, und weiter unten
steht "auto-generated" in reichlich handgeschriebenem Text. Default ist
Warnung, nicht Verweigerung - `Cargo.lock` zu verweigern wuerde
legitime Abhaengigkeitsarbeit brechen; `GeneratedFilePolicy::strict`
verweigert.

**Verdrahtung.** Beide Regeln haengen an
`Transaction::stage`, und `edit.rs::commit_through_transaction`
commitet ueber `edit_transaction::commit_edit`. Damit laufen sie fuer
jeden Symbol-Edit und jedes Identifier-Rename, ohne dass ein Aufrufer
etwas anfordern muss. Genau das war der Punkt: eine Transaktions-
schicht, die nur auf Zuruf schuetzt, ist aus, wenn ein Host sie
vergisst.

**Was dieses Modul ausdruecklich NICHT behauptet** (Modulkopf,
Abschnitt `HONESTY BOUNDARY`):

1. Keine Atomicity ueber mehrere Dateien gegen einen externen
   Schreiber. `rename` ist pro Datei atomic; ein Write-Ahead-Journal
   macht einen Absturz *reconcilable*, nicht unmoeglich.
2. Leases sind pro **Prozess**. Zwei `milo`-Instanzen sehen einander
   nicht. Ein Workspace-weites Lockfile waere der naechste Schritt
   und ist nicht geschrieben, also nicht behauptet.
3. Recovery kann einen halben Commit **zuruecknehmen**, nicht
   vorwaertsrollen: der staged Inhalt liegt in einer Temp-Datei, die
   ein Absturz geloescht haben kann. Zuruecknehmen ist die einzige
   ehrliche Wahl.
4. Kein VCS. Kein Drei-Wege-Merge, kein Patch gegen einen Remote-Stand.
   E05 bleibt deshalb `OPEN`.

**Ueberschneidung mit `edit_tx.rs`, offen benannt.** Beide Module
haben unabhaengig voneinander Transaktionen, Leases, Journal und
Rebase. Sie sind heute **verschaachtelt**: `tools.rs` wickelt ueber
`run_transactional`, und der darunterliegende `edit.rs`-Write geht
durch `edit_transaction`. Im Normalfall ist das unkritisch - die
erste Schicht schreibt, dann liest `edit.rs` den neuen Stand, und der
zweite Rebase-Fast-Path greift. Funktionell ist es doppelte Arbeit an
derselben Property.

Aber es sind zwei Journ-Verzeichnisse (`.milo/edit-tx/` und
`.milo/edit-journal/`), zwei Lease-Protokolle fuer dieselbe Datei und
zwei Rebase-Implementierungen. **Naechster Schritt, nicht in diesem
Slice: auf einen Layer zusammenfuehren.** Das ist eine Entscheidung
ueber Ownership, keine Zeilenarbeit, und sie gehoert dem, der
`edit_tx.rs` besitzt.

### D04 + F03 - Test Graph und Test Impact (18.10.2026, implementiert)

**Beide Zeilen waren `OPEN` mit dem Beleg "kein Treffer 15.10." bzw.
"nur Prompt-XML-Snippet, kein Modul". Beides ist jetzt falsch, und die
Korrektur ist an zwei Stellen verschieden von einer Zeilenumschreibung:
ein Modul, das gebaut ist, aber niemand benutzt, waere genau die
Form, die diese Karte bei C06/C07/C15 zu Recht als offen fuehrt.

**Was existiert (`crates/core/src/test_graph.rs`, ~4.4 kLOC):**

- `TestGraph::{build,refresh,staleness,save,load,verify}` - ein
  deterministischer, missionsgebundener, ticket-ueberwachter Index
  aller Tests in einem Repository.
- Extraktion fuer **Rust** (`#[test]`, `#[tokio::test]`, `#[rstest]`,
  `#[wasm_bindgen_test]`, Doc-Fences), **Python** (`def test_*`,
  `@pytest.mark.*`, `@hypothesis.given` -> `Property`), **JS/TS**
  (`test(`/`it(`/`bench(`, verschachteltes `describe`), **Go**
  (`TestX`/`BenchmarkX`/`FuzzX`/`ExampleX`).
- Targets aus `Cargo.toml`, inklusive expliziter `[[test]]`-Eintraege
  und `autotests = false` - ein Plan, der den Dateistamm rät,
  emittiert `--test <stamm>` fuer ein Target, das es nicht gibt.
- Ein echter **Maskierer** (`mask_source`): jedes Byte in einem Kommentar
  oder String-Literal wird zu einem Leerzeichen, Byte-Offsets und
  Zeilenzahl bleiben erhalten. Erst danach wird tokenisiert. Deshalb ist
  ein `#[test]` in einem Doc-Kommentar und ein `test(` in einem
  Template-Literal kein Test.
- `file.dependencies` (Datei-Ebene-Abhaengigkeitsgraph) und
  `TestEdge{DirectSymbol, LocalHelper, FileDependency}` - der Weg, auf
  dem eine Aenderung drei Hops weiter einen Test erreicht.
- **Inkrementell per Digest, nicht per mtime.** `refresh` liest jede
  Datei weiterhin, hasht sie und ueberspringt nur den Parse. Ein
  Same-Second-Edit ist der Fall, den ein Zeitstempel-Cache falsch hat -
  und ein Test Graph, der eine Aenderung uebersieht, ist ein Test Graph,
  der einen Test ueberspringt.

**Was existiert (`crates/core/src/test_impact.rs`, ~1.2 kLOC):**

- `ImpactAnalyzer::analyze` beantwortet "welche Tests muss diese
  Aenderung laufen lassen" und liefert `Confidence` in **u16-Basis-
  punkten**. Kein Float: der Workspace verbietet `integer_division`,
  eine Float-Leiter (`0.95 * decay`) ist ein `as u16` von einer
  stillen Trunkierung entfernt.
- **Fail-closed als Regel, nicht als Default.** Jeder Weg, auf dem die
  Einschraenkung scheitern kann, hat einen benannten `FullRunReason`:
  `UnknownChangedFile`, `UnboundTarget`, `GraphStale`, `DepthLimit`,
  `TraversalLimit`, `SelectionLimit`, `EmptyChangeSet`,
  `GraphHasNoTests`. Eine Auswahl, die ihren Blast Radius nicht
  begrenzen kann, ist ein Full Run. `--fail-open` macht daraus eine
  Warnung - und heisst so, weil es das tut.
- `TestPlan` liefert **ARGV** pro Harness: Cargo mit mehreren
  Positionalfiltern nach `--`, pytest mit einem `-k`-Ausdruck, Jest und
  Vitest mit einer `--testNamePattern`-Alternative, Go mit `-run`.
  Kein Shell-String, weil ein Testname in jedem Repository, das Patches
  annimmt, angreiferbeeinflusst ist.
- Pfadvalidierung gegen `..`, absolut, NUL und Steuerzeichen. Das ist
  eine Sicherheitsgrenze: der Analyzer schlaegt in einer Map nach
  Workspace-relativen Pfaden nach, ein `../../.ssh/id_rsa` also ins Leere
  - was fail-closed zu "alles laufen" und fail-open zu "nichts laufen"
  macht. Beides darf kein Aufrufer aus einem Web-Formular erzeugen
  duerfen.
- `ImpactReport::verify` / `TestPlan::verify`: eine nachtraeglich
  editierte Auswahl ist eine Auswahl, ueber die niemand nachgedacht hat.

**Verdrahtung (der Teil, der C06/C07 zu Recht offen gelassen haben):**

- `crates/cli/src/lib.rs`: `cmd_tests` / `cmd_impact`, daraus `milo
  tests` und `milo impact`. `milo impact` exitet 1 bei FULL RUN, damit
  ein CI-Gate es ohne Report-Parsing benutzen kann.
- `crates/core/src/test_orchestrator.rs`: `affected_tests` hat den
  Dateinamen-Heuristik-Pfad verlassen. `affected_tests_detailed` gibt
  zurueck, WARUM - `filters`, `full_run`, `reasons`, `selected`,
  `total`. Leer heisst jetzt "Full Run", nicht "nichts betroffen"; das
  ist eine umgedrehte Default-Auslegung und genau die, die der alte
  Code nicht hatte.

**Was ehrlich NICHT behauptet wird:**

- Kein Coverage-Tool. Ein Test wird auf die **Symbole aufgeloest, die
  sein Body nennt**. Fuer statische Sprachen eine klinge
  Ueber-Approximation, fuer Reflection eine Vermutung.
- Kein Ersatz fuer "vor dem Release alles laufen lassen". Der Plan sagt,
  welche Tests fuer eine Aenderung *wert* sind.
- Die Co-Change-Kanten aus Git-Historie sind optional. Kein Repo, keine
  Kanten - nicht falsche.
- Bekannte Grenzen des Scanners stehen im Modul-Header und in
  `docs/TEST_GRAPH.md` Abschnitt 3.3. Alle drei erzeugen im Zweifel
  **mehr** Tests, nicht weniger.

### D11 / D12 — Stale invalidation + Content-Adressierung (Code steht)

**Was vorher da war.** `cache.rs` schlüsselte Einträge NUR auf den
Tool-Call. `ReadFile{path}` auf Branch `main` und derselbe Call auf Branch
`feature` ergaben denselben Schlüssel; zwischen dem Aufrufer und den Bytes
des falschen Branch lag also ausschliesslich eine Fünf-Sekunden-TTL. Eine
TTL ist kein Korrektheitsmechanismus, sie ist eine Vermutung. Dazu kam:
`CacheKey::for_workspace` (0 Aufrufer), `cache::workspace_fingerprint`
(0 Aufrufer, nur Top-Level-Namen), und `Agent::with_result_cache` (0
Aufrufer) — `Agent::result_cache` war dauerhaft `None`, die Put- und
Invalidate-Blöcke in `agent.rs` waren toter Code. Genau das hatte der
Modul-Header des Moduls selbst dokumentiert ("NOT WIRED").

**Der Fence, den es jetzt gibt.** Drei Lagen, jede fängt, was die anderen
nicht fangen:

1. **Revision** — der Schlüssel bindet den Workspace mit an
   (`WorkspaceRevision::token()`: kanonischer Root-Pfad, Git-HEAD,
   Top-Level-Digest). Ein Branchwechsel macht den Eintrag nicht nur
   ungültig, sondern *unauffindbar*.
2. **Pfad-Epoche** — jeder Schreibvorgang über Milo erhöht einen Zähler pro
   Pfad; ein Eintrag merkt sich die Zählerstände seiner Abhängigkeiten.
   Immun gegen Timestamp-Granularität, weil ein Zähler nicht darauf
   achtet, ob mtime weitergelaufen ist.
3. **Stat/Digest-Prüfung** (I/O bei JEDEM Treffer) — jede deklarierte
   Abhängigkeit wird neu gestempelt. Das ist die tragende Lage: eine
   Änderung aus einem ANDEREN Prozess — Editor, zweites Terminal,
   Formatter-on-save — berührt keine Epoche und ist nur hier sichtbar.
   `VerifyLevel::Content` hasht statt zu stempeln und schliesst das
   Restfenster (Edit erhält Länge UND faellt in die mtime-Granularität).

**Scopes, ehrlich etikettiert.** Eine nicht aufzählbare Abhängigkeitsmenge
(`Search`, `Git*`) bekommt `Scope::Aggregate`, eine KÜRZERE und GETRENNT
gezählte TTL (`aggregate_ttl`) und nie die normale. `CacheStats` zählt
solche Abläufe separat, damit niemand einen Cache mit 80 % Trefferquote
abkauft, während jede Fehltrefferanzahl eine verschwiegene Staleness-
Zurückweisung ist.

**Inhaltlich adressiert (D12).** Payloads liegen in einem `BlobStore`, der
sie unter ihrem eigenen Inhalts-Hash führt; der Index zeigt auf einen Digest.
Zwei Requests mit identischen Bytes speichern eine Kopie. `invalidate_all`
wirft den Index weg und behält die Payloads — die Gültigkeit eines Blobs war
nie eine Funktion des Requests. Das ist der konkrete Ertrag: Invalidierung
ist billig statt zerstörerisch. `verify_integrity` hasht nach, damit
Beschädigung ERKENNBAR ist statt nur unwahrscheinlich.

**Zwei echte Bugs, die dabei mitgefunden und behoben wurden** (nicht
Kosmetik, beide waren Latenz-Staub im Produktionspfad):

* **Reihenfolge im Batch.** Innerhalb eines Batches laufen
  `ReadFile(a)` und `WriteFile(a)` gleichzeitig. Gewinnt der Read das Rennen,
  trägt er PRE-Write-Bytes; würde der Fill danach neu stempeln, stünde ein
  POST-Write-Stempel über PRE-Write-Inhalt, und **jede** Lage des Fences
  würde den Eintrag für frisch halten. Das ist eine verifizierte Lüge und
  schlimmer als ein Miss. Deshalb invalidiert jetzt eine eigene Phase 3a
  VOR jedem Fill, und ein Batch, der mutiert hat, füllt gar nicht.
* **Ungenutzte Konstruktoren.** `for_workspace` und
  `workspace_fingerprint` wurden ENTFERNT, nicht behalten. Zwei
  Schlüsselungsschemata für einen Cache sind genau das Auseinanderlaufen,
  das dieses Repository verbietet.

**Bewusst nicht gemacht** (mit Grund im Modul-Header, nicht vergessen):
Single-Flight (zwei identische Reads im selben Batch laufen beide) — es
braucht einen Notify-Map, gescoped auf die Batch-Schleife des Agenten, und
ein halb gescopter deadlockt. Persistenz über Prozessgrenzen (der
Revision ist re-derivierbar, aber Format, GC und Migration sind ein eigener
Slice). Negatives Caching (falsch, aber korrekt machbar — kein Aufrufer
fragt danach). Ein `VerifyLevel::None` gibt es absichtlich nicht: ein
"verifiziere nichts"-Modus ist ein Fehltritt, und die Antwort auf "kann nicht
verifiziert werden" ist immer ein Miss.

**Status:** `IMPLEMENTED`, Typpruefung **PROVEN** (`scripts/replay-typecheck.ps1`:
0 Fehler in allen sechs beruehrten Dateien, mit gepflanzter
Negativkontrolle verifiziert). `PROVEN` im vollen Sinne des Worts ist es
nicht: kein `cargo build`, kein Link, kein `clippy`, kein `fmt --check`, und
**kein Test ausgefuehrt**. Wer die Zeile schliessen will, laesst
`cargo test -p milo-core --lib cache content_address` laufen.

### C15 - Assumption Ledger (Rezept erfuellt; offen ist die Gate-Anbindung)

**Korrektur 17.10.2026.** Der Eintrag oben ist an drei von vier Punkten
falsch und war zum Zeitpunkt der Verifikation veraltet. Verifiziert per
Lesen, nicht per Build:

| Behauptung (15.10.) | Stand 17.10. |
| --- | --- |
| "kein Ledger" | `crates/core/src/assumption_ledger.rs`, 477 L, `pub mod` in `lib.rs`, 15 `#[test]` |
| "kein Lifecycle" | `record` / `verify` / `abandon` / `pending` / `all_checked` / `get` / `render` vorhanden, `LedgerStatus::{Pending,Verified,Abandoned}` mit `is_terminal` |
| "keine Gate-Bindung" | `CompletionGate::evaluate_with_ledger` existiert samt 4 Tests (`ledger_empty_passes_like_plain_evaluate`, `ledger_pending_blocks_passage`, `ledger_checked_passes_again`, `ledger_abandon_passes_again`) |
| "Platzhalter `assumptions: vec![]` in `agent_loop.rs` und `agent_wiring_v2.rs`" | **falsch**: beide Stellen stehen in Test-Fixtures (`fn mk_ready_mission()`), nicht im Produktionspfad. Sie sind leere Vektoren, weil der Test keine Annahmen braucht - nicht weil etwas fehlt. |

**Was tatsaechlich offen ist - und das ist eine andere Frage als
"Verdrahtung":** `completion_gate.rs` hat laut eigenem
`HONESTY BOUNDARY`-Block **null Aufrufer** im ganzen Workspace. Der Block
ist heute (17.10.) verifiziert und dokumentiert, inklusive Selbstkorrektur;
`real_pipeline.rs` Stage 19 sagt im Klartext, dass es
`completion_gate::evaluate*` **nicht** aufruft, sondern eine
Zwei-Claim-Verknuepfung ueber einen selbst befuellten `EvidenceStore`
baut. Das ist ehrlich benannt und kein Geheimnis.

Eigener Slice, bewusst nicht blind gemacht: Stage 19 umzuschreiben
aendert, ob Stage 20 (Deployment) erreichbar ist. Ein Kommentar dort
dokumentiert bereits, dass ein frueherer Versuch Stage 20 unerreichbar
machte. Das gehoert mit Supervisor-Test-Proof in einen eigenen Slice und
nicht in eine Roadmap-Zeile.

**Neu in diesem Slice (17.10.):** `LedgerEntry` bekam das Feld
`epistemic: EpistemicStatus` (`#[serde(default = "default_epistemic")]`),
plus `record_with_epistemic(statement, epistemic)`. `record` delegiert mit
`EpistemicStatus::Assumed` und bleibt damit bit-kompatibel im Verhalten.

Der Grund ist ein Informationsverlust, kein Komfort: `PlanAssumption`
traegt `epistemic`, und `EpistemicStatus::blocks_execution()` behandelt
`Unknown` und `RequiresHumanDecision` als eine **andere Klasse** als
`Assumed`. Das Ledger hatte keinen Ort dafür - beide landeten als
`Pending` und renderten identisch. Ein Eintrag, der gar nicht durch
Pruefen geraeumt werden darf, sah damit wie eine Aufgabe aus.

Default bewusst `Assumed` und nicht `Known`: ein Autor, der etwas
aufschreibt, hat es angenommen, nicht geprueft. Kein leeres
`#[serde(default)]`, weil `EpistemicStatus` kein `Default` hat - das
waere ein Compile-Fehler; stattdessen eine benannte Funktion, damit die
Wahl sichtbar bleibt.

> **SUPERSEDED 17.10.2026** - der Absatz unten ist der Stand vom 15.10.
> und ist in drei von vier Punkten falsch; siehe die Korrektur oben. Er
> bleibt nur stehen, damit nachvollziehbar ist, was wann geglaubt wurde.

Verifiziert 15.10.: `PlanAssumption { statement, epistemic }`
(`plan.rs` - `pub struct PlanAssumption`) + `EpistemicStatus::{Known, Inferred, Assumed,
Unknown, RequiresHumanDecision}` + `is_executable()`
(`plan.rs` - `EpistemicStatus::is_executable`) existieren - aber kein Ledger, kein
Lifecycle, keine Gate-Bindung (Platzhalter `assumptions: vec![]` in
`agent_loop.rs` und `agent_wiring_v2.rs`).

Rezept: neues `milo_core::assumption_ledger`-Modul —
`LedgerEntry { statement, status, evidence_ref, recorded_at_unix,
checked_at_unix: Option<i64> }`, `AssumptionLedger` (bounded,
MAX ~128, analog `review.rs`-Muster): `record(statement)`,
`verify(id, evidence_ref)` (Assumed→Known + checked_at),
`abandon(id, reason)` (terminal, mit Grund — Historie bleibt),
`pending()` (ungeprüfte Assumed/Unknown), `all_checked()`.
Verdrahtung: Completion-Gate blockiert Done bei
`!all_checked()` (v2 §24 + §34: keine Done-Anzeige bei
bekannter Evidence-Lücke). Tests: record/verify/abandon,
double-verify-Fail, pending-Filter, Bound, Gate-Prädikat.

### C08 - Stall-Aktor-Bindung (OFFEN: der Weg ist nicht erreichbar)

**Die Behauptung war richtig, die Rechnung war falsch.** Verifiziert am
15.10. und am 17.10. bestaetigt: `StagnationTracker` existierte mit
Tests, und `is_stagnant()` hatte genau **eine** Produktions-Fundstelle -
`stagnation_detected: self.stagnation.is_stagnant()`. Die
Recovery-Entscheidung las `replan || class.is_replannable()`.

**Ebenfalls schon erledigt, im Rezept aber als offen gefuehrt:** der
"Zaehler-Reset nach Replan" fand bereits statt -
`self.stagnation.reset()` steht in `run()` im Replan-Zweig, nach dem
`RoleFinished`-Event.

**Erster Versuch (17.10.): ergaenzt und dann wieder zurueckgenommen.**
`replan_permitted(replan_requested, replan_relevant, stagnant)` war
korrekt, getestet und trotzdem **toter Code**. Drei Faeden, aus dem
Quelltext belegt (`check-c08-reachability.js`):

1. `observe()` setzt `self.stagnant = true` an **genau einer** Stelle -
   der Zeile unmittelbar vor `return StagnationSignal::Stagnant`.
2. Der `StagnationSignal::Stagnant`-Arm der Run-Schleife macht
   `gate_to_failed(..).await;` und dann **`break`** - er verlaesst die
   Schleife.
3. `decide_recovery` und der `Replan`-Arm liegen **hinter** diesem Match
   in derselben Iteration.

Also gilt: Flag `true` nur in einer Iteration, die bereits ausgestiegen
ist. An der Recovery-Entscheidung ist es **immer `false`**, und die neue
Disjunktion haette nichts geaendert. Ein disjunktsreiches Praedikat, das
aussieht wie eine Fixierung, ist schlimmer als keines.

**Warum nicht trotzdem "repariert":** Erreichbar machen heisst, den
`Stagnant`-Arm Recovery versuchen zu lassen statt sofort zu gate'n. Und
`stagnant` ist **klebrig** - es wird nur durch einen erfolgreichen Replan
geloescht. Dieser Pfad muss also entworfen, nicht verschoben werden: ein
Erfolg nach Stagnation wuerde das Flag stehen lassen, die naechste
Iteration es sofort erneut ausloesen lassen, und der Loop liefe bis
`max_iterations` durch. Das aendert das Fail-Path-Verhalten im Kernloop
und braucht den Missions-Test-Proof, den `cargo` hier nicht liefert.

**Deshalb zurueckgenommen, mit Begruendung im Code**
(`agent_loop.rs`, Kommentar `C08 NOTE (17.10.2026)` direkt neben dem
Tracker) - nicht ersatzlos entfernt, damit der Grund beim naechsten Lesen
dabeisteht.

**Der naechste Slice** ist damit klar: entweder der `Stagnant`-Arm
versucht Recovery und der Klebrigkeits-Zyklus wird behandelt, oder die
Sektion wird neu zugeschnitten. Beides ist Core-Loop-Arbeit mit
Test-Proof, kein Fuenfzeilen-Fix.

### C06 - Feasibility Preflight (Modul done; Verdrahtung offen)

> **SUPERSEDED 17.10.2026.** "Kein Preflight-Modul (Grep 15.10.)" war
> falsch. Der Rezeptteil ist fertig; offen ist die letzte Zeile davon.

`crates/core/src/feasibility.rs` existiert (356 L, `pub mod`), mit
`PreflightReport { blockers: Vec<String>, ... }`, `preflight(...)`,
`MAX_ENTRIES` / `MAX_FINDINGS` / `MAX_FINDING_BYTES` und sieben Tests
ueber Fixture-Workspaces. Build-System-Erkennung, Dirty-Tree-Guard und
Test-Runner-Discovery sind drin; `blockers.is_empty()` liefert das
Vetdikt.

**Offen ist genau die Verdrahtung, und nur die:** "Planner konsultiert
VOR dem ersten Edit (blockierend bei harten Blocker)". Verifiziert am
17.10. mit einem Aufrufer-Scan ueber alle 169 `.rs`-Dateien - Kommentare
und String-Literale ausgeblendet, Test- von Produktions-Fundstellen
getrennt:

```
preflight        8 Aufrufe, davon 1 produktiv - alle in feasibility.rs
```

Also: **null Aufrufer ausserhalb des eigenen Moduls.** Ein vollstaendiger,
getesteter Preflight, den nichts konsultiert, ist eine Behauptung ueber
das Repo, keine Sicherheitsschranke. Das ist dieselbe Form wie
`completion_gate.rs` (null Aufrufer, dort ehrlich dokumentiert) - und
genau deshalb hier explizit als offen markiert statt als erledigt
gefuehrt.

**Bewusst nicht blind verdrahtet.** Der Blocked-Pfad gehoert an die
Stelle, die vor dem ersten Edit entscheidet; das ist der Agent-Loop und
nicht das Preflight-Modul. Gehoert in einen Slice mit dem Beweis, dass
ein harter Blocker einen Lauf tatsaechlich stoppt - nicht in eine
Roadmap-Zeile.

Originaltext 15.10. (superseded): "Kein Preflight-Modul (Grep 15.10.;
`ApiSurface` in `business_compiler` ist HTTP-Missions-Surface, kein
Repo-Preflight). Rezept: `feasibility_preflight(workspace) ->
PreflightReport` ... Tests mit Fixture-Workspaces."

### C07 - Progress Estimator (Rechnung done; Verdrahtung ist architektonisch blockiert)

**Die Rechnung ist zu Recht geschlossen.** `ProgressSnapshot`
(`task_dag.rs`) traegt `total` / `done` / `failed` /
`expected_fraction` / `observed_fraction` / `behind`, und
`progress_snapshot()` existiert als freie Funktion **und** als
`TaskDag`-Methode, mit `PROGRESS_TOLERANCE` gegen Flatterei am Ende
eines Laufs. Der Edge-Case-Vertrag ist korrekt und festgenagelt:
leerer DAG ist nie `behind` (`total > 0 &&`), `budget_secs == 0` heisst
"keine Zeitvorgabe, also kein Rueckstand", beide Anteile sind auf
`0.0..1.0` geklemmt. `failed` ist sichtbar, wie das Rezept es wollte.

**Die offene Verdrahtung ist aber kein Fuenfzeilen-Slice, und das stand
so nicht in der Karte.** Verifiziert 17.10.: `progress_snapshot` nimmt
**drei** Eingaben -

```rust
counts: &BTreeMap<NodeStatus, usize>,   // die Knotenbilanz des DAG
elapsed_secs: u64,
budget_secs: u64,                      // ein Lauf-Budget
```

- und `TaskSupervisor` liefert **keine davon**. Verifiziert ueber den
ganzen Supervisor: **null** `TaskDag`-Bezuege, **null** `Arc<TaskDag>`,
**null** Budget-Begriffe. Seine beiden woertlichen `behind`-Treffer sind
englischer Prosa in Doc-Kommentaren ("work queued behind it") - kein
Code.

**Damit fehlt nicht eine Verdrahtung, sondern eine Entscheidung.** Wer
`behind` im Supervisor konsultieren will, muss zuerst festlegen:

1. Bekommt der Supervisor ueberhaupt einen DAG-Handle? Das ist eine
   Eigentums- und Lebenszyklusfrage ueber eine Struktur, die er heute
   nicht kennt.
2. Wessen Budget ist "behind" gemessen an? Der Supervisor verwaltet
   viele einzelne Tasks, `behind` beschreibt aber die **Trajektorie eines
   Laufs** ueber den ganzen Graphen.
3. Oder wird eine **Aufgaben**-Ebene eingefuehrt? Das waere eine andere
   Groesse. Sie stillschweigend zu erfinden waere genau die
   Schattenarchitektur, die dieses Projekt ausschliesst - und sie
   hiesse dann "behind" wie in `task_dag.rs`, waere es aber nicht.

**Deshalb bewusst nicht gemacht.** Einen Bool durchzureichen, den der
Supervisor nicht aus seinen eigenen Eingaben berechnen kann, waere eine
Behauptung ueber Fortschritt ohne Quelle - die schlimmere Form desselben
Fehlers, den C15 und A15 hatten: vollstaendig gebaut, von niemandem
benutzt, und im Dokument als offen gefuehrt, damit es nicht auffaellt.

**Geprueft wird** (check-c07.js, 12 statische Zusicherungen): der
Arithmetik-Vertrag, und dass die Karte die Wirklichkeit beschreibt. Der
letzte Punkt ist keine Nebensaechlichkeit: sobald die Verdrahtung
auftaucht, muss die Karte nachziehen - sonst steht weiter "Recovery
konsultiert `behind` nicht" neben Code, der es doch tut, und genau die
Aenderung, auf die der Slice wartet, geht unbemerkt vorbei.

### A15 - Crash Reporting (Modul + CLI done; Desktop nachgezogen 17.10.)

> **TEILWEISE SUPERSEDED 17.10.2026.** "Keine Panic-Hooks, keine
> Backtrace-Erfassung" war zum Zeitpunkt der Pruefung falsch.

**Korrektur 17.10.2026.** `crates/core/src/crash_report.rs` existiert
(`pub mod`), mit `build_report` / `report_path` / `write_report` /
`count_reports` / `install_hook`, allen Caps, und sechs Tests. Die
Verdrahtung "Desktop - eigener Data-Dir-Pfad am Boot" war als *erledigt*
behauptet und war es nicht:

| Behauptung (15.10.) | Stand 17.10. |
| --- | --- |
| CLI ruft `install_hook` vor Tracing | **stimmt** (`crates/cli/src/lib.rs`) |
| `milo doctor` druckt `count_reports` | **stimmt** (Snapshot-Feld `crash_reports`) |
| "Desktop - eigener Data-Dir-Pfad am Boot" | **falsch**: `crash_report` kam in `apps/desktop/src-tauri/src/main.rs` **null Mal** vor. Ein Panic in der App, die der Nutzer tatsaechlich startet, hinterliess nichts. |

**Zwei echte Defekte dabei gefunden und behoben (17.10.):**

1. **Der Panic-Hook ersetzte die Diagnose, statt sie zu ergaenzen.**
   `std::panic::set_hook` *ersetzt* den aktuellen Hook. Der Hook schrieb
   nur einen Report - also fiel die Standard-Panic-Meldung still weg. In
   einem gepackten Desktop-Build ohne Konsole heisst das: die App
   verschwindet ohne sichtbaren Grund. Schlimmer als gar kein Report.
   Jetzt wird der vorherige Hook via `take_hook()` uebernommen und
   **zuerst** aufgerufen, danach der Report geschrieben. Reihenfolge
   bewusst so: ein Fehler im Report-Pfad darf dem Betreiber nicht die
   Meldung kosten.

2. **`milo_data_dir()` gab es an zwei Stellen.** `AppState::new()` und
   `workspace_clone` loesten `dirs::data_dir()/Milo` jeweils inline auf.
   Genau so entstehen zwei Regeln, die auseinanderlaufen - und ein Report,
   den `milo doctor` nicht findet. Jetzt eine Funktion, zwei Aufrufer.
   Das Sicherheitsargument von `workspace_clone` (Ziel ist app-owned,
   nie aus der UI) bleibt unveraendert: der Pfad kommt nach wie vor
   nicht vom Aufrufer.

**Offen und bewusst nicht gemacht:** `MILO_DATA_DIR` gilt im CLI, nicht
im Desktop, weil `AppState` sein eigenes Verzeichnis aufloest. Der
Desktop-Hook nutzt daher den Standardpfad, den die CLI ebenfalls
nutzt - `milo doctor` zaehlt also Desktop-Crashes mit, solange die
Variable nicht gesetzt ist. Bewusst im Code kommentiert statt
geglaettet.

### E03 / E04 / E06 - Edit-Transaktionen, Base-Hash, File-Leases

**Drei Zeilen, eine Ursache.** `edit.rs` garantiert bereits alles, was
sich auf *eine* Datei bezieht: Pfad-Eingrenzung, UTF-8, Groessengrenzen,
atomares Schreiben (tmp + fsync + rename), symbolgenaues Editieren. Was
es nicht garantieren kann, ist alles, was *mehr als eine* Datei
betrifft - und das sind genau diese drei Roadmap-Zeilen:

1. Ein Rename oder ein Planungsschritt mit mehreren Edits kann
   halb angewendet werden. Die erste Datei ist durable, der zweite
   Write scheitert, und der Workspace enthaelt einen Zustand, den
   niemand angefordert und niemand beschreiben kann.
2. Zwei Agenten auf derselben Datei interleaven. `Editor` liest,
   transformiert, schreibt - zwischen Lesen und Schreiben kann ein
   anderer schreiben. Das Ergebnis ist ein Merge, den kein Agent
   geschrieben hat. Die eigene Regel der Karte ("conflicts sind
   sichtbar und deterministisch, nie stilles Ueberschreiben") ist ohne
   eine Vergleichsbasis nicht einhaltbar.
3. Niemand weiss, wer gerade mitten im Edit ist. "Warten" und "trotzdem
   weitermachen" sind ununterscheidbar.

**Deshalb zusammen und an einem Ort.** Das Modul ist
`crates/core/src/edit_tx.rs`, und es ist **verdrahtet, nicht gestaged**:
`module_registry` zaehlt `tools::ToolContext::run_transactional` als
Produktionsreferenz, also braucht es keine Zeile im Staged-Ledger
und keine Cargo-Feature. Genau das ist der Unterschied zwischen einer
Zeile, die stimmt, und einer Zeile, die stimmt, weil man sie so
geschrieben hat.

**Die Sequenz, und warum genau diese Reihenfolge:**

| Schritt | Tut | Wäre falsch, wenn man es woanders täte |
| --- | --- | --- |
| `adopt` | friert den Base-Hash ein | danach ist "was war" fix; spaeter neu beobachten haette die Transaktion still verbreitert |
| `lease_all` | beansprucht den Pfad dauerhaft | ein Konflikt ist ein benannter Fehler statt eines verlorenen Updates |
| `prepare` | beweist Lease **und** Base-Hash, schreibt nichts | eine Ablehnung hier kostet nichts und hinterlaesst keine Spur |
| `op` | der bestehende atomare Writer tauscht die Bytes | ein zweiter atomarer Writer waere eine schlechtere Kopie von `checkpoint::write_atomic` |
| `seal` | liest das Ergebnis von der Platte, journalt es | der Eintrag beschreibt die Platte, nicht eine Annahme |
| `commit` | markiert, persistiert, gibt den Lease frei | |

**Die Zusage ist damit nicht "jede Datei wird atomar geschrieben" -
das galt schon -, sondern "entweder aendern alle diese Dateien oder
keine, und der Betreiber erfaehrt, welche".**

**Zwei Entscheidungen, die man explizit festnimmt:**

* *Recovery rollt zurueck, nicht vorwaerts.* Ein unterbrochener
  Prozess hat keine Absicht mehr, die man vorwaerts anwenden koennte.
  `recover()` stellt den `before`-Zustand her und sagt, was es nicht
  anfassen konnte.
* *Recovery fasst nichts an, das jemand noch haelt.* Eine Transaktion
  mit gueltigem Lease ist kein Absturzfall - der Lease IST das
  Lebenszeichen. Erst eine abgelaufene Lease (die `recover()` vorher
  reapet) macht eine Transaktion zum Absturzfall. Vorher wird sie
  uebersprungen und als Skip gemeldet, mit dem Namen des Halters. Der
  Preis dieser Regel ist, dass ein Absturz erst eine TTL spaeter
  auffaellt; der Preis ihres Bruchs waere, dass die Arbeit eines
  lebenden Agenten verschwindet. Die Holder-Identitaet traegt die
  Prozess-ID (`"<pid>:<owner>"`), deshalb sieht der Operator in
  `milo tx leases`, ob der Halter noch lebt, und `milo tx recover
  --force` ist die bewusste Ausnahme - mit dem Risiko, das der
  Operator damit uebernimmt.
* *Zurueckgerollt wird nur, was diese Transaktion geschrieben hat.*
  `undo()` prueft vor dem Restore, ob die Datei noch den Digest des
  `after` traegt. Wer sie inzwischen geaendert hat, besitzt sie; der
  Restore wuerde diese Arbeit zerstoeren. Der Skip geht als Fehler in
  den Report, damit er nicht als sauberer Rollback durchgeht.

**Der Adapter-Griff.** `adopt`/`seal`/`revert` existieren, weil
`edit::Editor` den Byte-Tausch schon atomar macht und ein zweiter
Implementierungspfad hier schlechter waere. Der Weg ist ehrlich asymmetrisch: die Transaktion besitzt die drei
Gaenge, die `edit.rs` nicht hat (Lease, Base-Hash-Beweis, Journal plus
Undo), und `edit.rs` behaelt den einen, den es bereits kann.

**Was NICHT behauptet wird:** Leases sind kooperativ. Sie halten keinen
Prozess davon ab, `write_file` ohne `ToolContext` aufzurufen. Und
`.milo/edit-tx` ist kein Sandbox-Ersatz - es ist Buchhaltung ueber
Aenderungen, die bereits durch die Werkzeuggrenze gingen.

**Der Laufzeit-Beleg (20.10.).** Nicht "die Zeilen existieren", sondern
"die Zeilen tun, was sie sagen":

* *Durch den echten Dispatcher.* `ToolContext::execute` ->
  `run_transactional` -> `edit_tx` fuehrt alle fuenf mutierenden Tools
  aus; jedes erzeugt genau eine Transaktion, und die Werkzeugantwort
  nennt sie (`[transaction <id> - phase committed, 1 file(s)]`).
* *Der Fehlerfall raeumt auf.* Ein Edit auf ein nicht existierendes
  Symbol scheitert; die Datei kommt byteweise unveraendert zurueck, und
  keine Transaktion bleibt offen.
* *Ein fremder Lease verweigert den Write* und nennt den Halter:
  `svc.rs is leased by intruder-holder until ... (fence 7)`.
* *`milo tx` gegen einen echten Store.* `status`, `show` (mit
  12-Zeichen-Praefix), `journal` (6 Records, "chain verified"), `leases`,
  `rollback`, `recover`, `recover --force`, `gc --keep 1` und `--dry-run`
  wurden alle ausgefuehrt. Der Rollback ist an **Bytes** geprueft, nicht
  am Exit-Code: die Transaktion hatte `fn beta` geloescht, die Datei war
  30 Bytes, nach dem Rollback 57 Bytes und `fn beta` war wieder drin.
* *Ein lesender Befehl initialisiert nichts.* Auf einem Workspace, der
  nie eine Transaktion gesehen hat, lassen `status`, `leases` und `show`
  das Verzeichnis komplett leer - kein `.milo/edit-tx`.

### E05 - Semantische Konflikte (die Aufloesungshaelfte)

**Die Rechnung von E04 hat eine Loecke, die erst hier sichtbar wird.**
`StaleBase` sagt: "die Datei hat sich bewegt". Zwei Digests sagen einem
Aufrufer, dass er verloren hat - aber nicht, ob er ueberhaupt verloren
hat. Zwei Agenten, die verschiedene Funktionen anfassen, kollidieren
nicht. Zwei Agenten, die dieselbe Funktion unterschiedlich anfassen,
schon. Der Unterschied ist der ganze Wert.

**Deshalb traegt der Fehler jetzt eine Analyse statt einer Zahl.**
`TxError::StaleBase` hat ein `conflict: Option<Box<ConflictReport>>`
bekommen, gefuellt aus `edit::semantic_merge(base, ours, theirs)` -
derselben kanonischen Drei-Wege-Merge, die E02 fuer `edit.rs` gebaut
hat. Kein zweites Merge. `TxError::conflict()` gibt sie heraus.

**Und `rebase` ist die ausdrueckliche Haelfte.** `prepare` verweigert
weiterhin; `rebase` ist die Antwort auf "ja, fuege es trotzdem ein". Es
verweigert alles, was der Merge nicht entscheiden kann
(`TxError::Conflicted`) - ein Rebase, der still eine Seite waehlt,
waere genau der verlorene Edit, den diese Schicht verhindern soll.
Nur im Zustand `Open`, damit ein Rebase nie gegen einen Apply laufen
kann.

**Zwei Entscheidungen, beide bewusst:**

* *"Theirs" wird gelesen, nicht gespeichert.* Niemand hat diese Version
  angefordert. Sie zu behalten wuerde den Store mit der Zahl der
  Auseinandersetzungen wachsen lassen, die ein File hatte.
* *Der Bericht traegt eine Vorschau, nicht die Datei.* Er reist in
  einer Fehlermeldung, die geloggt werden kann. `rebase` liest die
  vollstaendigen Bytes aus dem Blob-Store.

**Belegt, nicht behauptet:** die isolierte Laufzeitpruefung deckt beide
Faelle ab - verschiedene Symbole werden sauber gemergt und beide
Aenderungen ueberleben ohne Marker im Ergebnis; dieselbe Symbol-Divergenz
wird unter Nennung des Symbols verweigert, und die Datei des anderen
Agenten wird nicht angefasst.

**Der Merge hatte einen Fehler, den erst das Ausfuehren zeigte.** Der
Text hinter dem LETZTEN Symbol war an dieses Symbol gehaengt. Haengte
jemand eine Funktion ans Dateiende, wanderte der abschliessende
Zeilenumbruch vom alten letzten Symbol zum neuen - und das alte letzte
Symbol entsprach nicht mehr seiner eigenen Basis. Der Merge meldete dann
"1 Symbol auf beiden Seiten unterschiedlich geaendert" zwischen zwei
Agenten, die nie dieselbe Funktion angefasst hatten. Genau der Fall, den
der semantische Merge aufloesen soll. Gemessen, nicht behauptet: derselbe
Merge kollidierte mit Zeilenumbruch am Ende der Basis und war mit
identischem Inhalt sauber (3 von 3). Der Abschluss gehoert zur DATEI, nicht
zu einem Symbol: er wird getrennt gemergt (Meinungsverschiedenheiten
ueber Leerzeichen am Dateiende sind keine ueber Code) und hinten
angehaengt. Weil `edit::semantic_merge` die kanonische Merge-Funktion
ist, erbt E05 die Korrektur.

**Die Bedienoberflaeche hat beide Haelften.** `milo tx rebase` merged
und laesst das Ergebnis *gestaged*; `milo tx commit` schreibt es auf die
Platte. Vorher gab es nur die erste Haelfte - ein Rebase, dessen
Ergebnis niemand schreiben konnte, war eine halbe Funktion. Zusaetzlich
gilt: `rebase` braucht eine Transaktion, die wirklich geschrieben hat
(sonst waere das Ergebnis "merge(base, base, theirs) = theirs" - stilles
Uebernehmen der fremden Fassung). Und `commit` prueft bei uebernommenen
Eintraegen, dass die Datei noch den versiegelten Digest traegt: hat ein
anderer Halter sie inzwischen uebernommen, wird nicht attestiert, sondern
verweigert.

**Die properties, die dabei fast kaputt gingen:**

* *"Theirs" als neue Base muss GESPEICHERT sein, nicht nur benannt.*
  Eine Transaktion, die rebast und dann nicht mehr zurueckgerollt werden
  kann, ist schlimmer als eine ohne Rebase - der Zustand ist dann namens-
  aber nicht inhaltlich rueckholbar. Dieselbe Fehlerklasse, die
  `capture_base` bereits einmal behoben hat, eine Ebene hoeher.
  Deshalb gibt es dafuer einen eigenen Beleg (Pruefung 13): rebasen,
  committen, rollbacken - die Version des anderen Agenten muss
  ueberleben.

* *Die Vorbauten sind nicht der Merge.* Der Store bekommt nur die
  transaktionsseitigen Bytes (`base`, `merged`). "Theirs" wird gelesen
  und vergessen.

### Ehrliche Grenze

`semantic_merge` versteht Symbolgrenzen, nicht Semantik. Zwei Agenten,
die verschiedene Funktionen aendern, die einander aufrufen, ergeben
eine strukturell vollstaendige Datei - kein korrektes Programm. Das ist
die dokumentierte Grenze von E02 und sie wird durch E05 nicht besser,
nur anwendbar.

### Nachtrag 19.10. - Desktop-Verdrahtung und die offene Dopplung

**Der Desktop geht jetzt denselben Weg.** `milo_cli::transactional_tools`
(`crates/cli/src/lib.rs`) und die gleichnamige Funktion in
`apps/desktop/src-tauri/src/main.rs` bauen denselben Kontext; der Desktop
haengt ihn an **zwei** Stellen an, weil `send_message` den `ToolContext`
pro Nachricht neu baut:

| Stelle | Warum beide noetig sind |
| --- | --- |
| `build_bundle` (`.with_transactions`) | der Agent startet transaktional |
| `send_message` (`s.agent.tools = tools`) | diese Zeile ersetzt den Kontext; eine Verdrahtung nur beim Start waere hier wieder weg |

Beide Stellen scheitern geschlossen ("cannot open the edit-transaction
store"), wie die CLI: kein Journal, kein Edit. Der Desktop-Build selbst
wurde in diesem Lauf nicht uebersetzt; geprueft ist, dass die Datei parst
und rustfmt-sauber ist.

**Die Dopplung, offen und benannt.** `crates/core/src/edit_transaction.rs`
implementiert dieselben Zeilen E03/E04/E06 ein zweites Mal und ist tiefer
verdrahtet: `edit::Editor` schreibt ueber `commit_edit_rebased`
(`.milo/edit-journal`). `edit_tx.rs` journalt zusaetzlich um den
Werkzeugaufruf herum (`.milo/edit-tx`). Folge: **ein** Tool-Aufruf
erzeugt **zwei** Transaktionsdatensaetze.

Keine Datenkorruption: beide Undo-Pfade pruefen vor dem Restore den
`after`-Digest und ueberspringen eine Datei, die inzwischen jemand anders
besitzt. Aber doppelte Buchhaltung, zwei IDs (der Werkzeugtext zeigt die
aeussere, `EditResult.transaction_id` die innere) und zwei Recovery-Wege.

Man kann das als Schichten lesen: `edit_transaction` journalt die eine
Datei, die der `Editor` schreibt, `edit_tx` koordiniert den
Werkzeugaufruf darum herum (Lease, Base-Hash, mehrere Dateien). Heute
ist die Ueberschneidung aber echt - beide fuehren Leases, beide koennen
rebasen, beide haben recover/undo. Die Entscheidung, welche
Implementierung bleibt, ist offen; geloescht wurde nichts, weil beide
aktiv sind.

Was fuer das Zusammenlegen spricht: `edit_transaction.rs` deckt zusaetzlich
Invarianten, Minimality und Blast-Radius ab; `edit_tx.rs` liefert die
CLI-Oberflaeche (`milo tx ...`), die es dort nicht gibt.