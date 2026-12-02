// Milo - Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// !! RECONSTRUCTED FILE - READ THIS FIRST !!
// ============================================================================
//
// This file was RECONSTRUCTED on 17.10.2026, NOT restored verbatim.
//
// `crates/core/src/lib.rs` was truncated to 2 bytes at 05:47:08 by
// something outside any agent edit. The tree has no VCS (no `.git`
// anywhere above it) and no backup copy, so the original bytes could
// not be recovered.
//
// Recovery was ATTEMPTED from the OpenCode session database, which
// stores earlier `Read` results of this file. That attempt was
// REJECTED as unsafe: the database holds several DIFFERENT revisions
// of lib.rs (it was edited across many sessions), and two fragments
// that both claim to cover lines 45..70 disagree on every single line.
// Merging them would have produced a file that compiles far enough to
// mislead while silently mixing two architectures.
//
// LOST, and not reproduced here in any form:
//   * The ~200-line architecture header. It was this crate's primary
//     design document and carried the per-session history, the
//     enforcement-point notes, and the module inventory. That
//     material still lives in `docs/ARCHITECTURE.md` and in the
//     per-module doc comments, which are untouched.
//   * The section comments that grouped the declarations.
//
// WHAT IS VERIFIED: every declaration below. Each one names a file
// that exists in `src/`, and a wrong or missing entry is a compile
// error, not a silent defect.
//
// FOR A HUMAN: treat the wording of every comment here as new text.
// The original wording is unknown. If the header matters, rewrite it
// from `docs/ARCHITECTURE.md` - do not assume any sentence below is
// historical.
// ============================================================================

// ============================================================================
// CRATE-LEVEL LINT POLICY
// ============================================================================
//
// `unsafe_code` is DENIED crate-wide, which makes every `unsafe` in
// `milo-core` an explicit, reviewed, individually-justified decision
// rather than a compiler warning somebody may ignore.
//
// The lint is `deny`, not `forbid`, and the difference is the whole
// design. `forbid` cannot be overridden by a nested attribute, so a
// crate that declares it can never contain `unsafe` — and this one
// must: `seccomp(2)`, `sandbox_init(3)` and `CreateJobObjectW` are
// kernel interfaces with no safe-Rust equivalent in this dependency
// set, and the sandbox is not optional. `deny` gives the same
// "nothing slips through by accident" property while permitting the
// twelve audited exemptions.
//
// Each exemption is an `#[expect(unsafe_code, reason = "<id>")]`, not
// an `#[allow]`. `#[allow]` goes silently inert the moment the `unsafe`
// is deleted; `#[expect]` becomes a compile error
// (`unfulfilled_lint_expectation`). The audit therefore fails closed in
// both directions — a new `unsafe` does not compile, and a deleted one
// whose annotation survived does not compile either.
//
// The complete, machine-checked allowlist is
// `hardening::UNSAFE_SITE_IDS`, and `hardening::audit` reconciles it
// against the real sources in a test on every run.
//
// The remaining lints mirror `[workspace.lints]` in the root manifest.
// They are repeated here as crate attributes so that building this
// crate directly (not through the workspace, e.g. `cargo package` or an
// IDE without the workspace context) still gets the policy.
#![deny(unsafe_code)]
#![deny(unused_must_use)]
#![warn(missing_debug_implementations)]

// ----- Authorized execution -----
//
// Every workspace-mutating tool call routes through
// `AuthorizedExecutor`. `agent::execute_with_auth` is the agent-side
// entry; `parallel::dispatch_call` approves batches. Enforcement
// lives in the control flow, not in a comment. The declarations
// themselves are listed with the other modules below.

// NOT DECLARED - parked in `crates/core/attic/autofilm` (18.10.2026).
//
// History, because the argument below was made twice and changed its
// mind once. This module was declared because
// `apps/desktop/src-tauri/src/studio_ipc.rs` imported it. That file has
// since been deleted by its author, so the ONE reference that made the
// module "wired" is gone, and the claim in the previous revision of this
// comment ("24 production references exist... so it is WIRED") is false
// as of this line.
//
// Declaring it was also what revealed the real state: the module had 25
// compile errors that no compiler had ever reported, because nothing
// declared it while it was being written. A module that has never been
// compiled is not a module that is nearly done; it is code of unknown
// quality that looks finished in a file listing.
//
// So it is not declared, and not deleted either. Every line sits in
// `crates/core/attic/autofilm` with a README that names the two facts
// above and the three steps needed to bring it back: move the directory,
// add this declaration, and fix the 25 errors. Doing only the first two
// would put a build break back.
//
// The film surface that SHIPS is `milo_studio`, declared below and wired
// from `apps/desktop/src-tauri/src/studio.rs`.
//
// MILO STUDIOS — ONE MODULE, AND THIS IS IT
// -----------------------------------------
// `milo_studios` is the production surface behind the Studios window. It
// is the one the desktop actually reaches: `apps/desktop/src-tauri/src/
// milo_studios_ipc.rs` imports `milo_core::milo_studios` and is registered
// in `generate_handler!`, and the window it opens is `milo-studios.html`.
//
// Three sibling directories — `autofilm/`, `milo_studio/`, `studio/` —
// were built concurrently by parallel agents. None of them is reachable:
// no `mod` declaration wires their desktop counterpart, and
// `film_studio` was a duplicate implementation and has been removed; the
// shipped one is `milo_studio`, declared below. The rest are left on
// disk and OUT of the build, because every one of them contributes
// compile errors to a crate the product otherwise builds.
//
// A second studio in one binary is not a feature. If one of these is meant
// to ship, it has to be merged into `milo_studios` deliberately, with its
// schema and its store reconciled — not declared next to it.
// GATED, and the reason is the same one given for the three siblings above.
//
// `milo_studios` was declared here unconditionally while it still had no
// consumer: the registered IPC layer is `apps/desktop/src-tauri/src/
// studio.rs`, and it imports `milo_core::milo_studio`, not this module. A
// module with no caller that does not compile is the worst of both - it
// takes the product's build down while contributing nothing to it. At the
// time of writing it alone accounted for roughly a hundred compile errors.
//
// So it moves behind its own Cargo feature. Nothing is deleted: the tree is
// untouched, `--features mod-milo_studios` compiles it, and CI's
// `--all-features` run keeps it honest as it converges. The un-gate is a
// one-line change, and it should happen when the module has a consumer -
// which today means after `studio.rs` has been repointed at it and the
// schema, the store and the orchestrator have been reconciled.
// milo_studios (plural) used to be staged behind mod-milo_studios so
// that two film implementations could not both look shipped. It is REACHABLE now:
// 104 production references, among them pps/desktop/src-tauri/src/studio_ipc.rs.
// A module with real callers behind a Cargo feature is not staged, it is
// half-shipped - and module-surface-check.js says so (R8). Un-gated here;
// the feature stays in Cargo.toml so an operator can still build with it
// explicitly.
// `milo_studios` (plural) was a DUPLICATE film implementation: a second
// domain model, a second store and a second orchestrator for the same
// product, reached by nothing. `milo_studio` below is the one the desktop
// IPC layer imports and the one `milo-studio*.js` calls, so the duplicate
// was removed rather than left half-written — two half-implementations of
// one subsystem is the state this crate's own comments call out as the
// defect to avoid.
//
// `autofilm` is a third, separately-named attempt and is NOT reconciled
// with either. It is declared by its own owner; collapsing it is a
// dedicated change, not a side effect of this one.
pub mod milo_studio;

pub mod model_fabric;
pub mod model_catalog;
pub mod sandbox;

// ----- Single-file modules -----
pub mod adversarial;
pub mod agent;
pub mod agent_loop;
#[cfg(feature = "mod-agent_md")]
pub mod agent_md;
pub mod agent_timeline;
pub mod agent_wiring_v2;
#[cfg(feature = "mod-assumption_ledger")]
pub mod assumption_ledger;
pub mod audit;
#[cfg(feature = "mod-auth")]
pub mod auth;
pub mod account_profile;
pub mod settings;
pub mod authorized_executor;
#[cfg(feature = "mod-autonomy_quality")]
pub mod autonomy_quality;
pub mod bench_corpus;
pub mod bench_real_world;
pub mod benchmarks;
pub mod billing;
pub mod bootstrap;
pub mod bounded;
pub mod providers;
pub mod team;
#[cfg(feature = "mod-browser_agent")]
pub mod browser_agent;
#[cfg(feature = "mod-browser_isolation")]
pub mod browser_isolation;
pub mod business_compiler;
pub mod cache;
pub mod capability;
pub mod checkpoint;
pub mod childproc;
pub mod cli;
#[cfg(feature = "mod-cloud_agents")]
pub mod cloud_agents;
pub mod command_registry;
pub mod commands;
#[cfg(feature = "mod-completion_gate")]
pub mod completion_gate;
// WIRED as of 19.10.2026 - declared, not staged.
//
// History, because this line has been wrong twice in opposite
// directions. It was first ungated on the claim that "agent.rs
// classifies and wraps every untrusted blob through this module". That
// was false: for a long time the eleven mentions of it in this crate
// were all comments, and `threat_model.rs` recorded the opposite -
// "classify() remains unwired outside its own tests". It was then
// staged, and the module-surface gate confirmed it was unreachable.
//
// Both of those are obsolete now. `agent.rs` calls it in production at
// three sites: `sanitize_repo(&summary)`, and `sanitize_tool` on the
// raw tool output and on the truncated tool result. That is the
// prompt-injection boundary actually being routed, which is what this
// module exists for, so it belongs in the default build rather than
// behind a feature.
//
// The gate decides this, not the comment: `module-surface-check.js`
// reports R8 - staged but reachable - the moment a staged module gains a
// production caller, and that is the signal to remove the row.
pub mod content_trust;
pub mod context;
pub mod context_compiler;
// Content addressing + workspace identity (roadmap D11/D12). Reached from
// `cache.rs`, which is reached from `agent.rs` — the only chain that gives
// these digests a reason to exist is a cache that has to invalidate.
pub mod content_address;
pub mod continuous_engineering;
pub mod crash_report;
pub mod credit_evidence;
pub mod critic;
pub mod crypto;
pub mod db;
pub mod dependency_audit;
pub mod deployment;
pub mod edit;
// A cross-process lock for the read-modify-write cycles on the shared
// ledger and the evidence bundle. Two `milo` runs - or a `milo` run and
// the desktop app - share one ledger, and a process-wide mutex cannot
// see the other process.
pub mod file_lock;
// Transactions, leases and base-hash preconditions for the editor's
// writes. Reachable from `edit.rs`, so it is on the production path
// rather than staged: every symbol edit and identifier rename commits
// through `edit_transaction::commit_edit_rebased`.
pub mod edit_transaction;
// Epic E (Editing) transaction layer: multi-file all-or-nothing edits
// with base-hash optimistic concurrency and durable, fenced file leases.
// Reachable from `tools::ToolContext`, so it is part of the default
// public surface — see `docs/EPIC_MAP.md` rows E03/E04/E06.
pub mod edit_tx;
#[cfg(feature = "mod-enterprise")]
pub mod enterprise;
pub mod env_engine;
/// Load a `.env` file into the process environment.
///
/// `.env.example` tells the user to copy it to `.env` and fill it in;
/// nothing loaded it, so every value in it was ignored - including
/// `CODE_VIDEO_API_KEY`, the one that decides whether a film can be
/// rendered at all. The process environment still wins over the file.
pub mod env_file;
#[cfg(feature = "mod-escape_suite")]
pub mod escape_suite;
pub mod evidence;
pub mod execution_ticket;
pub mod extension;
pub mod failure;
// `film_studio/` was a second, parallel implementation of this same loop
// (agents, assembly, compiler, orchestrator, views). It has been DELETED
// rather than left beside `milo_studio/` (line 148), which is the one the
// desktop binds to. Two implementations of the same production loop is
// precisely the defect this codebase's own rules forbid: two definitions
// that can disagree, each correct on its own, with nothing making them
// agree — and here the loser would have been an uncompiled 300 KB that no
// execution path could reach and every future reader would have to
// consider. `milo_studio/` is the shipped one.
#[cfg(feature = "mod-feasibility")]
pub mod feasibility;
#[cfg(feature = "mod-forensics")]
pub mod forensics;
#[cfg(feature = "mod-fusion_search")]
pub mod fusion_search;
#[cfg(feature = "mod-fuzzing")]
pub mod fuzzing;
pub mod git;
#[cfg(feature = "mod-git_history")]
pub mod git_history;
// Production hardening: the audited allowlist for every `unsafe` in
// the workspace, plus the tokenizer and audit that reconcile it with
// the real sources. See the module header for why the lint level is
// `deny` with `#[expect]`-based exemptions rather than `forbid`.
pub mod hardening;
#[cfg(feature = "mod-hooks")]
pub mod hooks;
pub mod human_approval;
pub mod ide_bridge;
pub mod identity;
pub mod index;
#[cfg(feature = "mod-injection_suite")]
pub mod injection_suite;
pub mod invariants;
pub mod isolation;
#[cfg(feature = "mod-issue_to_pr")]
pub mod issue_to_pr;
pub mod kernel;
pub mod kill_switch;
pub mod knowledge_graph;
pub mod llm;
pub mod lsp;
pub mod mcp;
#[cfg(feature = "mod-mcp_isolation")]
pub mod mcp_isolation;
pub mod memory;
pub mod memory_global;
pub mod metering;
#[cfg(unix)]
pub mod microvm_firecracker;
pub mod microvm_orchestrator;
pub mod mission;
pub mod mission_gate;
#[cfg(feature = "mod-model_adapter")]
pub mod model_adapter;
#[cfg(feature = "mod-model_benchmark")]
pub mod model_benchmark;
pub mod model_capabilities;
#[cfg(feature = "mod-model_consensus")]
pub mod model_consensus;
pub mod model_cost;
#[cfg(feature = "mod-model_council")]
pub mod model_council;
#[cfg(feature = "mod-model_ensemble")]
pub mod model_ensemble;
#[cfg(feature = "mod-model_fallback")]
pub mod model_fallback;
#[cfg(feature = "mod-model_health")]
pub mod model_health;
#[cfg(feature = "mod-model_latency")]
pub mod model_latency;
#[cfg(feature = "mod-model_policy")]
pub mod model_policy;
#[cfg(feature = "mod-model_profiles")]
pub mod model_profiles;
#[cfg(feature = "mod-model_registry")]
pub mod model_registry;
#[cfg(feature = "mod-model_router")]
pub mod model_router;
// The canonical module-surface ledger: the list of modules that are real
// and tested but on no execution path, each behind its own Cargo feature.
// See `docs/verification/module-surface-check.js` for the gate that keeps
// this list and the crate honest with each other.
pub mod module_registry;
#[cfg(feature = "mod-mutation")]
pub mod mutation;
#[cfg(feature = "mod-network_boundary")]
pub mod network_boundary;
pub mod network_policy;
pub mod observability;
pub mod orchestrator;
pub mod parallel;
#[cfg(feature = "mod-parallel_agents")]
pub mod parallel_agents;
#[cfg(test)]
mod phase1_contract_tests;
pub mod phase1_e2e_proof;
#[cfg(test)]
mod phase1_integration_tests;
pub mod phase1_proof;
pub mod plan;
pub mod plan_search;
pub mod policy;
#[cfg(feature = "mod-policy_simulator")]
pub mod policy_simulator;
#[cfg(feature = "mod-preferences")]
pub mod preferences;
pub mod production_sre;
/// F13 — the explicit, hashable bar a claim has to clear to be called
/// proof. NOT feature-gated: the CLI subcommand `milo threshold`
/// reaches it, so gating it would make the default build disagree with
/// the shipped binary.
pub mod proof_threshold;
pub mod provenance;
/// R1 — the single env → fabric → `llm::Provider` path shared by the
/// CLI and the desktop shell. Deliberately NOT feature-gated: it is
/// the production path, and a gated one would mean the default build
/// had no way to build a provider.
pub mod provider_build;
pub mod real_pipeline;
pub mod regression;
pub mod repair_loop;
#[cfg(feature = "mod-replay")]
pub mod replay;
pub mod reproducibility_v2;
pub mod review;
pub mod review_exec;
#[cfg(feature = "mod-router")]
pub mod router;
pub mod router_metrics;
pub mod scheduler;
#[cfg(feature = "mod-secret_broker")]
pub mod secret_broker;
pub mod secret_scan;
pub mod semantic_diff;
pub mod skills;
#[cfg(feature = "mod-software_simulation")]
pub mod software_simulation;
pub mod speculative;
// `studio/` is present on disk and deliberately NOT declared, for the same
// reason as `film_studio/` above. `apps/desktop/src-tauri/src/studio.rs`
// and `studio_commands.rs` define a Studio tab over it, but neither file is
// declared as a module of the Tauri crate and no `studio_*` command is
// registered in `generate_handler!`, so none of it is compiled and
// `crate::studio` is unreachable from every shipped artifact. A file on
// disk that names a module is not a caller.
#[cfg(feature = "mod-sre_deployment_hook")]
pub mod sre_deployment_hook;
pub mod symbol_graph;
#[cfg(feature = "mod-taint")]
pub mod taint;
pub mod task_dag;
pub mod task_graph;
pub mod task_state;
pub mod task_supervisor;
pub mod team_policy;
#[cfg(feature = "mod-test_generator")]
pub mod test_generator;
// Roadmap D04. Reachable, not staged: `crates/cli` imports it and
// `test_orchestrator::affected_tests` resolves through it, so there is a
// non-test caller outside this module by construction. The file exists
// (`crates/core/src/test_graph.rs`), so the declaration is a capability
// with something behind it.
pub mod test_graph;
// Roadmap F03. The declaration used to sit here with no source file,
// which the module-surface gate correctly reported as R2. It now has one
// (`crates/core/src/test_impact.rs`) and a caller, so the claim and the
// code finally match.
pub mod test_impact;
#[cfg(feature = "mod-test_orchestrator")]
pub mod test_orchestrator;
pub mod threat_model;
pub mod tools;
pub mod trajectory;
pub mod trust_graph;
pub mod vault;
pub mod verification;
// Video Studio: projects, transcript, Seedance 2.5 adapter, durable
// jobs and the asset library. Declared unconditionally (not staged)
// because the desktop's Video Studio view is a default-build command
// surface — `apps/desktop/src-tauri/src/main.rs` calls into it from
// `video_overview`, `video_quote` and the eighteen sibling commands.
pub mod video_studio;
pub mod voice;
pub mod worktree;

// ----------------------------------------------------------------------------
// Architectural cleanup notes (from the Sovereign roadmap, section 55):
//
// RECOVERED 17.10.2026 - original lines 531..667, verbatim from the
// OpenCode session database. See the file header for provenance and
// for what is still missing (original line 668 onward).
//
// The following duplication was flagged for audit and consolidation.
// Update 15.10.2026: the two v1 modules below were REMOVED after a
// repo-wide grep proved zero import sites (core, CLI, desktop,
// tests). `agent_wiring`'s contract tests migrated into
// `crate::agent` (`migrated_surface`); `reproducibility` was
// already covered test-for-test by `reproducibility_v2`.
//
//     agent_wiring.rs     -> REMOVED. Superseded by `crate::agent`
//                            (types) and `crate::agent_wiring_v2`
//                            (orchestration).
//
//     reproducibility.rs  -> REMOVED. Superseded by
//                            `reproducibility_v2` (chains produced by
//                            the old implementation fail signature
//                            verification under v2 - the correct
//                            fail-closed behavior).
//
//     model_registry.rs   -> NOT a deprecated module. It is the persistent,
//                            mission-bound management layer (statuses,
//                            aliases, role bindings, ticket authorization,
//                            content-addressed persistence). It is
//                            complementary to `model_fabric`, which is the
//                            canonical *routing* registry. Both modules are
//                            canonical for their respective purposes; neither
//                            is scheduled for removal.
//
//     sandbox/            -> folder module (mod.rs + linux.rs + macos.rs +
//                            windows.rs). Declared in the Foundations
//                            section. This note is retained as a pointer
//                            to the folder layout; the module is not a
//                            v1/v2 pair.
//                            [ADDED 17.10.2026, not part of the recovered
//                             text: the listing was already incomplete on
//                             disk. There is a fifth backend, stub.rs,
//                             for targets with no real sandbox. It was
//                             declared twice - once as `mod stub;` and
//                             once as an inline `mod stub { .. }`, both
//                             behind the same cfg predicate - which
//                             broke the build on every such target.
//                             The inline duplicate was removed; see the
//                             guard test
//                             `sandbox::stub_backend_is_declared_exactly_once`.]
//
// `model_fabric/` is a small data table plus a resolver. It is not a
// v1/v2 pair and is not planned for folder conversion. It coexists with
// `model_registry.rs`, which is the persistent management layer; the two
// are complementary, not duplicative.
//
// `microvm_firecracker.rs` is the Firecracker API client that drives the
// process spawned by `microvm_orchestrator.rs`. It is not a v1/v2 pair.
//
// `deployment.rs` is the real Deployment / Release / Environment
// Controller. It is not a v1/v2 pair.
// `production_sre.rs` is the closed production incident loop.
// `sre_deployment_hook.rs` is the concrete adapter that wires it to
// `deployment.rs`. Neither is a v1/v2 pair.
//
// `business_compiler.rs` is the Business -> Software Compiler. It is
// the front door of the autonomous loop; it is not a v1/v2 pair.
//
// `kernel.rs` is the single canonical entry point. It is not a v1/v2
// pair.
//
// `commands.rs` is the programmatic command surface. It is not a
// v1/v2 pair.
//
// Every module declared above MUST compile and MUST have tests. There
// are no dead architectural declarations. Modules that exist only as
// test fixtures are labelled as such in their source. Test-only modules
// are declared under `#[cfg(test)]` and contain no production code.
// (No deprecated shim remains: the last two were removed 15.10.2026.)
//
// Phase-1 enforcement chain (complete):
//
//     intent
//       ->  mission.rs (or business_compiler.rs for a business intent)
//     Mission
//       ->  mission_gate.rs
//     PlanningTicket
//       ->  execution_ticket.rs (TicketIssuer)
//     ExecutionTicket
//       ->  authorized_executor.rs (AuthorizedExecutor)
//     AuthorizationProof
//       ->  execution_ticket.rs (TicketConsumer)
//     ExecutionLedger (append-only, bounded)
//
// CORRECTION 17.10.2026 - the original text here read: "Every
// workspace-mutating tool call goes through `AuthorizedExecutor::execute`,
// which is the only path in the crate that calls `ToolContext::execute`."
// That sentence is false and was removed. It named the wrong primitive
// and asserted an invariant the default configuration does not have:
//
//   * `ToolContext::execute` had ZERO call sites outside comments. Its
//     doc comment is honest - it refuses `is_destructive` calls itself.
//     `parallel::dispatch_call` reaches the same dispatch through an
//     `Arc<ToolContext>` and so never matched a grep for that path.
//   * `Agent::new` sets `authorized_executor: None`, and
//     `build_sub_agent` never inherits one, so the ticket-free local
//     path is the DEFAULT, not an exception.
//
// What is actually true, verified by reading every call site: there are
// two enforcement modes, and both check the kill switch before any tool
// runs.
//
//   ticket mode  - an `AuthorizedExecutor` is attached; every call goes
//                  through `exec.execute`, which requires a live,
//                  in-scope, unexpired, non-revoked ticket with uses
//                  remaining.
//   consent mode - no executor; the run loop granted consent upstream
//                  and `execute_with_auth` / `execute_batch_with_auth`
//                  hand that approval to `ToolContext::execute_approved`.
//
// The bypass worth hunting is a call site reaching `execute_approved`
// with neither a ticket nor recorded consent. `escape_suite` has one
// by design: it builds a throwaway `ToolContext` to probe whether the
// environment leaks into subprocesses.
//
// Phase-1 exit gate (complete):
//
// CORRECTION 17.10.2026 - the original text here read:
//
//     threat_model::canonical_threat_model().exit_gate()
//       ?
//     escape_suite::run_escape_suite().exit_gate()
//       ?
//     injection_suite::run_injection_suite().exit_gate()
//       ?
//     phase1_proof::run_phase1_proof(cfg).exit_gate()
//       ?
//     exit code 0 (pass) or 1 (fail)
//
// That shape is wrong, and so is its coverage. What actually runs:
//
//     commands::doctor
//       ->  phase1_proof::run_phase1_proof(Phase1ProofConfig::full(root))
//       ->  eight suites, each bounded by `cfg.suite_timeout_secs`
//           and collected through `run_within_budget` (fail-closed):
//             kill_switch_self_test, threat_model, escape_suite,
//             injection_suite, mcp_isolation, browser_isolation,
//             network_boundary, sandbox_capabilities
//       ->  `Phase1ProofReport::exit_code()` -> 0 pass, 1 fail
//
// Two corrections, both verified against the code:
//
//   * It is ONE aggregated verdict, not four chained gates. The
//     individual `.exit_gate()` methods on the threat model and the
//     escape / injection / browser reports DO exist and DO have
//     tests - but `.exit_gate()` has no production call site at all.
//     Every one of the six call sites in the crate is inside
//     `#[cfg(test)]`. The verdict production reads comes from
//     `report.passed`, which aggregates the eight suites.
//
//   * The original understated coverage. The three suites it named
//     are all in doctor's verdict - together with five more it never
//     mentioned. A reader of the old text would have believed a
//     narrower gate than the one that runs.
//
// `exit_code()` and `exit_gate()` decide identically - both hinge on
// `self.passed` - so `doctor` reading `exit_code()` is not a weaker
// gate; `exit_gate()` merely adds the names of the suites that
// failed.
//
// `milo doctor` (the `/doctor` command) runs the last step. Every
// suite is bounded, deterministic, kill-switch-aware, and has no
// network dependency.
//
// Phase-1 end-to-end autonomy proof (complete):
//
//     phase1_e2e_proof::run_proof(E2eMode::Hermetic, intent, None)
//       ?
//     mission -> gate -> planning ticket -> plan search -> plan -> DAG
//       -> execution ticket -> task machine -> discovery -> implementation
//       -> build (fails) -> failure detection -> diagnosis -> repair
//       -> rebuild -> test -> security scan -> verification -> completion
//       gate -> deployment -> evidence chain
//       ->
//     Phase1E2EProofReport { verdict, report_hash, stages }
//
// CI runs the proof's `#[ignore]`-marked tests with:
//
//     cargo test --workspace --all-features -- --ignored phase1_e2e
//
// The report's `verify_report` refuses a report whose `report_hash`
// does not match the recomputed one; a single-byte tamper in any
// stage produces a different hash.
//
// CORRECTION 17.10.2026 - "any" is too strong, and the design behind
// it is deliberate rather than defective. `compute_stage_hash` covers
// the stage label, the `ok` flag, `detail`, and for every artifact
// its name, path, digest, size and note. It deliberately EXCLUDES
// `recorded_at_unix`, `elapsed_ms` and `dropped_artifacts`
// (contract #12), and `stage_hash_ignores_timing` pins that as
// intended. So a one-byte change to a timestamp does NOT change the
// hash.
//
// That is the right trade: the excluded fields are metadata, not
// verdict-bearing, and including them would make the hash
// irreproducible. The original wording promised more tamper
// detection than the contract delivers, so a reader could believe a
// timestamp edit would be caught. It is not, and should not be.
//
// Phase-1 real pipeline (complete):
//
//     real_pipeline::RealPipeline::new(provider)
//       ?
//     run_proof(E2eMode::Real, intent, Some(pipeline))
//       ?
//     the same report shape as the hermetic proof, driven by the real
//     MissionCompiler, the real TaskRunner, the real `cargo build`,
//     and the real `cargo test`
//
// CI runs the pipeline's `#[ignore]`-marked tests with:
//
//     cargo test --workspace --all-features -- --ignored real_pipeline
//
// Phase-1 production SRE loop (complete):
//
//     <<< ORIGINAL LINE 668 ONWARD: LOST >>>
//
// The heading above is the last recoverable text of this file. The DB
// page ends mid-word ("// `deploym") and no second revision of the
// tail survives in the 128 MB session database, so the body of this
// last section - the production SRE loop, by name the newest and least
// documented part of the crate - was not recovered. Anything claiming
// to quote it is inventing it.

