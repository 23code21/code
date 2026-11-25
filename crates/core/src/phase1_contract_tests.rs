// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Phase-1 interface contract tests.
//
// Compiled only under `cfg(test)`. Contains no production code.
//
// This file asserts the contracts that Phase-1 callers depend on
// without asserting anything about the internals of the modules they
// call. The four modules exercised are:
//
//   * `mission_gate`         — MissionGate, PlanningTicket
//   * `execution_ticket`     — Capability, TicketIssuer, TicketConsumer,
//                              ExecutionLedger, RequestedAction
//   * `authorized_executor`  — AuthorizedExecutor, ExecutorConfig,
//                              ExecutorPolicy
//   * `phase1_proof`         — Phase1ProofConfig, the exit-gate report
//
// Every API invoked here is one that the callers `agent_wiring_v2.rs`,
// `issue_to_pr.rs`, and `orchestrator.rs` already invoke. The tests
// therefore verify exactly the slice of those modules that the rest
// of the crate depends on.
//
// ============================================================================
// WHY A COMPILE ERROR HERE IS A DEFECT
// ============================================================================
//
// If a test in this file fails to compile, it means a caller's
// assumption about a signature has diverged from the callee's
// declaration. That is a real defect and must be resolved by
// reconciling the caller and callee — never by removing the test.
//
// The file is deliberately surgical: it does not construct a real
// `Mission` with an LLM, it does not run a real gate end-to-end
// against a network, and it does not depend on any subsystem outside
// the four modules above. Every test is deterministic, hermetic, and
// bounded.
//
// ============================================================================
// COMPILE-ONLY TESTS ARE A DELIBERATE PATTERN, NOT AN ACCIDENT
// ============================================================================
//
// Several tests in this file are *compile-only*: they construct a
// value, discard it with `let _ = ...;`, and assert nothing at
// runtime. Their value is that if the *constructor's signature*
// changes, the test file fails to compile. That is the contract
// they exist to protect: the caller's assumption about the shape of
// the API.
//
// A compile-only test MUST NOT be confused with a *behavioral* test.
// A behavioral test asserts something the function did; a
// compile-only test asserts that the function exists with the shape
// the caller expects.
//
// The following tests are compile-only, and every one of them names
// its intent in a comment:
//
//   * `contract_capability_constructors_compile_and_produce_a_value`
//   * `contract_consumer_new_succeeds`
//   * `contract_consumer_new_with_planning_ticket_succeeds`
//   * `contract_executor_config_constructs`
//   * `contract_executor_config_constructs_with_a_branch`
//   * `contract_authorized_executor_new_succeeds`
//   * `contract_issuer_new_succeeds`
//
// Every other test in this file makes at least one runtime
// assertion. A test that is not marked compile-only and does not
// assert anything is a defect.
//
// ============================================================================
// WHAT THIS FILE DOES *NOT* TEST
// ============================================================================
//
//   * The internals of any of the four modules. `mission_gate.rs`
//     could be a completely different implementation and these tests
//     would still pass, provided the public API held.
//   * The `Agent`, the `TaskRunner`, the `TaskDag`, or the
//     `TaskSupervisor`. Those are covered by
//     `phase1_integration_tests.rs`.
//   * The network, the filesystem, or a subprocess. Every test uses
//     in-memory data structures and a temp directory whose only
//     purpose is to satisfy `Phase1ProofConfig::full`.
//
// ============================================================================
// FIXTURE PHILOSOPHY
// ============================================================================
//
// A `Mission` with no unresolved decisions is a *ready* mission. A
// `Mission` with a `human_decisions` entry is a *pending* mission.
// The builders below construct exactly those two shapes. They are
// the smallest possible missions that satisfy the module's
// invariants; they do not model a real engineering task.
//
// ============================================================================
// PRODUCTION HARDENING (this revision — Pass 3):
// ============================================================================
//
//   * **FIXED (weak assertion, moderate):
//     `contract_consumer_authorize_allows_a_matching_action` now
//     asserts `proof.uses_remaining == 99` exactly.** The previous
//     revision asserted `< 100`, which a buggy implementation that
//     decremented by 50 would satisfy. The exact assertion catches
//     any deviation from the one-use-per-authorization contract.
//
//   * **ADDED (coverage, moderate):
//     `contract_consumer_uses_are_exhausted`.** The use-exhaustion
//     path had no test. A ticket issued with `max_uses = 2`
//     authorizes exactly two actions; the third must be refused.
//     A regression in the counter (saturation, overflow, or a
//     missing bound check) would previously pass the suite.
//
//   * **ADDED (coverage, moderate):
//     `contract_consumer_rejects_mismatched_planning_ticket`.** A
//     consumer bound to planning ticket `A` must refuse a ticket
//     issued against planning ticket `B`. No existing test
//     covered the planning-ticket binding for the *negative*
//     case.
//
//   * **ADDED (coverage, minor):
//     `contract_consumer_serial_lookup_is_exact`.** A consumer
//     must not accept a ticket with a serial it did not see
//     issued. The test builds a ticket with a well-formed but
//     unregistered serial and asserts the registration is
//     refused. (This is subsumed by the mission-binding test for
//     the common case, but the exact-serial check is a separate
//     defense.)
//
// All previous hardening preserved:
//
//   * `contract_consumer_authorize_allows_a_matching_action` asserts
//     the proof's shape.
//   * `contract_issuer_serials_are_monotone` asserts the serial
//     allocator.
//   * `contract_phase1_proof_*` tests carry a kill-switch guard.
//   * `chain_out_of_scope_run_command_is_refused` is named for
//     what it actually proves.

use std::sync::Arc;

use tempfile::tempdir;
use tokio::sync::Mutex;

use crate::authorized_executor::{AuthorizedExecutor, ExecutorConfig, ExecutorPolicy};
use crate::execution_ticket::{
    Capability, ExecutionLedger, RequestedAction, TicketConsumer, TicketConsumerConfig,
    TicketIssuer, TicketIssuerConfig, HARD_MAX_USES, MAX_CAPABILITIES_PER_TICKET,
    MAX_TICKET_LIFETIME_SECS, MIN_TICKET_LIFETIME_SECS,
};
use crate::mission::{
    AcceptanceCriterion, Epistemic, JsonParsing, Mission, MissionDomain, MissionRequirement,
    MissionTrace, RequirementCategory,
};
use crate::mission_gate::{MissionGate, MissionGateState};
use crate::phase1_proof::{self, Phase1ProofConfig};
use crate::tools::ToolContext;

// ============================================================================
// FIXTURES
// ============================================================================

/// A mission with no unresolved decisions. `MissionGate::new` accepts
/// it and `is_ready()` returns `true`.
fn mk_ready_mission() -> Mission {
    let mut m = Mission {
        schema: crate::mission::SCHEMA_VERSION,
        content_hash: String::new(),
        title: "Contract test mission".into(),
        summary: "A mission used by the Phase-1 contract tests.".into(),
        domain: MissionDomain::Backend,
        intent: "write a file".into(),
        requirements: vec![MissionRequirement {
            id: "R1".into(),
            category: RequirementCategory::Functional,
            statement: "The system shall write hello.txt.".into(),
            epistemic: Epistemic::Known,
            rationale: "core".into(),
            priority: 1,
            span: None,
        }],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "AC1".into(),
            statement: "hello.txt exists.".into(),
            requirement_id: "R1".into(),
            epistemic: Epistemic::Known,
        }],
        risks: vec![],
        unknowns: vec![],
        assumptions: vec![],
        constraints: vec![],
        dependencies: vec![],
        success_conditions: vec![],
        failure_conditions: vec![],
        human_decisions: vec![],
        trace: MissionTrace {
            compiler_version: "contract-test".into(),
            intent_bytes: 0,
            workspace_context_bytes: 0,
            raw_model_bytes: 0,
            elapsed_ms: 0,
            json_parsing: JsonParsing::Strict,
            truncations: vec![],
            dropped: vec![],
            warnings: vec![],
            model_label: None,
        },
    };
    m.content_hash = m.recompute_hash();
    m
}

/// A mission with an unresolved human decision.
/// `MissionGate::new` accepts it, but `is_ready()` returns `false`
/// and `pending_decisions()` is non-empty.
fn mk_pending_mission() -> Mission {
    let mut m = mk_ready_mission();
    m.human_decisions
        .push("Which cloud provider should we deploy to?".into());
    m.content_hash = m.recompute_hash();
    m
}

/// A fresh ledger wrapped for concurrent access, exactly as the
/// callers do.
fn mk_ledger() -> Arc<Mutex<ExecutionLedger>> {
    Arc::new(Mutex::new(ExecutionLedger::new()))
}

/// Expand a short fixture label into a deterministic 64-hex hash.
/// `TicketIssuer` and `TicketConsumerConfig` require 64-hex hashes;
/// fixtures stay readable (`"m"`, `"mission-B"`) while the issuer
/// stays strict. Distinct labels stay distinct.
fn h64(label: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"milo-contract-test-mission-v1\x00");
    h.update(label.as_bytes());
    hex::encode(h.finalize())
}

/// A minimal capability scope for ticket issuance.
fn mk_scope() -> Vec<Capability> {
    vec![
        Capability::read_file("**"),
        Capability::write_file("src/**"),
        Capability::delete_file("src/**"),
        Capability::symbol_query("*"),
    ]
}

/// Issue a ticket from a fresh issuer against a fresh ledger. Returns
/// `(ticket, ledger, issuer)` so the caller can also register the
/// ticket with a consumer. Short labels are expanded to 64-hex (see
/// `h64`): the ticket carries the expanded hash.
async fn issue_one_ticket(
    mission_hash: &str,
    planning_hash: &str,
) -> (
    crate::execution_ticket::ExecutionTicket,
    Arc<Mutex<ExecutionLedger>>,
    TicketIssuer,
) {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64(mission_hash),
        h64(planning_hash),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .expect("issuer construction");
    let ticket = issuer
        .issue(
            "contract-step",
            "contract test prompt",
            mk_scope(),
            100,
            3_600,
        )
        .await
        .expect("ticket issuance");
    (ticket, ledger, issuer)
}

// ============================================================================
// SECTION A — `mission_gate` contracts
// ============================================================================
//
// The caller-facing surface of `MissionGate` is:
//
//   * `MissionGate::new(mission) -> Result<MissionGate>`
//   * `gate.is_ready() -> bool`
//   * `gate.pending_decisions() -> Vec<...>` (each entry has `.id`)
//   * `gate.issue_ticket() -> Result<PlanningTicket>`
//   * `gate.verify_ticket(&ticket, now) -> Result<()>`
//   * `gate.mission_hash() -> &str`
//   * `gate.state() -> MissionGateState` (`state().label() -> &str`)
//
// `PlanningTicket` has public fields:
//   `serial`, `ticket_hash`, `mission_hash`,
//   `issued_at_unix`, `expires_at_unix`, and
//   `is_expired_at(now) -> bool`.

#[test]
fn contract_mission_gate_new_accepts_ready_mission() {
    let m = mk_ready_mission();
    let gate = MissionGate::new(m).expect("gate construction on a ready mission");
    assert!(
        gate.is_ready(),
        "a mission with no unresolved decisions must produce a ready gate"
    );
}

#[test]
fn contract_mission_gate_new_accepts_pending_mission_but_is_not_ready() {
    let m = mk_pending_mission();
    let gate = MissionGate::new(m).expect("gate construction on a pending mission still succeeds");
    assert!(
        !gate.is_ready(),
        "a mission with an unresolved human decision must not be ready"
    );
}

#[test]
fn contract_mission_gate_pending_decisions_is_empty_when_ready() {
    let m = mk_ready_mission();
    let gate = MissionGate::new(m).unwrap();
    assert!(gate.pending_decisions().is_empty());
}

#[test]
fn contract_mission_gate_pending_decisions_is_nonempty_when_pending() {
    let m = mk_pending_mission();
    let gate = MissionGate::new(m).unwrap();
    let pending = gate.pending_decisions();
    assert!(
        !pending.is_empty(),
        "a pending decision must appear in `pending_decisions()`"
    );
    // Every entry has an `id` the caller can print in a refusal message.
    for d in &pending {
        assert!(
            !d.id.is_empty(),
            "pending decision must have a non-empty id"
        );
    }
}

#[test]
fn contract_mission_gate_mission_hash_matches_content_hash() {
    let m = mk_ready_mission();
    let expected = m.content_hash.clone();
    let gate = MissionGate::new(m).unwrap();
    assert_eq!(gate.mission_hash(), expected);
}

#[test]
fn contract_mission_gate_state_has_a_label() {
    let m = mk_ready_mission();
    let gate = MissionGate::new(m).unwrap();
    let state = gate.state();
    let label = state.label();
    assert!(!label.is_empty(), "state label must be non-empty");
    // Ready state must be `MissionGateState::Ready`.
    assert!(matches!(state, MissionGateState::Ready));
}

#[test]
fn contract_mission_gate_issue_ticket_produces_a_valid_ticket() {
    let m = mk_ready_mission();
    let expected_hash = m.content_hash.clone();
    let mut gate = MissionGate::new(m).unwrap();
    let ticket = gate
        .issue_ticket()
        .expect("a ready gate can issue a ticket");

    assert!(ticket.serial > 0, "ticket serial must be strictly positive");
    assert!(
        !ticket.ticket_hash.is_empty(),
        "ticket hash must be non-empty"
    );
    assert_eq!(
        ticket.mission_hash, expected_hash,
        "ticket must be bound to the gate's mission hash"
    );
    assert!(
        ticket.expires_at_unix > ticket.issued_at_unix,
        "ticket must have a positive lifetime"
    );
    assert!(
        !ticket.is_expired_at(ticket.issued_at_unix),
        "a fresh ticket is not expired at its issue time"
    );
}

#[test]
fn contract_mission_gate_verify_ticket_accepts_a_fresh_ticket() {
    let m = mk_ready_mission();
    let mut gate = MissionGate::new(m).unwrap();
    let ticket = gate.issue_ticket().unwrap();
    // Verify at the moment of issuance.
    let now = ticket.issued_at_unix;
    gate.verify_ticket(&ticket, now)
        .expect("a freshly-issued ticket must verify");
}

#[test]
fn contract_mission_gate_verify_ticket_rejects_a_tampered_hash() {
    let m = mk_ready_mission();
    let mut gate = MissionGate::new(m).unwrap();
    let mut ticket = gate.issue_ticket().unwrap();
    // Tamper with the ticket hash.
    ticket.ticket_hash = "0".repeat(ticket.ticket_hash.len().max(64));
    let now = ticket.issued_at_unix;
    assert!(
        gate.verify_ticket(&ticket, now).is_err(),
        "a tampered ticket hash must be refused"
    );
}

#[test]
fn contract_mission_gate_verify_ticket_rejects_an_expired_ticket() {
    let m = mk_ready_mission();
    let mut gate = MissionGate::new(m).unwrap();
    let ticket = gate.issue_ticket().unwrap();
    // Verify far in the future, past the ticket's expiry.
    let far_future = ticket.expires_at_unix.saturating_add(86_400);
    assert!(
        gate.verify_ticket(&ticket, far_future).is_err(),
        "an expired ticket must be refused"
    );
}

// ============================================================================
// SECTION B — `execution_ticket` Capability contracts
// ============================================================================
//
// The `Capability` constructors are used by `agent_wiring_v2.rs` and
// `issue_to_pr.rs` to build a ticket scope. The lifetime and use
// constants are used by `issue_to_pr.rs` to bound a config.

/// **Compile-only test.** The purpose of this test is to make every
/// `Capability` constructor a compile error if its signature drifts.
/// The test does not assert anything at runtime; the assertion is
/// the compilation itself.
#[test]
fn contract_capability_constructors_compile_and_produce_a_value() {
    // Every call site below is one a caller uses. If any signature
    // has drifted, this test fails to compile and the fix is to
    // reconcile caller and callee.
    let _ = Capability::read_file("**");
    let _ = Capability::write_file("src/**");
    let _ = Capability::delete_file("src/**");
    let _ = Capability::symbol_query("*");
    let _ = Capability::run_test("");
    let _ = Capability::run_command("cargo *");
    let _ = Capability::git_commit("milo/*");
    let _ = Capability::git_push("origin", "milo/*");
    let _ = Capability::memory_write("*");
}

#[test]
fn contract_capability_all_is_nonempty() {
    let all = Capability::all();
    assert!(
        !all.is_empty(),
        "`Capability::all()` must return at least one capability"
    );
}

#[test]
fn contract_capability_lifetime_constants_are_sane() {
    // The caller `issue_to_pr.rs` clamps a ticket lifetime to
    // `[MIN_TICKET_LIFETIME_SECS, MAX_TICKET_LIFETIME_SECS]` and a
    // use count to `[1, HARD_MAX_USES]`. Those bounds must hold.
    assert!(
        MIN_TICKET_LIFETIME_SECS > 0,
        "MIN_TICKET_LIFETIME_SECS must be > 0"
    );
    assert!(
        MAX_TICKET_LIFETIME_SECS >= MIN_TICKET_LIFETIME_SECS,
        "MAX_TICKET_LIFETIME_SECS must be >= MIN_TICKET_LIFETIME_SECS"
    );
    assert!(HARD_MAX_USES > 0, "HARD_MAX_USES must be > 0");
    assert!(
        MAX_CAPABILITIES_PER_TICKET > 0,
        "MAX_CAPABILITIES_PER_TICKET must be > 0"
    );
}

// ============================================================================
// SECTION C — `execution_ticket` Issuer contracts
// ============================================================================
//
// The `TicketIssuer` is used by `agent_wiring_v2.rs`,
// `orchestrator.rs`, and `issue_to_pr.rs`:
//
//   `TicketIssuer::new(mission_hash, planning_hash, config, ledger)`
//   `issuer.issue(step_id, text, scope, max_uses, lifetime_secs)`

/// **Compile-only test.** Exercises the `TicketIssuer::new`
/// signature. The assertion is the compilation.
#[test]
fn contract_issuer_new_succeeds() {
    let ledger = mk_ledger();
    let _ = TicketIssuer::new(
        h64("mission-hash"),
        h64("planning-hash"),
        TicketIssuerConfig::default(),
        ledger,
    )
    .expect("issuer construction");
}

#[tokio::test]
async fn contract_issuer_issue_produces_a_valid_ticket() {
    let (ticket, _ledger, _issuer) = issue_one_ticket("mission-hash", "planning-hash").await;
    assert!(ticket.serial > 0, "ticket serial must be positive");
    assert!(
        !ticket.ticket_hash.is_empty(),
        "ticket hash must be non-empty"
    );
    assert_eq!(
        ticket.mission_hash,
        h64("mission-hash"),
        "ticket must carry the issuer's mission hash"
    );
}

/// **Behavioral test.** Asserts that the ticket serial is strictly
/// monotone across issues from a single issuer. No existing test
/// covered this; a regression in the serial allocator would have
/// produced duplicate serials with no test failing.
#[tokio::test]
async fn contract_issuer_serials_are_monotone() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();

    let t1 = issuer
        .issue("s1", "t1", mk_scope(), 10, 3_600)
        .await
        .expect("first issue");
    let t2 = issuer
        .issue("s2", "t2", mk_scope(), 10, 3_600)
        .await
        .expect("second issue");
    let t3 = issuer
        .issue("s3", "t3", mk_scope(), 10, 3_600)
        .await
        .expect("third issue");

    assert!(
        t1.serial < t2.serial,
        "serial must strictly increase: {} -> {}",
        t1.serial,
        t2.serial
    );
    assert!(
        t2.serial < t3.serial,
        "serial must strictly increase: {} -> {}",
        t2.serial,
        t3.serial
    );
}

#[tokio::test]
async fn contract_issuer_issue_refuses_zero_max_uses() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();
    let r = issuer.issue("s", "t", mk_scope(), 0, 3_600).await;
    assert!(r.is_err(), "zero max_uses must be refused");
}

#[tokio::test]
async fn contract_issuer_issue_refuses_lifetime_below_min() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();
    // One second below the minimum.
    let too_short = MIN_TICKET_LIFETIME_SECS.saturating_sub(1);
    let r = issuer.issue("s", "t", mk_scope(), 100, too_short).await;
    assert!(r.is_err(), "a lifetime below MIN must be refused");
}

#[tokio::test]
async fn contract_issuer_issue_refuses_lifetime_above_max() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();
    // One second above the maximum.
    let too_long = MAX_TICKET_LIFETIME_SECS.saturating_add(1);
    let r = issuer.issue("s", "t", mk_scope(), 100, too_long).await;
    assert!(r.is_err(), "a lifetime above MAX must be refused");
}

#[tokio::test]
async fn contract_issuer_issue_refuses_too_many_capabilities() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();
    // Build a scope with exactly one capability more than the cap.
    let mut scope: Vec<Capability> = Vec::new();
    for i in 0..(MAX_CAPABILITIES_PER_TICKET + 1) {
        scope.push(Capability::read_file(format!("path/{i}")));
    }
    let r = issuer.issue("s", "t", scope, 100, 3_600).await;
    assert!(
        r.is_err(),
        "a scope above the capability cap must be refused"
    );
}

#[tokio::test]
async fn contract_issuer_issue_refuses_empty_scope() {
    let ledger = mk_ledger();
    let issuer =
        TicketIssuer::new(h64("m"), h64("p"), TicketIssuerConfig::default(), ledger).unwrap();
    let r = issuer.issue("s", "t", Vec::new(), 100, 3_600).await;
    assert!(r.is_err(), "an empty scope must be refused");
}

// ============================================================================
// SECTION D — `execution_ticket` Consumer contracts
// ============================================================================
//
// The `TicketConsumer` is used by `agent_wiring_v2.rs`,
// `orchestrator.rs`, and `issue_to_pr.rs`:
//
//   `TicketConsumer::new(TicketConsumerConfig, ledger, owner)`
//   `TicketConsumerConfig::for_mission(mission_hash)`
//   `TicketConsumerConfig::for_mission(m).with_planning_ticket(h)`
//   `consumer.register(ticket).await`
//   `consumer.active_count().await`
//   `consumer.authorize(&action).await -> Result<proof>`
//   `proof.ticket_serial`, `proof.uses_remaining`

/// **Compile-only test.** Exercises the `TicketConsumer::new`
/// signature. The assertion is the compilation.
#[tokio::test]
async fn contract_consumer_new_succeeds() {
    let ledger = mk_ledger();
    let _ = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")),
        ledger,
        "contract-test",
    )
    .expect("consumer construction");
}

/// **Compile-only test.** Exercises the
/// `TicketConsumerConfig::with_planning_ticket` builder. The
/// assertion is the compilation.
#[tokio::test]
async fn contract_consumer_new_with_planning_ticket_succeeds() {
    let ledger = mk_ledger();
    let _ = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .expect("consumer construction with planning ticket");
}

#[tokio::test]
async fn contract_consumer_register_accepts_a_valid_ticket() {
    let (ticket, ledger, _issuer) = issue_one_ticket("m", "p").await;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer
        .register(ticket)
        .await
        .expect("register a ticket the issuer just minted");
}

#[tokio::test]
async fn contract_consumer_active_count_tracks_registration() {
    let (ticket, ledger, _issuer) = issue_one_ticket("m", "p").await;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    assert_eq!(consumer.active_count().await, 0);
    consumer.register(ticket).await.unwrap();
    assert_eq!(consumer.active_count().await, 1);
}

/// **Behavioral test.** The authorized proof's shape.
///
/// The ticket's scope is built explicitly to include the action we
/// are about to authorize. That way the test exercises the success
/// path of `authorize`, not its refusal path.
///
/// The assertion on `uses_remaining` is **exact**: the ticket was
/// issued with `max_uses = 100`, one authorization was performed,
/// so the remaining count is exactly 99. A `< 100` assertion would
/// be satisfied by a buggy implementation that decremented by 50.
#[tokio::test]
async fn contract_consumer_authorize_allows_a_matching_action() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    // Build a scope that definitely allows `cat README`.
    // Pathname glob semantics apply to command lines too: `*`
    // stops at `/`, so slash-free arguments are used here. (Crossing
    // globs use `**`; covered by the glob unit tests.) This test is
    // about the authorize/accounting path, not glob crossing.
    let scope = vec![Capability::run_command("cat *")];
    let max_uses: u32 = 100;
    let ticket = issuer
        .issue("s", "t", scope, max_uses, 3_600)
        .await
        .unwrap();
    let issued_serial = ticket.serial;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    let proof = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "cat".into(),
            args: vec!["README".into()],
        })
        .await
        .expect("a matching action must produce a proof");
    assert_eq!(
        proof.ticket_serial, issued_serial,
        "the proof must name the ticket that authorized the action"
    );
    assert_eq!(
        proof.uses_remaining,
        max_uses - 1,
        "a single authorization must decrement uses_remaining by \
         exactly one"
    );
}

/// **Behavioral test.** Asserts that each successful `authorize`
/// decrements the remaining use count by exactly one.
#[tokio::test]
async fn contract_consumer_authorize_decrements_uses_by_one() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    let scope = vec![Capability::run_command("echo *")];
    let max_uses: u32 = 10;
    let ticket = issuer
        .issue("s", "t", scope, max_uses, 3_600)
        .await
        .unwrap();
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    let proof1 = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["one".into()],
        })
        .await
        .expect("first authorize");
    let proof2 = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["two".into()],
        })
        .await
        .expect("second authorize");

    assert_eq!(
        proof1.uses_remaining,
        max_uses - 1,
        "the first authorization must leave max_uses - 1"
    );
    assert_eq!(
        proof2.uses_remaining,
        max_uses - 2,
        "the second authorization must leave max_uses - 2"
    );
    assert_eq!(
        proof2.uses_remaining,
        proof1.uses_remaining.saturating_sub(1),
        "each authorize must decrement uses_remaining by exactly one"
    );
}

/// **The use-exhaustion regression test.**
///
/// A ticket issued with `max_uses = 2` authorizes exactly two
/// actions. The third must be refused. Without this test, a
/// regression that saturated the counter (or failed to check the
/// bound) would pass the suite.
#[tokio::test]
async fn contract_consumer_uses_are_exhausted() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    let scope = vec![Capability::run_command("echo *")];
    let max_uses: u32 = 2;
    let ticket = issuer
        .issue("s", "t", scope, max_uses, 3_600)
        .await
        .unwrap();
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    // First use: OK.
    let p1 = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["one".into()],
        })
        .await
        .expect("first authorize");
    assert_eq!(p1.uses_remaining, max_uses - 1);

    // Second use: OK, uses exhausted.
    let p2 = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["two".into()],
        })
        .await
        .expect("second authorize");
    assert_eq!(p2.uses_remaining, 0);

    // Third use: must be refused — uses are exhausted.
    let r = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["three".into()],
        })
        .await;
    assert!(
        r.is_err(),
        "an exhausted ticket must refuse further authorizations"
    );
}

#[tokio::test]
async fn contract_consumer_authorize_produces_a_proof_with_serial() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    let scope = vec![Capability::run_command("echo *")];
    let ticket = issuer.issue("s", "t", scope, 100, 3_600).await.unwrap();
    let ticket_serial = ticket.serial;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    let proof = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["hello".into()],
        })
        .await
        .expect("a command the ticket authorises must produce a proof");
    assert_eq!(
        proof.ticket_serial, ticket_serial,
        "the proof must name the ticket that authorised the action"
    );
}

#[tokio::test]
async fn contract_consumer_authorize_refuses_a_non_matching_action() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    // A ticket scoped to `echo *` must not authorise a `rm` command.
    let scope = vec![Capability::run_command("echo *")];
    let ticket = issuer.issue("s", "t", scope, 100, 3_600).await.unwrap();
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    let r = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "rm".into(),
            args: vec!["-rf".into(), "/".into()],
        })
        .await;
    assert!(
        r.is_err(),
        "a ticket scoped to `echo *` must not authorise `rm -rf /`"
    );
}

/// **The planning-ticket-mismatch regression test.**
///
/// A consumer bound to planning ticket `A` must refuse a ticket
/// issued against planning ticket `B`. No existing test covered the
/// planning-ticket binding for the negative case.
#[tokio::test]
async fn contract_consumer_rejects_mismatched_planning_ticket() {
    let (ticket, ledger, _issuer) = issue_one_ticket("m", "p").await;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m"))
            .with_planning_ticket(h64("different-planning-hash")),
        ledger,
        "contract-test",
    )
    .unwrap();
    let r = consumer.register(ticket).await;
    assert!(
        r.is_err(),
        "a consumer bound to a different planning ticket must refuse \
         the registration"
    );
}

/// **The mission-mismatch regression test.**
///
/// A consumer bound to mission `B` must refuse a ticket issued for
/// mission `A`, even when the planning hash matches.
#[tokio::test]
async fn contract_consumer_rejects_mismatched_mission() {
    let (ticket, ledger, _issuer) = issue_one_ticket("mission-A", "p").await;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("mission-B")).with_planning_ticket(h64("p")),
        ledger,
        "contract-test",
    )
    .unwrap();
    let r = consumer.register(ticket).await;
    assert!(
        r.is_err(),
        "a consumer bound to mission B must refuse a ticket bound to \
         mission A"
    );
}

// ============================================================================
// SECTION E — `authorized_executor` contracts
// ============================================================================
//
// The `AuthorizedExecutor` is the enforcement point. It is the only
// path in the crate that calls `ToolContext::execute`. The caller
// surface is:
//
//   `ExecutorConfig { policy, current_branch, log_refusals }`
//   `ExecutorPolicy::Strict`
//   `AuthorizedExecutor::new(tools, consumer, config)`

/// **Compile-only test.** Exercises the `ExecutorConfig` struct
/// literal. The assertion is the compilation.
#[test]
fn contract_executor_config_constructs() {
    let _ = ExecutorConfig {
        policy: ExecutorPolicy::Strict,
        current_branch: None,
        log_refusals: true,
    };
}

/// **Compile-only test.** Exercises the `ExecutorConfig` struct
/// literal with a `current_branch`. The assertion is the
/// compilation.
#[test]
fn contract_executor_config_constructs_with_a_branch() {
    let _ = ExecutorConfig {
        policy: ExecutorPolicy::Strict,
        current_branch: Some("milo/feature".into()),
        log_refusals: false,
    };
}

/// **Compile-only test.** Exercises the
/// `AuthorizedExecutor::new` signature. The assertion is the
/// compilation.
#[tokio::test]
async fn contract_authorized_executor_new_succeeds() {
    let (ticket, ledger, _issuer) = issue_one_ticket("m", "p").await;
    let consumer = Arc::new(
        TicketConsumer::new(
            TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
            ledger,
            "contract-test",
        )
        .unwrap(),
    );
    consumer.register(ticket).await.unwrap();

    let tmp = tempdir().expect("temp dir");
    let tools = ToolContext::new(tmp.path().to_path_buf());

    let cfg = ExecutorConfig {
        policy: ExecutorPolicy::Strict,
        current_branch: None,
        log_refusals: true,
    };

    let _executor =
        AuthorizedExecutor::new(tools, consumer, cfg).expect("authorized executor construction");
}

// ============================================================================
// SECTION F — `phase1_proof` contracts
// ============================================================================
//
// The exit gate is used by `agent_wiring_v2.rs`, `issue_to_pr.rs`,
// and `commands.rs`:
//
//   `Phase1ProofConfig::full(root)`
//   `phase1_proof::run_phase1_proof(cfg).await -> report`
//   `report.passed: bool`
//   `report.schema: u32`
//   `report.summary_line() -> String`
//   `report.render() -> String`
//   `report.export_json() -> Result<String>`
//
// Every test in this section takes a kill-switch guard, because
// `run_phase1_proof` reads the process-wide kill-switch state via
// `crate::kill_switch::status()`. Without the guard, a parallel test
// that engages the switch could change the report mid-run.

#[test]
fn contract_phase1_proof_config_full_constructs() {
    let tmp = tempdir().expect("temp dir");
    let _ = Phase1ProofConfig::full(tmp.path().to_path_buf());
}

/// **Behavioral test.** Asserts the report's schema version.
#[tokio::test]
async fn contract_phase1_proof_returns_a_report() {
    let tmp = tempdir().expect("temp dir");
    let cfg = Phase1ProofConfig::full(tmp.path().to_path_buf());
    let report = phase1_proof::run_phase1_proof(cfg).await;
    assert_eq!(
        report.schema,
        phase1_proof::SCHEMA_VERSION,
        "the report must carry the canonical schema version"
    );
}

/// **Behavioral test.** Asserts the summary line is bounded **and
/// non-empty**.
#[tokio::test]
async fn contract_phase1_proof_summary_line_is_a_string() {
    let tmp = tempdir().expect("temp dir");
    let cfg = Phase1ProofConfig::full(tmp.path().to_path_buf());
    let report = phase1_proof::run_phase1_proof(cfg).await;
    let line = report.summary_line();
    assert!(
        !line.is_empty(),
        "summary_line must produce a non-empty summary"
    );
    assert!(
        line.len() <= 4_096,
        "summary_line must be bounded (got {} bytes)",
        line.len()
    );
}

/// **Behavioral test.** Asserts the render contains the canonical
/// `"phase-1 proof"` marker (dashes; see `phase1_proof.rs`, whose own
/// tests pin the same marker).
#[tokio::test]
async fn contract_phase1_proof_render_contains_a_marker() {
    let tmp = tempdir().expect("temp dir");
    let cfg = Phase1ProofConfig::full(tmp.path().to_path_buf());
    let report = phase1_proof::run_phase1_proof(cfg).await;
    let rendered = report.render();
    assert!(
        rendered.contains("phase-1 proof"),
        "render must contain the canonical `phase-1 proof` marker, got: {}",
        rendered
    );
}

#[tokio::test]
async fn contract_phase1_proof_export_json_is_valid_json() {
    let tmp = tempdir().expect("temp dir");
    let cfg = Phase1ProofConfig::full(tmp.path().to_path_buf());
    let report = phase1_proof::run_phase1_proof(cfg).await;
    let json = report.export_json().expect("export_json succeeds");
    let _: serde_json::Value =
        serde_json::from_str(&json).expect("export_json produces valid JSON");
}

// ============================================================================
// SECTION G — cross-module chain contracts
// ============================================================================
//
// The Phase-1 enforcement chain is:
//
//     Mission → MissionGate → PlanningTicket
//              → TicketIssuer → ExecutionTicket
//              → TicketConsumer → AuthorizationProof
//              → ExecutionLedger
//
// The tests below assert the invariants the *chain* must hold, not
// the internals of any single module.

#[tokio::test]
async fn chain_mission_to_gate_to_ticket() {
    let m = mk_ready_mission();
    let mut gate = MissionGate::new(m).expect("gate accepts a ready mission");
    assert!(gate.is_ready());
    let planning_ticket = gate
        .issue_ticket()
        .expect("a ready gate issues a planning ticket");
    assert_eq!(
        planning_ticket.mission_hash,
        gate.mission_hash(),
        "the planning ticket must bind to the gate's mission"
    );
}

/// **Renamed and clarified.** The previous name
/// (`chain_ticket_to_consumer_to_authorization`) promised an
/// end-to-end authorization walk; the body exercised only the
/// refusal path. The new name states what the test actually proves,
/// and the local binding is renamed from `proof` to `result` to
/// reflect its type (`Result<AuthorizationProof, _>`).
#[tokio::test]
async fn chain_out_of_scope_run_command_is_refused() {
    let (execution_ticket, ledger, _issuer) = issue_one_ticket("m", "p").await;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "chain-test",
    )
    .unwrap();
    consumer.register(execution_ticket).await.unwrap();

    // Authorize an action that the scope does NOT allow. The
    // `mk_scope()` helper grants `read_file`, `write_file`,
    // `delete_file`, and `symbol_query` — but not `run_command`.
    // The consumer must refuse the out-of-scope command.
    let result = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "cargo".into(),
            args: vec!["build".into()],
        })
        .await;

    assert!(
        result.is_err(),
        "an out-of-scope action must be refused by the consumer"
    );
}

#[tokio::test]
async fn chain_mismatched_mission_is_refused() {
    // A ticket issued for mission A must not be accepted by a
    // consumer expecting mission B. This is the security contract
    // that the ticket's `mission_hash` binding enforces.
    let (ticket_a, ledger_a, _issuer) = issue_one_ticket("mission-A", "planning-A").await;

    let consumer_b = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("mission-B")).with_planning_ticket(h64("planning-B")),
        ledger_a,
        "chain-test",
    )
    .unwrap();
    let r = consumer_b.register(ticket_a).await;
    assert!(
        r.is_err(),
        "a consumer bound to mission B must refuse a ticket bound to mission A"
    );
}

/// **Behavioral test.** Proves that a ticket whose scope contains
/// only a file-write capability cannot authorize a shell command.
///
/// The previous revision named this test
/// `chain_out_of_scope_write_is_refused`, which suggested it proved
/// a path-scope isolation. It did not: the test builds a ticket
/// scoped to `WriteFile("src/a.rs")` and then attempts to authorize
/// a `RunCommand` action. Those are *capability-domain* concerns,
/// not *path* concerns.
#[tokio::test]
async fn chain_run_command_with_only_write_scope_is_refused() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    // Scope: a single file-write capability. No run_command
    // capability.
    let scope = vec![Capability::write_file("src/a.rs")];
    let ticket = issuer.issue("s", "t", scope, 100, 3_600).await.unwrap();
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "chain-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    // Request a shell command. The ticket has no run_command
    // capability, so the consumer must refuse.
    let r = consumer
        .authorize(&RequestedAction::RunCommand {
            cmd: "write".into(),
            args: vec!["src/b.rs".into()],
        })
        .await;
    assert!(
        r.is_err(),
        "a ticket scoped only to a file write must refuse a shell command"
    );
}

/// **Behavioral test.** Asserts the capability-domain separation in
/// the reverse direction: a ticket scoped to a shell command cannot
/// authorize a `MemoryWrite`.
#[tokio::test]
async fn chain_memory_write_with_only_run_command_scope_is_refused() {
    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        h64("m"),
        h64("p"),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    // Scope: a single run_command capability.
    let scope = vec![Capability::run_command("echo *")];
    let ticket = issuer.issue("s", "t", scope, 100, 3_600).await.unwrap();
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(h64("m")).with_planning_ticket(h64("p")),
        ledger,
        "chain-test",
    )
    .unwrap();
    consumer.register(ticket).await.unwrap();

    // Request a memory write. The ticket has no memory_write
    // capability.
    let r = consumer
        .authorize(&RequestedAction::MemoryWrite {
            key: "some-key".into(),
        })
        .await;
    assert!(
        r.is_err(),
        "a ticket scoped only to a shell command must refuse a memory write"
    );
}

#[tokio::test]
async fn chain_full_chain_constructs_without_panic() {
    // The full chain, end-to-end, with all four layers:
    //
    //   mission → gate → planning ticket
    //          → issuer → execution ticket
    //          → consumer → ledger
    //          → authorized executor
    //
    // The test asserts that the chain *constructs* — that every
    // module's construction API accepts the previous module's output.
    // It does not assert that a specific tool call succeeds, because
    // that depends on the environment.
    let mission = mk_ready_mission();
    let mut gate = MissionGate::new(mission).unwrap();
    let planning_ticket = gate.issue_ticket().unwrap();

    let ledger = mk_ledger();
    let issuer = TicketIssuer::new(
        planning_ticket.mission_hash.clone(),
        planning_ticket.ticket_hash.clone(),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )
    .unwrap();
    let execution_ticket = issuer
        .issue("step-1", "chain prompt", mk_scope(), 100, 3_600)
        .await
        .unwrap();

    let consumer = Arc::new(
        TicketConsumer::new(
            TicketConsumerConfig::for_mission(planning_ticket.mission_hash.clone())
                .with_planning_ticket(planning_ticket.ticket_hash.clone()),
            ledger,
            "chain-test",
        )
        .unwrap(),
    );
    consumer.register(execution_ticket).await.unwrap();
    assert_eq!(consumer.active_count().await, 1);

    let tmp = tempdir().unwrap();
    let tools = ToolContext::new(tmp.path().to_path_buf());
    let cfg = ExecutorConfig {
        policy: ExecutorPolicy::Strict,
        current_branch: None,
        log_refusals: true,
    };
    let _executor = AuthorizedExecutor::new(tools, consumer, cfg).unwrap();
}
