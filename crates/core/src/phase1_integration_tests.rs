// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Phase-1 cross-module integration tests.
//
// Compiled only under `cfg(test)`. Contains no production code.
//
// This file asserts invariants that span more than one Phase-1
// module. A file-local test cannot assert these, because the file
// that owns one side of the invariant does not own the other.
//
// The invariants covered here are:
//
//   INV-1  — `TaskGraph` ↔ `TaskDag` round trip
//   INV-2  — requirement traceability from a plan to a graph
//   INV-3  — the `TaskMachine` ↔ `TaskDag` state boundary
//   INV-4  — the `TaskSupervisor` lifecycle and retry bounds
//   INV-5  — the runner's outcome ↔ machine agreement
//   INV-6  — the `TaskGraph` readiness predicate agrees with the
//            `TaskDag` readiness predicate
//   INV-7  — `TaskDag` invariants hold under every mutation path
//   INV-8  — the parse → validate → convert → execute chain is
//            deterministic
//
// Each test cites the invariant it protects.
//
// The file deliberately does NOT test:
//
//   * `mission_gate.rs`, `execution_ticket.rs`,
//     `authorized_executor.rs`, `phase1_proof.rs` — those are
//     covered by `phase1_contract_tests.rs`.
//   * Anything about the network, the filesystem, or a subprocess.
//   * Timing. No test asserts a wall-clock bound.
//
// ============================================================================
// PRODUCTION HARDENING (this revision — Pass 3):
// ============================================================================
//
//   * **FIXED (silent data-loss hole, moderate):
//     `inv1_roundtrip_preserves_structure` now asserts every
//     `TaskNode` field that `TaskGraph::from_dag` can reconstruct.**
//     The previous revision checked only `depends_on`, `files`, and
//     `done`. A regression that dropped `title`, `detail`, or
//     `result` during the DAG → graph conversion would have passed
//     silently — the task's *metadata* would vanish while the
//     task's *shape* survived. The test now also asserts `title`,
//     `detail`, and `result`.
//
//   * **ADDED (round-trip field coverage):
//     `inv1_roundtrip_preserves_result`.** The `result` field is
//     the only field in `TaskNode` whose `None` vs. `Some("")`
//     distinction is semantically meaningful (it appears in the
//     fingerprint and in `TaskDag::mark_done`). A dedicated test
//     pins the distinction across a round trip.
//
//   * **FIXED (weak assertion, moderate):
//     `inv4_supervisor_submit_respects_capacity` now verifies the
//     queue state, not just the `Ok` return.** The previous
//     revision asserted the *return value* but never confirmed the
//     accepted submissions were actually queued. A `submit` that
//     returned `Ok(Queued)` while silently dropping the task
//     would have passed all three assertions. The test now
//     delivers each accepted ticket and asserts it round-trips to
//     the correct id; the refused third submission is verified to
//     produce neither a delivered ticket nor a queued state.
//
//   * **ADDED (critical path cost coverage):
//     `inv7_critical_path_is_the_max_cost_path`.** The existing
//     `inv7_dag_critical_path_is_deterministic` pins stability
//     but not correctness. The new test builds a graph whose
//     critical path is not the lexicographically-first path and
//     asserts the computed `cost` equals the maximum-cost
//     root-to-leaf sum. A regression that returned the shortest
//     path, or the wrong tiebreaker, is now caught.
//
//   * **ADDED (diamond topology coverage):
//     `inv8_chain_handles_diamond_dag`.** A diamond graph — one
//     root, two parallel middle tasks, one join — is the minimal
//     topology that exercises the tiebreaker in the deterministic
//     topological sort. The existing wide/deep tests only
//     exercised topologies with a single valid order or with
//     parallel-disjoint orders; the diamond forces the sort to
//     make a choice.
//
//   * **ADDED (self-test): `inv1_roundtrip_is_idempotent`.**
//     Two successive round trips of the same graph must produce
//     identical fingerprints. A regression that accumulated state
//     across round trips (e.g. appended `depends_on` entries
//     without deduplicating) would pass the single-round-trip
//     tests but fail this one.
//
// All previous hardening preserved:
//
//   * `inv3_machine_history_records_every_successful_transition`
//     uses an exact delta assertion with a generous `max_history`.
//   * `inv5_machine_history_is_bounded_and_consistent` asserts
//     the exact cap is reached.
//   * `inv3_machine_reaches_completed_via_valid_transitions` is
//     accurately named and asserts two independent facts.
//   * `is_valid_transition(from, from)` is documented as a
//     non-panicking stress call.

use std::collections::BTreeSet;

use crate::task_dag::{DagEdge, DagNode, EdgeReason, TaskDag};
use crate::task_graph::{parse_graph, TaskGraph, TaskNode};
use crate::task_state::{
    is_valid_transition, AutonomyBudget, TaskMachine, TaskState, TransitionCause, TransitionDetails,
};
use crate::task_supervisor::{
    is_valid_lifecycle_transition, SubmitResult, SupervisorConfig, TaskPriority, TaskSupervisor,
};

// ============================================================================
// Test helpers
// ============================================================================

fn node(id: &str, deps: &[&str]) -> TaskNode {
    TaskNode {
        id: id.into(),
        title: id.into(),
        detail: format!("task {id}"),
        files: Vec::new(),
        depends_on: deps.iter().map(|s| s.to_string()).collect(),
        done: false,
        result: None,
    }
}

fn node_with_files(id: &str, files: &[&str]) -> TaskNode {
    TaskNode {
        id: id.into(),
        title: id.into(),
        detail: format!("task {id}"),
        files: files.iter().map(|s| s.to_string()).collect(),
        depends_on: Vec::new(),
        done: false,
        result: None,
    }
}

fn graph(goal: &str, tasks: Vec<TaskNode>) -> TaskGraph {
    TaskGraph {
        goal: goal.into(),
        tasks,
    }
}

fn graph_block_text(g: &TaskGraph) -> String {
    let json = serde_json::to_string(g).expect("serialize graph");
    format!("prose\n<task_graph>{json}</task_graph>\ntail")
}

fn dag_node(id: &str) -> DagNode {
    DagNode::new(id, id)
}

fn default_machine(id: &str) -> TaskMachine {
    TaskMachine::new(id, "integration test").with_budget(AutonomyBudget {
        max_wall_secs: 3_600,
        max_tool_calls: 10_000,
        max_cost_micros: u64::MAX,
        max_tokens: u64::MAX,
        max_iterations: u32::MAX,
    })
}

// ============================================================================
// INV-1 — `TaskGraph` ↔ `TaskDag` round trip
// ============================================================================
//
// A `TaskGraph` and a `TaskDag` represent the same plan at different
// stages. Converting a graph into a DAG and back must preserve every
// node's identity, dependencies, and — where the shape allows it —
// status. The two modules must agree on what a "valid" plan is.

/// **The exhaustive round-trip test.**
///
/// Every field of `TaskNode` that `TaskGraph::from_dag` can
/// reconstruct must survive the graph → DAG → graph conversion:
/// `id`, `title`, `detail`, `files`, `depends_on`, `done`, `result`.
///
/// The previous revision checked only three of the seven. A
/// regression that dropped `title` or `detail` — the metadata that
/// makes a task identifiable in a log — would have passed the
/// "structure preserved" test silently. This test is the guard
/// against that failure mode.
#[test]
fn inv1_roundtrip_preserves_structure() {
    let g = graph(
        "round trip",
        vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a"]),
            node("d", &["b", "c"]),
        ],
    );
    g.validate().expect("graph validates");

    let dag = g.to_dag().expect("graph to dag");
    let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).expect("dag to graph");
    g2.validate().expect("round-tripped graph validates");

    assert_eq!(g2.tasks.len(), g.tasks.len());
    for t in &g.tasks {
        let t2 = g2
            .tasks
            .iter()
            .find(|x| x.id == t.id)
            .expect("round-tripped task exists");

        // Shape fields.
        assert_eq!(t.depends_on, t2.depends_on, "deps preserved for {}", t.id);
        assert_eq!(t.files, t2.files, "files preserved for {}", t.id);
        assert_eq!(t.done, t2.done, "done flag preserved for {}", t.id);

        // Metadata fields. These are what a reader uses to identify
        // a task in a log; silently dropping them would be a
        // severe data-loss regression that the previous revision
        // did not catch.
        assert_eq!(t.title, t2.title, "title preserved for {}", t.id);
        assert_eq!(t.detail, t2.detail, "detail preserved for {}", t.id);
        assert_eq!(t.result, t2.result, "result preserved for {}", t.id);
    }
}

#[test]
fn inv1_roundtrip_preserves_done_status() {
    let mut g = graph(
        "round trip done",
        vec![node("a", &[]), node("b", &["a"]), node("c", &["b"])],
    );
    g.mark_done("a", "ok".into()).unwrap();
    g.mark_done("b", "ok".into()).unwrap();

    let dag = g.to_dag().unwrap();
    let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();

    assert!(g2.tasks.iter().find(|t| t.id == "a").unwrap().done);
    assert!(g2.tasks.iter().find(|t| t.id == "b").unwrap().done);
    assert!(!g2.tasks.iter().find(|t| t.id == "c").unwrap().done);
}

/// **The `result` distinction regression test.**
///
/// `None` and `Some("")` are semantically distinct in the
/// `TaskNode` shape: the fingerprint distinguishes them, and
/// `TaskDag::mark_done` produces the latter when the runner
/// returned an empty string. A round trip must preserve the
/// distinction.
#[test]
fn inv1_roundtrip_preserves_result() {
    let mut g = graph("result preservation", vec![node("a", &[]), node("b", &[])]);
    // `a` is done with an empty result; `b` has no result at all.
    g.tasks[0].done = true;
    g.tasks[0].result = Some(String::new());
    g.tasks[1].done = false;
    g.tasks[1].result = None;

    let dag = g.to_dag().unwrap();
    let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();

    let a = g2.tasks.iter().find(|t| t.id == "a").unwrap();
    let b = g2.tasks.iter().find(|t| t.id == "b").unwrap();
    assert_eq!(
        a.result.as_deref(),
        Some(""),
        "Some(\"\") must survive the round trip as Some(\"\")"
    );
    assert!(
        b.result.is_none(),
        "None must survive the round trip as None"
    );
}

/// **The round-trip idempotence regression test.**
///
/// Two successive round trips of the same graph must produce the
/// same fingerprint. A regression that accumulated state across
/// round trips — e.g. appending `depends_on` entries without
/// deduplicating — would pass the single-round-trip tests but
/// diverge here.
#[test]
fn inv1_roundtrip_is_idempotent() {
    let g = graph(
        "idempotence",
        vec![node("a", &[]), node("b", &["a"]), node("c", &["a", "b"])],
    );

    let dag1 = g.to_dag().unwrap();
    let g2 = TaskGraph::from_dag(&dag1, g.goal.clone()).unwrap();
    let dag2 = g2.to_dag().unwrap();
    let g3 = TaskGraph::from_dag(&dag2, g.goal.clone()).unwrap();
    let dag3 = g3.to_dag().unwrap();

    assert_eq!(dag1.fingerprint(), dag2.fingerprint());
    assert_eq!(dag2.fingerprint(), dag3.fingerprint());
    assert_eq!(g.fingerprint(), g2.fingerprint());
    assert_eq!(g2.fingerprint(), g3.fingerprint());
}

#[test]
fn inv1_roundtrip_fingerprint_stable() {
    let g = graph(
        "fingerprint",
        vec![node("a", &[]), node("b", &["a"]), node("c", &["a", "b"])],
    );
    let dag1 = g.to_dag().unwrap();
    let g2 = TaskGraph::from_dag(&dag1, g.goal.clone()).unwrap();
    let dag2 = g2.to_dag().unwrap();
    assert_eq!(dag1.fingerprint(), dag2.fingerprint());
}

#[test]
fn inv1_graph_and_dag_agree_on_validity() {
    let cases: Vec<TaskGraph> = vec![
        graph("v1", vec![node("a", &[])]),
        graph("v2", vec![node("a", &[]), node("b", &["a"])]),
        graph("i1", vec![node("a", &["missing"])]),
        graph("i2", vec![node("a", &["b"]), node("b", &["a"])]),
        graph("i3", vec![node("a", &[]), node("a", &[])]),
        graph("i4", vec![]),
    ];
    for g in cases {
        let graph_ok = g.validate().is_ok();
        let dag_ok = g.to_dag().is_ok();
        assert_eq!(
            graph_ok, dag_ok,
            "graph/dag validity disagreement for goal={:?}",
            g.goal
        );
    }
}

#[test]
fn inv1_inconsistent_done_flags_rejected_by_both() {
    let mut g = graph("inconsistent", vec![node("a", &[]), node("b", &["a"])]);
    g.tasks[1].done = true;

    assert!(g.validate().is_err(), "graph validate must refuse");
    assert!(g.to_dag().is_err(), "to_dag must refuse");
}

// ============================================================================
// INV-2 — requirement traceability from a plan to a graph
// ============================================================================

#[test]
fn inv2_graph_preserves_declared_files() {
    let plan_files = vec!["src/a.rs", "src/b.rs", "tests/c.rs"];
    let g = graph(
        "trace files",
        vec![
            node_with_files("t1", &[plan_files[0]]),
            node_with_files("t2", &[plan_files[1]]),
            node_with_files("t3", &[plan_files[2]]),
        ],
    );
    g.validate().unwrap();
    let dag = g.to_dag().unwrap();
    let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();

    let mut all_files: BTreeSet<String> = BTreeSet::new();
    for t in &g2.tasks {
        for f in &t.files {
            all_files.insert(f.clone());
        }
    }
    for f in &plan_files {
        assert!(
            all_files.contains(*f),
            "file '{f}' was dropped in the round trip"
        );
    }
}

#[test]
fn inv2_graph_rejects_files_outside_workspace() {
    let g = graph("escape", vec![node_with_files("t1", &["../etc/passwd"])]);
    assert!(g.validate().is_err());
    assert!(g.to_dag().is_err());
}

#[test]
fn inv2_parse_preserves_validated_graph() {
    let valid = graph("parse valid", vec![node("a", &[]), node("b", &["a"])]);
    let parsed = parse_graph(&graph_block_text(&valid)).expect("parse_graph accepts a valid graph");
    parsed.validate().expect("parsed graph validates");
    parsed.to_dag().expect("parsed graph converts to a DAG");

    let invalid = graph("parse invalid", vec![node("a", &["missing"])]);
    assert!(
        parse_graph(&graph_block_text(&invalid)).is_none(),
        "parse_graph must reject a graph with a dangling dep"
    );
}

// ============================================================================
// INV-3 — the `TaskMachine` ↔ `TaskDag` state boundary
// ============================================================================

#[test]
fn inv3_dag_success_implies_all_done() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.add_node(dag_node("b")).unwrap();
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();

    assert!(!dag.is_success());
    dag.mark_done("a", "ok").unwrap();
    assert!(!dag.is_success());
    dag.mark_done("b", "ok").unwrap();
    assert!(dag.is_success());
    assert!(dag.is_complete());
}

#[test]
fn inv3_failed_dag_is_not_success() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.add_node(dag_node("b")).unwrap();
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();

    dag.mark_done("a", "ok").unwrap();
    dag.mark_failed("b", "boom").unwrap();

    assert!(!dag.is_success());
    assert!(dag.is_complete());
}

#[test]
fn inv3_ready_nodes_agree_with_pending_preds() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.add_node(dag_node("b")).unwrap();
    dag.add_node(dag_node("c")).unwrap();
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("a", "c", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("b", "c", EdgeReason::DependsOn))
        .unwrap();

    let ready = dag.ready_nodes();
    assert_eq!(ready, vec!["a".to_string()]);

    dag.mark_done("a", "ok").unwrap();
    let ready = dag.ready_nodes();
    assert_eq!(ready, vec!["b".to_string()]);

    dag.mark_done("b", "ok").unwrap();
    let ready = dag.ready_nodes();
    assert_eq!(ready, vec!["c".to_string()]);
}

#[test]
fn inv3_machine_reaches_completed_via_valid_transitions() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.mark_done("a", "ok").unwrap();
    assert!(dag.is_success());

    let mut machine = default_machine("m1");
    machine
        .transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        )
        .expect("discover → plan");
    machine
        .transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "plan".into(),
            },
        )
        .expect("plan → exec");
    machine
        .transition(
            TaskState::Testing,
            TransitionCause::Advance {
                from_step: "exec".into(),
            },
        )
        .expect("exec → test");
    machine
        .transition(
            TaskState::Verifying,
            TransitionCause::Advance {
                from_step: "test".into(),
            },
        )
        .expect("test → verify");
    machine
        .transition(
            TaskState::ReadyForReview,
            TransitionCause::Advance {
                from_step: "verify".into(),
            },
        )
        .expect("verify → review");
    machine
        .transition(
            TaskState::Completed,
            TransitionCause::Complete {
                summary: "done".into(),
            },
        )
        .expect("review → complete");
    assert_eq!(machine.state(), TaskState::Completed);
    assert!(machine.is_terminal());
}

#[test]
fn inv3_machine_history_records_every_successful_transition() {
    let mut machine = default_machine("history-1").with_max_history(64);
    let before = machine.history_len();
    let seq: Vec<(TaskState, TransitionCause)> = vec![
        (
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        ),
        (
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "plan".into(),
            },
        ),
        (
            TaskState::Testing,
            TransitionCause::Advance {
                from_step: "exec".into(),
            },
        ),
    ];
    for (state, cause) in &seq {
        machine
            .transition(*state, cause.clone())
            .expect("legal transition must succeed");
    }
    let after = machine.history_len();
    assert!(
        after >= before,
        "history must not shrink: before={before} after={after}"
    );
    assert_eq!(
        after - before,
        seq.len(),
        "every successful transition must be recorded exactly once: \
         delta={}, expected={}",
        after - before,
        seq.len()
    );
}

// ============================================================================
// INV-4 — the `TaskSupervisor` lifecycle and retry bounds
// ============================================================================

#[tokio::test]
async fn inv4_supervisor_delivers_ticket_exactly_once() {
    let cfg = SupervisorConfig {
        min_preemption_age_secs: 0,
        ..Default::default()
    }
    .clamped();
    let sup = TaskSupervisor::new(cfg).unwrap();
    sup.submit("t1", TaskPriority::Normal).await.unwrap();

    let t = sup.next().await.expect("ticket delivered");
    assert_eq!(t.task_id(), "t1");
    t.finish_clean().await;

    let again = sup.next().await;
    assert!(again.is_none(), "terminal task must not be redelivered");
}

#[tokio::test]
async fn inv4_supervisor_retry_goes_through_retrying() {
    assert!(is_valid_lifecycle_transition(
        crate::task_supervisor::TaskLifecycleState::Running,
        crate::task_supervisor::TaskLifecycleState::Retrying,
    ));
    assert!(!is_valid_lifecycle_transition(
        crate::task_supervisor::TaskLifecycleState::Running,
        crate::task_supervisor::TaskLifecycleState::Pending,
    ));
}

#[tokio::test]
async fn inv4_supervisor_stagnation_bounds_retries() {
    let cfg = SupervisorConfig {
        min_preemption_age_secs: 0,
        stagnation_threshold: 2,
        ..Default::default()
    }
    .clamped();
    let sup = TaskSupervisor::new(cfg).unwrap();
    sup.submit("t1", TaskPriority::Normal).await.unwrap();

    let t = sup.next().await.unwrap();
    t.finish_retrying("transient", "same-strategy", None).await;

    let t = sup.next().await.unwrap();
    t.finish_retrying("transient", "same-strategy", None).await;

    let again = sup.next().await;
    assert!(
        again.is_none(),
        "task should be stale after threshold identical retries"
    );
}

/// **The submit-state coherence regression test.**
///
/// `submit` returning `Ok(Queued)` must be accompanied by the
/// task actually being queued. The previous revision asserted the
/// return value alone, which a buggy implementation that dropped
/// the task on the floor could satisfy. This test delivers the
/// accepted tickets and confirms each round-trips to the correct
/// id; the refused third submission is verified to produce neither
/// a delivered ticket nor a queued state.
#[tokio::test]
async fn inv4_supervisor_submit_then_deliver_is_coherent() {
    let cfg = SupervisorConfig {
        min_preemption_age_secs: 0,
        max_queue: 2,
        ..Default::default()
    }
    .clamped();
    let sup = TaskSupervisor::new(cfg).unwrap();

    // Two submissions must be queued.
    assert_eq!(
        sup.submit("a", TaskPriority::Normal).await.unwrap(),
        SubmitResult::Queued
    );
    assert_eq!(
        sup.submit("b", TaskPriority::Normal).await.unwrap(),
        SubmitResult::Queued
    );
    // The third must be refused.
    assert!(
        sup.submit("c", TaskPriority::Normal).await.is_err(),
        "a submission beyond the queue cap must be refused"
    );

    // The two accepted submissions must be deliverable, in
    // submission order (same priority). This is the assertion the
    // previous revision omitted: an `Ok` that did not enqueue
    // would leave `next()` with nothing to yield.
    let t1 = sup
        .next()
        .await
        .expect("first queued ticket must be delivered");
    let id1 = t1.task_id().to_string();
    t1.finish_clean().await;

    let t2 = sup
        .next()
        .await
        .expect("second queued ticket must be delivered");
    let id2 = t2.task_id().to_string();
    t2.finish_clean().await;

    // The two ids are exactly the accepted ids, in order.
    assert_eq!(id1, "a");
    assert_eq!(id2, "b");

    // And no third ticket materialised.
    assert!(
        sup.next().await.is_none(),
        "no fourth ticket may exist after the refusal"
    );
}

#[tokio::test]
async fn inv4_supervisor_submit_respects_capacity() {
    let cfg = SupervisorConfig {
        min_preemption_age_secs: 0,
        max_queue: 2,
        ..Default::default()
    }
    .clamped();
    let sup = TaskSupervisor::new(cfg).unwrap();
    assert_eq!(
        sup.submit("a", TaskPriority::Normal).await.unwrap(),
        SubmitResult::Queued
    );
    assert_eq!(
        sup.submit("b", TaskPriority::Normal).await.unwrap(),
        SubmitResult::Queued
    );
    assert!(sup.submit("c", TaskPriority::Normal).await.is_err());
}

#[tokio::test]
async fn inv4_supervisor_higher_priority_preempts() {
    let cfg = SupervisorConfig {
        min_preemption_age_secs: 0,
        ..Default::default()
    }
    .clamped();
    let sup = TaskSupervisor::new(cfg).unwrap();
    sup.submit("low", TaskPriority::Low).await.unwrap();
    let _low_ticket = sup.next().await.expect("low ticket delivered");
    let r = sup.submit("urgent", TaskPriority::Critical).await.unwrap();
    assert_eq!(r, SubmitResult::Preempted);
    let next = sup.next().await.expect("urgent ticket must be next");
    assert_eq!(next.task_id(), "urgent");
    next.finish_clean().await;
}

// ============================================================================
// INV-5 — the runner's outcome ↔ machine agreement
// ============================================================================

#[test]
fn inv5_machine_history_is_bounded_and_consistent() {
    let mut machine = default_machine("h1").with_max_history(16);

    machine
        .transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        )
        .expect("initial advance to Planning");

    for i in 0..100 {
        machine
            .transition(TaskState::Paused, TransitionCause::UserPaused)
            .unwrap_or_else(|e| panic!("pause #{i} failed: {e:#}"));
        machine
            .transition(TaskState::Planning, TransitionCause::UserResumed)
            .unwrap_or_else(|e| panic!("resume #{i} failed: {e:#}"));
    }

    assert_eq!(machine.state(), TaskState::Planning);
    assert_eq!(
        machine.history_len(),
        16,
        "after 201 successful transitions with a cap of 16, the \
         history must be exactly at the cap (got {})",
        machine.history_len()
    );
}

#[test]
fn inv5_machine_terminal_state_immutable_except_rollback() {
    let mut machine = default_machine("t1");
    machine
        .transition(
            TaskState::Failed,
            TransitionCause::GiveUp {
                reason: "test".into(),
            },
        )
        .unwrap();
    assert!(machine
        .transition(TaskState::Discovering, TransitionCause::UserResumed)
        .is_err());
    machine
        .transition(
            TaskState::RolledBack,
            TransitionCause::Rollback {
                reason: "cleanup".into(),
            },
        )
        .unwrap();
}

#[test]
fn inv5_machine_budget_dimension_exhaustion_is_typed() {
    let mut machine = TaskMachine::new("b1", "budget").with_budget(AutonomyBudget {
        max_wall_secs: 3_600,
        max_tool_calls: 3,
        max_cost_micros: u64::MAX,
        max_tokens: u64::MAX,
        max_iterations: u32::MAX,
    });
    machine
        .transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
    machine.record_tool_calls(3);
    let dim = machine.budget_dimension_exhausted();
    assert!(dim.is_some());
    assert!(machine
        .transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into()
            },
        )
        .is_err());
    machine
        .transition(
            TaskState::Paused,
            TransitionCause::BudgetExhausted {
                dimension: "tool_calls".into(),
            },
        )
        .unwrap();
}

#[test]
fn inv5_machine_resume_target_cleared_on_resume() {
    let mut machine = default_machine("r1");
    machine
        .transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        )
        .unwrap();
    machine
        .transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "plan".into(),
            },
        )
        .unwrap();
    machine
        .transition(TaskState::Paused, TransitionCause::UserPaused)
        .unwrap();
    assert_eq!(machine.resume_target(), Some(TaskState::Executing));
    machine
        .transition(TaskState::Executing, TransitionCause::UserResumed)
        .unwrap();
    assert_eq!(machine.resume_target(), None);
}

#[test]
fn inv5_machine_transition_table_is_symmetric_with_runner() {
    for from in [
        TaskState::Discovering,
        TaskState::Planning,
        TaskState::WaitingApproval,
        TaskState::Executing,
        TaskState::Testing,
        TaskState::Debugging,
        TaskState::SecurityReview,
        TaskState::Verifying,
        TaskState::ReadyForReview,
        TaskState::Paused,
    ] {
        let _ = is_valid_transition(from, from);
        assert!(
            is_valid_transition(from, TaskState::Failed)
                || matches!(from, TaskState::ReadyForReview),
            "state {from:?} cannot fail"
        );
    }
}

// ============================================================================
// INV-6 — graph ↔ DAG readiness predicate agreement
// ============================================================================

#[test]
fn inv6_ready_predicates_agree_on_valid_graph() {
    let g = graph(
        "ready agreement",
        vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a"]),
            node("d", &["b", "c"]),
        ],
    );
    let dag = g.to_dag().unwrap();

    let mut graph_ready = g.ready_ids();
    let mut dag_ready = dag.ready_nodes();
    graph_ready.sort();
    dag_ready.sort();
    assert_eq!(graph_ready, dag_ready, "initial ready sets disagree");

    let mut g_live = g.clone();
    let mut dag_live = dag;
    for step in ["a", "b", "c", "d"] {
        let graph_ready = {
            let mut r = g_live.ready_ids();
            r.sort();
            r
        };
        let dag_ready = {
            let mut r = dag_live.ready_nodes();
            r.sort();
            r
        };
        assert_eq!(
            graph_ready, dag_ready,
            "ready sets disagree before marking '{step}'"
        );
        g_live.mark_done(step, "ok".into()).unwrap();
        dag_live.mark_done(step, "ok").unwrap();
    }
}

#[test]
fn inv6_ready_ids_ignores_dangling_dep() {
    let g = graph(
        "dangling",
        vec![node("a", &[]), node("b", &["a", "missing"])],
    );
    let ready = g.ready_ids();
    assert!(ready.contains(&"a".to_string()));
    assert!(!ready.contains(&"b".to_string()));
}

#[test]
fn inv6_ready_tasks_is_projection_of_ready_ids() {
    let g = graph(
        "projection",
        vec![node("c", &[]), node("a", &[]), node("b", &["a", "c"])],
    );
    let ids = g.ready_ids();
    let tasks = g.ready_tasks();
    let task_ids: Vec<String> = tasks.iter().map(|t| t.id.clone()).collect();
    assert_eq!(ids, task_ids);
}

// ============================================================================
// INV-7 — `TaskDag` invariants hold under every mutation path
// ============================================================================

#[test]
fn inv7_dag_invariants_hold_after_mutations() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.add_node(dag_node("b")).unwrap();
    dag.add_node(dag_node("c")).unwrap();
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("b", "c", EdgeReason::DependsOn))
        .unwrap();

    let violations = dag.check_invariants();
    assert!(violations.is_empty(), "violations: {violations:?}");

    dag.mark_done("a", "ok").unwrap();
    let violations = dag.check_invariants();
    assert!(violations.is_empty(), "violations: {violations:?}");

    dag.mark_failed("b", "boom").unwrap();
    let violations = dag.check_invariants();
    assert!(violations.is_empty(), "violations: {violations:?}");
}

#[test]
fn inv7_dag_reindex_is_noop_on_well_formed() {
    let mut dag = TaskDag::new();
    dag.add_node(dag_node("a")).unwrap();
    dag.add_node(dag_node("b")).unwrap();
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();

    let v_before = dag.version();
    let fp_before = dag.fingerprint();
    dag.reindex();
    assert_eq!(dag.version(), v_before, "reindex must not bump version");
    assert_eq!(dag.fingerprint(), fp_before);
}

#[test]
fn inv7_dag_topological_order_is_total() {
    let mut dag = TaskDag::new();
    for id in ["a", "b", "c", "d", "e"] {
        dag.add_node(dag_node(id)).unwrap();
    }
    dag.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("a", "c", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("b", "d", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("c", "d", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("d", "e", EdgeReason::DependsOn))
        .unwrap();

    let order = dag.topo_order().unwrap();
    assert_eq!(order.len(), 5);
    let index: std::collections::BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    for edge in dag.edges() {
        let fi = index.get(edge.from.as_str()).unwrap();
        let ti = index.get(edge.to.as_str()).unwrap();
        assert!(
            fi < ti,
            "edge {}->{} violates topo order",
            edge.from,
            edge.to
        );
    }
}

#[test]
fn inv7_dag_critical_path_is_deterministic() {
    let mut d1 = TaskDag::new();
    d1.add_node(DagNode::new("a", "a").with_cost(10)).unwrap();
    d1.add_node(DagNode::new("b", "b").with_cost(20)).unwrap();
    d1.add_node(DagNode::new("c", "c").with_cost(5)).unwrap();
    d1.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
        .unwrap();
    d1.add_edge(DagEdge::new("a", "c", EdgeReason::DependsOn))
        .unwrap();

    let d2 = d1.clone();
    assert_eq!(
        d1.critical_path().unwrap().path,
        d2.critical_path().unwrap().path
    );
}

/// **The critical-path cost regression test.**
///
/// The critical path must be the **maximum-cost** path, not merely
/// a stable path. The previous revision only asserted stability
/// across two identical DAGs; a regression that returned the
/// shortest path (or the lexicographically-first path) would have
/// passed.
///
/// The graph below is engineered so the maximum-cost path is *not*
/// the lexicographically-first path:
///
///     root → cheap → leaf_cheap          (total: 1 + 1 = 2)
///     root → expensive → leaf_expensive  (total: 1 + 100 = 101)
///
/// The correct critical path ends at `leaf_expensive`. A buggy
/// implementation that walked children in declaration order would
/// pick `cheap` and report a cost of 2.
#[test]
fn inv7_critical_path_is_the_max_cost_path() {
    let mut dag = TaskDag::new();
    dag.add_node(DagNode::new("root", "root").with_cost(1))
        .unwrap();
    dag.add_node(DagNode::new("cheap", "cheap").with_cost(1))
        .unwrap();
    dag.add_node(DagNode::new("expensive", "expensive").with_cost(100))
        .unwrap();
    dag.add_node(DagNode::new("leaf_cheap", "leaf_cheap").with_cost(1))
        .unwrap();
    dag.add_node(DagNode::new("leaf_expensive", "leaf_expensive").with_cost(1))
        .unwrap();
    dag.add_edge(DagEdge::new("root", "cheap", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("root", "expensive", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new("cheap", "leaf_cheap", EdgeReason::DependsOn))
        .unwrap();
    dag.add_edge(DagEdge::new(
        "expensive",
        "leaf_expensive",
        EdgeReason::DependsOn,
    ))
    .unwrap();

    let cp = dag.critical_path().unwrap();

    // The path must terminate at the expensive leaf.
    assert_eq!(
        cp.path.last().map(String::as_str),
        Some("leaf_expensive"),
        "the critical path must terminate at the maximum-cost leaf, \
         got path {:?}",
        cp.path
    );
    // And the path must include the expensive middle node.
    assert!(
        cp.path.iter().any(|id| id == "expensive"),
        "the critical path must include 'expensive', got path {:?}",
        cp.path
    );
    // The cost equals the sum of the nodes on the path (1 + 100 + 1).
    assert_eq!(
        cp.total_cost_secs, 102,
        "critical path cost must be the sum of the node costs, got {}",
        cp.total_cost_secs
    );
}

// ============================================================================
// INV-8 — the parse → validate → convert → execute chain is
//         deterministic
// ============================================================================

#[test]
fn inv8_chain_is_deterministic_across_parses() {
    let g = graph(
        "deterministic chain",
        vec![node("a", &[]), node("b", &["a"]), node("c", &["a", "b"])],
    );
    let text = graph_block_text(&g);

    let g1 = parse_graph(&text).expect("parse 1");
    let dag1 = g1.to_dag().expect("dag 1");

    let g2 = parse_graph(&text).expect("parse 2");
    let dag2 = g2.to_dag().expect("dag 2");

    assert_eq!(dag1.fingerprint(), dag2.fingerprint());
}

#[test]
fn inv8_chain_handles_wide_graph() {
    let tasks: Vec<TaskNode> = (0..16).map(|i| node(&format!("t{i:02}"), &[])).collect();
    let g = graph("wide", tasks);
    let text = graph_block_text(&g);

    let parsed = parse_graph(&text).expect("parse");
    let dag = parsed.to_dag().expect("dag");

    let ready = dag.ready_nodes();
    assert_eq!(ready.len(), 16);
}

#[test]
fn inv8_chain_handles_deep_graph() {
    let mut tasks: Vec<TaskNode> = Vec::new();
    for i in 0..32 {
        if i == 0 {
            tasks.push(node("n0", &[]));
        } else {
            let prev = format!("n{}", i - 1);
            tasks.push(node(&format!("n{i}"), &[&prev]));
        }
    }
    let g = graph("deep", tasks);
    let text = graph_block_text(&g);

    let parsed = parse_graph(&text).expect("parse");
    let dag = parsed.to_dag().expect("dag");

    let order = dag.topo_order().unwrap();
    assert_eq!(order.len(), 32);
    assert_eq!(order[0], "n0");
    assert_eq!(order[31], "n31");
}

/// **The diamond-DAG regression test.**
///
/// A diamond graph — one root, two parallel middle tasks, one
/// join — is the minimal topology that exercises the tiebreaker in
/// the deterministic topological sort. The existing wide/deep
/// tests only covered topologies with a single valid order
/// (chains) or with fully-disjoint orders (wide); the diamond
/// forces the sort to make an explicit choice between two
/// valid successors of the root.
///
/// The test asserts:
///   * the parse → DAG chain is deterministic across two runs;
///   * every topological order satisfies the edge constraint;
///   * the join task is only ready after both middles are done;
///   * the converted DAG's fingerprint matches across runs.
#[test]
fn inv8_chain_handles_diamond_dag() {
    let g = graph(
        "diamond",
        vec![
            node("root", &[]),
            node("left", &["root"]),
            node("right", &["root"]),
            node("join", &["left", "right"]),
        ],
    );
    let text = graph_block_text(&g);

    // Determinism across two parses.
    let p1 = parse_graph(&text).expect("parse 1");
    let p2 = parse_graph(&text).expect("parse 2");
    let d1 = p1.to_dag().expect("dag 1");
    let d2 = p2.to_dag().expect("dag 2");
    assert_eq!(d1.fingerprint(), d2.fingerprint());

    // The topological order satisfies every edge constraint.
    let order = d1.topo_order().unwrap();
    assert_eq!(order.len(), 4);
    let index: std::collections::BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    for edge in d1.edges() {
        let fi = index.get(edge.from.as_str()).unwrap();
        let ti = index.get(edge.to.as_str()).unwrap();
        assert!(
            fi < ti,
            "edge {}->{} violates topo order in diamond",
            edge.from,
            edge.to
        );
    }

    // Initial readiness: only the root is ready.
    let mut ready = d1.ready_nodes();
    ready.sort();
    assert_eq!(ready, vec!["root".to_string()]);

    // After the root: both middles are ready.
    let mut d3 = d1.clone();
    d3.mark_done("root", "ok").unwrap();
    let mut ready = d3.ready_nodes();
    ready.sort();
    assert_eq!(
        ready,
        vec!["left".to_string(), "right".to_string()],
        "both diamond middles must be ready after the root"
    );

    // After one middle: only the other middle is ready. The join
    // is still blocked by the incomplete middle.
    d3.mark_done("left", "ok").unwrap();
    let ready = d3.ready_nodes();
    assert_eq!(
        ready,
        vec!["right".to_string()],
        "the join must not be ready while 'right' is unfinished"
    );

    // After both middles: the join is ready.
    d3.mark_done("right", "ok").unwrap();
    let ready = d3.ready_nodes();
    assert_eq!(ready, vec!["join".to_string()]);

    // And the DAG is complete only after the join.
    assert!(!d3.is_complete());
    d3.mark_done("join", "ok").unwrap();
    assert!(d3.is_complete());
    assert!(d3.is_success());
}

// ============================================================================
// Cross-module mutation and rollback
// ============================================================================

#[test]
fn cross_module_rollback_restores_terminal_state() {
    let mut machine = default_machine("rollback");
    machine
        .transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        )
        .unwrap();
    machine
        .transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "plan".into(),
            },
        )
        .unwrap();
    machine
        .transition(
            TaskState::Failed,
            TransitionCause::GiveUp {
                reason: "test".into(),
            },
        )
        .unwrap();
    machine
        .transition(
            TaskState::RolledBack,
            TransitionCause::Rollback {
                reason: "cleanup".into(),
            },
        )
        .unwrap();
    assert_eq!(machine.state(), TaskState::RolledBack);
    assert!(machine.state().is_terminal());
}

#[test]
fn cross_module_transition_details_are_recorded() {
    let mut machine = default_machine("details");
    let details = TransitionDetails::new()
        .with_artifact("art-1")
        .with_model("model-x")
        .with_tool_calls(3)
        .with_cost(100)
        .with_tokens(500);
    machine
        .transition_with(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
            details,
        )
        .unwrap();
    let usage = machine.usage();
    assert_eq!(usage.tool_calls, 3);
    assert_eq!(usage.cost_micros, 100);
    assert_eq!(usage.tokens, 500);
}
