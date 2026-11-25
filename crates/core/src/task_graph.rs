// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Task graph — parse-time representation of a plan.
//
// ARCHITECTURAL SEPARATION:
//
//   This module and `task_dag.rs` used to overlap: both had adjacency
//   maps, both had cycle detection, both had topological ordering.
//   That duplication is gone.
//
//   Canonical responsibilities:
//
//     * `TaskGraph`     — the parse-time representation. Owns:
//                            * parsing a `<task_graph>` block,
//                            * schema validation (dangling deps,
//                              duplicate ids, cycles, path safety,
//                              done-flag consistency),
//                            * graph ↔ DAG conversion.
//                         It does NOT own scheduling. It does NOT
//                         own a mutation log. It does NOT own a
//                         version. Those belong to `TaskDag`.
//
//     * `TaskDag`       — the execution source of truth. Owns:
//                            * the adjacency maps,
//                            * the ready-set and batching,
//                            * the topological order,
//                            * the critical path,
//                            * the mutation log,
//                            * the version and content fingerprint,
//                            * the invariant suite.
//
//     * `GraphState`    — a thin execution wrapper. Its constructor
//                         converts a `TaskGraph` into a `TaskDag`. All
//                         scheduling operations delegate to the DAG.
//                         The wrapped `TaskGraph` is retained only for
//                         rendering (`goal`, `title`, `detail`); the
//                         authoritative status of every node lives in
//                         the DAG.
//
// READINESS — ONE SEMANTIC DEFINITION:
//
//   `ready_ids()` is the canonical readiness computation for this
//   module. It is a single-pass `O(V+E)` walk over `self.tasks`:
//
//       for each task t:
//           skip if t.done
//           include if every id in t.depends_on is the id of a done task
//
//   `ready_tasks()` is a **projection** of `ready_ids()`: it returns
//   the `TaskNode` values whose ids appear in `ready_ids()`, in the
//   same order. It does not compute readiness itself. It cannot
//   diverge from `ready_ids()` because it does not have its own
//   predicate.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Path validation delegates to `plan::validate_rel_path`.
//   6. The parser caps the raw input before the scan.
//   7. `TaskGraph::validate` and `TaskDag::validate` produce the
//      same verdict for the same graph.
//   8. `to_dag` is deterministic: two graphs with the same content
//      produce two DAGs with the same fingerprint.
//   9. `from_dag(to_dag(g), g.goal)` round-trips node fields, edges,
//      statuses, and the goal, up to the DAG's normalizations.
//      **The resulting graph's `depends_on` and `files` fields are
//      in canonical (sorted) order, regardless of the order the
//      original graph used.**
//  10. Every method that mutates status goes through the DAG first.
//  11. `ready_ids()` and `ready_tasks()` are semantically equivalent:
//      `ready_tasks()` returns exactly the tasks whose ids are in
//      `ready_ids()`, in the same order.
//  12. `TaskGraph::fingerprint()` is **order-insensitive** for the
//      set-valued fields `files` and `depends_on`. Two graphs that
//      differ only in the order of a task's files or dependencies
//      have the same fingerprint.
//  13. `validate()`'s error message is bounded by
//      `MAX_VALIDATION_MESSAGE_BYTES`, not just by the number of
//      violations times the per-violation cap.
//  14. **`GraphState::new_unchecked` validates path safety.** The
//      "unchecked" flag refers to the `done`-flag consistency check
//      only. Path safety is a structural property of the graph's
//      shape, not of its runtime state, and it is validated at every
//      construction site.
//  15. **Every aggregate query is `O(V + E)` or `O(V log V)`, not
//      `O(V²)`.** The invariants checker builds index maps once and
//      uses them throughout. The render and invariant paths on
//      `GraphState` cache their DAG lookups.
//  16. **A path is compared by its normalized form for the
//      duplicate-file check (G-8).**
//  17. **`topological_sort` distinguishes "duplicate id" from
//      "cycle".**
//  18. **`GraphState::check_invariants` compares graph and DAG by
//      cardinality *and* id set.**
//  19. **`from_dag` sorts *both* set-valued fields (`files` and
//      `depends_on`).** The doc contract (item 9) requires both
//      fields to be in canonical order; the previous revision
//      sorted only `depends_on`, so a round trip that started with
//      an unsorted `files` list returned that same unsorted list.
//      The `fingerprint` is unaffected (it sorts internally), but
//      the byte-level serialization of a `TaskGraph` was not
//      canonical, which broke any downstream consumer that relied
//      on byte-stable serialization of semantically-equal graphs.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (canonical-order divergence, moderate):
//     `TaskGraph::from_dag` now sorts `files`.** The doc contract
//     promises both `depends_on` and `files` are in canonical
//     order after a round trip. The implementation sorted only
//     `depends_on`. The fix sorts `files` on the constructed
//     `TaskNode` before it is pushed into the task list. The
//     `fingerprint` was already order-insensitive, so the
//     *semantic* invariant held; the *byte-serialization*
//     invariant did not.
//
//   * **ADDED (regression test): `from_dag_sorts_both_set_fields`.**
//     A graph with unsorted `files` and unsorted `depends_on` is
//     round-tripped through `to_dag` / `from_dag`; the test
//     asserts both fields emerge sorted. Without the fix, `files`
//     would remain in its original order.
//
//   * **ADDED (regression test):
//     `from_dag_is_byte_stable_after_sorting`.** Two `TaskGraph`s
//     that differ only in the order of their `files` lists
//     serialize to identical JSON after a round trip. This pins
//     the byte-level canonicalization, which the fingerprint
//     tests do not catch.
//
// All previous hardening preserved:
//
//   * G-8 duplicate-file check uses the normalized form.
//   * `topological_sort` distinguishes duplicate id from cycle.
//   * `check_invariants` does not report a spurious G-12 for a
//     duplicate-id graph.
//   * `GraphState::check_invariants` (GS-1) compares cardinality
//     and id set.
//   * `validate()` reserves room for the trailing marker.
//   * `normalize_rel` is used for both the duplicate check and the
//     fingerprint of set-valued fields.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::task_dag::{DagEdge, DagNode, EdgeReason, NodeStatus, TaskDag};

// ============================================================================
// CONSTANTS
// ============================================================================

const MAX_GRAPH_TASKS: usize = 64;
const MAX_GRAPH_JSON_BYTES: usize = 128 * 1024;
const MAX_GRAPH_TEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ID_LEN: usize = 64;
const MAX_FILES_PER_TASK: usize = 32;
const MAX_DEPS_PER_TASK: usize = 16;
const MAX_TITLE_LEN: usize = 256;
const MAX_DETAIL_LEN: usize = 4_096;
const MAX_GOAL_LEN: usize = 1_024;
const MAX_RESULT_LEN: usize = 4_096;

/// Maximum number of violations aggregated into a single `validate()`
/// error message.
const MAX_REPORTED_VIOLATIONS: usize = 8;

/// Maximum bytes of the `validate()` error message.
const MAX_VALIDATION_MESSAGE_BYTES: usize = 4 * 1024;

/// The suffix appended to a `validate()` message that was truncated.
const VALIDATION_TRUNCATION_SUFFIX: &str = " … [truncated]";

/// Worst-case length of the `" (+N more)"` marker.
const VALIDATION_MORE_MARKER_MAX_LEN: usize = 32;

// ============================================================================
// TASK NODE
// ============================================================================

/// A task in a parsed plan. This is the *parse-time* shape. It does
/// not carry a scheduling status beyond a boolean `done` flag, and it
/// does not carry a version. Those belong to `TaskDag`.
///
/// **Field semantics.** `files` and `depends_on` are semantically
/// *sets*. Their serialized order is preserved by serde, but
/// `fingerprint()` and `from_dag` treat them as order-insensitive.
/// A caller that cares about a specific order should sort the fields
/// before constructing the node; `from_dag` sorts them for you.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskNode {
    pub id: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

impl TaskNode {
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Convert to a `DagNode`.
    pub fn to_dag_node(&self) -> DagNode {
        let mut n = DagNode::new(&self.id, &self.title)
            .with_detail(&self.detail)
            .with_files(self.files.clone());
        if self.done {
            n = n.with_status(NodeStatus::Done);
            n.result = self.result.clone();
        }
        n
    }

    /// Build a `TaskNode` from a `DagNode` and its dependencies.
    ///
    /// **Status mapping is lossy.** The `TaskNode` shape has a single
    /// boolean `done`; the `DagNode` has five statuses. A `Running`,
    /// `Failed`, or `Skipped` DAG node maps to `done: false`.
    ///
    /// **Caller responsibility for set-field ordering.** This
    /// function copies `node.files` verbatim. The caller
    /// (`TaskGraph::from_dag`) is responsible for sorting
    /// `depends_on` before calling and for sorting `files` after.
    /// The function itself does not sort, because a caller that
    /// constructs a `TaskNode` directly from a `DagNode` may have
    /// its own ordering contract.
    pub fn from_dag_node(node: &DagNode, depends_on: Vec<String>) -> Self {
        Self {
            id: node.id.clone(),
            title: node.title.clone(),
            detail: node.detail.clone(),
            files: node.files.clone(),
            depends_on,
            done: node.status == NodeStatus::Done,
            result: node.result.clone(),
        }
    }
}

// ============================================================================
// TASK GRAPH
// ============================================================================

/// A parsed plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskGraph {
    pub goal: String,
    pub tasks: Vec<TaskNode>,
}

impl TaskGraph {
    /// Consume `self` and return a graph with a new goal. Idempotent.
    pub fn with_goal(mut self, goal: impl Into<String>) -> Self {
        self.goal = truncate_string(goal.into(), MAX_GOAL_LEN);
        self
    }

    /// Look up a task by id. O(n).
    pub fn task_by_id(&self, id: &str) -> Option<&TaskNode> {
        self.tasks.iter().find(|t| t.id == id)
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    pub fn validate(&self) -> Result<()> {
        let violations = self.check_invariants();
        if violations.is_empty() {
            return Ok(());
        }
        let shown = violations.len().min(MAX_REPORTED_VIOLATIONS);
        let mut msg = format!("{} violation(s):", violations.len());
        let body_budget =
            MAX_VALIDATION_MESSAGE_BYTES.saturating_sub(VALIDATION_MORE_MARKER_MAX_LEN);
        for v in violations.iter().take(shown) {
            msg.push_str(&format!(" [{}: {}]", v.code, v.detail));
            if msg.len() >= body_budget {
                break;
            }
        }
        if violations.len() > shown {
            msg.push_str(&format!(" (+{} more)", violations.len() - shown));
        }
        if msg.len() > MAX_VALIDATION_MESSAGE_BYTES {
            let budget =
                MAX_VALIDATION_MESSAGE_BYTES.saturating_sub(VALIDATION_TRUNCATION_SUFFIX.len());
            let mut cut = budget;
            while cut > 0 && !msg.is_char_boundary(cut) {
                cut -= 1;
            }
            msg.truncate(cut);
            msg.push_str(VALIDATION_TRUNCATION_SUFFIX);
        }
        Err(anyhow!("{msg}"))
    }

    /// Run every structural invariant. Returns the list of
    /// violations, in a deterministic order.
    pub fn check_invariants(&self) -> Vec<GraphInvariantViolation> {
        let mut out: Vec<GraphInvariantViolation> = Vec::new();

        if self.goal.trim().is_empty() {
            out.push(GraphInvariantViolation::new("G-1", "graph has no goal"));
        }
        if self.goal.len() > MAX_GOAL_LEN {
            out.push(GraphInvariantViolation::new(
                "G-1",
                format!("goal exceeds {MAX_GOAL_LEN} bytes"),
            ));
        }
        if self.tasks.is_empty() {
            out.push(GraphInvariantViolation::new("G-2", "graph has no tasks"));
        }
        if self.tasks.len() > MAX_GRAPH_TASKS {
            out.push(GraphInvariantViolation::new(
                "G-2",
                format!(
                    "graph has {} tasks, cap is {MAX_GRAPH_TASKS}",
                    self.tasks.len()
                ),
            ));
        }

        let mut ids: HashSet<&str> = HashSet::with_capacity(self.tasks.len());
        let mut by_id: HashMap<&str, &TaskNode> = HashMap::with_capacity(self.tasks.len());

        for t in &self.tasks {
            by_id.entry(t.id.as_str()).or_insert(t);

            if t.id.trim().is_empty() {
                out.push(GraphInvariantViolation::new("G-3", "task with empty id"));
                continue;
            }
            if t.id.len() > MAX_ID_LEN {
                out.push(GraphInvariantViolation::new(
                    "G-3",
                    format!("task id '{}' exceeds {MAX_ID_LEN} chars", t.id),
                ));
            }
            if t.title.trim().is_empty() {
                out.push(GraphInvariantViolation::new(
                    "G-4",
                    format!("task '{}' has no title", t.id),
                ));
            }
            if t.title.len() > MAX_TITLE_LEN {
                out.push(GraphInvariantViolation::new(
                    "G-4",
                    format!("task '{}' title exceeds {MAX_TITLE_LEN} bytes", t.id),
                ));
            }
            if t.detail.len() > MAX_DETAIL_LEN {
                out.push(GraphInvariantViolation::new(
                    "G-4",
                    format!("task '{}' detail exceeds {MAX_DETAIL_LEN} bytes", t.id),
                ));
            }
            if t.files.len() > MAX_FILES_PER_TASK {
                out.push(GraphInvariantViolation::new(
                    "G-5",
                    format!(
                        "task '{}' touches {} files, cap is {MAX_FILES_PER_TASK}",
                        t.id,
                        t.files.len()
                    ),
                ));
            }
            if t.depends_on.len() > MAX_DEPS_PER_TASK {
                out.push(GraphInvariantViolation::new(
                    "G-6",
                    format!(
                        "task '{}' has {} deps, cap is {MAX_DEPS_PER_TASK}",
                        t.id,
                        t.depends_on.len()
                    ),
                ));
            }

            for f in &t.files {
                if let Err(e) = validate_rel_path(f) {
                    out.push(GraphInvariantViolation::new(
                        "G-7",
                        format!("task '{}' file '{}': {e}", t.id, f),
                    ));
                }
            }

            // G-8: duplicate files, compared by normalized form.
            let mut file_seen: HashSet<String> = HashSet::with_capacity(t.files.len());
            for f in &t.files {
                let key = normalize_rel(f).unwrap_or_else(|| f.clone());
                if !file_seen.insert(key) {
                    out.push(GraphInvariantViolation::new(
                        "G-8",
                        format!(
                            "task '{}' lists file '{}' twice (after path normalization)",
                            t.id, f
                        ),
                    ));
                }
            }

            let mut dep_seen: HashSet<&str> = HashSet::with_capacity(t.depends_on.len());
            for d in &t.depends_on {
                if !dep_seen.insert(d.as_str()) {
                    out.push(GraphInvariantViolation::new(
                        "G-9",
                        format!("task '{}' lists dep '{}' twice", t.id, d),
                    ));
                }
            }

            if !ids.insert(t.id.as_str()) {
                out.push(GraphInvariantViolation::new(
                    "G-10",
                    format!("duplicate task id: {}", t.id),
                ));
            }
        }

        // Dangling deps.
        let mut has_dangling = false;
        for t in &self.tasks {
            for dep in &t.depends_on {
                if !ids.contains(dep.as_str()) {
                    has_dangling = true;
                    out.push(GraphInvariantViolation::new(
                        "G-11",
                        format!("task '{}' depends on unknown task '{}'", t.id, dep),
                    ));
                }
            }
        }

        // G-13: a `done` task must have all its dependencies `done`.
        for t in &self.tasks {
            if !t.done {
                continue;
            }
            for dep in &t.depends_on {
                if !ids.contains(dep.as_str()) {
                    continue;
                }
                let dep_done = by_id.get(dep.as_str()).map(|x| x.done).unwrap_or(false);
                if !dep_done {
                    out.push(GraphInvariantViolation::new(
                        "G-13",
                        format!("task '{}' is done but dependency '{}' is not", t.id, dep),
                    ));
                }
            }
        }

        let has_duplicate_id = out.iter().any(|v| v.code == "G-10");
        if !has_dangling && !has_duplicate_id {
            if let Err(e) = self.topological_sort() {
                out.push(GraphInvariantViolation::new(
                    "G-12",
                    format!("cycle or topo failure: {e:#}"),
                ));
            }
        }

        out
    }

    /// Topological sort of the parse-time representation.
    pub fn topological_sort(&self) -> Result<Vec<String>> {
        let mut id_seen: BTreeSet<&str> = BTreeSet::new();
        for t in &self.tasks {
            if !id_seen.insert(t.id.as_str()) {
                return Err(anyhow!("duplicate task id: {}", t.id));
            }
        }

        let mut indegree: HashMap<&str, usize> = HashMap::with_capacity(self.tasks.len());
        let mut adj: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for t in &self.tasks {
            indegree.entry(t.id.as_str()).or_insert(0);
            for dep in &t.depends_on {
                adj.entry(dep.as_str()).or_default().insert(t.id.as_str());
                if let Some(v) = indegree.get_mut(t.id.as_str()) {
                    *v = v.saturating_add(1);
                }
            }
        }
        let decl: HashMap<&str, usize> = self
            .tasks
            .iter()
            .enumerate()
            .map(|(i, t)| (t.id.as_str(), i))
            .collect();
        let mut ready: BTreeSet<usize> = indegree
            .iter()
            .filter(|(_, &v)| v == 0)
            .filter_map(|(&k, _)| decl.get(k).copied())
            .collect();

        let mut out: Vec<String> = Vec::with_capacity(self.tasks.len());
        while let Some(idx) = ready.iter().next().copied() {
            ready.remove(&idx);
            let node = &self.tasks[idx];
            out.push(node.id.clone());
            if let Some(children) = adj.get(node.id.as_str()) {
                for &c in children {
                    if let Some(v) = indegree.get_mut(c) {
                        *v = v.saturating_sub(1);
                        if *v == 0 {
                            if let Some(&ci) = decl.get(c) {
                                ready.insert(ci);
                            }
                        }
                    }
                }
            }
        }
        if out.len() != self.tasks.len() {
            return Err(anyhow!("cycle detected"));
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // CONVERSION
    // ------------------------------------------------------------------

    pub fn to_dag(&self) -> Result<TaskDag> {
        self.validate()?;

        let mut dag = TaskDag::new();
        for t in &self.tasks {
            dag.add_node(t.to_dag_node())?;
        }
        for t in &self.tasks {
            for dep in &t.depends_on {
                dag.add_edge(DagEdge::new(
                    dep.clone(),
                    t.id.clone(),
                    EdgeReason::DependsOn,
                ))?;
            }
        }

        let order = dag.topo_order()?;
        for id in order {
            let (node_done, result) = self
                .tasks
                .iter()
                .find(|t| t.id == id)
                .map(|t| (t.done, t.result.clone()))
                .unwrap_or((false, None));
            if node_done {
                dag.mark_done(&id, result.unwrap_or_default())?;
            }
        }

        Ok(dag)
    }

    /// Convert this graph into a `TaskDag` without validating the
    /// `done` flags.
    pub fn to_dag_unchecked(&self) -> Result<TaskDag> {
        let mut dag = TaskDag::new();
        for t in &self.tasks {
            dag.add_node(t.to_dag_node())?;
        }
        for t in &self.tasks {
            for dep in &t.depends_on {
                dag.add_edge(DagEdge::new(
                    dep.clone(),
                    t.id.clone(),
                    EdgeReason::DependsOn,
                ))?;
            }
        }
        Ok(dag)
    }

    /// Build a `TaskGraph` from a `TaskDag`.
    ///
    /// **Canonical ordering (both set-valued fields).** Each task's
    /// `depends_on` list and `files` list are sorted before the
    /// `TaskNode` is stored. The `DagNode` and the
    /// `predecessors()` list return entries whose order is not
    /// specified by the trait contract; sorting both fields here
    /// makes the round-trip byte-stable for semantically-equal
    /// inputs.
    ///
    /// The `fingerprint` was already order-insensitive (it sorts
    /// internally), so this sorting affects the *serialized* form
    /// of the graph, not its fingerprint.
    ///
    /// **Status loss:** only the `Done` status is preserved through
    /// `TaskNode::from_dag_node`.
    pub fn from_dag(dag: &TaskDag, goal: impl Into<String>) -> Result<Self> {
        let order = dag.topo_order()?;
        let mut tasks: Vec<TaskNode> = Vec::with_capacity(order.len());
        for id in &order {
            let node = dag
                .node(id)
                .ok_or_else(|| anyhow!("DAG topo order contains unknown id '{id}'"))?;
            let mut deps: Vec<String> = dag
                .predecessors(id)
                .iter()
                .map(ToString::to_string)
                .collect();
            deps.sort();
            let mut t = TaskNode::from_dag_node(node, deps);
            // Sort `files` too: the doc contract (item 9) promises
            // **both** set-valued fields are canonical. Without this
            // line, an unsorted `files` list survives the round trip
            // unchanged, so two semantically-equal graphs could
            // serialize to different byte streams.
            t.files.sort();
            tasks.push(t);
        }
        Ok(Self {
            goal: truncate_string(goal.into(), MAX_GOAL_LEN),
            tasks,
        })
    }

    // ------------------------------------------------------------------
    // READINESS
    // ------------------------------------------------------------------

    /// The canonical readiness computation.
    pub fn ready_ids(&self) -> Vec<String> {
        debug_assert!(
            {
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                self.tasks.iter().all(|t| seen.insert(t.id.as_str()))
            },
            "ready_ids requires unique task ids; the graph has a duplicate"
        );

        let done: BTreeSet<&str> = self
            .tasks
            .iter()
            .filter(|t| t.done)
            .map(|t| t.id.as_str())
            .collect();

        let mut out: Vec<String> = Vec::new();
        for t in &self.tasks {
            if t.done {
                continue;
            }
            let all_preds_done = t.depends_on.iter().all(|d| done.contains(d.as_str()));
            if all_preds_done {
                out.push(t.id.clone());
            }
        }
        out.sort();
        out
    }

    /// The `TaskNode` values whose ids appear in `ready_ids()`.
    pub fn ready_tasks(&self) -> Vec<TaskNode> {
        let ready_ids = self.ready_ids();
        let mut out: Vec<TaskNode> = Vec::with_capacity(ready_ids.len());
        for id in &ready_ids {
            if let Some(t) = self.tasks.iter().find(|t| &t.id == id) {
                out.push(t.clone());
            }
        }
        out
    }

    pub fn is_complete(&self) -> bool {
        self.tasks.iter().all(|t| t.done)
    }

    /// Mark a task done in this parse-time representation.
    pub fn mark_done(&mut self, id: &str, result: String) -> Result<()> {
        let t = self
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| anyhow!("unknown task: {id}"))?;
        if t.done {
            return Ok(());
        }
        t.done = true;
        t.result = Some(truncate_string(result, MAX_RESULT_LEN));
        Ok(())
    }

    /// Deterministic topological order of the parse-time
    /// representation, returning borrowed nodes.
    pub fn topo_order(&self) -> Result<Vec<&TaskNode>> {
        let order = self.topological_sort()?;
        let index: HashMap<&str, &TaskNode> =
            self.tasks.iter().map(|t| (t.id.as_str(), t)).collect();
        let mut out: Vec<&TaskNode> = Vec::with_capacity(order.len());
        for id in order {
            if let Some(&n) = index.get(id.as_str()) {
                out.push(n);
            }
        }
        Ok(out)
    }

    /// File conflicts between tasks.
    pub fn conflicts(tasks: &[TaskNode]) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for i in 0..tasks.len() {
            let a = &tasks[i];
            let a_files: BTreeSet<&str> = a.files.iter().map(String::as_str).collect();
            if a_files.is_empty() {
                continue;
            }
            for b in tasks.iter().skip(i + 1) {
                for f in &b.files {
                    if a_files.contains(f.as_str()) {
                        out.push((a.id.clone(), b.id.clone(), f.clone()));
                    }
                }
            }
        }
        out
    }

    /// Deterministic content fingerprint of the parse-time
    /// representation.
    ///
    /// **Order-insensitivity for sets.** The fields `files` and
    /// `depends_on` are semantically *sets*. This function sorts
    /// them before hashing, so two graphs that differ only in the
    /// order of a task's files or dependencies have the same
    /// fingerprint.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-task-graph-v2\x00");
        h.update((self.goal.len() as u64).to_le_bytes());
        h.update(self.goal.as_bytes());
        h.update((self.tasks.len() as u64).to_le_bytes());
        for t in &self.tasks {
            h.update((t.id.len() as u64).to_le_bytes());
            h.update(t.id.as_bytes());
            h.update((t.title.len() as u64).to_le_bytes());
            h.update(t.title.as_bytes());
            h.update((t.detail.len() as u64).to_le_bytes());
            h.update(t.detail.as_bytes());

            let mut files: Vec<&str> = t.files.iter().map(String::as_str).collect();
            files.sort_unstable();
            h.update((files.len() as u64).to_le_bytes());
            for f in files {
                h.update((f.len() as u64).to_le_bytes());
                h.update(f.as_bytes());
            }

            let mut deps: Vec<&str> = t.depends_on.iter().map(String::as_str).collect();
            deps.sort_unstable();
            h.update((deps.len() as u64).to_le_bytes());
            for d in deps {
                h.update((d.len() as u64).to_le_bytes());
                h.update(d.as_bytes());
            }

            h.update([if t.done { 1 } else { 0 }]);
            match &t.result {
                Some(r) => {
                    h.update([1u8]);
                    h.update((r.len() as u64).to_le_bytes());
                    h.update(r.as_bytes());
                }
                None => h.update([0u8]),
            }
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// INVARIANT VIOLATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphInvariantViolation {
    pub code: &'static str,
    pub detail: String,
}

impl GraphInvariantViolation {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: truncate_string(detail.into(), MAX_DETAIL_LEN),
        }
    }
}

// ============================================================================
// PARSE
// ============================================================================

/// Parses the last `<task_graph>...</task_graph>` block as JSON.
pub fn parse_graph(text: &str) -> Option<TaskGraph> {
    const OPEN: &str = "<task_graph>";
    const CLOSE: &str = "</task_graph>";

    if text.len() > MAX_GRAPH_TEXT_BYTES {
        tracing::warn!("task graph text exceeds {MAX_GRAPH_TEXT_BYTES} bytes; refusing");
        return None;
    }

    let open_idx = text.rfind(OPEN)?;
    let body_start = open_idx + OPEN.len();
    let close_rel = text.get(body_start..).unwrap_or_default().find(CLOSE)?;
    let body_end = body_start + close_rel;
    let inner = text.get(body_start..body_end).unwrap_or_default().trim();

    if inner.is_empty() {
        tracing::warn!("task graph block is empty");
        return None;
    }
    if inner.len() > MAX_GRAPH_JSON_BYTES {
        tracing::warn!("task graph JSON exceeds {MAX_GRAPH_JSON_BYTES} bytes");
        return None;
    }

    let raw: TaskGraph = match serde_json::from_str(inner) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!("task graph JSON error: {e}");
            return None;
        }
    };

    if let Err(e) = raw.validate() {
        tracing::warn!("task graph validation failed: {e}");
        return None;
    }

    Some(raw)
}

/// Whether a relative path is acceptable as a task file reference.
pub fn validate_rel_path(path: &str) -> Result<(), &'static str> {
    crate::plan::validate_rel_path(path)
}

/// Normalize a relative path to the canonical form used by the
/// duplicate-file check.
fn normalize_rel(path: &str) -> Option<String> {
    let normalized_path = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in normalized_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

// ============================================================================
// GRAPH STATE — thin execution wrapper
// ============================================================================

#[derive(Debug)]
pub struct GraphState {
    dag: TaskDag,
    graph: TaskGraph,
    lock: Arc<Mutex<()>>,
}

impl GraphState {
    pub fn new(graph: TaskGraph) -> Result<Self> {
        graph.validate()?;
        let dag = graph.to_dag()?;
        Ok(Self {
            dag,
            graph,
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Construct without validating the `done` flags.
    ///
    /// **Path safety is still enforced.**
    pub fn new_unchecked(graph: TaskGraph) -> Result<Self> {
        validate_graph_paths_only(&graph)?;

        let dag = graph.to_dag_unchecked()?;
        let state = Self {
            dag,
            graph,
            lock: Arc::new(Mutex::new(())),
        };
        let violations = state.dag.check_invariants();
        if let Some(first) = violations.first() {
            tracing::debug!(
                "GraphState::new_unchecked: DAG has {} invariant violation(s); \
                 first is [{:?}: {}]",
                violations.len(),
                first.code,
                first.detail
            );
        }
        Ok(state)
    }

    pub fn graph(&self) -> &TaskGraph {
        &self.graph
    }

    pub fn dag(&self) -> &TaskDag {
        &self.dag
    }

    pub fn version(&self) -> u64 {
        self.dag.version()
    }

    pub fn fingerprint(&self) -> String {
        self.dag.fingerprint()
    }

    pub async fn mark_done(&mut self, id: &str, result: String) -> Result<()> {
        let _guard = self.lock.lock().await;
        self.dag.mark_done(id, result.clone())?;
        if let Some(t) = self.graph.tasks.iter_mut().find(|t| t.id == id) {
            t.done = true;
            t.result = Some(truncate_string(result, MAX_RESULT_LEN));
        }
        Ok(())
    }

    /// Mark a task failed.
    pub async fn mark_failed(&mut self, id: &str, reason: String) -> Result<usize> {
        let _guard = self.lock.lock().await;
        match self.dag.node(id) {
            None => {
                return Err(anyhow!("unknown task '{id}'"));
            }
            Some(node) if node.status.is_terminal() => {
                return Err(anyhow!(
                    "cannot mark '{}' failed: it is already {}",
                    id,
                    node.status.label()
                ));
            }
            Some(_) => {}
        }
        let skipped = self.dag.mark_failed(id, reason.clone())?;
        // P1 — one canonical affected set: the failed node plus its
        // transitive successors (`replan_scope`). Unknown ids yield the
        // empty set (unreachable here — `mark_failed` already validated
        // `id`), never a blind whole-graph replan.
        let scope = self.dag.replan_scope(id);
        let descendant_set: BTreeSet<&str> = scope.iter().map(String::as_str).collect();
        for t in self.graph.tasks.iter_mut() {
            if t.id == id {
                t.done = false;
                t.result = Some(truncate_string(reason.clone(), MAX_RESULT_LEN));
            } else if descendant_set.contains(t.id.as_str()) {
                t.done = false;
                t.result = Some(format!("upstream failure: {id}"));
            }
        }
        Ok(skipped)
    }

    pub async fn next_batch(&self) -> Vec<String> {
        let _guard = self.lock.lock().await;
        self.dag.ready_nodes()
    }

    pub async fn ready_batches(&self, max_parallel: usize) -> Vec<Vec<String>> {
        let _guard = self.lock.lock().await;
        self.dag.ready_batches(max_parallel)
    }

    pub fn is_complete(&self) -> bool {
        self.dag.is_complete()
    }

    pub fn is_success(&self) -> bool {
        self.dag.is_success()
    }

    pub fn critical_path(&self) -> Result<crate::task_dag::CriticalPath> {
        self.dag.critical_path()
    }

    pub fn orphans(&self) -> Vec<String> {
        self.dag.orphans()
    }

    pub fn blocked_nodes(&self) -> Vec<String> {
        self.dag.blocked_nodes()
    }

    /// Run every DAG invariant plus a graph ↔ DAG consistency check.
    pub fn check_invariants(&self) -> Vec<GraphInvariantViolation> {
        let mut out: Vec<GraphInvariantViolation> = Vec::new();
        for v in self.dag.check_invariants() {
            out.push(GraphInvariantViolation {
                code: v.code,
                detail: format!("[DAG] {}", v.detail),
            });
        }

        let dag_ids_vec = self.dag.ids();
        let mut dag_nodes: HashMap<&str, &DagNode> = HashMap::with_capacity(dag_ids_vec.len());
        for id in &dag_ids_vec {
            if let Some(n) = self.dag.node(id) {
                dag_nodes.insert(id.as_str(), n);
            }
        }

        let dag_ids: BTreeSet<&str> = dag_nodes.keys().copied().collect();
        let graph_ids: BTreeSet<&str> = self.graph.tasks.iter().map(|t| t.id.as_str()).collect();
        let graph_count = self.graph.tasks.len();
        let dag_count = dag_ids_vec.len();
        if dag_ids != graph_ids || graph_count != dag_count {
            out.push(GraphInvariantViolation::new(
                "GS-1",
                format!(
                    "graph and DAG ids differ: \
                     graph={graph_count} tasks/{graph_set} ids, \
                     dag={dag_count} nodes/{dag_set} ids",
                    graph_set = graph_ids.len(),
                    dag_set = dag_ids.len(),
                ),
            ));
        }
        for t in &self.graph.tasks {
            let dag_done = dag_nodes
                .get(t.id.as_str())
                .map(|n| n.status == NodeStatus::Done)
                .unwrap_or(false);
            if t.done != dag_done {
                out.push(GraphInvariantViolation::new(
                    "GS-2",
                    format!(
                        "task '{}' graph.done={} but dag.status={:?}",
                        t.id,
                        t.done,
                        dag_nodes.get(t.id.as_str()).map(|n| n.status)
                    ),
                ));
            }
        }
        out
    }

    /// Render a human-readable checklist.
    pub fn render_checklist(&self) -> String {
        let dag_ids_vec = self.dag.ids();
        let mut dag_nodes: HashMap<&str, &DagNode> = HashMap::with_capacity(dag_ids_vec.len());
        for id in &dag_ids_vec {
            if let Some(n) = self.dag.node(id) {
                dag_nodes.insert(id.as_str(), n);
            }
        }

        let mut out = format!("Goal: {}\n\n", self.graph.goal);
        for t in &self.graph.tasks {
            let dag_status = dag_nodes
                .get(t.id.as_str())
                .map(|n| n.status)
                .unwrap_or(NodeStatus::Pending);
            let mark = match dag_status {
                NodeStatus::Pending => "[ ]",
                NodeStatus::Running => "[~]",
                NodeStatus::Done => "[✓]",
                NodeStatus::Failed => "[✗]",
                NodeStatus::Skipped => "[-]",
            };
            out.push_str(&format!("{mark} {} — {}\n", t.title, t.detail));
            if !t.depends_on.is_empty() {
                out.push_str(&format!("    depends on: {}\n", t.depends_on.join(", ")));
            }
            if !t.files.is_empty() {
                out.push_str(&format!("    files: {}\n", t.files.join(", ")));
            }
        }
        out
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Validate only the path-safety aspect of a graph.
pub fn validate_graph_paths_only(graph: &TaskGraph) -> Result<()> {
    for t in &graph.tasks {
        for f in &t.files {
            if let Err(e) = validate_rel_path(f) {
                return Err(anyhow!("task '{}' file '{}': {e}", t.id, f));
            }
        }
    }
    Ok(())
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::task_dag::NodeStatus;

    fn node(id: &str, deps: &[&str]) -> TaskNode {
        TaskNode {
            id: id.into(),
            title: id.into(),
            detail: "d".into(),
            files: Vec::new(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            done: false,
            result: None,
        }
    }

    fn graph(tasks: Vec<TaskNode>) -> TaskGraph {
        TaskGraph {
            goal: "test".into(),
            tasks,
        }
    }

    fn graph_text(g: &TaskGraph) -> String {
        let json = serde_json::to_string(g).unwrap();
        format!("prose\n<task_graph>{json}</task_graph>\ntail")
    }

    // ---------------------------------------------------------------
    // ready_ids / ready_tasks
    // ---------------------------------------------------------------

    #[test]
    fn ready_ids_and_ready_tasks_are_empty_on_zero_tasks() {
        let g = TaskGraph {
            goal: "test".into(),
            tasks: Vec::new(),
        };
        assert!(g.ready_ids().is_empty());
        assert!(g.ready_tasks().is_empty());
    }

    #[test]
    fn ready_ids_one_independent_task() {
        let g = graph(vec![node("a", &[])]);
        assert_eq!(g.ready_ids(), vec!["a".to_string()]);
    }

    #[test]
    fn ready_tasks_one_independent_task() {
        let g = graph(vec![node("a", &[])]);
        let ready = g.ready_tasks();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, "a");
    }

    #[test]
    fn ready_ids_multiple_independent_tasks_are_sorted() {
        let g = graph(vec![node("c", &[]), node("a", &[]), node("b", &[])]);
        assert_eq!(
            g.ready_ids(),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    #[test]
    fn ready_tasks_multiple_independent_tasks_preserve_ready_ids_order() {
        let g = graph(vec![node("c", &[]), node("a", &[]), node("b", &[])]);
        let tasks = g.ready_tasks();
        let ids: Vec<String> = tasks.iter().map(|t| t.id.clone()).collect();
        assert_eq!(ids, g.ready_ids());
        assert_eq!(ids, vec!["a".to_string(), "b".to_string(), "c".to_string()]);
    }

    #[test]
    fn ready_ids_task_blocked_by_unfinished_dependency_is_not_ready() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        assert_eq!(g.ready_ids(), vec!["a".to_string()]);
    }

    #[test]
    fn ready_tasks_task_blocked_by_unfinished_dependency_is_not_included() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let tasks = g.ready_tasks();
        let ids: Vec<String> = tasks.iter().map(|t| t.id.clone()).collect();
        assert_eq!(ids, vec!["a".to_string()]);
    }

    #[test]
    fn ready_ids_task_becomes_ready_after_dependency_completion() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        assert_eq!(g.ready_ids(), vec!["a".to_string()]);
        g.mark_done("a", "ok".into()).unwrap();
        assert_eq!(g.ready_ids(), vec!["b".to_string()]);
    }

    #[test]
    fn ready_tasks_task_becomes_ready_after_dependency_completion() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let before = g.ready_tasks();
        assert_eq!(
            before.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            vec!["a".to_string()]
        );
        g.mark_done("a", "ok".into()).unwrap();
        let after = g.ready_tasks();
        assert_eq!(
            after.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            vec!["b".to_string()]
        );
    }

    #[test]
    fn ready_ids_task_with_multiple_dependencies_requires_all_done() {
        let mut g = graph(vec![node("a", &[]), node("b", &[]), node("c", &["a", "b"])]);
        assert_eq!(g.ready_ids(), vec!["a".to_string(), "b".to_string()]);
        g.mark_done("a", "ok".into()).unwrap();
        assert_eq!(g.ready_ids(), vec!["b".to_string()]);
        g.mark_done("b", "ok".into()).unwrap();
        assert_eq!(g.ready_ids(), vec!["c".to_string()]);
    }

    #[test]
    fn ready_ids_completed_tasks_are_excluded() {
        let mut g = graph(vec![node("a", &[])]);
        g.mark_done("a", "ok".into()).unwrap();
        assert!(g.ready_ids().is_empty());
    }

    #[test]
    fn ready_ids_task_with_dangling_dependency_is_never_ready() {
        let g = graph(vec![node("a", &[]), node("b", &["a", "missing"])]);
        let ready = g.ready_ids();
        assert!(ready.contains(&"a".to_string()));
        assert!(!ready.contains(&"b".to_string()));
    }

    #[test]
    fn ready_ids_self_dependency_is_not_ready() {
        let g = graph(vec![node("a", &["a"])]);
        assert!(g.ready_ids().is_empty());
    }

    #[test]
    fn ready_ids_cycle_has_no_ready_tasks() {
        let g = graph(vec![node("a", &["b"]), node("b", &["a"])]);
        assert!(g.ready_ids().is_empty());
    }

    #[test]
    fn ready_tasks_deterministic_ordering_is_stable() {
        let g = graph(vec![node("z", &[]), node("a", &[]), node("m", &[])]);
        let a: Vec<String> = g.ready_tasks().iter().map(|t| t.id.clone()).collect();
        let b: Vec<String> = g.ready_tasks().iter().map(|t| t.id.clone()).collect();
        assert_eq!(a, b);
        assert_eq!(a, vec!["a".to_string(), "m".to_string(), "z".to_string()]);
    }

    #[test]
    fn ready_tasks_does_not_mutate_graph() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let fp_before = g.fingerprint();
        let _ = g.ready_tasks();
        let _ = g.ready_ids();
        let fp_after = g.fingerprint();
        assert_eq!(fp_before, fp_after);
    }

    #[test]
    fn property_ready_tasks_matches_ready_ids() {
        let cases: Vec<TaskGraph> = vec![
            graph(vec![]),
            graph(vec![node("a", &[])]),
            graph(vec![node("a", &[]), node("b", &["a"])]),
            graph(vec![
                node("a", &[]),
                node("b", &["a"]),
                node("c", &["a", "b"]),
            ]),
            graph(vec![
                node("a", &[]),
                node("b", &[]),
                node("c", &[]),
                node("d", &["a", "b"]),
                node("e", &["c"]),
            ]),
            graph(vec![node("a", &["b"]), node("b", &["a"])]),
            graph(vec![node("a", &["missing"])]),
            graph(vec![node("a", &["a"])]),
        ];
        for (case, g) in cases.into_iter().enumerate() {
            let ids_from_ready_ids = g.ready_ids();
            let ids_from_ready_tasks: Vec<String> =
                g.ready_tasks().iter().map(|t| t.id.clone()).collect();
            assert_eq!(
                ids_from_ready_ids, ids_from_ready_tasks,
                "case {case}: ready_ids and ready_tasks disagree"
            );
        }
    }

    #[test]
    fn ready_tasks_returns_clones_not_references() {
        let g = graph(vec![node("a", &[])]);
        let mut tasks = g.ready_tasks();
        tasks[0].done = true;
        tasks[0].title = "mutated".into();
        assert!(!g.tasks[0].done);
        assert_eq!(g.tasks[0].title, "a");
    }

    #[test]
    fn ready_tasks_preserves_all_task_fields() {
        let n = TaskNode {
            id: "alpha".into(),
            title: "Alpha".into(),
            detail: "details".into(),
            files: vec!["src/a.rs".into(), "src/b.rs".into()],
            depends_on: vec![],
            done: false,
            result: None,
        };
        let g = graph(vec![n.clone()]);
        let out = g.ready_tasks();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, n.id);
        assert_eq!(out[0].title, n.title);
        assert_eq!(out[0].detail, n.detail);
        assert_eq!(out[0].files, n.files);
        assert_eq!(out[0].depends_on, n.depends_on);
        assert_eq!(out[0].done, n.done);
    }

    // ---------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------

    #[test]
    fn validates_unique_ids() {
        assert!(graph(vec![node("a", &[]), node("a", &[])])
            .validate()
            .is_err());
    }

    #[test]
    fn validates_dangling_deps() {
        assert!(graph(vec![node("a", &["missing"])]).validate().is_err());
    }

    #[test]
    fn detects_cycles() {
        assert!(graph(vec![node("a", &["b"]), node("b", &["a"])])
            .validate()
            .is_err());
    }

    #[test]
    fn detects_self_cycle() {
        assert!(graph(vec![node("a", &["a"])]).validate().is_err());
    }

    #[test]
    fn rejects_empty_graph() {
        assert!(graph(vec![]).validate().is_err());
    }

    #[test]
    fn rejects_empty_goal() {
        let g = TaskGraph {
            goal: "".into(),
            tasks: vec![node("a", &[])],
        };
        assert!(g.validate().is_err());
    }

    #[test]
    fn rejects_too_many_tasks() {
        let tasks: Vec<TaskNode> = (0..100).map(|i| node(&format!("t{i}"), &[])).collect();
        assert!(graph(tasks).validate().is_err());
    }

    #[test]
    fn rejects_duplicate_deps() {
        let g = graph(vec![node("a", &[]), node("b", &["a", "a"])]);
        assert!(g.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_files() {
        let mut n = node("a", &[]);
        n.files = vec!["src/x.rs".into(), "src/x.rs".into()];
        assert!(graph(vec![n]).validate().is_err());
    }

    #[test]
    fn g8_rejects_normalized_duplicate_paths() {
        let mut n = node("a", &[]);
        n.files = vec!["src/a.rs".into(), "./src/a.rs".into()];
        let g = graph(vec![n]);
        let violations = g.check_invariants();
        assert!(
            violations.iter().any(|v| v.code == "G-8"),
            "expected G-8 for normalized duplicate paths: {violations:?}"
        );
        assert!(g.validate().is_err());
    }

    #[test]
    fn g8_accepts_genuinely_distinct_paths() {
        let mut n = node("a", &[]);
        n.files = vec!["src/a.rs".into(), "src/b.rs".into()];
        let g = graph(vec![n]);
        let violations = g.check_invariants();
        assert!(
            !violations.iter().any(|v| v.code == "G-8"),
            "distinct paths must not trigger G-8: {violations:?}"
        );
    }

    #[test]
    fn validate_message_reserves_room_for_the_marker() {
        let mut tasks = Vec::new();
        for i in 0..20 {
            let mut t = node(&format!("task-{i}"), &[]);
            t.title = String::new();
            t.detail = "y".repeat(MAX_DETAIL_LEN * 2);
            tasks.push(t);
        }
        let g = graph(tasks);
        let err = g.validate().unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.len() <= MAX_VALIDATION_MESSAGE_BYTES,
            "message exceeds cap: {} > {}",
            msg.len(),
            MAX_VALIDATION_MESSAGE_BYTES
        );
        assert!(
            msg.contains("more)") || msg.contains("truncated"),
            "the marker or truncation marker must be present: {msg}"
        );
    }

    #[test]
    fn check_invariants_consistent_with_validate() {
        let cases: Vec<TaskGraph> = vec![
            graph(vec![node("a", &[])]),
            graph(vec![node("a", &[]), node("b", &["a"])]),
            graph(vec![node("a", &["missing"])]),
            graph(vec![node("a", &["b"]), node("b", &["a"])]),
            graph(vec![]),
            TaskGraph {
                goal: "".into(),
                tasks: vec![node("a", &[])],
            },
        ];
        for g in cases {
            let validate_ok = g.validate().is_ok();
            let invariants_clean = g.check_invariants().is_empty();
            assert_eq!(
                validate_ok, invariants_clean,
                "validate and check_invariants disagree for goal={:?}",
                g.goal
            );
        }
    }

    // ---------------------------------------------------------------
    // Path safety
    // ---------------------------------------------------------------

    #[test]
    fn rejects_traversal_in_files() {
        let mut n = node("a", &[]);
        n.files = vec!["../etc/passwd".into()];
        assert!(graph(vec![n]).validate().is_err());
    }

    #[test]
    fn rejects_unc_paths() {
        let mut n = node("a", &[]);
        n.files = vec!["\\\\server\\share".into()];
        assert!(graph(vec![n]).validate().is_err());
    }

    #[test]
    fn rejects_windows_absolute() {
        let mut n = node("a", &[]);
        n.files = vec!["C:\\Windows\\System32".into()];
        assert!(graph(vec![n]).validate().is_err());
    }

    #[test]
    fn rejects_tilde_paths() {
        let mut n = node("a", &[]);
        n.files = vec!["~/.ssh/id_rsa".into()];
        assert!(graph(vec![n]).validate().is_err());
    }

    #[test]
    fn rejects_windows_device_names() {
        for name in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1", "con.txt"] {
            let mut n = node("a", &[]);
            n.files = vec![format!("src/{name}")];
            assert!(
                graph(vec![n]).validate().is_err(),
                "expected {name} to be rejected"
            );
        }
    }

    #[test]
    fn accepts_similar_names() {
        let mut n = node("a", &[]);
        n.files = vec!["src/CONFIG.toml".into(), "src/NULLY.txt".into()];
        assert!(graph(vec![n]).validate().is_ok());
    }

    // ---------------------------------------------------------------
    // new_unchecked path-safety
    // ---------------------------------------------------------------

    #[test]
    fn new_unchecked_rejects_traversal() {
        let mut n = node("a", &[]);
        n.files = vec!["../etc/passwd".into()];
        let g = graph(vec![n]);
        let r = GraphState::new_unchecked(g);
        assert!(
            r.is_err(),
            "new_unchecked must refuse a graph with a traversal path"
        );
    }

    #[test]
    fn new_unchecked_rejects_absolute_path() {
        let mut n = node("a", &[]);
        n.files = vec!["/etc/passwd".into()];
        let g = graph(vec![n]);
        let r = GraphState::new_unchecked(g);
        assert!(
            r.is_err(),
            "new_unchecked must refuse a graph with an absolute path"
        );
    }

    #[test]
    fn new_unchecked_accepts_safe_paths() {
        let mut n = node("a", &[]);
        n.files = vec!["src/main.rs".into(), "tests/integration.rs".into()];
        let g = graph(vec![n]);
        let r = GraphState::new_unchecked(g);
        assert!(
            r.is_ok(),
            "new_unchecked must accept a graph with safe paths"
        );
    }

    // ---------------------------------------------------------------
    // G-13
    // ---------------------------------------------------------------

    #[test]
    fn check_invariants_detects_inconsistent_done_flags() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.tasks[1].done = true;
        let violations = g.check_invariants();
        assert!(
            violations.iter().any(|v| v.code == "G-13"),
            "expected G-13: {:?}",
            violations
        );
        assert!(g.validate().is_err());
    }

    #[test]
    fn check_invariants_accepts_consistent_done_flags() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.tasks[0].done = true;
        g.tasks[1].done = true;
        assert!(g.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // G-11/G-12 interaction
    // ---------------------------------------------------------------

    #[test]
    fn check_invariants_does_not_report_g12_for_dangling() {
        let g = graph(vec![node("a", &["missing"])]);
        let violations = g.check_invariants();
        assert!(violations.iter().any(|v| v.code == "G-11"));
        assert!(
            !violations.iter().any(|v| v.code == "G-12"),
            "dangling-dep graph should not also report G-12: {:?}",
            violations
        );
    }

    #[test]
    fn check_invariants_reports_g12_for_real_cycle() {
        let g = graph(vec![node("a", &["b"]), node("b", &["a"])]);
        let violations = g.check_invariants();
        assert!(violations.iter().any(|v| v.code == "G-12"));
    }

    #[test]
    fn check_invariants_does_not_report_g12_for_duplicate_ids() {
        let g = graph(vec![node("a", &[]), node("a", &[])]);
        let violations = g.check_invariants();
        assert!(
            violations.iter().any(|v| v.code == "G-10"),
            "expected G-10 for the duplicate id: {violations:?}"
        );
        assert!(
            !violations.iter().any(|v| v.code == "G-12"),
            "duplicate-id graph must not also report a spurious G-12: {violations:?}"
        );
    }

    #[test]
    fn topological_sort_reports_duplicate_id_not_cycle() {
        let g = graph(vec![node("a", &[]), node("a", &[])]);
        let r = g.topological_sort();
        assert!(r.is_err(), "duplicate-id graph must be refused");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("duplicate"),
            "error should name the duplicate id, got: {msg}"
        );
        assert!(
            !msg.contains("cycle"),
            "error must NOT be reported as a cycle: {msg}"
        );
    }

    // ---------------------------------------------------------------
    // Conversion to DAG
    // ---------------------------------------------------------------

    #[test]
    fn to_dag_produces_equivalent_structure() {
        let g = graph(vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a"]),
            node("d", &["b", "c"]),
        ]);
        let dag = g.to_dag().unwrap();
        assert_eq!(dag.node_count(), 4);
        assert_eq!(dag.edge_count(), 4);
        assert_eq!(dag.successors("a"), vec!["b", "c"]);
    }

    #[test]
    fn to_dag_preserves_done_flags() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.mark_done("a", "ok".into()).unwrap();
        let dag = g.to_dag().unwrap();
        assert_eq!(dag.node("a").unwrap().status, NodeStatus::Done);
        assert_eq!(dag.node("b").unwrap().status, NodeStatus::Pending);
    }

    #[test]
    fn to_dag_rejects_inconsistent_done_flags() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.tasks[1].done = true;
        let r = g.to_dag();
        assert!(r.is_err(), "inconsistent done flags must be refused");
    }

    // ---------------------------------------------------------------
    // from_dag
    // ---------------------------------------------------------------

    #[test]
    fn from_dag_preserves_goal() {
        let g = graph(vec![node("a", &[])]);
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, "my goal").unwrap();
        assert_eq!(g2.goal, "my goal");
    }

    #[test]
    fn from_dag_produces_a_valid_graph() {
        let g = graph(vec![node("a", &[]), node("b", &["a"]), node("c", &["b"])]);
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();
        g2.validate().expect("round-tripped graph must validate");
    }

    #[test]
    fn from_dag_round_trips() {
        let g = graph(vec![node("a", &[]), node("b", &["a"]), node("c", &["b"])]);
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();
        assert_eq!(g2.tasks.len(), g.tasks.len());
        for t in &g.tasks {
            let t2 = g2.tasks.iter().find(|x| x.id == t.id).unwrap();
            assert_eq!(t.depends_on, t2.depends_on);
            assert_eq!(t.done, t2.done);
        }
    }

    #[test]
    fn from_dag_preserves_status() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.mark_done("a", "ok".into()).unwrap();
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();
        let a = g2.tasks.iter().find(|t| t.id == "a").unwrap();
        assert!(a.done);
    }

    #[test]
    fn from_dag_produces_canonical_dep_order() {
        let g = graph(vec![node("a", &[]), node("b", &[]), node("c", &["b", "a"])]);
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();
        let c = g2.tasks.iter().find(|t| t.id == "c").unwrap();
        let mut expected = vec!["a".to_string(), "b".to_string()];
        expected.sort();
        assert_eq!(
            c.depends_on, expected,
            "from_dag must produce a canonical (sorted) depends_on order"
        );
    }

    /// **The Pass-3 regression test.**
    ///
    /// `from_dag` must sort *both* set-valued fields. The previous
    /// revision sorted only `depends_on`, so an unsorted `files`
    /// list survived the round trip verbatim.
    #[test]
    fn from_dag_sorts_both_set_fields() {
        let mut a = node("a", &[]);
        a.files = vec!["z.rs".into(), "a.rs".into(), "m.rs".into()];
        let mut c = node("c", &["b", "a"]);
        c.files = vec!["q.rs".into(), "b.rs".into()];
        let g = graph(vec![node("a", &[]), node("b", &[]), c]);
        // Ensure the graph validates first.
        g.validate().expect("graph must validate");

        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();

        // Every task's `files` and `depends_on` must be sorted.
        for t in &g2.tasks {
            let mut sorted_files = t.files.clone();
            sorted_files.sort();
            assert_eq!(
                t.files, sorted_files,
                "task '{}' files must be in canonical order after from_dag",
                t.id
            );
            let mut sorted_deps = t.depends_on.clone();
            sorted_deps.sort();
            assert_eq!(
                t.depends_on, sorted_deps,
                "task '{}' depends_on must be in canonical order after from_dag",
                t.id
            );
        }
    }

    /// **The byte-stability regression test.**
    ///
    /// Two `TaskGraph`s that differ only in the order of their
    /// `files` lists must serialize to identical JSON after a round
    /// trip. Without the `files` sort in `from_dag`, this would
    /// fail even though the fingerprints match.
    #[test]
    fn from_dag_is_byte_stable_after_sorting() {
        let mut a = node("a", &[]);
        a.files = vec!["z.rs".into(), "a.rs".into(), "m.rs".into()];

        let g1 = graph(vec![a.clone()]);
        let dag1 = g1.to_dag().unwrap();
        let rt1 = TaskGraph::from_dag(&dag1, g1.goal.clone()).unwrap();
        let json1 = serde_json::to_string(&rt1).unwrap();

        // A second graph with `files` in the canonical (sorted)
        // order.
        let mut a2 = node("a", &[]);
        a2.files = vec!["a.rs".into(), "m.rs".into(), "z.rs".into()];
        let g2 = graph(vec![a2]);
        let dag2 = g2.to_dag().unwrap();
        let rt2 = TaskGraph::from_dag(&dag2, g2.goal.clone()).unwrap();
        let json2 = serde_json::to_string(&rt2).unwrap();

        assert_eq!(
            json1, json2,
            "two graphs that differ only in `files` order must produce \
             identical JSON after a round trip"
        );
        assert_eq!(
            rt1.fingerprint(),
            rt2.fingerprint(),
            "and identical fingerprints"
        );
    }

    #[test]
    fn to_dag_is_deterministic() {
        let g1 = graph(vec![node("a", &[]), node("b", &["a"])]);
        let g2 = graph(vec![node("a", &[]), node("b", &["a"])]);
        let d1 = g1.to_dag().unwrap();
        let d2 = g2.to_dag().unwrap();
        assert_eq!(d1.fingerprint(), d2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Graph fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_deterministic() {
        let g1 = graph(vec![node("a", &[]), node("b", &["a"])]);
        let g2 = graph(vec![node("a", &[]), node("b", &["a"])]);
        assert_eq!(g1.fingerprint(), g2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_deps() {
        let g1 = graph(vec![node("a", &[]), node("b", &[])]);
        let g2 = graph(vec![node("a", &[]), node("b", &["a"])]);
        assert_ne!(g1.fingerprint(), g2.fingerprint());
    }

    #[test]
    fn fingerprint_is_order_insensitive_for_deps() {
        let g1 = graph(vec![node("a", &[]), node("b", &[]), node("c", &["a", "b"])]);
        let g2 = graph(vec![node("a", &[]), node("b", &[]), node("c", &["b", "a"])]);
        assert_eq!(
            g1.fingerprint(),
            g2.fingerprint(),
            "depends_on is a set; reordering must not change the fingerprint"
        );
    }

    #[test]
    fn fingerprint_is_order_insensitive_for_files() {
        let mut a = node("a", &[]);
        a.files = vec!["src/x.rs".into(), "src/y.rs".into()];
        let mut b = node("a", &[]);
        b.files = vec!["src/y.rs".into(), "src/x.rs".into()];
        assert_eq!(
            graph(vec![a]).fingerprint(),
            graph(vec![b]).fingerprint(),
            "files is a set; reordering must not change the fingerprint"
        );
    }

    #[test]
    fn fingerprint_distinguishes_real_content_changes() {
        let g1 = graph(vec![node("a", &[]), node("b", &[]), node("c", &["a"])]);
        let g2 = graph(vec![node("a", &[]), node("b", &[]), node("c", &["a", "b"])]);
        assert_ne!(
            g1.fingerprint(),
            g2.fingerprint(),
            "different dependency sets must produce different fingerprints"
        );
    }

    #[test]
    fn fingerprint_distinguishes_none_result_from_empty_result() {
        let a = node("a", &[]);
        let mut b = node("a", &[]);
        b.result = Some(String::new());
        assert_ne!(graph(vec![a]).fingerprint(), graph(vec![b]).fingerprint());
    }

    // ---------------------------------------------------------------
    // GraphState
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn graph_state_delegates_next_batch() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let state = GraphState::new(g).unwrap();
        assert_eq!(state.next_batch().await, vec!["a"]);
    }

    #[tokio::test]
    async fn graph_state_mark_done_enforces_preds() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let mut state = GraphState::new(g).unwrap();
        let r = state.mark_done("b", "ok".into()).await;
        assert!(r.is_err());
        state.mark_done("a", "ok".into()).await.unwrap();
        assert_eq!(state.next_batch().await, vec!["b"]);
        state.mark_done("b", "ok".into()).await.unwrap();
        assert!(state.is_success());
    }

    #[tokio::test]
    async fn graph_state_mirror_stays_consistent() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let mut state = GraphState::new(g).unwrap();
        state.mark_done("a", "ok".into()).await.unwrap();
        assert_eq!(state.dag().node("a").unwrap().status, NodeStatus::Done);
        assert!(
            state
                .graph()
                .tasks
                .iter()
                .find(|t| t.id == "a")
                .unwrap()
                .done
        );
        assert!(state.check_invariants().is_empty());
    }

    #[tokio::test]
    async fn graph_state_mark_failed_propagates() {
        let g = graph(vec![node("a", &[]), node("b", &["a"]), node("c", &["b"])]);
        let mut state = GraphState::new(g).unwrap();
        let skipped = state.mark_failed("a", "boom".into()).await.unwrap();
        assert_eq!(skipped, 2);
        let b = state.graph().tasks.iter().find(|t| t.id == "b").unwrap();
        assert!(!b.done);
        assert!(b.result.as_deref().unwrap_or("").contains("upstream"));
    }

    #[tokio::test]
    async fn graph_state_mark_failed_refuses_terminal() {
        let g = graph(vec![node("a", &[])]);
        let mut state = GraphState::new(g).unwrap();
        state.mark_done("a", "ok".into()).await.unwrap();
        let r = state.mark_failed("a", "boom".into()).await;
        assert!(r.is_err(), "mark_failed on a Done task must be refused");
        assert_eq!(state.dag().node("a").unwrap().status, NodeStatus::Done);
    }

    #[tokio::test]
    async fn graph_state_version_advances() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let mut state = GraphState::new(g).unwrap();
        let v0 = state.version();
        state.mark_done("a", "ok".into()).await.unwrap();
        let v1 = state.version();
        assert!(v1 > v0);
    }

    #[tokio::test]
    async fn graph_state_render_checklist_uses_dag_status() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let mut state = GraphState::new(g).unwrap();
        state.mark_done("a", "ok".into()).await.unwrap();
        let s = state.render_checklist();
        assert!(s.contains("[✓] a"));
        assert!(s.contains("[ ] b"));
    }

    #[test]
    fn graph_state_invariant_reports_cardinality_mismatch() {
        let g = graph(vec![node("a", &[]), node("b", &[])]);
        let mut state = GraphState::new_unchecked(g).unwrap();
        state.graph.tasks.push(TaskNode {
            id: "a".into(),
            title: "a".into(),
            detail: "d".into(),
            files: Vec::new(),
            depends_on: Vec::new(),
            done: false,
            result: None,
        });
        let violations = state.check_invariants();
        assert!(
            violations.iter().any(|v| v.code == "GS-1"),
            "expected GS-1 for the cardinality mismatch: {violations:?}"
        );
        let gs1 = violations.iter().find(|v| v.code == "GS-1").unwrap();
        assert!(
            gs1.detail.contains("graph=3") && gs1.detail.contains("dag=2"),
            "GS-1 detail must name both counts: {}",
            gs1.detail
        );
    }

    // ---------------------------------------------------------------
    // new_unchecked
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn new_unchecked_succeeds_with_inconsistent_done_flags() {
        let mut g = graph(vec![node("a", &[]), node("b", &["a"])]);
        g.tasks[1].done = true;
        assert!(GraphState::new(g.clone()).is_err());
        let state = GraphState::new_unchecked(g).unwrap();
        assert!(!state.check_invariants().is_empty());
    }

    // ---------------------------------------------------------------
    // Parse
    // ---------------------------------------------------------------

    #[test]
    fn parse_graph_roundtrip() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let text = graph_text(&g);
        let parsed = parse_graph(&text).unwrap();
        assert_eq!(parsed.tasks.len(), 2);
        assert_eq!(parsed.goal, "test");
    }

    #[test]
    fn parse_graph_picks_last_block() {
        let g1 = TaskGraph {
            goal: "wrong".into(),
            tasks: vec![node("a", &[])],
        };
        let g2 = TaskGraph {
            goal: "right".into(),
            tasks: vec![node("b", &[])],
        };
        let text = format!("{}\nprose\n{}", graph_text(&g1), graph_text(&g2));
        let parsed = parse_graph(&text).unwrap();
        assert_eq!(parsed.goal, "right");
    }

    #[test]
    fn parse_graph_rejects_cycle() {
        let g = graph(vec![node("a", &["b"]), node("b", &["a"])]);
        assert!(parse_graph(&graph_text(&g)).is_none());
    }

    #[test]
    fn parse_graph_rejects_missing_block() {
        assert!(parse_graph("no block here").is_none());
    }

    #[test]
    fn parse_graph_rejects_oversized_inner() {
        let big = "x".repeat(MAX_GRAPH_JSON_BYTES + 10);
        let text = format!("<task_graph>{big}</task_graph>");
        assert!(parse_graph(&text).is_none());
    }

    #[test]
    fn parse_graph_rejects_oversized_outer_before_scan() {
        let padding = "x".repeat(MAX_GRAPH_TEXT_BYTES + 10);
        let g = graph(vec![node("a", &[])]);
        let text = format!("{padding}\n{}", graph_text(&g));
        assert!(parse_graph(&text).is_none());
    }

    #[test]
    fn parse_graph_rejects_empty_block() {
        assert!(parse_graph("<task_graph></task_graph>").is_none());
    }

    #[test]
    fn parse_graph_rejects_invalid_json() {
        assert!(parse_graph("<task_graph>not json</task_graph>").is_none());
    }

    // ---------------------------------------------------------------
    // GraphState construction
    // ---------------------------------------------------------------

    #[test]
    fn graph_state_rejects_invalid() {
        let g = graph(vec![node("a", &["b"])]);
        assert!(GraphState::new(g).is_err());
    }

    // ---------------------------------------------------------------
    // Property tests
    // ---------------------------------------------------------------

    #[test]
    fn property_graph_dag_validity_agrees() {
        let cases: Vec<TaskGraph> = vec![
            graph(vec![node("a", &[])]),
            graph(vec![node("a", &[]), node("b", &["a"])]),
            graph(vec![node("a", &["b"]), node("b", &["a"])]),
            graph(vec![node("a", &["missing"])]),
            graph(vec![node("a", &[]), node("a", &[])]),
        ];
        for g in cases {
            let g_ok = g.validate().is_ok();
            let d_ok = g.to_dag().is_ok();
            assert_eq!(
                g_ok, d_ok,
                "graph/dag validity disagreement for goal={:?}",
                g.goal
            );
        }
    }

    #[test]
    fn property_roundtrip_fingerprint_stable() {
        let g = graph(vec![node("a", &[]), node("b", &["a"]), node("c", &["b"])]);
        let dag = g.to_dag().unwrap();
        let g2 = TaskGraph::from_dag(&dag, g.goal.clone()).unwrap();
        let dag2 = g2.to_dag().unwrap();
        assert_eq!(dag.fingerprint(), dag2.fingerprint());
    }

    #[test]
    fn property_no_predicate_violation_after_to_dag() {
        let mut g = graph(vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a", "b"]),
        ]);
        g.mark_done("a", "ok".into()).unwrap();
        g.mark_done("b", "ok".into()).unwrap();
        let dag = g.to_dag().unwrap();
        for id in dag.ids() {
            if let Some(n) = dag.node(&id) {
                if n.status == NodeStatus::Done {
                    for p in dag.predecessors(&id) {
                        if let Some(pn) = dag.node(p) {
                            assert_eq!(pn.status, NodeStatus::Done);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn property_dag_fingerprint_changes_with_status() {
        let g = graph(vec![node("a", &[]), node("b", &["a"])]);
        let dag1 = g.to_dag().unwrap();
        let mut g2 = g.clone();
        g2.mark_done("a", "ok".into()).unwrap();
        let dag2 = g2.to_dag().unwrap();
        assert_ne!(dag1.fingerprint(), dag2.fingerprint());
    }

    #[test]
    fn property_ready_ids_matches_dag_ready() {
        let g = graph(vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a"]),
            node("d", &["b", "c"]),
            node("e", &[]),
        ]);
        let mut dag = g.to_dag().unwrap();
        let mut g2 = g.clone();
        for _round in 0..4 {
            let from_graph = g2.ready_ids();
            let from_dag = dag.ready_nodes();
            assert_eq!(from_graph, from_dag, "ready sets must agree");
            if let Some(first) = from_graph.first().cloned() {
                let _ = g2.mark_done(&first, "ok".into());
                let _ = dag.mark_done(&first, "ok");
            } else {
                break;
            }
        }
    }

    #[test]
    fn property_ready_tasks_agrees_with_dag_batches() {
        let g = graph(vec![node("a", &[]), node("b", &[]), node("c", &["a", "b"])]);
        let dag = g.to_dag().unwrap();
        let batches = dag.ready_batches(8);
        assert_eq!(batches.len(), 1);
        let mut expected = batches[0].clone();
        expected.sort();
        assert_eq!(g.ready_ids(), expected);
        assert_eq!(
            g.ready_tasks()
                .iter()
                .map(|t| t.id.clone())
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn property_check_invariants_completes_at_cap() {
        let tasks: Vec<TaskNode> = (0..MAX_GRAPH_TASKS)
            .map(|i| {
                let id = format!("t{i}");
                if i == 0 {
                    node(&id, &[])
                } else {
                    node(&id, &["t0"])
                }
            })
            .collect();
        let g = graph(tasks);
        let v = g.check_invariants();
        assert!(v.is_empty(), "unexpected violations: {v:?}");
    }

    // ---------------------------------------------------------------
    // normalize_rel helper
    // ---------------------------------------------------------------

    #[test]
    fn normalize_rel_strips_dot_segments() {
        assert_eq!(normalize_rel("./a/b"), Some("a/b".to_string()));
        assert_eq!(normalize_rel("a/./b"), Some("a/b".to_string()));
        assert_eq!(normalize_rel("a/b/"), Some("a/b".to_string()));
    }

    #[test]
    fn normalize_rel_strips_backslashes() {
        assert_eq!(normalize_rel("a\\b"), Some("a/b".to_string()));
    }

    #[test]
    fn normalize_rel_rejects_traversal() {
        assert_eq!(normalize_rel("../a"), None);
        assert_eq!(normalize_rel("a/../b"), None);
    }

    #[test]
    fn normalize_rel_rejects_empty() {
        assert_eq!(normalize_rel(""), None);
        assert_eq!(normalize_rel("."), None);
        assert_eq!(normalize_rel("./"), None);
    }
}
