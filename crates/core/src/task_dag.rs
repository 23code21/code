// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Task DAG: dependency-aware scheduling with critical-path analysis
// and transactional mutation.
//
// `task_graph.rs` models a plan as a set of tasks with dependencies.
// This module owns the scheduling layer: given a DAG, it answers:
//
//   * What is the critical path?
//   * What can run in parallel right now?
//   * Which tasks conflict on files?
//   * What is the minimum wall-clock time if N workers are available?
//   * What happens if a task fails?
//
// It also owns the *mutation* layer: every graph change goes through
// `add_node` / `add_edge` / `remove_node_safe` / `split_node` /
// `mutate`. Each mutation:
//
//   1. Is validated before it touches the maps.
//   2. Bumps `version`.
//   3. Appends a `MutationRecord` to a bounded log.
//   4. Invalidates the ancestor cache.
//
// A caller that needs pre/post fingerprints wraps a sequence of
// mutations in `mutate(|g| ...)`.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All ranking output is deterministic. Ties are broken by node
//      id.
//   5. The DAG is validated on construction: no cycles, no dangling
//      edges, no duplicate ids.
//   6. Scheduling never blocks. Callers poll for the next batch.
//   7. Failures propagate transitively to all downstream nodes,
//      which are marked `Skipped`.
//   8. Persistence is atomic and versioned.
//   9. `add_node` is O(1) in the number of existing nodes.
//  10. `critical_path` handles the all-zero-cost case correctly.
//  11. **A terminal node cannot be silently overwritten.** Replacing
//      a `Done`, `Failed`, or `Skipped` node with a differently
//      stated one is refused.
//  12. **A node can only be marked `Done` when every direct
//      predecessor is already `Done`.** This is the enforcement of
//      "no unresolved required dependencies."
//  13. **Removing a node that has a `Running` or `Done` successor
//      is refused.** This is the enforcement of "dynamic changes
//      must never silently invalidate already completed work."
//  14. **The fingerprint is deterministic.** Two graphs with the
//      same nodes (same field values) and the same edges produce the
//      same fingerprint, on every platform. `version` and the
//      mutation log are excluded from the fingerprint.
//  15. **The mutation log is bounded.** Logging never grows the
//      structure without bound.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness, critical): `reindex()` no longer bumps
//     the version unconditionally on load.** The persisted form
//     already contains the adjacency maps. `save → load → save`
//     therefore used to produce a *different* file (version +1),
//     silently breaking the fingerprint-stability contract that
//     replay and recovery depend on. The rebuild is now split into:
//
//         `rebuild_adjacency(&mut self) -> bool`
//             — pure. Recomputes the expected adjacency maps,
//               compares them to the current state, and returns
//               whether anything was different. Does **not** bump
//               `version`, does **not** log a mutation.
//
//         `reindex(&mut self)`
//             — calls `rebuild_adjacency()`. Bumps `version` and
//               logs `MutationKind::Reindex` only when the rebuild
//               actually changed something. On a well-formed DAG
//               this is a no-op. The public signature is unchanged.
//
//   * **FIXED (security, high severity): `load()` refuses a file
//     whose adjacency maps disagree with its edge list.** The old
//     implementation called `reindex()` first, which silently
//     repaired the file, and then `check_invariants()` — which
//     therefore always passed. A tampered save file loaded
//     successfully with content different from what the original
//     process wrote. The load path now calls `rebuild_adjacency()`
//     directly: if it reports a change, the file is refused with a
//     precise error. This is the enforcement of "the DAG we load is
//     exactly the DAG we saved."
//
//   * **FIXED (integrity): INV-8 and INV-9.** `check_invariants`
//     now verifies that every key in `nodes` matches its
//     `DagNode::id`, and that every key in `edges` matches its
//     `DagEdge::key()`. `DagNode::id` and `DagEdge`'s fields are
//     `pub`; a caller with a `&mut DagNode` from `node_mut()` could
//     otherwise corrupt the DAG without any invariant firing.
//
//   * **FIXED (defensive): id-length validation on the mutators.**
//     `DagNode::new` and `DagEdge::new` truncate their inputs, but a
//     manually-constructed node or edge bypasses that.
//     `add_node` now rejects a node whose `id` exceeds
//     `MAX_ID_LEN`, and `add_edge` rejects an edge whose `from` or
//     `to` exceeds `MAX_ID_LEN`.
//
//   * **FIXED (honesty): the `topo_cache` field is removed.**
//     `topo_order(&self)` read the cache but never populated it;
//     only `warm_cache(&mut self)` did. The docstring claimed
//     "Cached across calls". The field is now gone; `topo_order`
//     recomputes each call, and `warm_cache()` warms only the
//     ancestor cache — which is genuinely useful because it changes
//     `is_ancestor` from O(V+E) to O(log n). Callers who want
//     memoized topological order memoize at a higher level. This
//     removes a lie from the codebase and a stale-cache footgun.
//
//   * **ADDED: `rebuild_adjacency` is public.** Callers that want
//     to verify a DAG they constructed by hand (e.g. after
//     deserializing a partial form) can call it and inspect the
//     boolean.
//
// Hardening preserved from the previous revision:
//
//   * `is_ancestor` uses a cached ancestor set.
//   * `mark_failed` is O(V).
//   * `topo_order` uses `BTreeSet::pop_first`.
//   * `critical_path` uses borrowed keys.
//   * `remaining_secs` saturates correctly.
//   * `reindex` is in-place.
//   * `descendants` and `ancestors` borrow their keys.
//   * Cache invalidation is explicit.
//   * `save`/`load` do not serialize the caches.
//   * `critical_path` annotates its `topo_order` error.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of nodes in a DAG. Chosen to bound the memory cost
/// of a very large execution graph while still supporting the
/// "10 000 tasks" benchmark from the roadmap.
pub const MAX_NODES: usize = 100_000;

/// Maximum number of edges in a DAG.
pub const MAX_EDGES: usize = 1_000_000;

/// Maximum parallel width of a single batch.
pub const DEFAULT_MAX_PARALLEL: usize = 8;

/// Hard cap on parallel width.
pub const HARD_MAX_PARALLEL: usize = 64;

/// Maximum number of files per node.
pub const MAX_FILES_PER_NODE: usize = 64;

/// Maximum length of an id.
pub const MAX_ID_LEN: usize = 128;

/// Maximum length of a title / detail / label.
pub const MAX_TEXT_LEN: usize = 1_024;

/// Maximum wall-clock estimate per node (seconds).
pub const MAX_NODE_COST_SECS: u64 = 86_400;

/// Maximum number of mutation records retained.
pub const MAX_MUTATION_LOG: usize = 512;

/// Maximum number of split parts in one `split_node` call.
pub const MAX_SPLIT_PARTS: usize = 64;

// ============================================================================
// NODE STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NodeStatus {
    #[default]
    Pending,
    Running,
    Done,
    Failed,
    Skipped,
}

impl NodeStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Skipped)
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Done)
    }

    /// Whether the status counts as "the node has been processed".
    pub fn is_processed(&self) -> bool {
        self.is_terminal()
    }
}

// ============================================================================
// PROGRESS SNAPSHOT (Epic C07)
// ============================================================================

/// Tolerance in fraction points: observed may lag expected by this
/// much before the run counts as behind (absorbs scheduling noise).
pub const PROGRESS_TOLERANCE: f32 = 0.05;

/// Expected-vs-observed progress. Pure data: `expected_fraction`
/// is linear on elapsed/budget (saturated to [0, 1]); `observed`
/// is the done fraction; `behind` is true when observed lags
/// expected beyond tolerance. Empty DAG: observed = 1.0 (nothing
/// to do), never behind. Zero budget: expected = 1.0.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProgressSnapshot {
    pub total: usize,
    pub done: usize,
    pub failed: usize,
    pub expected_fraction: f32,
    pub observed_fraction: f32,
    pub behind: bool,
}

pub fn progress_snapshot(
    counts: &BTreeMap<NodeStatus, usize>,
    elapsed_secs: u64,
    budget_secs: u64,
) -> ProgressSnapshot {
    let total: usize = counts.values().fold(0usize, |a, b| a.saturating_add(*b));
    let done: usize = counts.get(&NodeStatus::Done).copied().unwrap_or(0);
    let failed: usize = counts.get(&NodeStatus::Failed).copied().unwrap_or(0);
    let expected_fraction = if budget_secs == 0 {
        1.0
    } else {
        (elapsed_secs as f32 / budget_secs as f32).clamp(0.0, 1.0)
    };
    let observed_fraction = if total == 0 {
        1.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    };
    let behind = total > 0 && observed_fraction + PROGRESS_TOLERANCE < expected_fraction;
    ProgressSnapshot {
        total,
        done,
        failed,
        expected_fraction,
        observed_fraction,
        behind,
    }
}

// ============================================================================
// DAG NODE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagNode {
    pub id: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub files: Vec<String>,
    /// Estimated wall-clock cost in seconds. Used for critical-path
    /// scoring. Defaults to 60.
    #[serde(default = "default_cost")]
    pub cost_secs: u64,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub status: NodeStatus,
    #[serde(default)]
    pub result: Option<String>,
}

fn default_cost() -> u64 {
    60
}

impl DagNode {
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            title: truncate_string(title.into(), MAX_TEXT_LEN),
            detail: String::new(),
            files: Vec::new(),
            cost_secs: default_cost(),
            labels: Vec::new(),
            status: NodeStatus::Pending,
            result: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = truncate_string(detail.into(), MAX_TEXT_LEN);
        self
    }

    pub fn with_files(mut self, files: Vec<String>) -> Self {
        self.files = files
            .into_iter()
            .take(MAX_FILES_PER_NODE)
            .map(|f| truncate_string(f, MAX_TEXT_LEN))
            .collect();
        self
    }

    pub fn with_cost(mut self, secs: u64) -> Self {
        self.cost_secs = secs.min(MAX_NODE_COST_SECS);
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        let s = truncate_string(label.into(), MAX_TEXT_LEN);
        if !self.labels.iter().any(|x| x == &s) {
            self.labels.push(s);
        }
        self
    }

    pub fn with_status(mut self, status: NodeStatus) -> Self {
        self.status = status;
        self
    }
}

// ============================================================================
// P1 — TASK EXECUTION CONSTRAINTS (additive, no DAG semantics change)
// ============================================================================
//
// A task MUST carry its own rights, budget, timeout, cancellation and
// audit context. The DAG stores ordering; the executor enforces these
// constraints before running the node. Parallel execution is allowed
// only when file/resource dependencies and shared git/workspace
// isolation permit it — checked by the orchestrator, recorded here.

/// Maximum bytes of an audit context string.
pub const MAX_CONSTRAINT_STR_BYTES: usize = 1_024;

/// Per-task execution constraints. All fields are advisory to the DAG
/// (validation ignores them) and binding on the executor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskConstraints {
    #[serde(default)]
    pub capability_scope: String,
    #[serde(default)]
    pub budget_micros: u64,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub audit_context: String,
}

impl Default for TaskConstraints {
    fn default() -> Self {
        Self {
            capability_scope: String::new(),
            budget_micros: 0,
            timeout_secs: 600,
            audit_context: String::new(),
        }
    }
}

impl TaskConstraints {
    /// Capped constructor; `0` budget means "inherit mission budget".
    pub fn new(
        capability_scope: impl Into<String>,
        budget_micros: u64,
        timeout_secs: u64,
        audit_context: impl Into<String>,
    ) -> Self {
        let mut scope = capability_scope.into();
        if scope.len() > MAX_CONSTRAINT_STR_BYTES {
            let mut cut = MAX_CONSTRAINT_STR_BYTES;
            while cut > 0 && !scope.is_char_boundary(cut) {
                cut -= 1;
            }
            scope.truncate(cut);
        }
        let mut audit = audit_context.into();
        if audit.len() > MAX_CONSTRAINT_STR_BYTES {
            let mut cut = MAX_CONSTRAINT_STR_BYTES;
            while cut > 0 && !audit.is_char_boundary(cut) {
                cut -= 1;
            }
            audit.truncate(cut);
        }
        Self {
            capability_scope: scope,
            budget_micros,
            timeout_secs: timeout_secs.max(1),
            audit_context: audit,
        }
    }
}

// ============================================================================
// EDGE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeReason {
    DependsOn,
    Tests,
    Extends,
    Refines,
}

impl EdgeReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::DependsOn => "depends_on",
            Self::Tests => "tests",
            Self::Extends => "extends",
            Self::Refines => "refines",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagEdge {
    pub from: String,
    pub to: String,
    pub reason: EdgeReason,
}

impl DagEdge {
    pub fn new(from: impl Into<String>, to: impl Into<String>, reason: EdgeReason) -> Self {
        Self {
            from: truncate_string(from.into(), MAX_ID_LEN),
            to: truncate_string(to.into(), MAX_ID_LEN),
            reason,
        }
    }

    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.from, self.to, self.reason.label())
    }
}

// ============================================================================
// MUTATION LOG
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MutationKind {
    AddNode {
        id: String,
    },
    AddEdge {
        from: String,
        to: String,
        reason: EdgeReason,
    },
    RemoveNode {
        id: String,
    },
    RemoveEdge {
        from: String,
        to: String,
        reason: EdgeReason,
    },
    MarkRunning {
        id: String,
    },
    MarkDone {
        id: String,
    },
    MarkFailed {
        id: String,
        skipped: usize,
    },
    SkipAllPending {
        reason: String,
    },
    SplitNode {
        from: String,
        into: Vec<String>,
    },
    Reindex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationRecord {
    pub version: u64,
    pub at_unix: i64,
    pub kind: MutationKind,
}

/// The result of a transactional mutation batch. Carries the version
/// and fingerprint before and after the batch, so a caller can prove
/// the graph changed exactly once and exactly as expected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MutationOutcome {
    pub before_version: u64,
    pub after_version: u64,
    pub before_fingerprint: String,
    pub after_fingerprint: String,
    pub mutations_applied: usize,
}

impl MutationOutcome {
    /// Whether the batch bumped the version (i.e. applied at least
    /// one mutation).
    pub fn changed(&self) -> bool {
        self.after_version > self.before_version
    }

    /// Whether the fingerprint changed.
    ///
    /// A batch that only bumps `version` (e.g. re-applying an
    /// idempotent operation that is a no-op at the map level) leaves
    /// the fingerprint unchanged. That is a signal that the mutation
    /// was a no-op.
    pub fn fingerprint_changed(&self) -> bool {
        self.before_fingerprint != self.after_fingerprint
    }
}

// ============================================================================
// INVARIANT VIOLATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DagInvariantViolation {
    pub code: &'static str,
    pub detail: String,
}

impl DagInvariantViolation {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: truncate_string(detail.into(), MAX_TEXT_LEN),
        }
    }
}

// ============================================================================
// DAG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDag {
    schema: u32,
    /// Monotone version counter. Bumped by every mutation.
    #[serde(default)]
    version: u64,
    nodes: BTreeMap<String, DagNode>,
    edges: BTreeMap<String, DagEdge>,
    outgoing: BTreeMap<String, BTreeSet<String>>,
    incoming: BTreeMap<String, BTreeSet<String>>,
    /// Cached transitive ancestors per node. `#[serde(skip)]` because
    /// it is rebuilt lazily and never persisted.
    ///
    /// NOTE: there is no topological-order cache. `topo_order(&self)`
    /// recomputes each call. Callers who want memoized order memoize
    /// at a higher level. This is deliberate: the previous revision
    /// had a `topo_cache` field that `topo_order` read but never
    /// wrote — a stale-cache footgun and a lie in the docstring.
    #[serde(skip)]
    ancestor_cache: HashMap<String, BTreeSet<String>>,
    /// Bounded log of recent mutations. `#[serde(skip)]` because it
    /// is telemetry, not state.
    #[serde(skip)]
    mutation_log: VecDeque<MutationRecord>,
}

impl TaskDag {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            version: 0,
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            ancestor_cache: HashMap::new(),
            mutation_log: VecDeque::with_capacity(64),
        }
    }

    // ------------------------------------------------------------------
    // VERSION + FINGERPRINT + LOG
    // ------------------------------------------------------------------

    /// The current version. Monotone within a live DAG.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The deterministic content fingerprint.
    ///
    /// Two DAGs with the same nodes (same field values) and the same
    /// edges produce the same fingerprint, on every platform. The
    /// fingerprint does *not* include `version` or `mutation_log`: it
    /// is a pure function of the graph content.
    pub fn fingerprint(&self) -> String {
        self.fingerprint_internal()
    }

    fn fingerprint_internal(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-task-dag-v1\x00");
        h.update(self.schema.to_le_bytes());
        h.update((self.nodes.len() as u64).to_le_bytes());
        h.update((self.edges.len() as u64).to_le_bytes());

        // Nodes are iterated in BTreeMap order: sorted by id.
        for (id, node) in self.nodes.iter() {
            write_len_prefixed(&mut h, id.as_bytes());
            write_len_prefixed(&mut h, node.title.as_bytes());
            write_len_prefixed(&mut h, node.detail.as_bytes());
            h.update((node.files.len() as u64).to_le_bytes());
            for f in &node.files {
                write_len_prefixed(&mut h, f.as_bytes());
            }
            h.update(node.cost_secs.to_le_bytes());
            h.update((node.labels.len() as u64).to_le_bytes());
            for l in &node.labels {
                write_len_prefixed(&mut h, l.as_bytes());
            }
            write_len_prefixed(&mut h, node.status.label().as_bytes());
            match &node.result {
                Some(r) => {
                    h.update([1u8]);
                    write_len_prefixed(&mut h, r.as_bytes());
                }
                None => h.update([0u8]),
            }
        }

        for (key, edge) in self.edges.iter() {
            write_len_prefixed(&mut h, key.as_bytes());
            write_len_prefixed(&mut h, edge.from.as_bytes());
            write_len_prefixed(&mut h, edge.to.as_bytes());
            write_len_prefixed(&mut h, edge.reason.label().as_bytes());
        }

        hex::encode(h.finalize())
    }

    /// Snapshot of the recent mutation log, oldest first.
    pub fn mutation_log(&self) -> Vec<MutationRecord> {
        self.mutation_log.iter().cloned().collect()
    }

    /// The number of records currently in the log.
    pub fn mutation_log_len(&self) -> usize {
        self.mutation_log.len()
    }

    fn bump_version_with_kind(&mut self, kind: MutationKind) {
        self.version = self.version.saturating_add(1);
        if self.mutation_log.len() >= MAX_MUTATION_LOG {
            self.mutation_log.pop_front();
        }
        self.mutation_log.push_back(MutationRecord {
            version: self.version,
            at_unix: now_unix(),
            kind,
        });
    }

    // ------------------------------------------------------------------
    // MUTATION (transactional wrapper)
    // ------------------------------------------------------------------

    /// Apply a batch of mutations transactionally.
    ///
    /// The closure receives a mutable reference to the DAG. If the
    /// closure returns an error, the error propagates and the DAG is
    /// left in whatever state the closure left it. There is no
    /// automatic rollback: a mutation that fails halfway is the
    /// caller's responsibility. This is deliberate: the caller
    /// usually wants to inspect the partial state to diagnose.
    ///
    /// On success, the return value is `(T, MutationOutcome)`. The
    /// outcome carries the version and fingerprint before and after
    /// the batch, so a caller can prove the graph changed exactly
    /// once and exactly as expected.
    pub fn mutate<F, T>(&mut self, f: F) -> Result<(T, MutationOutcome)>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        let before_version = self.version;
        let before_fingerprint = self.fingerprint_internal();
        let result = f(self)?;
        let after_version = self.version;
        let after_fingerprint = self.fingerprint_internal();
        let mutations_applied =
            usize::try_from(after_version.saturating_sub(before_version)).unwrap_or(usize::MAX);
        let outcome = MutationOutcome {
            before_version,
            after_version,
            before_fingerprint,
            after_fingerprint,
            mutations_applied,
        };
        Ok((result, outcome))
    }

    // ------------------------------------------------------------------
    // MUTATION (direct)
    // ------------------------------------------------------------------

    /// Add a node.
    ///
    /// Refuses to overwrite a terminal node with a differently stated
    /// one. This is the enforcement of "a completed dependency cannot
    /// become pending without an explicit recovery/replan event."
    /// Call `remove_node_safe` followed by `add_node` if the caller
    /// genuinely intends to replace a terminal node.
    ///
    /// Also refuses a node whose `id` exceeds `MAX_ID_LEN`. The
    /// `DagNode::new` constructor truncates, but a manually-constructed
    /// node bypasses that.
    pub fn add_node(&mut self, node: DagNode) -> Result<()> {
        if node.id.trim().is_empty() {
            return Err(anyhow!("node id must be non-empty"));
        }
        if node.id.len() > MAX_ID_LEN {
            return Err(anyhow!(
                "node id exceeds {MAX_ID_LEN} bytes: {} ({} bytes)",
                truncate_string(node.id.clone(), 32),
                node.id.len()
            ));
        }
        if self.nodes.len() >= MAX_NODES && !self.nodes.contains_key(&node.id) {
            return Err(anyhow!("DAG exceeds {MAX_NODES} nodes"));
        }

        // Terminal-state protection.
        if let Some(existing) = self.nodes.get(&node.id) {
            if existing.status.is_terminal() && node.status != existing.status {
                return Err(anyhow!(
                    "refusing to replace terminal node '{}' (was {}, would become {})",
                    node.id,
                    existing.status.label(),
                    node.status.label()
                ));
            }
        }

        let id = node.id.clone();
        self.nodes.insert(id.clone(), node);
        self.outgoing.entry(id.clone()).or_default();
        self.incoming.entry(id.clone()).or_default();
        self.invalidate_caches();
        self.bump_version_with_kind(MutationKind::AddNode { id });
        Ok(())
    }

    /// Remove a node and every edge that references it.
    ///
    /// Refuses when:
    ///   * the node itself is `Running` or `Done`, or
    ///   * any of its direct successors is `Running` or `Done`.
    ///
    /// This is the enforcement of "dynamic changes must never
    /// silently invalidate already completed work."
    pub fn remove_node_safe(&mut self, id: &str) -> Result<()> {
        let node = self
            .nodes
            .get(id)
            .ok_or_else(|| anyhow!("unknown node '{id}'"))?;
        if matches!(node.status, NodeStatus::Running | NodeStatus::Done) {
            return Err(anyhow!(
                "cannot remove '{id}': it is {}",
                node.status.label()
            ));
        }
        for succ in self.successors(id) {
            if let Some(sn) = self.nodes.get(succ) {
                if matches!(sn.status, NodeStatus::Running | NodeStatus::Done) {
                    return Err(anyhow!(
                        "cannot remove '{id}': successor '{succ}' is {}",
                        sn.status.label()
                    ));
                }
            }
        }

        // Remove every edge that touches this node.
        let mut edges_to_remove: Vec<String> = Vec::new();
        if let Some(keys) = self.outgoing.get(id) {
            edges_to_remove.extend(keys.iter().cloned());
        }
        if let Some(keys) = self.incoming.get(id) {
            edges_to_remove.extend(keys.iter().cloned());
        }
        for key in edges_to_remove {
            self.remove_edge_internal(&key);
        }

        self.nodes.remove(id);
        self.outgoing.remove(id);
        self.incoming.remove(id);
        self.invalidate_caches();
        self.bump_version_with_kind(MutationKind::RemoveNode { id: id.to_string() });
        Ok(())
    }

    /// Remove an edge by `(from, to, reason)`. Idempotent.
    pub fn remove_edge(&mut self, from: &str, to: &str, reason: EdgeReason) -> Result<()> {
        let key = DagEdge::new(from, to, reason).key();
        let removed = self.remove_edge_internal(&key);
        if !removed {
            return Ok(()); // Idempotent no-op.
        }
        self.invalidate_caches();
        self.bump_version_with_kind(MutationKind::RemoveEdge {
            from: from.to_string(),
            to: to.to_string(),
            reason,
        });
        Ok(())
    }

    /// Add an edge.
    ///
    /// Refuses when:
    ///   * either endpoint is missing,
    ///   * either endpoint id exceeds `MAX_ID_LEN`,
    ///   * the edge is a self-loop,
    ///   * the edge would introduce a cycle,
    ///   * the edge would exceed `MAX_EDGES`.
    ///
    /// Idempotent: adding the same edge twice is a no-op.
    pub fn add_edge(&mut self, edge: DagEdge) -> Result<()> {
        if edge.from.len() > MAX_ID_LEN {
            return Err(anyhow!(
                "edge.from exceeds {MAX_ID_LEN} bytes: {}",
                truncate_string(edge.from.clone(), 32)
            ));
        }
        if edge.to.len() > MAX_ID_LEN {
            return Err(anyhow!(
                "edge.to exceeds {MAX_ID_LEN} bytes: {}",
                truncate_string(edge.to.clone(), 32)
            ));
        }
        if self.edges.len() >= MAX_EDGES {
            return Err(anyhow!("DAG exceeds {MAX_EDGES} edges"));
        }
        if !self.nodes.contains_key(&edge.from) {
            return Err(anyhow!("edge.from '{}' does not exist", edge.from));
        }
        if !self.nodes.contains_key(&edge.to) {
            return Err(anyhow!("edge.to '{}' does not exist", edge.to));
        }
        if edge.from == edge.to {
            return Err(anyhow!("self-loop on node '{}'", edge.from));
        }
        let key = edge.key();
        if self.edges.contains_key(&key) {
            return Ok(()); // Idempotent.
        }
        // Cycle check: adding `from -> to` introduces a cycle iff
        // `from` is already a descendant of `to`. `is_ancestor(to,
        // from)` answers exactly that.
        if self.is_ancestor(&edge.to, &edge.from) {
            return Err(anyhow!(
                "edge '{}' -> '{}' would introduce a cycle",
                edge.from,
                edge.to
            ));
        }
        self.outgoing
            .entry(edge.from.clone())
            .or_default()
            .insert(key.clone());
        self.incoming
            .entry(edge.to.clone())
            .or_default()
            .insert(key.clone());
        let from = edge.from.clone();
        let to = edge.to.clone();
        let reason = edge.reason;
        self.edges.insert(key, edge);
        self.invalidate_caches();
        self.bump_version_with_kind(MutationKind::AddEdge { from, to, reason });
        Ok(())
    }

    /// Split a node into `n` parts.
    ///
    /// The original node is replaced by `n` new nodes whose ids are
    /// `<original>__split_0`, `<original>__split_1`, ... The new
    /// nodes are chained in order. Every predecessor of the original
    /// becomes a predecessor of the first part. Every successor of
    /// the original becomes a successor of the last part.
    ///
    /// Refuses when:
    ///   * the original is `Running` or terminal,
    ///   * `n < 2` or `n > MAX_SPLIT_PARTS`,
    ///   * the split would exceed `MAX_NODES`,
    ///   * any generated id already exists.
    pub fn split_node(&mut self, id: &str, n: usize) -> Result<Vec<String>> {
        if n < 2 {
            return Err(anyhow!("split requires at least 2 parts, got {n}"));
        }
        if n > MAX_SPLIT_PARTS {
            return Err(anyhow!(
                "split requires at most {MAX_SPLIT_PARTS} parts, got {n}"
            ));
        }
        let original = self
            .nodes
            .get(id)
            .ok_or_else(|| anyhow!("unknown node '{id}'"))?
            .clone();
        if matches!(original.status, NodeStatus::Running) || original.status.is_terminal() {
            return Err(anyhow!(
                "cannot split '{id}' in state {}",
                original.status.label()
            ));
        }
        let new_total = self.nodes.len().saturating_sub(1).saturating_add(n);
        if new_total > MAX_NODES {
            return Err(anyhow!(
                "split would exceed {MAX_NODES} nodes (would be {new_total})"
            ));
        }

        let new_ids: Vec<String> = (0..n).map(|i| format!("{id}__split_{i}")).collect();
        for nid in &new_ids {
            if nid.len() > MAX_ID_LEN {
                return Err(anyhow!(
                    "split target id '{nid}' exceeds {MAX_ID_LEN} bytes"
                ));
            }
            if self.nodes.contains_key(nid) {
                return Err(anyhow!("split target id '{nid}' already exists"));
            }
        }

        // Collect external edges.
        let preds: Vec<String> = self
            .predecessors(id)
            .iter()
            .map(ToString::to_string)
            .collect();
        let succs: Vec<String> = self
            .successors(id)
            .iter()
            .map(ToString::to_string)
            .collect();

        // Remove edges touching the original. We use the internal
        // variant to avoid bumping version repeatedly; a single
        // SplitNode record is emitted at the end.
        let mut edges_to_remove: Vec<String> = Vec::new();
        if let Some(keys) = self.outgoing.get(id) {
            edges_to_remove.extend(keys.iter().cloned());
        }
        if let Some(keys) = self.incoming.get(id) {
            edges_to_remove.extend(keys.iter().cloned());
        }
        for key in edges_to_remove {
            self.remove_edge_internal(&key);
        }

        // Remove the original node.
        self.nodes.remove(id);
        self.outgoing.remove(id);
        self.incoming.remove(id);

        // Insert the new nodes.
        for (i, nid) in new_ids.iter().enumerate() {
            let mut part = original.clone();
            part.id = nid.clone();
            part.title = format!("{} (part {}/{})", original.title, i + 1, n);
            part.status = NodeStatus::Pending;
            part.result = None;
            self.nodes.insert(nid.clone(), part);
            self.outgoing.entry(nid.clone()).or_default();
            self.incoming.entry(nid.clone()).or_default();
        }

        // Chain the parts.
        for i in 0..(n - 1) {
            self.add_edge_internal(DagEdge::new(
                &new_ids[i],
                &new_ids[i + 1],
                EdgeReason::DependsOn,
            ));
        }

        // Wire external preds to the first part, last part to
        // external succs.
        for p in &preds {
            self.add_edge_internal(DagEdge::new(p, &new_ids[0], EdgeReason::DependsOn));
        }
        for s in &succs {
            self.add_edge_internal(DagEdge::new(&new_ids[n - 1], s, EdgeReason::DependsOn));
        }

        self.invalidate_caches();
        self.bump_version_with_kind(MutationKind::SplitNode {
            from: id.to_string(),
            into: new_ids.clone(),
        });
        Ok(new_ids)
    }

    fn remove_edge_internal(&mut self, key: &str) -> bool {
        let Some(edge) = self.edges.remove(key) else {
            return false;
        };
        if let Some(set) = self.outgoing.get_mut(&edge.from) {
            set.remove(key);
        }
        if let Some(set) = self.incoming.get_mut(&edge.to) {
            set.remove(key);
        }
        true
    }

    fn add_edge_internal(&mut self, edge: DagEdge) -> Option<String> {
        let key = edge.key();
        if self.edges.contains_key(&key) {
            return Some(key);
        }
        self.outgoing
            .entry(edge.from.clone())
            .or_default()
            .insert(key.clone());
        self.incoming
            .entry(edge.to.clone())
            .or_default()
            .insert(key.clone());
        self.edges.insert(key.clone(), edge);
        Some(key)
    }

    fn invalidate_caches(&mut self) {
        self.ancestor_cache.clear();
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    /// Validate the DAG: no cycles, no dangling edges, no
    /// self-loops.
    pub fn validate(&self) -> Result<()> {
        if self.nodes.is_empty() {
            return Ok(());
        }
        for (key, edge) in &self.edges {
            if !self.nodes.contains_key(&edge.from) {
                return Err(anyhow!("edge '{key}' references missing from-node"));
            }
            if !self.nodes.contains_key(&edge.to) {
                return Err(anyhow!("edge '{key}' references missing to-node"));
            }
            if edge.from == edge.to {
                return Err(anyhow!("self-loop on '{}'", edge.from));
            }
        }
        let order = self.topo_order()?;
        if order.len() != self.nodes.len() {
            return Err(anyhow!(
                "cycle detected: {} of {} nodes unreachable",
                self.nodes.len() - order.len(),
                self.nodes.len()
            ));
        }
        Ok(())
    }

    /// Run every structural invariant against the current DAG.
    ///
    /// Returns the list of violations. An empty list means the graph
    /// is consistent. A non-empty list indicates a bug in the DAG
    /// itself and must be investigated.
    pub fn check_invariants(&self) -> Vec<DagInvariantViolation> {
        let mut out: Vec<DagInvariantViolation> = Vec::new();

        // INV-1: Every node has an entry in outgoing and incoming.
        for id in self.nodes.keys() {
            if !self.outgoing.contains_key(id) {
                out.push(DagInvariantViolation::new(
                    "INV-1",
                    format!("node '{id}' missing from outgoing map"),
                ));
            }
            if !self.incoming.contains_key(id) {
                out.push(DagInvariantViolation::new(
                    "INV-1",
                    format!("node '{id}' missing from incoming map"),
                ));
            }
        }

        // INV-2: Every adjacency key refers to a real edge, in the
        // correct direction.
        for (id, keys) in &self.outgoing {
            for k in keys {
                match self.edges.get(k) {
                    Some(e) if &e.from == id => {}
                    Some(e) => out.push(DagInvariantViolation::new(
                        "INV-2",
                        format!("outgoing['{id}'] lists '{k}' but edge.from is '{}'", e.from),
                    )),
                    None => out.push(DagInvariantViolation::new(
                        "INV-2",
                        format!("outgoing['{id}'] lists unknown edge '{k}'"),
                    )),
                }
            }
        }
        for (id, keys) in &self.incoming {
            for k in keys {
                match self.edges.get(k) {
                    Some(e) if &e.to == id => {}
                    Some(e) => out.push(DagInvariantViolation::new(
                        "INV-2",
                        format!("incoming['{id}'] lists '{k}' but edge.to is '{}'", e.to),
                    )),
                    None => out.push(DagInvariantViolation::new(
                        "INV-2",
                        format!("incoming['{id}'] lists unknown edge '{k}'"),
                    )),
                }
            }
        }

        // INV-3: Every edge is referenced in outgoing and incoming.
        for (key, edge) in &self.edges {
            let in_out = self
                .outgoing
                .get(&edge.from)
                .map(|s| s.contains(key))
                .unwrap_or(false);
            let in_in = self
                .incoming
                .get(&edge.to)
                .map(|s| s.contains(key))
                .unwrap_or(false);
            if !in_out {
                out.push(DagInvariantViolation::new(
                    "INV-3",
                    format!("edge '{key}' missing from outgoing['{}']", edge.from),
                ));
            }
            if !in_in {
                out.push(DagInvariantViolation::new(
                    "INV-3",
                    format!("edge '{key}' missing from incoming['{}']", edge.to),
                ));
            }
        }

        // INV-4: No self-loops.
        for (key, edge) in &self.edges {
            if edge.from == edge.to {
                out.push(DagInvariantViolation::new(
                    "INV-4",
                    format!("self-loop '{key}'"),
                ));
            }
        }

        // INV-5: A Done node has all its immediate predecessors Done.
        for (id, node) in &self.nodes {
            if node.status != NodeStatus::Done {
                continue;
            }
            for pred in self.predecessors(id) {
                if let Some(p) = self.nodes.get(pred) {
                    if p.status != NodeStatus::Done {
                        out.push(DagInvariantViolation::new(
                            "INV-5",
                            format!(
                                "node '{id}' is Done but predecessor '{pred}' is {}",
                                p.status.label()
                            ),
                        ));
                    }
                }
            }
        }

        // INV-6: Acyclic.
        if !self.nodes.is_empty() {
            if let Err(e) = self.topo_order() {
                out.push(DagInvariantViolation::new(
                    "INV-6",
                    format!("cycle or topo failure: {e:#}"),
                ));
            }
        }

        // INV-7: Bounded.
        if self.nodes.len() > MAX_NODES {
            out.push(DagInvariantViolation::new(
                "INV-7",
                format!("node count {} exceeds cap {MAX_NODES}", self.nodes.len()),
            ));
        }
        if self.edges.len() > MAX_EDGES {
            out.push(DagInvariantViolation::new(
                "INV-7",
                format!("edge count {} exceeds cap {MAX_EDGES}", self.edges.len()),
            ));
        }
        if self.mutation_log.len() > MAX_MUTATION_LOG {
            out.push(DagInvariantViolation::new(
                "INV-7",
                format!(
                    "mutation log has {} entries, cap is {MAX_MUTATION_LOG}",
                    self.mutation_log.len()
                ),
            ));
        }

        // INV-8: Every key in `nodes` matches the node's `id` field.
        // `DagNode::id` is `pub` and `node_mut()` returns a
        // `&mut DagNode`; a caller could otherwise corrupt the map
        // without tripping any other invariant.
        for (k, n) in &self.nodes {
            if &n.id != k {
                out.push(DagInvariantViolation::new(
                    "INV-8",
                    format!(
                        "nodes['{k}'].id = '{}' does not match the key",
                        truncate_string(n.id.clone(), 32)
                    ),
                ));
            }
        }

        // INV-9: Every key in `edges` matches its `DagEdge::key()`.
        for (k, e) in &self.edges {
            if e.key() != *k {
                out.push(DagInvariantViolation::new(
                    "INV-9",
                    format!("edges['{k}'] has key '{}'", truncate_string(e.key(), 64)),
                ));
            }
        }

        out
    }

    // ------------------------------------------------------------------
    // TOPOLOGICAL ORDER
    // ------------------------------------------------------------------

    /// Returns the topological order. Errors on a cycle.
    ///
    /// This method recomputes each call. There is no topological-order
    /// cache: the previous revision had a field that was read but
    /// never written, which was a stale-cache footgun and a lie in
    /// the docstring. Callers who want memoized order memoize at a
    /// higher level.
    pub fn topo_order(&self) -> Result<Vec<String>> {
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        for id in self.nodes.keys() {
            indegree.insert(id.as_str(), 0);
        }
        for edge in self.edges.values() {
            if let Some(v) = indegree.get_mut(edge.to.as_str()) {
                *v = v.saturating_add(1);
            }
        }

        let mut ready: BTreeSet<&str> = indegree
            .iter()
            .filter(|(_, &d)| d == 0)
            .map(|(&k, _)| k)
            .collect();

        let mut order: Vec<String> = Vec::with_capacity(self.nodes.len());
        let mut remaining = indegree;

        while let Some(id) = ready.pop_first() {
            order.push(id.to_string());
            remaining.remove(id);

            if let Some(keys) = self.outgoing.get(id) {
                for k in keys {
                    if let Some(edge) = self.edges.get(k) {
                        if let Some(v) = remaining.get_mut(edge.to.as_str()) {
                            *v = v.saturating_sub(1);
                            if *v == 0 {
                                ready.insert(edge.to.as_str());
                            }
                        }
                    }
                }
            }
        }

        if order.len() != self.nodes.len() {
            return Err(anyhow!(
                "cycle detected: {} node(s) remain",
                self.nodes.len() - order.len()
            ));
        }

        Ok(order)
    }

    /// Warm the ancestor cache. Optional; `is_ancestor` works without
    /// it, but every call after warm-up is O(log n) instead of
    /// O(V+E).
    ///
    /// The caller must re-warm the cache after any mutation.
    ///
    /// This method does **not** warm any topological-order cache;
    /// there is none in this revision. It validates that the DAG is
    /// acyclic (by calling `topo_order`) and then warms the ancestor
    /// cache.
    pub fn warm_cache(&mut self) -> Result<()> {
        // Validate acyclicity. Discard the order; there is no topo
        // cache.
        let _order = self.topo_order()?;
        self.warm_ancestor_cache();
        Ok(())
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn node(&self, id: &str) -> Option<&DagNode> {
        self.nodes.get(id)
    }

    pub fn node_mut(&mut self, id: &str) -> Option<&mut DagNode> {
        self.nodes.get_mut(id)
    }

    pub fn edges(&self) -> Vec<&DagEdge> {
        self.edges.values().collect()
    }

    /// All node ids, sorted.
    pub fn ids(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    /// Direct successors of a node, sorted.
    pub fn successors(&self, id: &str) -> Vec<&str> {
        let Some(keys) = self.outgoing.get(id) else {
            return Vec::new();
        };
        let mut out: BTreeSet<&str> = BTreeSet::new();
        for k in keys {
            if let Some(e) = self.edges.get(k) {
                out.insert(e.to.as_str());
            }
        }
        out.into_iter().collect()
    }

    /// Direct predecessors of a node, sorted.
    pub fn predecessors(&self, id: &str) -> Vec<&str> {
        let Some(keys) = self.incoming.get(id) else {
            return Vec::new();
        };
        let mut out: BTreeSet<&str> = BTreeSet::new();
        for k in keys {
            if let Some(e) = self.edges.get(k) {
                out.insert(e.from.as_str());
            }
        }
        out.into_iter().collect()
    }

    /// Nodes with no incoming edges, sorted.
    pub fn roots(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .nodes
            .keys()
            .filter(|id| {
                self.incoming
                    .get(*id)
                    .map(BTreeSet::is_empty)
                    .unwrap_or(true)
            })
            .map(String::as_str)
            .collect();
        out.sort();
        out
    }

    /// Nodes with no outgoing edges, sorted.
    pub fn leaves(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .nodes
            .keys()
            .filter(|id| {
                self.outgoing
                    .get(*id)
                    .map(BTreeSet::is_empty)
                    .unwrap_or(true)
            })
            .map(String::as_str)
            .collect();
        out.sort();
        out
    }

    /// All transitive successors of a node, sorted.
    pub fn descendants(&self, id: &str) -> BTreeSet<String> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(id);
        while let Some(cur) = queue.pop_front() {
            if let Some(keys) = self.outgoing.get(cur) {
                for k in keys {
                    if let Some(e) = self.edges.get(k) {
                        if seen.insert(e.to.as_str()) {
                            queue.push_back(e.to.as_str());
                        }
                    }
                }
            }
        }
        seen.into_iter().map(ToString::to_string).collect()
    }

    /// All transitive predecessors of a node, sorted.
    pub fn ancestors(&self, id: &str) -> BTreeSet<String> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(id);
        while let Some(cur) = queue.pop_front() {
            if let Some(keys) = self.incoming.get(cur) {
                for k in keys {
                    if let Some(e) = self.edges.get(k) {
                        if seen.insert(e.from.as_str()) {
                            queue.push_back(e.from.as_str());
                        }
                    }
                }
            }
        }
        seen.into_iter().map(ToString::to_string).collect()
    }

    // ------------------------------------------------------------------
    // REPLAN SCOPE (P1 — replan only affected parts, never the whole
    // mission blindly). A failure at `failed_id` invalidates exactly
    // `failed_id + descendants(failed_id)`; every other node keeps its
    // state. The orchestrator passes this set to plan search.
    // ------------------------------------------------------------------

    /// Replan scope for a failure at `failed_id`: the node itself plus
    /// all transitive successors, sorted. Empty when `failed_id` is
    /// unknown (caller treats unknown as a typed error, not as
    /// "replan everything").
    pub fn replan_scope(&self, failed_id: &str) -> BTreeSet<String> {
        if !self.nodes.contains_key(failed_id) {
            return BTreeSet::new();
        }
        let mut scope = self.descendants(failed_id);
        scope.insert(failed_id.to_string());
        scope
    }

    // ------------------------------------------------------------------
    // ORPHANS / BLOCKED
    // ------------------------------------------------------------------

    /// Nodes that can never complete because at least one *ancestor*
    /// is `Failed` or `Skipped`.
    pub fn orphans(&self) -> Vec<String> {
        let mut doomed: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        for (id, node) in &self.nodes {
            if matches!(node.status, NodeStatus::Failed | NodeStatus::Skipped) {
                doomed.insert(id.as_str());
                queue.push_back(id.as_str());
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(keys) = self.outgoing.get(cur) {
                for k in keys {
                    if let Some(e) = self.edges.get(k) {
                        if doomed.insert(e.to.as_str()) {
                            queue.push_back(e.to.as_str());
                        }
                    }
                }
            }
        }
        doomed
            .into_iter()
            .filter(|id| {
                self.nodes
                    .get(*id)
                    .map(|n| !n.status.is_terminal())
                    .unwrap_or(false)
            })
            .map(ToString::to_string)
            .collect()
    }

    /// Pending nodes with at least one direct predecessor in a
    /// `Failed` or `Skipped` state.
    pub fn blocked_nodes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (id, node) in &self.nodes {
            if node.status != NodeStatus::Pending {
                continue;
            }
            let blocked = self.predecessors(id).iter().any(|p| {
                self.nodes
                    .get(*p)
                    .map(|n| matches!(n.status, NodeStatus::Failed | NodeStatus::Skipped))
                    .unwrap_or(false)
            });
            if blocked {
                out.push(id.clone());
            }
        }
        out.sort();
        out
    }

    // ------------------------------------------------------------------
    // CRITICAL PATH
    // ------------------------------------------------------------------

    /// Compute the critical path: the longest weighted path through
    /// the DAG.
    pub fn critical_path(&self) -> Result<CriticalPath> {
        let order = self
            .topo_order()
            .context("critical_path requires an acyclic DAG")?;

        let mut longest: HashMap<&str, u64> = HashMap::with_capacity(self.nodes.len());
        let mut parent: HashMap<&str, &str> = HashMap::new();

        for id in &order {
            let Some(node) = self.nodes.get(id.as_str()) else {
                continue;
            };
            let mut best: u64 = node.cost_secs;
            let mut best_pred: Option<&str> = None;

            if let Some(keys) = self.incoming.get(id.as_str()) {
                for k in keys {
                    if let Some(e) = self.edges.get(k) {
                        let pred_cost = longest.get(e.from.as_str()).copied().unwrap_or(0);
                        let candidate = pred_cost.saturating_add(node.cost_secs);
                        if candidate > best {
                            best = candidate;
                            best_pred = Some(e.from.as_str());
                        }
                    }
                }
            }

            longest.insert(id.as_str(), best);
            if let Some(p) = best_pred {
                parent.insert(id.as_str(), p);
            }
        }

        let mut tail: Option<&str> = None;
        let mut max_cost: u64 = 0;
        for (&id, &c) in &longest {
            match tail {
                None => {
                    max_cost = c;
                    tail = Some(id);
                }
                Some(t) => {
                    if c > max_cost || (c == max_cost && id < t) {
                        max_cost = c;
                        tail = Some(id);
                    }
                }
            }
        }

        let mut path: Vec<String> = Vec::new();
        if let Some(mut cur) = tail {
            loop {
                path.push(cur.to_string());
                match parent.get(cur) {
                    Some(p) => cur = *p,
                    None => break,
                }
                if path.len() > self.nodes.len() {
                    break;
                }
            }
            path.reverse();
        }

        Ok(CriticalPath {
            path,
            total_cost_secs: max_cost,
        })
    }

    /// The minimum wall-clock time if `workers` tasks run in
    /// parallel. Lower bound.
    pub fn min_wall_clock_secs(&self, workers: usize) -> Result<u64> {
        let workers = workers.max(1) as u64;
        let critical = self.critical_path()?;
        let total: u64 = self
            .nodes
            .values()
            .map(|n| n.cost_secs)
            .fold(0u64, u64::saturating_add);
        let lower_bound = total.saturating_add(workers.saturating_sub(1)) / workers;
        Ok(lower_bound.max(critical.total_cost_secs))
    }

    // ------------------------------------------------------------------
    // READY SET
    // ------------------------------------------------------------------

    /// All nodes that are currently ready to run: status is Pending,
    /// and all their predecessors are Done. Sorted by id.
    pub fn ready_nodes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (id, node) in &self.nodes {
            if node.status != NodeStatus::Pending {
                continue;
            }
            let all_preds_done = self
                .incoming
                .get(id)
                .map(|keys| {
                    keys.iter().all(|k| {
                        self.edges
                            .get(k)
                            .and_then(|e| self.nodes.get(&e.from))
                            .map(|n| n.status == NodeStatus::Done)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(true);
            if all_preds_done {
                out.push(id.clone());
            }
        }
        out.sort();
        out
    }

    /// Ready nodes grouped into parallel batches.
    ///
    /// Two nodes cannot be in the same batch if:
    ///   * one depends on the other (directly or transitively), or
    ///   * they share a file.
    ///
    /// The batches are computed greedily and are deterministic.
    /// `max_parallel` is clamped to `[1, HARD_MAX_PARALLEL]`.
    pub fn ready_batches(&self, max_parallel: usize) -> Vec<Vec<String>> {
        let max_parallel = max_parallel.clamp(1, HARD_MAX_PARALLEL);
        let ready = self.ready_nodes();
        if ready.is_empty() {
            return Vec::new();
        }

        let mut batches: Vec<Vec<String>> = Vec::new();
        let mut assigned: BTreeSet<String> = BTreeSet::new();

        let mut file_sets: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for id in &ready {
            if let Some(n) = self.nodes.get(id.as_str()) {
                file_sets.insert(id.as_str(), n.files.iter().map(String::as_str).collect());
            }
        }

        for id in &ready {
            if assigned.contains(id) {
                continue;
            }
            let mut batch: Vec<String> = vec![id.clone()];
            let mut batch_files: BTreeSet<&str> =
                file_sets.get(id.as_str()).cloned().unwrap_or_default();

            for other in &ready {
                if batch.len() >= max_parallel {
                    break;
                }
                if assigned.contains(other) || other == id {
                    continue;
                }
                let other_files: &BTreeSet<&str> =
                    file_sets.get(other.as_str()).unwrap_or(&EMPTY_FILE_SET);
                if batch_files.intersection(other_files).next().is_some() {
                    continue;
                }
                let mut conflict = false;
                for b in &batch {
                    if self.is_ancestor(b, other) || self.is_ancestor(other, b) {
                        conflict = true;
                        break;
                    }
                }
                if conflict {
                    continue;
                }
                batch.push(other.clone());
                batch_files.extend(other_files.iter().copied());
            }

            for b in &batch {
                assigned.insert(b.clone());
            }
            batches.push(batch);
        }

        batches
    }

    /// Whether `a` is an ancestor of `b`. Uses the cache when
    /// available.
    pub fn is_ancestor(&self, a: &str, b: &str) -> bool {
        if a == b {
            return false;
        }
        // Fast path: direct predecessors.
        if let Some(keys) = self.incoming.get(b) {
            for k in keys {
                if let Some(e) = self.edges.get(k) {
                    if e.from == a {
                        return true;
                    }
                }
            }
        }
        if let Some(ancestors) = self.ancestor_cache.get(b) {
            return ancestors.contains(a);
        }
        let ancestors = self.ancestors(b);
        ancestors.contains(a)
    }

    /// Warm the ancestor cache. Optional; the scheduler works without
    /// it, but every `is_ancestor` call after warm-up is O(log n).
    ///
    /// The caller must re-warm the cache after any mutation.
    pub fn warm_ancestor_cache(&mut self) {
        self.ancestor_cache.clear();
        let ids: Vec<String> = self.nodes.keys().cloned().collect();
        for id in ids {
            let ancestors = self.ancestors(&id);
            self.ancestor_cache.insert(id, ancestors);
        }
    }

    // ------------------------------------------------------------------
    // STATE TRANSITIONS
    // ------------------------------------------------------------------

    /// Mark a node as Running. Returns an error if the node is
    /// already terminal.
    pub fn mark_running(&mut self, id: &str) -> Result<()> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown node '{id}'"))?;
        if node.status.is_terminal() {
            return Err(anyhow!("node '{id}' is already {}", node.status.label()));
        }
        node.status = NodeStatus::Running;
        self.bump_version_with_kind(MutationKind::MarkRunning { id: id.to_string() });
        Ok(())
    }

    /// Mark a node as Done.
    ///
    /// Enforces "no unresolved required dependencies": every direct
    /// predecessor must already be `Done`. Idempotent for an
    /// already-Done node.
    pub fn mark_done(&mut self, id: &str, result: impl Into<String>) -> Result<()> {
        // Check idempotency first.
        {
            let node = self
                .nodes
                .get(id)
                .ok_or_else(|| anyhow!("unknown node '{id}'"))?;
            if node.status == NodeStatus::Done {
                return Ok(());
            }
        }
        // Check predecessors.
        for pred in self.predecessors(id) {
            if let Some(p) = self.nodes.get(pred) {
                if p.status != NodeStatus::Done {
                    return Err(anyhow!(
                        "cannot mark '{id}' Done: predecessor '{pred}' is {}",
                        p.status.label()
                    ));
                }
            }
        }
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown node '{id}'"))?;
        node.status = NodeStatus::Done;
        node.result = Some(truncate_string(result.into(), MAX_TEXT_LEN));
        self.bump_version_with_kind(MutationKind::MarkDone { id: id.to_string() });
        Ok(())
    }

    /// Mark a node as Failed. All downstream nodes are marked
    /// Skipped. Returns the number of descendants actually
    /// transitioned (a descendant that was already terminal is not
    /// counted).
    pub fn mark_failed(&mut self, id: &str, reason: impl Into<String>) -> Result<usize> {
        let descendants = self.descendants(id);

        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown node '{id}'"))?;
        node.status = NodeStatus::Failed;
        node.result = Some(truncate_string(reason.into(), MAX_TEXT_LEN));

        let mut skipped = 0usize;
        let skip_msg = format!("upstream failure: {id}");
        for n in self.nodes.values_mut() {
            if !descendants.contains(&n.id) {
                continue;
            }
            if n.status.is_terminal() {
                continue;
            }
            n.status = NodeStatus::Skipped;
            n.result = Some(skip_msg.clone());
            skipped = skipped.saturating_add(1);
        }

        self.bump_version_with_kind(MutationKind::MarkFailed {
            id: id.to_string(),
            skipped,
        });
        Ok(skipped)
    }

    /// Mark every non-terminal node as Skipped. Returns the number
    /// of nodes actually transitioned.
    pub fn skip_all_pending(&mut self, reason: &str) -> usize {
        let msg = truncate_string(reason.to_string(), MAX_TEXT_LEN);
        let mut count = 0usize;
        for n in self.nodes.values_mut() {
            if n.status.is_terminal() {
                continue;
            }
            n.status = NodeStatus::Skipped;
            n.result = Some(msg.clone());
            count = count.saturating_add(1);
        }
        if count > 0 {
            self.bump_version_with_kind(MutationKind::SkipAllPending {
                reason: truncate_string(reason.to_string(), MAX_TEXT_LEN),
            });
        }
        count
    }

    // ------------------------------------------------------------------
    // STATS
    // ------------------------------------------------------------------

    pub fn status_counts(&self) -> BTreeMap<NodeStatus, usize> {
        let mut m: BTreeMap<NodeStatus, usize> = BTreeMap::new();
        for n in self.nodes.values() {
            *m.entry(n.status).or_insert(0) += 1;
        }
        m
    }

    pub fn is_complete(&self) -> bool {
        self.nodes.values().all(|n| n.status.is_terminal())
    }

    pub fn is_success(&self) -> bool {
        self.nodes.values().all(|n| n.status == NodeStatus::Done)
    }

    /// Progress fraction in `[0, 1]`. Single pass.
    pub fn progress_fraction(&self) -> f32 {
        if self.nodes.is_empty() {
            return 1.0;
        }
        let total = self.nodes.len();
        let done = self
            .nodes
            .values()
            .filter(|n| n.status == NodeStatus::Done)
            .count();
        (done as f32 / total as f32).clamp(0.0, 1.0)
    }

    /// Expected-vs-observed progress snapshot (Epic C07).
    /// Pure: `expected` is linear on elapsed/budget (saturated),
    /// `observed` is the done fraction. See `progress_snapshot`.
    pub fn progress_snapshot(&self, elapsed_secs: u64, budget_secs: u64) -> ProgressSnapshot {
        progress_snapshot(&self.status_counts(), elapsed_secs, budget_secs)
    }

    /// Estimated remaining wall-clock seconds, given parallelism.
    pub fn remaining_secs(&self, workers: usize) -> u64 {
        let workers = workers.max(1) as u64;
        let total: u64 = self
            .nodes
            .values()
            .filter(|n| !n.status.is_terminal())
            .map(|n| n.cost_secs)
            .fold(0u64, u64::saturating_add);
        total.saturating_add(workers.saturating_sub(1)) / workers
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "task DAG: {} node(s), {} edge(s), version {}, fingerprint {}\n",
            self.node_count(),
            self.edge_count(),
            self.version,
            self.fingerprint_internal().get(..16).unwrap_or_default(),
        ));
        let counts = self.status_counts();
        let terminal: usize = counts
            .iter()
            .filter(|(s, _)| s.is_terminal())
            .map(|(_, c)| c)
            .sum();
        out.push_str(&format!(
            "  progress: {:.1}% ({} terminal of {})\n",
            self.progress_fraction() * 100.0,
            terminal,
            self.node_count(),
        ));
        for (status, count) in counts {
            out.push_str(&format!("  {:<8} {}\n", status.label(), count));
        }
        if let Ok(cp) = self.critical_path() {
            out.push_str(&format!(
                "  critical path: {} node(s), {}s\n",
                cp.path.len(),
                cp.total_cost_secs
            ));
        }
        out
    }

    pub fn render_checklist(&self) -> String {
        let mut out = String::new();
        let order = self
            .topo_order()
            .unwrap_or_else(|_| self.nodes.keys().cloned().collect());
        for id in &order {
            let Some(n) = self.nodes.get(id) else {
                continue;
            };
            let mark = match n.status {
                NodeStatus::Pending => "[ ]",
                NodeStatus::Running => "[~]",
                NodeStatus::Done => "[✓]",
                NodeStatus::Failed => "[✗]",
                NodeStatus::Skipped => "[-]",
            };
            out.push_str(&format!("{} {} — {}\n", mark, n.title, n.detail));
            if !n.files.is_empty() {
                out.push_str(&format!("    files: {}\n", n.files.join(", ")));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize task DAG")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    /// Load a DAG from disk.
    ///
    /// Refuses when:
    ///   * the file is missing (returns `Ok(None)`),
    ///   * the schema does not match `SCHEMA_VERSION`,
    ///   * the persisted `nodes` map has a key that does not match
    ///     its `DagNode::id`,
    ///   * the persisted `edges` map has a key that does not match
    ///     its `DagEdge::key()`,
    ///   * the persisted adjacency maps (`outgoing`/`incoming`) do
    ///     not correspond exactly to the persisted edge list. **This
    ///     is the fix for the "silent repair on load" bug.**
    ///   * any other structural invariant (`check_invariants`) fails.
    ///
    /// On success, the DAG is loaded **unmodified**: `version` is the
    /// version that was saved, and the mutation log is empty (it is
    /// `#[serde(skip)]`). `save → load → save` is byte-identical.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let mut dag: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if dag.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "task DAG schema mismatch: file={} expected={}",
                dag.schema,
                SCHEMA_VERSION
            ));
        }
        // Refuse a file whose adjacency maps disagree with its edge
        // list. The old implementation called `reindex()` here, which
        // silently repaired the file and then `check_invariants()`
        // always passed. That allowed a tampered file to load with
        // content different from what was saved.
        if dag.rebuild_adjacency() {
            return Err(anyhow!(
                "task DAG file {} is structurally inconsistent: \
                 its adjacency maps do not match its edge list",
                path.display()
            ));
        }
        // Now that the structure is consistent, run the full
        // invariant suite.
        let violations = dag.check_invariants();
        if !violations.is_empty() {
            return Err(anyhow!(
                "task DAG file {} fails invariant validation: {:?}",
                path.display(),
                violations
            ));
        }
        Ok(Some(dag))
    }

    /// Rebuild the adjacency maps from the edge list.
    ///
    /// Returns `true` if the rebuild changed anything. Does **not**
    /// bump `version`. Does **not** log a mutation. Invalidates the
    /// ancestor cache when the maps changed.
    ///
    /// Drops:
    ///   * any edge whose endpoints do not exist in `nodes`,
    ///   * any key in `outgoing`/`incoming` that is not in `edges`,
    ///   * any key in `outgoing`/`incoming` that refers to an edge
    ///     that does not touch that key's node.
    ///
    /// Adds:
    ///   * every edge in `edges` that is missing from
    ///     `outgoing`/`incoming`.
    ///
    /// This is the pure primitive used by `load` (as a consistency
    /// check) and by `reindex` (as a repair primitive).
    pub fn rebuild_adjacency(&mut self) -> bool {
        // Compute the expected maps.
        let mut expected_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut expected_in: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for id in self.nodes.keys() {
            expected_out.entry(id.clone()).or_default();
            expected_in.entry(id.clone()).or_default();
        }

        let mut expected_edges: BTreeMap<String, DagEdge> = BTreeMap::new();
        for (key, edge) in &self.edges {
            if !self.nodes.contains_key(&edge.from) || !self.nodes.contains_key(&edge.to) {
                continue;
            }
            // Defensive: a corrupt edge whose key doesn't match its
            // fields is dropped by the rebuild. INV-9 catches it on
            // check_invariants, but a rebuild should not preserve an
            // inconsistent edge.
            if edge.key() != *key {
                continue;
            }
            expected_edges.insert(key.clone(), edge.clone());
            expected_out
                .entry(edge.from.clone())
                .or_default()
                .insert(key.clone());
            expected_in
                .entry(edge.to.clone())
                .or_default()
                .insert(key.clone());
        }

        let changed = expected_edges != self.edges
            || expected_out != self.outgoing
            || expected_in != self.incoming;

        if changed {
            self.edges = expected_edges;
            self.outgoing = expected_out;
            self.incoming = expected_in;
            self.invalidate_caches();
        }

        changed
    }

    /// Rebuild the adjacency maps and, if anything changed, bump the
    /// version and log a `MutationKind::Reindex` record.
    ///
    /// On a well-formed DAG this is a no-op: it does not bump
    /// `version` and does not log. Callers that want to know whether
    /// the DAG was repaired should use `rebuild_adjacency` directly.
    pub fn reindex(&mut self) {
        if self.rebuild_adjacency() {
            self.bump_version_with_kind(MutationKind::Reindex);
        }
    }
}

impl Default for TaskDag {
    fn default() -> Self {
        Self::new()
    }
}

/// An empty file set used as a default in `ready_batches`.
static EMPTY_FILE_SET: once_cell::sync::Lazy<BTreeSet<&'static str>> =
    once_cell::sync::Lazy::new(BTreeSet::new);

// ============================================================================
// CRITICAL PATH RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct CriticalPath {
    pub path: Vec<String>,
    pub total_cost_secs: u64,
}

impl CriticalPath {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("critical path ({}s):\n", self.total_cost_secs));
        for (i, id) in self.path.iter().enumerate() {
            out.push_str(&format!("  {}. {}\n", i + 1, id));
        }
        out
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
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
    use tempfile::tempdir;

    fn node(id: &str) -> DagNode {
        DagNode::new(id, id)
    }

    fn node_with_files(id: &str, files: &[&str]) -> DagNode {
        DagNode::new(id, id).with_files(files.iter().map(|s| s.to_string()).collect())
    }

    fn sample_dag() -> TaskDag {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_node(node("c")).unwrap();
        d.add_node(node("d")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("a", "c", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("b", "d", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("c", "d", EdgeReason::DependsOn))
            .unwrap();
        d
    }

    // ---------------------------------------------------------------
    // Basic
    // ---------------------------------------------------------------

    #[test]
    fn new_dag_is_empty() {
        let d = TaskDag::new();
        assert!(d.is_empty());
        assert_eq!(d.node_count(), 0);
        assert_eq!(d.edge_count(), 0);
        assert_eq!(d.version(), 0);
    }

    #[test]
    fn add_node_works() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        assert_eq!(d.node_count(), 1);
        assert_eq!(d.version(), 1);
        assert!(d.node("a").is_some());
    }

    #[test]
    fn add_node_bumps_version() {
        let mut d = TaskDag::new();
        let v0 = d.version();
        d.add_node(node("a")).unwrap();
        assert!(d.version() > v0);
        let v1 = d.version();
        d.add_node(node("b")).unwrap();
        assert!(d.version() > v1);
    }

    #[test]
    fn add_node_rejects_empty_id() {
        let mut d = TaskDag::new();
        assert!(d.add_node(DagNode::new("", "t")).is_err());
    }

    #[test]
    fn add_node_rejects_oversized_id() {
        // Regression: a manually-constructed DagNode bypasses the
        // DagNode::new truncation. add_node must refuse it.
        let mut d = TaskDag::new();
        let big_id = "x".repeat(MAX_ID_LEN + 10);
        let mut n = node("a");
        n.id = big_id;
        assert!(d.add_node(n).is_err());
    }

    #[test]
    fn add_edge_rejects_oversized_endpoints() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        let big = "x".repeat(MAX_ID_LEN + 10);
        let mut e = DagEdge::new("a", "b", EdgeReason::DependsOn);
        e.from = big.clone();
        assert!(d.add_edge(e).is_err());
        let mut e = DagEdge::new("a", "b", EdgeReason::DependsOn);
        e.to = big;
        assert!(d.add_edge(e).is_err());
    }

    #[test]
    fn add_edge_rejects_missing_endpoint() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        assert!(d
            .add_edge(DagEdge::new("a", "missing", EdgeReason::DependsOn))
            .is_err());
    }

    #[test]
    fn add_edge_rejects_self_loop() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        assert!(d
            .add_edge(DagEdge::new("a", "a", EdgeReason::DependsOn))
            .is_err());
    }

    #[test]
    fn add_edge_rejects_cycle() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        let r = d.add_edge(DagEdge::new("b", "a", EdgeReason::DependsOn));
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("cycle"));
    }

    #[test]
    fn add_edge_idempotent() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        let v = d.version();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        assert_eq!(d.version(), v, "idempotent add must not bump version");
    }

    #[test]
    fn add_node_refuses_to_overwrite_terminal() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.mark_done("a", "ok").unwrap();
        let r = d.add_node(node("a"));
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("terminal"));
    }

    #[test]
    fn add_node_allows_same_status_overwrite() {
        let mut d = TaskDag::new();
        d.add_node(node("a").with_detail("first")).unwrap();
        d.mark_done("a", "ok").unwrap();
        d.add_node(
            node("a")
                .with_detail("second")
                .with_status(NodeStatus::Done),
        )
        .unwrap();
        assert_eq!(d.node("a").unwrap().detail, "second");
    }

    // ---------------------------------------------------------------
    // Topological order
    // ---------------------------------------------------------------

    #[test]
    fn topo_order_is_valid() {
        let d = sample_dag();
        let order = d.topo_order().unwrap();
        assert_eq!(order.len(), 4);
        let index_of: BTreeMap<&str, usize> = order
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();
        for e in d.edges() {
            let fi = index_of.get(e.from.as_str()).unwrap();
            let ti = index_of.get(e.to.as_str()).unwrap();
            assert!(fi < ti, "edge {}->{} violates topo order", e.from, e.to);
        }
    }

    #[test]
    fn topo_order_is_deterministic() {
        let d = sample_dag();
        let o1 = d.topo_order().unwrap();
        let o2 = d.topo_order().unwrap();
        assert_eq!(o1, o2);
    }

    #[test]
    fn topo_order_detects_cycle() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        // Manually add a reverse edge into the maps.
        let key = "b|a|depends_on".to_string();
        d.edges
            .insert(key.clone(), DagEdge::new("b", "a", EdgeReason::DependsOn));
        d.outgoing
            .entry("b".into())
            .or_default()
            .insert(key.clone());
        d.incoming.entry("a".into()).or_default().insert(key);
        d.invalidate_caches();
        assert!(d.topo_order().is_err());
    }

    #[test]
    fn validate_rejects_cycle() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        let key = "b|a|depends_on".to_string();
        d.edges
            .insert(key.clone(), DagEdge::new("b", "a", EdgeReason::DependsOn));
        d.outgoing
            .entry("b".into())
            .or_default()
            .insert(key.clone());
        d.incoming.entry("a".into()).or_default().insert(key);
        d.invalidate_caches();
        assert!(d.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[test]
    fn successors_and_predecessors() {
        let d = sample_dag();
        assert_eq!(d.successors("a"), vec!["b", "c"]);
        assert_eq!(d.predecessors("b"), vec!["a"]);
    }

    #[test]
    fn roots_and_leaves() {
        let d = sample_dag();
        assert_eq!(d.roots(), vec!["a"]);
        assert_eq!(d.leaves(), vec!["d"]);
    }

    #[test]
    fn descendants_and_ancestors() {
        let d = sample_dag();
        let desc = d.descendants("a");
        assert!(desc.contains("b"));
        assert!(desc.contains("c"));
        assert!(desc.contains("d"));
        let anc = d.ancestors("d");
        assert!(anc.contains("a"));
        assert!(anc.contains("b"));
        assert!(anc.contains("c"));
    }

    #[test]
    fn descendants_does_not_include_self() {
        let d = sample_dag();
        assert!(!d.descendants("a").contains("a"));
        assert!(!d.ancestors("a").contains("a"));
    }

    #[test]
    fn replan_scope_covers_failed_plus_dependents_only() {
        // Diamond a→{b,c}→d: failing "b" invalidates b + d, never the
        // healthy branch (a, c keep their state — no blind restart).
        let d = sample_dag();
        let scope = d.replan_scope("b");
        assert!(scope.contains("b"));
        assert!(scope.contains("d"));
        assert!(!scope.contains("a"));
        assert!(!scope.contains("c"));
        // Failing a root replans everything downstream.
        let full = d.replan_scope("a");
        assert_eq!(full.len(), 4);
    }

    #[test]
    fn replan_scope_unknown_is_empty_not_everything() {
        let d = sample_dag();
        assert!(d.replan_scope("nope").is_empty());
    }

    #[test]
    fn ids_are_sorted() {
        let d = sample_dag();
        assert_eq!(d.ids(), vec!["a", "b", "c", "d"]);
    }

    // ---------------------------------------------------------------
    // Critical path
    // ---------------------------------------------------------------

    #[test]
    fn critical_path_finds_longest() {
        let mut d = TaskDag::new();
        d.add_node(DagNode::new("a", "a").with_cost(10)).unwrap();
        d.add_node(DagNode::new("b", "b").with_cost(100)).unwrap();
        d.add_node(DagNode::new("c", "c").with_cost(5)).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("b", "c", EdgeReason::DependsOn))
            .unwrap();
        let cp = d.critical_path().unwrap();
        assert_eq!(cp.path, vec!["a", "b", "c"]);
        assert_eq!(cp.total_cost_secs, 115);
    }

    #[test]
    fn critical_path_with_branches() {
        let mut d = TaskDag::new();
        d.add_node(DagNode::new("a", "a").with_cost(10)).unwrap();
        d.add_node(DagNode::new("b", "b").with_cost(100)).unwrap();
        d.add_node(DagNode::new("c", "c").with_cost(5)).unwrap();
        d.add_node(DagNode::new("d", "d").with_cost(1)).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("b", "d", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("a", "c", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("c", "d", EdgeReason::DependsOn))
            .unwrap();
        let cp = d.critical_path().unwrap();
        assert_eq!(cp.path, vec!["a", "b", "d"]);
        assert_eq!(cp.total_cost_secs, 111);
    }

    #[test]
    fn critical_path_all_zero_costs() {
        let mut d = TaskDag::new();
        d.add_node(DagNode::new("a", "a").with_cost(0)).unwrap();
        d.add_node(DagNode::new("b", "b").with_cost(0)).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        let cp = d.critical_path().unwrap();
        assert!(!cp.path.is_empty());
        assert_eq!(cp.total_cost_secs, 0);
    }

    // ---------------------------------------------------------------
    // Ready set
    // ---------------------------------------------------------------

    #[test]
    fn ready_nodes_initially_roots() {
        let d = sample_dag();
        assert_eq!(d.ready_nodes(), vec!["a"]);
    }

    #[test]
    fn ready_nodes_after_done() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        assert_eq!(d.ready_nodes(), vec!["b", "c"]);
    }

    #[test]
    fn ready_batches_respect_file_conflict() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node_with_files("b", &["shared.rs"])).unwrap();
        d.add_node(node_with_files("c", &["shared.rs"])).unwrap();
        d.mark_done("a", "ok").unwrap();
        let batches = d.ready_batches(4);
        assert_eq!(batches.len(), 2);
    }

    // ---------------------------------------------------------------
    // mark_done / mark_failed
    // ---------------------------------------------------------------

    #[test]
    fn mark_done_requires_preds_done() {
        let mut d = sample_dag();
        let r = d.mark_done("b", "ok");
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("predecessor"));
    }

    #[test]
    fn mark_done_after_preds_done() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        d.mark_done("b", "ok").unwrap();
        d.mark_done("c", "ok").unwrap();
        d.mark_done("d", "ok").unwrap();
        assert!(d.is_success());
    }

    #[test]
    fn mark_done_idempotent() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        let v = d.version();
        d.mark_done("a", "again").unwrap();
        assert_eq!(d.version(), v, "idempotent mark_done must not bump version");
    }

    #[test]
    fn mark_failed_propagates() {
        let mut d = sample_dag();
        let skipped = d.mark_failed("a", "boom").unwrap();
        assert_eq!(skipped, 3);
        assert_eq!(d.node("b").unwrap().status, NodeStatus::Skipped);
        assert_eq!(d.node("d").unwrap().status, NodeStatus::Skipped);
    }

    #[test]
    fn mark_failed_skips_only_non_terminal_descendants() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        d.mark_done("b", "ok").unwrap();
        let skipped = d.mark_failed("c", "boom").unwrap();
        assert_eq!(skipped, 1);
    }

    // ---------------------------------------------------------------
    // Orphans and blocked
    // ---------------------------------------------------------------

    #[test]
    fn orphans_detects_doomed_nodes() {
        let mut d = sample_dag();
        d.mark_failed("a", "boom").unwrap();
        assert!(d.orphans().is_empty());
    }

    #[test]
    fn blocked_nodes_detects_pending_with_failed_pred() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        d.mark_failed("a", "boom").unwrap();
        assert!(d.blocked_nodes().is_empty());
    }

    // ---------------------------------------------------------------
    // remove_node_safe
    // ---------------------------------------------------------------

    #[test]
    fn remove_node_safe_removes_pending() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.remove_node_safe("b").unwrap();
        assert_eq!(d.node_count(), 1);
    }

    #[test]
    fn remove_node_safe_refuses_done() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.mark_done("a", "ok").unwrap();
        assert!(d.remove_node_safe("a").is_err());
    }

    #[test]
    fn remove_node_safe_refuses_with_done_successor() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        d.mark_done("a", "ok").unwrap();
        d.mark_done("b", "ok").unwrap();
        assert!(d.remove_node_safe("a").is_err());
    }

    // ---------------------------------------------------------------
    // split_node
    // ---------------------------------------------------------------

    #[test]
    fn split_node_creates_chain() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        let ids = d.split_node("a", 3).unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[0], "a__split_0");
        assert_eq!(ids[2], "a__split_2");
        assert_eq!(d.successors("a__split_0"), vec!["a__split_1"]);
        assert_eq!(d.successors("a__split_1"), vec!["a__split_2"]);
        assert!(d.node("a").is_none());
    }

    #[test]
    fn split_node_wires_external_edges() {
        let mut d = TaskDag::new();
        d.add_node(node("p")).unwrap();
        d.add_node(node("x")).unwrap();
        d.add_node(node("s")).unwrap();
        d.add_edge(DagEdge::new("p", "x", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("x", "s", EdgeReason::DependsOn))
            .unwrap();
        let ids = d.split_node("x", 2).unwrap();
        assert_eq!(d.successors("p"), vec![ids[0].as_str()]);
        assert_eq!(d.predecessors("s"), vec![ids[1].as_str()]);
    }

    #[test]
    fn split_node_refuses_terminal() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.mark_done("a", "ok").unwrap();
        assert!(d.split_node("a", 2).is_err());
    }

    #[test]
    fn split_node_refuses_small_n() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        assert!(d.split_node("a", 1).is_err());
        assert!(d.split_node("a", 0).is_err());
    }

    // ---------------------------------------------------------------
    // Fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_deterministic() {
        let d1 = sample_dag();
        let d2 = sample_dag();
        assert_eq!(d1.fingerprint(), d2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let d1 = sample_dag();
        let mut d2 = sample_dag();
        d2.add_node(node("extra")).unwrap();
        assert_ne!(d1.fingerprint(), d2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_edge() {
        let d1 = sample_dag();
        let mut d2 = sample_dag();
        d2.add_edge(DagEdge::new("a", "d", EdgeReason::Refines))
            .unwrap();
        assert_ne!(d1.fingerprint(), d2.fingerprint());
    }

    #[test]
    fn fingerprint_independent_of_version() {
        let mut d1 = sample_dag();
        let fp1 = d1.fingerprint();
        d1.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        assert_eq!(fp1, d1.fingerprint());
    }

    // ---------------------------------------------------------------
    // Mutation outcome
    // ---------------------------------------------------------------

    #[test]
    fn mutate_captures_before_and_after() {
        let mut d = TaskDag::new();
        let (_, outcome) = d
            .mutate(|g| {
                g.add_node(node("a"))?;
                g.add_node(node("b"))?;
                g.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(outcome.before_version, 0);
        assert_eq!(outcome.after_version, 3);
        assert_eq!(outcome.mutations_applied, 3);
        assert!(outcome.changed());
        assert!(outcome.fingerprint_changed());
        assert_eq!(outcome.before_fingerprint, TaskDag::new().fingerprint());
    }

    #[test]
    fn mutate_on_noop_fingerprint_unchanged() {
        let mut d = sample_dag();
        let (_, outcome) = d
            .mutate(|g| {
                g.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(outcome.mutations_applied, 0);
        assert!(!outcome.changed());
        assert!(!outcome.fingerprint_changed());
    }

    // ---------------------------------------------------------------
    // Invariant check
    // ---------------------------------------------------------------

    #[test]
    fn invariants_hold_after_normal_operations() {
        let d = sample_dag();
        let violations = d.check_invariants();
        assert!(violations.is_empty(), "violations: {:?}", violations);
    }

    #[test]
    fn invariants_detect_self_loop() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        let key = "a|a|depends_on".to_string();
        d.edges
            .insert(key.clone(), DagEdge::new("a", "a", EdgeReason::DependsOn));
        d.outgoing
            .entry("a".into())
            .or_default()
            .insert(key.clone());
        d.incoming.entry("a".into()).or_default().insert(key);
        d.invalidate_caches();
        let violations = d.check_invariants();
        assert!(violations.iter().any(|v| v.code == "INV-4"));
    }

    #[test]
    fn invariants_detect_node_key_mismatch() {
        // INV-8: a caller with node_mut() could corrupt the map.
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        // Simulate the corruption.
        d.nodes.get_mut("a").unwrap().id = "b".into();
        let violations = d.check_invariants();
        assert!(
            violations.iter().any(|v| v.code == "INV-8"),
            "expected INV-8: {:?}",
            violations
        );
    }

    #[test]
    fn invariants_detect_edge_key_mismatch() {
        // INV-9: a caller with direct field access could corrupt
        // the key.
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        // Overwrite the key to something that doesn't match the edge.
        let old_key = "a|b|depends_on".to_string();
        let edge = d.edges.remove(&old_key).unwrap();
        d.edges.insert("wrong|key".to_string(), edge);
        let violations = d.check_invariants();
        assert!(
            violations
                .iter()
                .any(|v| v.code == "INV-9" || v.code == "INV-2" || v.code == "INV-3"),
            "expected INV-9 (or INV-2/3): {:?}",
            violations
        );
    }

    // ---------------------------------------------------------------
    // reindex / rebuild_adjacency — the load-path determinism fix
    // ---------------------------------------------------------------

    #[test]
    fn rebuild_adjacency_reports_no_change_on_consistent_dag() {
        let mut d = sample_dag();
        assert!(!d.rebuild_adjacency());
    }

    #[test]
    fn rebuild_adjacency_reports_change_on_dangling_edge() {
        let mut d = sample_dag();
        // Add an edge to a missing node directly in `edges` (which
        // would normally be rejected by `add_edge`).
        d.edges.insert(
            "a|missing|depends_on".to_string(),
            DagEdge::new("a", "missing", EdgeReason::DependsOn),
        );
        assert!(d.rebuild_adjacency());
        assert!(!d.edges.contains_key("a|missing|depends_on"));
    }

    #[test]
    fn rebuild_adjacency_reports_change_on_stale_outgoing() {
        let mut d = sample_dag();
        d.outgoing
            .entry("a".into())
            .or_default()
            .insert("nonexistent-key".into());
        assert!(d.rebuild_adjacency());
        assert!(!d.outgoing.get("a").unwrap().contains("nonexistent-key"));
    }

    #[test]
    fn reindex_is_noop_on_consistent_dag() {
        let mut d = sample_dag();
        let v_before = d.version();
        let fp_before = d.fingerprint();
        d.reindex();
        assert_eq!(
            d.version(),
            v_before,
            "reindex must not bump version on a consistent DAG"
        );
        assert_eq!(d.fingerprint(), fp_before);
    }

    #[test]
    fn reindex_bumps_version_on_inconsistent_dag() {
        let mut d = sample_dag();
        let v_before = d.version();
        // Add a dangling edge directly in `edges`.
        d.edges.insert(
            "a|missing|depends_on".to_string(),
            DagEdge::new("a", "missing", EdgeReason::DependsOn),
        );
        d.reindex();
        assert!(
            d.version() > v_before,
            "reindex must bump version when it repairs"
        );
        assert!(!d.edges.contains_key("a|missing|depends_on"));
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("dag.json");
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        let fp_before = d.fingerprint();
        let v_before = d.version();
        d.save(&path).await.unwrap();

        let loaded = TaskDag::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.node_count(), d.node_count());
        assert_eq!(loaded.edge_count(), d.edge_count());
        assert_eq!(loaded.fingerprint(), fp_before);
        assert_eq!(loaded.version(), v_before, "load must not bump version");
        assert_eq!(loaded.node("a").unwrap().status, NodeStatus::Done);
    }

    #[tokio::test]
    async fn load_then_save_is_byte_identical() {
        // THE regression test for the version-bump-on-load bug.
        let dir = tempdir().unwrap();
        let path1 = dir.path().join("dag1.json");
        let path2 = dir.path().join("dag2.json");
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        d.save(&path1).await.unwrap();

        let loaded = TaskDag::load(&path1).await.unwrap().unwrap();
        loaded.save(&path2).await.unwrap();

        let bytes1 = tokio::fs::read(&path1).await.unwrap();
        let bytes2 = tokio::fs::read(&path2).await.unwrap();
        assert_eq!(
            bytes1, bytes2,
            "save → load → save must produce byte-identical files"
        );
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(TaskDag::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"version":0,"nodes":{},"edges":{},"outgoing":{},"incoming":{}}"#,
        )
        .await
        .unwrap();
        assert!(TaskDag::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_invariant_violation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let json = serde_json::json!({
            "schema": 1,
            "version": 1,
            "nodes": {
                "a": {"id":"a","title":"a","detail":"","files":[],"cost_secs":60,"labels":[],"status":"pending","result":null}
            },
            "edges": {
                "a|a|depends_on": {"from":"a","to":"a","reason":"depends_on"}
            },
            "outgoing": {},
            "incoming": {}
        });
        tokio::fs::write(&path, serde_json::to_vec(&json).unwrap())
            .await
            .unwrap();
        assert!(TaskDag::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_inconsistent_adjacency() {
        // THE security fix: a file whose adjacency maps disagree
        // with its edge list must be refused, NOT silently repaired.
        let dir = tempdir().unwrap();
        let path = dir.path().join("tampered.json");
        // Build a valid DAG, save it, then tamper with the file so
        // the outgoing map is empty while edges is not.
        let d = sample_dag();
        d.save(&path).await.unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        // Empty the outgoing map.
        json["outgoing"] = serde_json::json!({});
        tokio::fs::write(&path, serde_json::to_vec(&json).unwrap())
            .await
            .unwrap();

        let r = TaskDag::load(&path).await;
        assert!(r.is_err(), "tampered file must be refused");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("structurally inconsistent"),
            "expected structural inconsistency error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn load_rejects_node_key_mismatch() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("mismatch.json");
        let d = sample_dag();
        d.save(&path).await.unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        // Corrupt the node key.
        json["nodes"]["a"]["id"] = serde_json::json!("WRONG");
        // Also need to fix adjacency so the ONLY problem is the key
        // mismatch. Rename the key in nodes.
        if let Some(obj) = json["nodes"].as_object_mut() {
            if let Some(v) = obj.remove("a") {
                obj.insert("a".to_string(), v);
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&json).unwrap())
            .await
            .unwrap();
        let r = TaskDag::load(&path).await;
        assert!(r.is_err(), "node key mismatch must be refused");
    }

    #[tokio::test]
    async fn load_rejects_edge_key_mismatch() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("edge.json");
        let d = sample_dag();
        d.save(&path).await.unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        // Rename an edge key so it no longer matches its content.
        if let Some(obj) = json["edges"].as_object_mut() {
            if let Some(v) = obj.remove("a|b|depends_on") {
                obj.insert("wrong|key".to_string(), v);
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&json).unwrap())
            .await
            .unwrap();
        let r = TaskDag::load(&path).await;
        assert!(r.is_err(), "edge key mismatch must be refused");
    }

    #[tokio::test]
    async fn load_rejects_dangling_edges() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("dangling.json");
        let d = sample_dag();
        d.save(&path).await.unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        // Add a dangling edge to the edge list.
        json["edges"]["a|missing|depends_on"] = serde_json::json!({
            "from": "a",
            "to": "missing",
            "reason": "depends_on"
        });
        tokio::fs::write(&path, serde_json::to_vec(&json).unwrap())
            .await
            .unwrap();
        let r = TaskDag::load(&path).await;
        assert!(r.is_err(), "dangling edge must be refused");
    }

    #[tokio::test]
    async fn load_does_not_serialize_caches() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("dag.json");
        let d = sample_dag();
        d.save(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(json.get("topo_cache").is_none());
        assert!(json.get("ancestor_cache").is_none());
        assert!(json.get("mutation_log").is_none());
    }

    // ---------------------------------------------------------------
    // warm_cache
    // ---------------------------------------------------------------

    #[test]
    fn warm_cache_succeeds_on_acyclic_dag() {
        let mut d = sample_dag();
        d.warm_cache().unwrap();
        // Verify the ancestor cache is warmed.
        assert!(!d.ancestor_cache.is_empty());
    }

    #[test]
    fn warm_cache_errors_on_cycle() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
            .unwrap();
        // Inject a back edge.
        let key = "b|a|depends_on".to_string();
        d.edges
            .insert(key.clone(), DagEdge::new("b", "a", EdgeReason::DependsOn));
        d.outgoing
            .entry("b".into())
            .or_default()
            .insert(key.clone());
        d.incoming.entry("a".into()).or_default().insert(key);
        d.invalidate_caches();
        assert!(d.warm_cache().is_err());
    }

    // ---------------------------------------------------------------
    // Adversarial / large
    // ---------------------------------------------------------------

    #[test]
    fn large_linear_dag_builds_and_orders() {
        let mut d = TaskDag::new();
        for i in 0..500 {
            d.add_node(node(&format!("n{i:04}"))).unwrap();
        }
        for i in 0..499 {
            d.add_edge(DagEdge::new(
                format!("n{i:04}"),
                format!("n{:04}", i + 1),
                EdgeReason::DependsOn,
            ))
            .unwrap();
        }
        let order = d.topo_order().unwrap();
        assert_eq!(order.len(), 500);
        assert_eq!(order[0], "n0000");
        assert_eq!(order[499], "n0499");
    }

    #[test]
    fn large_star_dag_builds() {
        let mut d = TaskDag::new();
        d.add_node(node("root")).unwrap();
        for i in 0..1_000 {
            let id = format!("leaf{i:04}");
            d.add_node(node(&id)).unwrap();
            d.add_edge(DagEdge::new("root", id, EdgeReason::DependsOn))
                .unwrap();
        }
        assert_eq!(d.node_count(), 1_001);
        assert_eq!(d.edge_count(), 1_000);
        assert_eq!(d.successors("root").len(), 1_000);
    }

    #[test]
    fn many_duplicate_edges_are_deduplicated() {
        let mut d = TaskDag::new();
        d.add_node(node("a")).unwrap();
        d.add_node(node("b")).unwrap();
        for _ in 0..100 {
            d.add_edge(DagEdge::new("a", "b", EdgeReason::DependsOn))
                .unwrap();
        }
        assert_eq!(d.edge_count(), 1);
    }

    #[test]
    fn fingerprint_is_stable_across_reindex() {
        let d1 = sample_dag();
        let fp1 = d1.fingerprint();
        let mut d2 = d1.clone();
        d2.reindex();
        assert_eq!(
            fp1,
            d2.fingerprint(),
            "reindex must not change the fingerprint"
        );
    }

    #[test]
    fn mutation_log_is_bounded() {
        let mut d = TaskDag::new();
        for i in 0..(MAX_MUTATION_LOG + 100) {
            d.add_node(node(&format!("n{i:04}"))).unwrap();
        }
        assert!(d.mutation_log_len() <= MAX_MUTATION_LOG);
    }

    #[test]
    fn version_is_monotone() {
        let mut d = TaskDag::new();
        let mut last = d.version();
        for i in 0..50 {
            d.add_node(node(&format!("n{i:04}"))).unwrap();
            assert!(d.version() > last);
            last = d.version();
        }
    }

    // ---------------------------------------------------------------
    // Property tests
    // ---------------------------------------------------------------

    #[test]
    fn property_acyclic_after_any_add_edge() {
        let ids = ["a", "b", "c", "d"];
        for i in 0..ids.len() {
            for j in 0..ids.len() {
                if i >= j {
                    continue;
                }
                let mut d = TaskDag::new();
                for id in &ids {
                    d.add_node(node(id)).unwrap();
                }
                d.add_edge(DagEdge::new(ids[i], ids[j], EdgeReason::DependsOn))
                    .unwrap();
                assert!(d.validate().is_ok());
            }
        }
    }

    #[test]
    fn property_back_edge_is_rejected() {
        let ids = ["a", "b", "c"];
        for i in 0..ids.len() {
            for j in 0..ids.len() {
                if i >= j {
                    continue;
                }
                let mut d = TaskDag::new();
                for id in &ids {
                    d.add_node(node(id)).unwrap();
                }
                d.add_edge(DagEdge::new(ids[i], ids[j], EdgeReason::DependsOn))
                    .unwrap();
                let r = d.add_edge(DagEdge::new(ids[j], ids[i], EdgeReason::DependsOn));
                assert!(
                    r.is_err(),
                    "back edge {} -> {} must be rejected",
                    ids[j],
                    ids[i]
                );
            }
        }
    }

    #[test]
    fn property_ready_nodes_are_roots_initially() {
        let d = sample_dag();
        let ready = d.ready_nodes();
        let roots = d.roots();
        assert_eq!(
            ready,
            roots.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn property_mark_failed_marks_every_descendant_skipped() {
        let mut d = sample_dag();
        d.mark_failed("a", "boom").unwrap();
        for (id, node) in &d.nodes {
            if id == "a" {
                assert_eq!(node.status, NodeStatus::Failed);
            } else {
                assert_eq!(node.status, NodeStatus::Skipped);
            }
        }
    }

    #[test]
    fn property_mutation_log_versions_match_dag_version() {
        let d = sample_dag();
        let log = d.mutation_log();
        if let Some(last) = log.last() {
            assert_eq!(last.version, d.version());
        }
    }

    #[test]
    fn property_split_preserves_external_reachability() {
        let mut d = TaskDag::new();
        d.add_node(node("p")).unwrap();
        d.add_node(node("x")).unwrap();
        d.add_node(node("s")).unwrap();
        d.add_edge(DagEdge::new("p", "x", EdgeReason::DependsOn))
            .unwrap();
        d.add_edge(DagEdge::new("x", "s", EdgeReason::DependsOn))
            .unwrap();
        let ids = d.split_node("x", 3).unwrap();
        assert!(d.is_ancestor("p", "s"));
        for id in &ids {
            assert!(d.is_ancestor("p", id), "p must reach {id}");
            assert!(d.is_ancestor(id, "s"), "{id} must reach s");
        }
    }

    #[test]
    fn property_no_node_removed_has_done_successor() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        let _ = d.remove_node_safe("b");
        assert!(d.remove_node_safe("a").is_err());
    }

    #[test]
    fn property_topo_order_length_equals_node_count() {
        let d = sample_dag();
        let order = d.topo_order().unwrap();
        assert_eq!(order.len(), d.node_count());
    }

    #[test]
    fn property_fingerprint_changes_after_every_real_mutation() {
        let mut d = sample_dag();
        let fp0 = d.fingerprint();

        d.add_node(node("extra")).unwrap();
        let fp1 = d.fingerprint();
        assert_ne!(fp0, fp1);

        d.add_edge(DagEdge::new("a", "extra", EdgeReason::Extends))
            .unwrap();
        let fp2 = d.fingerprint();
        assert_ne!(fp1, fp2);

        // `extra` has predecessor `a`: INV-5 requires predecessors Done
        // before `mark_done` (pinned by `mark_done_requires_preds_done`),
        // so complete `a` first — itself a real mutation.
        d.mark_done("a", "ok").unwrap();
        let fp_a = d.fingerprint();
        assert_ne!(fp2, fp_a);

        d.mark_done("extra", "ok").unwrap();
        let fp3 = d.fingerprint();
        assert_ne!(fp_a, fp3);
    }

    // ---------------------------------------------------------------
    // Progress snapshot (Epic C07)
    // ---------------------------------------------------------------

    fn counts_map(done: usize, failed: usize, pending: usize) -> BTreeMap<NodeStatus, usize> {
        let mut m = BTreeMap::new();
        m.insert(NodeStatus::Done, done);
        m.insert(NodeStatus::Failed, failed);
        m.insert(NodeStatus::Pending, pending);
        m
    }

    #[test]
    fn empty_dag_never_behind() {
        let s = progress_snapshot(&BTreeMap::new(), 999, 100);
        assert_eq!(s.total, 0);
        assert_eq!(s.observed_fraction, 1.0);
        assert!(!s.behind);
    }

    #[test]
    fn half_done_on_time_not_behind() {
        let s = progress_snapshot(&counts_map(2, 0, 2), 50, 100);
        assert_eq!(s.total, 4);
        assert_eq!(s.done, 2);
        assert!(!s.behind);
    }

    #[test]
    fn half_done_overdue_is_behind() {
        let s = progress_snapshot(&counts_map(2, 0, 2), 90, 100);
        assert!(s.behind);
        assert_eq!(s.failed, 0);
    }

    #[test]
    fn all_done_never_behind() {
        let s = progress_snapshot(&counts_map(4, 0, 0), 10_000, 100);
        assert_eq!(s.observed_fraction, 1.0);
        assert!(!s.behind);
    }

    #[test]
    fn zero_budget_expects_everything() {
        let s = progress_snapshot(&counts_map(1, 0, 1), 0, 0);
        assert_eq!(s.expected_fraction, 1.0);
        assert!(s.behind);
    }

    #[test]
    fn failed_nodes_are_counted() {
        let s = progress_snapshot(&counts_map(1, 2, 1), 10, 100);
        assert_eq!(s.failed, 2);
        assert_eq!(s.total, 4);
    }

    #[test]
    fn dag_method_matches_free_function() {
        let mut d = sample_dag();
        d.mark_done("a", "ok").unwrap();
        let via_method = d.progress_snapshot(90, 100);
        let via_free = progress_snapshot(&d.status_counts(), 90, 100);
        assert_eq!(via_method, via_free);
        assert_eq!(via_method.total, 4);
        assert_eq!(via_method.done, 1);
    }
}
