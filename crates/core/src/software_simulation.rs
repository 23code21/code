// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Software Simulation Before Execution.
//
// `symbol_graph.rs` answers "where is this symbol". This module
// answers a different question: "what breaks if I change it, and
// what must I verify before I do".
//
// The model:
//
//     SimulationGraph              a typed dependency graph over the
//                                  artifacts of a software system
//     ProposedChange               a set of nodes the caller is about
//                                  to modify
//     SimulationOutcome            the predicted consequences, the
//                                  aggregate risk, and the required
//                                  verifications
//
// The simulation is deliberately *deterministic* and *conservative*:
//
//   * It performs a transitive closure over the graph's edges,
//     weighted by edge strength and node criticality.
//   * It refuses to report a consequence it cannot justify: an
//     impact entry names the edge that carried the impact.
//   * It refuses to run on a cyclic graph: a cycle makes the
//     transitive closure ill-defined for the "affected" set. The
//     outcome reports the cycle instead.
//   * It never claims a change is *safe*. It reports the impact and
//     the required verifications. The caller decides.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every impact entry names the path that carried the impact.
//   6. The aggregate risk is a pure function of the individual
//      impacts. A caller can recompute it by hand.
//   7. The outcome is content-addressed. Two runs with the same
//      graph and the same change produce the same fingerprint.
//   8. A cyclic graph is refused with a precise error that names
//      the nodes on the cycle.
//   9. The simulation never mutates the graph.
//  10. The simulation never reads the filesystem, the network, or a
//      subprocess. It is a pure calculation.
//
// The graph is caller-supplied. A caller builds it from:
//
//   * `symbol_graph.rs` — for the symbol-level structure,
//   * `dependency_audit.rs` — for the external dependency edges,
//   * `knowledge_graph.rs` — for the requirement-to-symbol trace,
//   * `index.rs` — for the module and file structure.
//
// The module does not itself build the graph, because building it
// requires reading the workspace, and this module is deliberately
// hermetic. The separation keeps the simulation deterministic and
// testable in isolation.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of nodes in a simulation graph.
pub const DEFAULT_MAX_NODES: usize = 100_000;

/// Hard cap on nodes.
pub const HARD_MAX_NODES: usize = 1_000_000;

/// Maximum number of edges.
pub const DEFAULT_MAX_EDGES: usize = 1_000_000;

/// Hard cap on edges.
pub const HARD_MAX_EDGES: usize = 10_000_000;

/// Maximum bytes of a node id.
pub const MAX_ID_BYTES: usize = 256;

/// Maximum bytes of a node label.
pub const MAX_LABEL_BYTES: usize = 512;

/// Maximum bytes of a note.
pub const MAX_NOTE_BYTES: usize = 1_024;

/// Maximum bytes of a justification.
pub const MAX_JUSTIFICATION_BYTES: usize = 512;

/// Maximum number of impact entries in a report.
pub const MAX_IMPACT_ENTRIES: usize = 4_096;

/// Maximum number of required verifications in a report.
pub const MAX_VERIFICATIONS: usize = 512;

/// Maximum number of warnings in a report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum length of a path in an impact entry (a `A → B → C` chain).
pub const MAX_IMPACT_PATH_LEN: usize = 16;

/// Maximum length of a proposed change's note.
pub const MAX_CHANGE_NOTE_BYTES: usize = 512;

// ============================================================================
// NODE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimNodeKind {
    /// A whole module or file.
    Module,
    /// A symbol (function, type, trait).
    Symbol,
    /// A public API surface (an exported function, an HTTP endpoint).
    PublicApi,
    /// A test.
    Test,
    /// A build or runtime configuration file.
    Config,
    /// A database schema or migration.
    Database,
    /// A deployment unit.
    Deployment,
    /// A security control or policy.
    Security,
    /// An external service or dependency.
    External,
}

impl SimNodeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Symbol => "symbol",
            Self::PublicApi => "public_api",
            Self::Test => "test",
            Self::Config => "config",
            Self::Database => "database",
            Self::Deployment => "deployment",
            Self::Security => "security",
            Self::External => "external",
        }
    }

    /// The verification category this node kind demands when it is
    /// impacted.
    pub fn required_verification(&self) -> VerificationKind {
        match self {
            Self::Test => VerificationKind::RunTest,
            Self::PublicApi => VerificationKind::RunApiContractTest,
            Self::Config => VerificationKind::ValidateConfig,
            Self::Database => VerificationKind::RunMigrationTest,
            Self::Deployment => VerificationKind::RunDeploymentDryRun,
            Self::Security => VerificationKind::RunSecurityReview,
            Self::External => VerificationKind::RunIntegrationTest,
            Self::Module | Self::Symbol => VerificationKind::RunUnitTest,
        }
    }
}

// ============================================================================
// EDGE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimEdgeKind {
    /// `from` imports or uses `to`.
    Imports,
    /// `from` calls `to`.
    Calls,
    /// `from` reads state owned by `to`.
    Reads,
    /// `from` writes state owned by `to`.
    Writes,
    /// `from` depends on `to` at build time.
    BuildDepends,
    /// `from` is deployed by `to`.
    DeployedBy,
    /// `from` implements an interface `to`.
    Implements,
    /// `from` is tested by `to`.
    TestedBy,
    /// `from` documents `to`.
    Documents,
}

impl SimEdgeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Imports => "imports",
            Self::Calls => "calls",
            Self::Reads => "reads",
            Self::Writes => "writes",
            Self::BuildDepends => "build_depends",
            Self::DeployedBy => "deployed_by",
            Self::Implements => "implements",
            Self::TestedBy => "tested_by",
            Self::Documents => "documents",
        }
    }

    /// A multiplier applied to the propagation of impact along this
    /// edge. A `Writes` edge carries more impact than a `Documents`
    /// edge.
    ///
    /// The values are declared and bounded. They are not tuned.
    pub fn propagation_multiplier(&self) -> u32 {
        match self {
            Self::Writes => 5,
            Self::Calls => 4,
            Self::Implements => 4,
            Self::DeployedBy => 4,
            Self::Imports => 3,
            Self::BuildDepends => 3,
            Self::Reads => 2,
            Self::TestedBy => 2,
            Self::Documents => 1,
        }
    }
}

// ============================================================================
// NODE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimNode {
    pub id: String,
    pub label: String,
    pub kind: SimNodeKind,
    /// How critical the node is to the system. `1` = incidental;
    /// `5` = load-bearing. Bounded in `[1, 5]`.
    pub criticality: u8,
    /// Whether a change to this node can be rolled back without a
    /// coordinated action (a schema migration, a public API change,
    /// a deployment).
    pub reversible: bool,
    /// Free-form tags (e.g. "auth", "payments").
    #[serde(default)]
    pub tags: BTreeSet<String>,
}

impl SimNode {
    pub fn new(id: impl Into<String>, label: impl Into<String>, kind: SimNodeKind) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_ID_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("node id is empty"));
        }
        let label = truncate_string(label.into(), MAX_LABEL_BYTES);
        if label.trim().is_empty() {
            return Err(anyhow!("node label is empty"));
        }
        Ok(Self {
            id,
            label,
            kind,
            criticality: 3,
            reversible: true,
            tags: BTreeSet::new(),
        })
    }

    pub fn with_criticality(mut self, c: u8) -> Self {
        self.criticality = c.clamp(1, 5);
        self
    }

    pub fn irreversible(mut self) -> Self {
        self.reversible = false;
        self
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Self {
        let t = truncate_string(t.into(), 64);
        if !t.is_empty() {
            self.tags.insert(t);
        }
        self
    }

    /// The base risk weight of a node, used by the aggregate-risk
    /// calculation. A critical node that is also irreversible is
    /// the worst case.
    pub fn risk_weight(&self) -> u32 {
        let base = self.criticality as u32;
        if self.reversible {
            base
        } else {
            // Irreversible doubles the weight, capped at 10.
            base.saturating_mul(2).min(10)
        }
    }
}

// ============================================================================
// EDGE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimEdge {
    pub from: String,
    pub to: String,
    pub kind: SimEdgeKind,
    /// How tightly coupled the two nodes are. `1` = weak; `5` =
    /// strong. Bounded in `[1, 5]`.
    pub strength: u8,
}

impl SimEdge {
    pub fn new(from: impl Into<String>, to: impl Into<String>, kind: SimEdgeKind) -> Result<Self> {
        let from = truncate_string(from.into(), MAX_ID_BYTES);
        let to = truncate_string(to.into(), MAX_ID_BYTES);
        if from.trim().is_empty() || to.trim().is_empty() {
            return Err(anyhow!("edge endpoint is empty"));
        }
        if from == to {
            return Err(anyhow!("edge is a self-loop on '{from}'"));
        }
        Ok(Self {
            from,
            to,
            kind,
            strength: 3,
        })
    }

    pub fn with_strength(mut self, s: u8) -> Self {
        self.strength = s.clamp(1, 5);
        self
    }

    /// The key used in the edge map. Deterministic.
    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.from, self.to, self.kind.label())
    }

    /// The combined propagation factor of this edge. The caller can
    /// recompute the risk by hand from this number.
    pub fn factor(&self) -> u32 {
        self.kind
            .propagation_multiplier()
            .saturating_mul(self.strength as u32)
    }
}

// ============================================================================
// GRAPH
// ============================================================================

#[derive(Debug, Clone)]
pub struct SimulationGraph {
    nodes: BTreeMap<String, SimNode>,
    edges: BTreeMap<String, SimEdge>,
    /// node id → set of outgoing edge keys.
    outgoing: BTreeMap<String, BTreeSet<String>>,
    /// node id → set of incoming edge keys.
    incoming: BTreeMap<String, BTreeSet<String>>,
}

impl Default for SimulationGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl SimulationGraph {
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Add a node. Idempotent for the same id.
    pub fn add_node(&mut self, node: SimNode) -> Result<()> {
        if self.nodes.len() >= DEFAULT_MAX_NODES && !self.nodes.contains_key(&node.id) {
            return Err(anyhow!("graph exceeds {DEFAULT_MAX_NODES} nodes"));
        }
        self.outgoing.entry(node.id.clone()).or_default();
        self.incoming.entry(node.id.clone()).or_default();
        self.nodes.insert(node.id.clone(), node);
        Ok(())
    }

    /// Add an edge. Both endpoints must exist. Self-loops are refused
    /// at `SimEdge::new`.
    pub fn add_edge(&mut self, edge: SimEdge) -> Result<()> {
        if self.edges.len() >= DEFAULT_MAX_EDGES {
            return Err(anyhow!("graph exceeds {DEFAULT_MAX_EDGES} edges"));
        }
        if !self.nodes.contains_key(&edge.from) {
            return Err(anyhow!("edge from '{}' has no such node", edge.from));
        }
        if !self.nodes.contains_key(&edge.to) {
            return Err(anyhow!("edge to '{}' has no such node", edge.to));
        }
        let key = edge.key();
        if self.edges.contains_key(&key) {
            return Ok(());
        }
        self.outgoing
            .entry(edge.from.clone())
            .or_default()
            .insert(key.clone());
        self.incoming
            .entry(edge.to.clone())
            .or_default()
            .insert(key.clone());
        self.edges.insert(key, edge);
        Ok(())
    }

    pub fn get_node(&self, id: &str) -> Option<&SimNode> {
        self.nodes.get(id)
    }

    pub fn outgoing_edges(&self, id: &str) -> Vec<&SimEdge> {
        let mut out: Vec<&SimEdge> = Vec::new();
        if let Some(keys) = self.outgoing.get(id) {
            for k in keys {
                if let Some(e) = self.edges.get(k) {
                    out.push(e);
                }
            }
        }
        out.sort_by_key(|a| a.key());
        out
    }

    pub fn incoming_edges(&self, id: &str) -> Vec<&SimEdge> {
        let mut out: Vec<&SimEdge> = Vec::new();
        if let Some(keys) = self.incoming.get(id) {
            for k in keys {
                if let Some(e) = self.edges.get(k) {
                    out.push(e);
                }
            }
        }
        out.sort_by_key(|a| a.key());
        out
    }

    /// Detect a cycle. Returns the nodes on the first cycle found,
    /// or `None` if the graph is acyclic.
    ///
    /// Uses an iterative DFS with an explicit stack so a very deep
    /// graph does not overflow the call stack.
    pub fn find_cycle(&self) -> Option<Vec<String>> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Unvisited,
            InProgress,
            Complete,
        }
        let mut marks: BTreeMap<&str, Mark> = self
            .nodes
            .keys()
            .map(|k| (k.as_str(), Mark::Unvisited))
            .collect();

        // Iterative DFS.
        for start in self.nodes.keys() {
            let start_s = start.as_str();
            if marks.get(start_s).copied() != Some(Mark::Unvisited) {
                continue;
            }
            let mut stack: Vec<(&str, usize)> = vec![(start_s, 0)];
            while let Some(&mut (node, ref mut idx)) = stack.last_mut() {
                if marks.get(node).copied() == Some(Mark::Unvisited) {
                    marks.insert(node, Mark::InProgress);
                }
                let outs = self.outgoing_edges(node);
                if *idx < outs.len() {
                    let e = outs[*idx];
                    *idx += 1;
                    let next = e.to.as_str();
                    match marks.get(next).copied() {
                        Some(Mark::InProgress) => {
                            // Found a cycle: reconstruct the path
                            // from the current stack.
                            let mut cycle: Vec<String> = Vec::new();
                            let mut started = false;
                            for (n, _) in &stack {
                                if *n == next {
                                    started = true;
                                }
                                if started {
                                    cycle.push((*n).to_string());
                                }
                            }
                            cycle.push(next.to_string());
                            return Some(cycle);
                        }
                        Some(Mark::Unvisited) => {
                            stack.push((next, 0));
                        }
                        Some(Mark::Complete) => {
                            // Already explored; skip.
                        }
                        None => {
                            // Dangling edge; skip. Cannot happen
                            // because `add_edge` checks endpoints.
                        }
                    }
                } else {
                    marks.insert(node, Mark::Complete);
                    stack.pop();
                }
            }
        }
        None
    }

    /// Compute the set of nodes that depend on `from`, transitively,
    /// along the direction of the edges.
    ///
    /// The traversal is bounded by `MAX_IMPACT_PATH_LEN`. A caller
    /// that needs a wider reach uses `reachable_within`.
    pub fn dependents_of(&self, from: &str) -> BTreeSet<String> {
        self.reachable_within(from, MAX_IMPACT_PATH_LEN)
    }

    /// Compute the set of nodes reachable from `from` in at most
    /// `max_depth` edge traversals, following the edge direction.
    pub fn reachable_within(&self, from: &str, max_depth: usize) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        if !self.nodes.contains_key(from) {
            return out;
        }
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((from.to_string(), 0));
        while let Some((id, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            for edge in self.outgoing_edges(&id) {
                if out.insert(edge.to.clone()) {
                    queue.push_back((edge.to.clone(), depth + 1));
                }
            }
        }
        out
    }

    /// A deterministic content hash of the graph.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-simulation-graph-v1\x00");
        h.update((self.nodes.len() as u64).to_le_bytes());
        for (id, n) in &self.nodes {
            h.update(id.as_bytes());
            h.update(b"\x00");
            h.update(n.label.as_bytes());
            h.update(b"\x00");
            h.update(n.kind.label().as_bytes());
            h.update(b"\x00");
            h.update([n.criticality]);
            h.update([if n.reversible { 1 } else { 0 }]);
            let mut tags: Vec<&String> = n.tags.iter().collect();
            tags.sort();
            for t in tags {
                h.update(t.as_bytes());
                h.update(b"\x01");
            }
            h.update(b"\x02");
        }
        h.update((self.edges.len() as u64).to_le_bytes());
        let mut keys: Vec<&String> = self.edges.keys().collect();
        keys.sort();
        for k in keys {
            let e = &self.edges[k];
            h.update(e.from.as_bytes());
            h.update(b"\x00");
            h.update(e.to.as_bytes());
            h.update(b"\x00");
            h.update(e.kind.label().as_bytes());
            h.update(b"\x00");
            h.update([e.strength]);
            h.update(b"\x03");
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// PROPOSED CHANGE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedChange {
    /// The nodes the caller is about to modify.
    pub modified_nodes: BTreeSet<String>,
    /// A short note describing what the change does. Used only for
    /// the report's title.
    pub note: String,
}

impl ProposedChange {
    pub fn new(note: impl Into<String>) -> Self {
        Self {
            modified_nodes: BTreeSet::new(),
            note: truncate_string(note.into(), MAX_CHANGE_NOTE_BYTES),
        }
    }

    pub fn with_modified(mut self, id: impl Into<String>) -> Self {
        let id = truncate_string(id.into(), MAX_ID_BYTES);
        if !id.is_empty() {
            self.modified_nodes.insert(id);
        }
        self
    }

    pub fn with_modified_all(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        for id in ids {
            self.modified_nodes
                .insert(truncate_string(id, MAX_ID_BYTES));
        }
        self
    }
}

// ============================================================================
// IMPACT ENTRY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactSeverity {
    /// The node is tangentially related. A change may need a glance.
    Info,
    /// The node is affected but the impact is small.
    Low,
    /// The node is affected and the impact is real.
    Medium,
    /// The node is affected and the impact is large.
    High,
    /// The node is affected and the impact is load-bearing. The
    /// caller must verify before proceeding.
    Critical,
}

impl ImpactSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A single predicted consequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactEntry {
    /// The node predicted to be affected.
    pub node_id: String,
    pub node_label: String,
    pub node_kind: SimNodeKind,
    /// The severity of the impact.
    pub severity: ImpactSeverity,
    /// The path from the change to this node. The first element is
    /// the modified node; the last element is the affected node.
    /// The path is bounded at `MAX_IMPACT_PATH_LEN`.
    pub path: Vec<String>,
    /// The total propagation factor along the path. Higher is
    /// tighter coupling.
    pub factor: u32,
    /// A one-line justification of the severity.
    pub justification: String,
}

// ============================================================================
// VERIFICATION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationKind {
    RunUnitTest,
    RunTest,
    RunApiContractTest,
    ValidateConfig,
    RunMigrationTest,
    RunDeploymentDryRun,
    RunSecurityReview,
    RunIntegrationTest,
}

impl VerificationKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RunUnitTest => "run_unit_test",
            Self::RunTest => "run_test",
            Self::RunApiContractTest => "run_api_contract_test",
            Self::ValidateConfig => "validate_config",
            Self::RunMigrationTest => "run_migration_test",
            Self::RunDeploymentDryRun => "run_deployment_dry_run",
            Self::RunSecurityReview => "run_security_review",
            Self::RunIntegrationTest => "run_integration_test",
        }
    }

    /// A short human-readable description of what the verification
    /// requires.
    pub fn description(&self) -> &'static str {
        match self {
            Self::RunUnitTest => "run the unit tests for the affected symbol",
            Self::RunTest => "run the affected test suite",
            Self::RunApiContractTest => "run the API contract tests; a public API surface changed",
            Self::ValidateConfig => "validate the affected configuration files",
            Self::RunMigrationTest => "run the affected database migration tests",
            Self::RunDeploymentDryRun => "run a deployment dry-run against a staging environment",
            Self::RunSecurityReview => "run the security review; a security control was affected",
            Self::RunIntegrationTest => {
                "run the integration tests against the affected external service"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredVerification {
    pub kind: VerificationKind,
    /// The nodes that demand this verification.
    pub demanded_by: Vec<String>,
    /// A short note explaining why.
    pub note: String,
}

// ============================================================================
// AGGREGATE RISK
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateRisk {
    /// The change has no measured impact.
    None,
    /// The change has a small, well-contained impact.
    Low,
    /// The change has a real impact that must be verified.
    Medium,
    /// The change has a wide impact. A deployment gate is required.
    High,
    /// The change touches a load-bearing or irreversible surface.
    /// A human must authorise the deployment.
    Critical,
}

impl AggregateRisk {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Classify a numeric risk score.
    ///
    /// The thresholds are declared, monotone, and documented. A
    /// caller that wants a different classification applies their
    /// own policy to the raw score, which the report also carries.
    pub fn from_score(score: u32) -> Self {
        if score == 0 {
            Self::None
        } else if score <= 10 {
            Self::Low
        } else if score <= 40 {
            Self::Medium
        } else if score <= 100 {
            Self::High
        } else {
            Self::Critical
        }
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationOutcome {
    pub schema: u32,
    pub change: ProposedChange,
    /// The direct impact: nodes that have an edge from a modified
    /// node, at depth 1.
    pub direct_impact: Vec<ImpactEntry>,
    /// The indirect impact: nodes reached at depth ≥ 2.
    pub indirect_impact: Vec<ImpactEntry>,
    /// The raw risk score. A caller that wants its own thresholds
    /// uses this number directly.
    pub aggregate_risk_score: u32,
    /// The classified risk.
    pub aggregate_risk: AggregateRisk,
    /// The verifications the caller must run before proceeding.
    pub required_verifications: Vec<RequiredVerification>,
    /// The graph's fingerprint at simulation time.
    pub graph_fingerprint: String,
    /// The simulation's content-addressed fingerprint.
    pub fingerprint: String,
    /// Warnings: a modified node that does not exist, a modified
    /// node that is isolated, a bounded traversal, etc.
    pub warnings: Vec<String>,
}

impl SimulationOutcome {
    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.fingerprint = String::new();
        compute_outcome_fingerprint(&copy) == self.fingerprint
    }

    /// Whether the change is high-risk and requires human approval.
    pub fn requires_human_approval(&self) -> bool {
        matches!(self.aggregate_risk, AggregateRisk::Critical)
    }

    /// Whether the change touches an irreversible node.
    pub fn touches_irreversible(&self) -> bool {
        let all: Vec<&ImpactEntry> = self
            .direct_impact
            .iter()
            .chain(self.indirect_impact.iter())
            .collect();
        all.iter().any(|e| !e.severity_bool_reversible())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "simulation: {} — {}\n",
            self.aggregate_risk.label(),
            truncate_string(self.change.note.clone(), 200)
        ));
        out.push_str(&format!(
            "  modified nodes: {}\n",
            self.change.modified_nodes.len()
        ));
        out.push_str(&format!(
            "  risk score: {} ({})\n",
            self.aggregate_risk_score,
            self.aggregate_risk.label()
        ));
        out.push_str(&format!(
            "  fingerprint: {}\n",
            self.fingerprint
                .get(..self.fingerprint.len().min(16))
                .unwrap_or_default()
        ));
        if !self.direct_impact.is_empty() {
            out.push_str(&format!(
                "  direct impact: {} node(s)\n",
                self.direct_impact.len()
            ));
            for e in self.direct_impact.iter().take(16) {
                out.push_str(&format!(
                    "    [{}] {} ({}) — {}",
                    e.severity.label(),
                    e.node_id,
                    e.node_kind.label(),
                    truncate_string(e.justification.clone(), 120)
                ));
                out.push('\n');
            }
        }
        if !self.indirect_impact.is_empty() {
            out.push_str(&format!(
                "  indirect impact: {} node(s)\n",
                self.indirect_impact.len()
            ));
            for e in self.indirect_impact.iter().take(32) {
                out.push_str(&format!(
                    "    [{}] {} ({}) — path len {}\n",
                    e.severity.label(),
                    e.node_id,
                    e.node_kind.label(),
                    e.path.len()
                ));
            }
        }
        if !self.required_verifications.is_empty() {
            out.push_str(&format!(
                "  required verifications: {}\n",
                self.required_verifications.len()
            ));
            for v in self.required_verifications.iter().take(16) {
                out.push_str(&format!(
                    "    {} — {}\n",
                    v.kind.label(),
                    truncate_string(v.note.clone(), 120)
                ));
            }
        }
        if !self.warnings.is_empty() {
            out.push_str("  warnings:\n");
            for w in &self.warnings {
                out.push_str(&format!("    - {w}\n"));
            }
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

impl ImpactEntry {
    /// A convenience predicate used by `touches_irreversible`. We
    /// cannot store `reversible` in the entry without duplicating
    /// the node, so the predicate is derived from severity.
    ///
    /// **This whole module is unreachable.** `touches_irreversible` has
    /// no caller, and nothing outside this file references
    /// `software_simulation`: `lib.rs` declares it but has no `pub use`,
    /// and `milo-core` is `publish = false`, so there is no external
    /// consumer either. The tests in this file are the only thing that
    /// exercises any of it. See docs/verification/unwired-modules.js and
    /// docs/V5_ONE_PASS_HANDOFF.md MIN-38.
    ///
    /// `Critical` severity is reserved for load-bearing or
    /// irreversible nodes; everything below is reversible under the
    /// severity classification.
    fn severity_bool_reversible(&self) -> bool {
        !matches!(self.severity, ImpactSeverity::Critical)
    }
}

fn compute_outcome_fingerprint(o: &SimulationOutcome) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-simulation-outcome-v1\x00");
    h.update(o.schema.to_le_bytes());
    h.update(o.graph_fingerprint.as_bytes());
    h.update(b"\x00");
    let mut mods: Vec<&String> = o.change.modified_nodes.iter().collect();
    mods.sort();
    for m in mods {
        h.update(m.as_bytes());
        h.update(b"\x01");
    }
    h.update(o.change.note.as_bytes());
    h.update(b"\x02");
    for e in &o.direct_impact {
        h.update(e.node_id.as_bytes());
        h.update(b"\x00");
        h.update(e.severity.label().as_bytes());
        h.update(b"\x00");
        h.update(e.factor.to_le_bytes());
        h.update(b"\x03");
    }
    for e in &o.indirect_impact {
        h.update(e.node_id.as_bytes());
        h.update(b"\x00");
        h.update(e.severity.label().as_bytes());
        h.update(b"\x00");
        h.update(e.factor.to_le_bytes());
        h.update(b"\x04");
    }
    h.update(o.aggregate_risk_score.to_le_bytes());
    h.update(o.aggregate_risk.label().as_bytes());
    for v in &o.required_verifications {
        h.update(v.kind.label().as_bytes());
        h.update(b"\x05");
    }
    hex::encode(h.finalize())
}

// ============================================================================
// SIMULATION
// ============================================================================

/// Run a simulation.
///
/// The simulation:
///
///   1. Refuses a cyclic graph. A cycle makes the transitive
///      closure ill-defined. The outcome reports the cycle's nodes.
///   2. Computes the direct impact: for every modified node, every
///      node with an incoming edge is affected at depth 1.
///   3. Computes the indirect impact by BFS from the modified
///      nodes, bounded at `MAX_IMPACT_PATH_LEN`.
///   4. Assigns each impact a severity from its depth, the sum of
///      edge factors along the path, and the affected node's
///      criticality.
///   5. Assembles the required verifications from the affected
///      nodes' kinds.
///   6. Computes the aggregate risk score.
///   7. Content-addresses the outcome.
pub fn simulate(graph: &SimulationGraph, change: ProposedChange) -> Result<SimulationOutcome> {
    #[derive(Clone)]
    struct Reached {
        path: Vec<String>,
        total_factor: u32,
        depth: usize,
    }
    // 1. Refuse a cyclic graph.
    if let Some(cycle) = graph.find_cycle() {
        return Err(anyhow!(
            "cannot simulate a cyclic graph; first cycle ({} nodes): {}",
            cycle.len(),
            cycle.join(" → ")
        ));
    }

    let mut warnings: Vec<String> = Vec::new();

    // 2. Validate the modified nodes.
    let mut valid_modified: BTreeSet<String> = BTreeSet::new();
    for m in &change.modified_nodes {
        if graph.get_node(m).is_none() {
            warnings.push(format!("modified node '{m}' does not exist in the graph"));
        } else {
            valid_modified.insert(m.clone());
        }
    }
    if valid_modified.is_empty() && !change.modified_nodes.is_empty() {
        warnings.push("no modified node exists in the graph; the simulation is empty".into());
    }

    // 3. BFS from every modified node.
    //
    // We track a path per node: the shortest path from any modified
    // node to that node, in edges. The path length is bounded by
    // `MAX_IMPACT_PATH_LEN`.
    let mut reached: BTreeMap<String, Reached> = BTreeMap::new();

    for start in &valid_modified {
        let mut queue: VecDeque<Reached> = VecDeque::new();
        queue.push_back(Reached {
            path: vec![start.clone()],
            total_factor: 0,
            depth: 0,
        });
        while let Some(cur) = queue.pop_front() {
            if cur.depth >= MAX_IMPACT_PATH_LEN {
                continue;
            }
            let cur_id = match cur.path.last() {
                Some(id) => id.clone(),
                None => continue,
            };
            for edge in graph.outgoing_edges(&cur_id) {
                let factor = cur.total_factor.saturating_add(edge.factor());
                let mut path = cur.path.clone();
                path.push(edge.to.clone());
                let depth = cur.depth + 1;
                // Skip the node if we already reached it with a
                // lower-or-equal total factor at a shorter path.
                let skip = match reached.get(&edge.to) {
                    Some(existing) => existing.depth <= depth && existing.total_factor <= factor,
                    None => false,
                };
                if skip {
                    continue;
                }
                reached.insert(
                    edge.to.clone(),
                    Reached {
                        path: path.clone(),
                        total_factor: factor,
                        depth,
                    },
                );
                queue.push_back(Reached {
                    path,
                    total_factor: factor,
                    depth,
                });
            }
        }
    }

    // 4. Assign severities and split direct vs indirect.
    let mut direct_impact: Vec<ImpactEntry> = Vec::new();
    let mut indirect_impact: Vec<ImpactEntry> = Vec::new();
    for (id, r) in &reached {
        // A modified node is not an "impacted" node.
        if valid_modified.contains(id) {
            continue;
        }
        let Some(node) = graph.get_node(id) else {
            continue;
        };
        let severity = classify_severity(r.depth, r.total_factor, node);
        let justification = format!(
            "reached at depth {} with factor {}; node criticality {}; kind {}",
            r.depth,
            r.total_factor,
            node.criticality,
            node.kind.label()
        );
        let entry = ImpactEntry {
            node_id: id.clone(),
            node_label: node.label.clone(),
            node_kind: node.kind,
            severity,
            path: r.path.clone(),
            factor: r.total_factor,
            justification,
        };
        if r.depth == 1 {
            direct_impact.push(entry);
        } else {
            indirect_impact.push(entry);
        }
    }

    // Bound and sort.
    direct_impact.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    indirect_impact.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    if direct_impact.len() > MAX_IMPACT_ENTRIES {
        direct_impact.truncate(MAX_IMPACT_ENTRIES);
        warnings.push(format!(
            "direct impact truncated at {MAX_IMPACT_ENTRIES} entries"
        ));
    }
    if indirect_impact.len() > MAX_IMPACT_ENTRIES {
        indirect_impact.truncate(MAX_IMPACT_ENTRIES);
        warnings.push(format!(
            "indirect impact truncated at {MAX_IMPACT_ENTRIES} entries"
        ));
    }

    // 5. Required verifications.
    let mut verification_map: BTreeMap<VerificationKind, BTreeSet<String>> = BTreeMap::new();
    for e in direct_impact.iter().chain(indirect_impact.iter()) {
        let kind = e.node_kind.required_verification();
        verification_map
            .entry(kind)
            .or_default()
            .insert(e.node_id.clone());
    }
    let mut required_verifications: Vec<RequiredVerification> = verification_map
        .into_iter()
        .map(|(kind, demanded_by)| {
            let mut demanded: Vec<String> = demanded_by.into_iter().collect();
            demanded.sort();
            RequiredVerification {
                kind,
                note: format!(
                    "{} ({} node(s) demand this)",
                    kind.description(),
                    demanded.len()
                ),
                demanded_by: demanded,
            }
        })
        .collect();
    required_verifications.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.note.cmp(&b.note)));
    if required_verifications.len() > MAX_VERIFICATIONS {
        required_verifications.truncate(MAX_VERIFICATIONS);
        warnings.push(format!(
            "required verifications truncated at {MAX_VERIFICATIONS} entries"
        ));
    }

    // 6. Aggregate risk score.
    //
    // The formula: for every impacted node, add
    //     severity_weight(node) × edge_factor
    // where `severity_weight` is the node's risk weight. The score
    // is the sum. The caller can recompute it by hand.
    let mut aggregate_risk_score: u32 = 0;
    for e in direct_impact.iter().chain(indirect_impact.iter()) {
        let node = graph.get_node(&e.node_id);
        let node_weight = node.map(SimNode::risk_weight).unwrap_or(1);
        let severity_weight = match e.severity {
            ImpactSeverity::Info => 1u32,
            ImpactSeverity::Low => 2,
            ImpactSeverity::Medium => 4,
            ImpactSeverity::High => 8,
            ImpactSeverity::Critical => 16,
        };
        let contribution = node_weight
            .saturating_mul(severity_weight)
            .saturating_mul(e.factor.min(100));
        aggregate_risk_score = aggregate_risk_score.saturating_add(contribution);
    }
    let aggregate_risk = AggregateRisk::from_score(aggregate_risk_score);

    // Bound warnings.
    if warnings.len() > MAX_WARNINGS {
        warnings.truncate(MAX_WARNINGS);
        warnings.push(format!("warnings truncated at {MAX_WARNINGS}"));
    }
    for w in warnings.iter_mut() {
        *w = truncate_string(std::mem::take(w), MAX_WARNING_BYTES);
    }

    // 7. Assemble and fingerprint.
    let mut outcome = SimulationOutcome {
        schema: SCHEMA_VERSION,
        change,
        direct_impact,
        indirect_impact,
        aggregate_risk_score,
        aggregate_risk,
        required_verifications,
        graph_fingerprint: graph.fingerprint(),
        fingerprint: String::new(),
        warnings,
    };
    outcome.fingerprint = compute_outcome_fingerprint(&outcome);
    Ok(outcome)
}

/// Classify the severity of an impact from its depth, its total
/// edge factor, and the affected node.
///
/// The rules are declared and monotone:
///
///   * An affected `Security`, `PublicApi`, `Database`, or
///     `Deployment` node is `Critical` when its criticality is ≥ 4.
///   * An affected node with `criticality == 5` is at least `High`.
///   * An affected node with `criticality == 4` is at least `Medium`.
///   * The depth contributes: depth 1 is one tier higher than
///     depth 3+. The factor contributes: factor ≥ 12 is one tier
///     higher; factor ≥ 24 is two tiers higher.
fn classify_severity(depth: usize, factor: u32, node: &SimNode) -> ImpactSeverity {
    // Base tier from the node's criticality.
    let mut tier: u8 = match node.criticality {
        1 => 0, // Info
        2 => 1, // Low
        3 => 2, // Medium
        4 => 3, // High
        _ => 4, // Critical
    };

    // Escalate for load-bearing node kinds.
    if matches!(
        node.kind,
        SimNodeKind::Security
            | SimNodeKind::PublicApi
            | SimNodeKind::Database
            | SimNodeKind::Deployment
    ) && node.criticality >= 4
    {
        tier = tier.max(4);
    }

    // Depth contributes: depth 1 raises the tier by 1.
    if depth <= 1 {
        tier = tier.saturating_add(1);
    }

    // Factor contributes: factor ≥ 24 raises by 2; factor ≥ 12
    // raises by 1.
    if factor >= 24 {
        tier = tier.saturating_add(2);
    } else if factor >= 12 {
        tier = tier.saturating_add(1);
    }

    match tier {
        0 => ImpactSeverity::Info,
        1 => ImpactSeverity::Low,
        2 => ImpactSeverity::Medium,
        3 => ImpactSeverity::High,
        _ => ImpactSeverity::Critical,
    }
}

// ============================================================================
// HELPERS
// ============================================================================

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

    fn mk_graph_chain() -> SimulationGraph {
        // a → b → c → d
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("a", "mod a", SimNodeKind::Module).unwrap())
            .unwrap();
        g.add_node(SimNode::new("b", "sym b", SimNodeKind::Symbol).unwrap())
            .unwrap();
        g.add_node(SimNode::new("c", "api c", SimNodeKind::PublicApi).unwrap())
            .unwrap();
        g.add_node(
            SimNode::new("d", "db d", SimNodeKind::Database)
                .unwrap()
                .with_criticality(5)
                .irreversible(),
        )
        .unwrap();
        g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("b", "c", SimEdgeKind::Implements).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("c", "d", SimEdgeKind::Writes).unwrap())
            .unwrap();
        g
    }

    fn mk_graph_diamond() -> SimulationGraph {
        // a → b → d, a → c → d
        let mut g = SimulationGraph::new();
        for id in ["a", "b", "c", "d"] {
            g.add_node(SimNode::new(id, id, SimNodeKind::Symbol).unwrap())
                .unwrap();
        }
        g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("a", "c", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("b", "d", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("c", "d", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g
    }

    // ---------------------------------------------------------------
    // Graph construction
    // ---------------------------------------------------------------

    #[test]
    fn graph_new_is_empty() {
        let g = SimulationGraph::new();
        assert!(g.is_empty());
        assert_eq!(g.node_count(), 0);
        assert_eq!(g.edge_count(), 0);
    }

    #[test]
    fn add_node_idempotent() {
        let mut g = SimulationGraph::new();
        let n1 = SimNode::new("a", "A", SimNodeKind::Module).unwrap();
        let n2 = SimNode::new("a", "A2", SimNodeKind::Module).unwrap();
        g.add_node(n1).unwrap();
        g.add_node(n2).unwrap();
        assert_eq!(g.node_count(), 1);
        assert_eq!(g.get_node("a").unwrap().label, "A2");
    }

    #[test]
    fn add_node_rejects_empty_id() {
        let r = SimNode::new("", "A", SimNodeKind::Module);
        assert!(r.is_err());
    }

    #[test]
    fn add_edge_requires_both_endpoints() {
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("a", "A", SimNodeKind::Module).unwrap())
            .unwrap();
        let r = g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap());
        assert!(r.is_err());
        let r = g.add_edge(SimEdge::new("b", "a", SimEdgeKind::Calls).unwrap());
        assert!(r.is_err());
    }

    #[test]
    fn add_edge_rejects_self_loop() {
        let r = SimEdge::new("a", "a", SimEdgeKind::Calls);
        assert!(r.is_err());
    }

    #[test]
    fn add_edge_idempotent() {
        let mut g = SimulationGraph::new();
        for id in ["a", "b"] {
            g.add_node(SimNode::new(id, id, SimNodeKind::Symbol).unwrap())
                .unwrap();
        }
        let e1 = SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap();
        let e2 = SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap();
        g.add_edge(e1).unwrap();
        g.add_edge(e2).unwrap();
        assert_eq!(g.edge_count(), 1);
    }

    // ---------------------------------------------------------------
    // Cycle detection
    // ---------------------------------------------------------------

    #[test]
    fn find_cycle_none_for_acyclic() {
        let g = mk_graph_chain();
        assert!(g.find_cycle().is_none());
    }

    #[test]
    fn find_cycle_detects_two_node_cycle() {
        let mut g = SimulationGraph::new();
        for id in ["a", "b"] {
            g.add_node(SimNode::new(id, id, SimNodeKind::Symbol).unwrap())
                .unwrap();
        }
        g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("b", "a", SimEdgeKind::Calls).unwrap())
            .unwrap();
        let cycle = g.find_cycle().expect("cycle");
        assert!(cycle.len() >= 2);
    }

    #[test]
    fn find_cycle_detects_self_cycle_three() {
        let mut g = SimulationGraph::new();
        for id in ["a", "b", "c"] {
            g.add_node(SimNode::new(id, id, SimNodeKind::Symbol).unwrap())
                .unwrap();
        }
        g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("b", "c", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("c", "a", SimEdgeKind::Calls).unwrap())
            .unwrap();
        assert!(g.find_cycle().is_some());
    }

    #[test]
    fn simulate_refuses_a_cyclic_graph() {
        let mut g = SimulationGraph::new();
        for id in ["a", "b"] {
            g.add_node(SimNode::new(id, id, SimNodeKind::Symbol).unwrap())
                .unwrap();
        }
        g.add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        g.add_edge(SimEdge::new("b", "a", SimEdgeKind::Calls).unwrap())
            .unwrap();
        let change = ProposedChange::new("test").with_modified("a");
        let r = simulate(&g, change);
        assert!(r.is_err());
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("cyclic"), "unexpected error: {msg}");
    }

    // ---------------------------------------------------------------
    // Reachability
    // ---------------------------------------------------------------

    #[test]
    fn dependents_of_chain() {
        let g = mk_graph_chain();
        let d = g.dependents_of("a");
        assert!(d.contains("b"));
        assert!(d.contains("c"));
        assert!(d.contains("d"));
        assert!(!d.contains("a"));
    }

    #[test]
    fn reachable_within_bounds_depth() {
        let g = mk_graph_chain();
        let d = g.reachable_within("a", 1);
        assert!(d.contains("b"));
        assert!(!d.contains("c"));
    }

    #[test]
    fn reachable_within_unknown_start_is_empty() {
        let g = mk_graph_chain();
        assert!(g.reachable_within("nonexistent", 5).is_empty());
    }

    // ---------------------------------------------------------------
    // Simulation: direct vs indirect
    // ---------------------------------------------------------------

    #[test]
    fn simulate_splits_direct_and_indirect() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        assert!(out.direct_impact.iter().any(|e| e.node_id == "b"));
        assert!(out.indirect_impact.iter().any(|e| e.node_id == "c"));
        assert!(out.indirect_impact.iter().any(|e| e.node_id == "d"));
    }

    #[test]
    fn simulate_skips_modified_nodes_from_impact() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a and b")
            .with_modified("a")
            .with_modified("b");
        let out = simulate(&g, change).unwrap();
        assert!(!out.direct_impact.iter().any(|e| e.node_id == "a"));
        assert!(!out.direct_impact.iter().any(|e| e.node_id == "b"));
        assert!(!out.indirect_impact.iter().any(|e| e.node_id == "a"));
        assert!(!out.indirect_impact.iter().any(|e| e.node_id == "b"));
    }

    #[test]
    fn simulate_diamond_reaches_d_once() {
        let g = mk_graph_diamond();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        let d_count = out
            .direct_impact
            .iter()
            .chain(out.indirect_impact.iter())
            .filter(|e| e.node_id == "d")
            .count();
        assert_eq!(d_count, 1, "d must be reported exactly once");
    }

    // ---------------------------------------------------------------
    // Severity classification
    // ---------------------------------------------------------------

    #[test]
    fn severity_escalates_with_criticality() {
        let low = SimNode::new("a", "a", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(1);
        let high = SimNode::new("a", "a", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(5);
        let low_sev = classify_severity(1, 1, &low);
        let high_sev = classify_severity(1, 1, &high);
        assert!(high_sev >= low_sev);
    }

    #[test]
    fn severity_escalates_for_load_bearing_kinds() {
        let security = SimNode::new("s", "s", SimNodeKind::Security)
            .unwrap()
            .with_criticality(4);
        let symbol = SimNode::new("s", "s", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(4);
        let sec_sev = classify_severity(1, 1, &security);
        let sym_sev = classify_severity(1, 1, &symbol);
        assert!(sec_sev >= sym_sev);
        assert!(matches!(sec_sev, ImpactSeverity::Critical));
    }

    #[test]
    fn severity_escalates_with_factor() {
        let node = SimNode::new("a", "a", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(2);
        let low_factor = classify_severity(3, 1, &node);
        let high_factor = classify_severity(3, 25, &node);
        assert!(high_factor > low_factor);
    }

    // ---------------------------------------------------------------
    // Required verifications
    // ---------------------------------------------------------------

    #[test]
    fn simulate_produces_verifications() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        assert!(!out.required_verifications.is_empty());
    }

    #[test]
    fn security_impact_demands_security_review() {
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("a", "a", SimNodeKind::Symbol).unwrap())
            .unwrap();
        g.add_node(
            SimNode::new("sec", "sec", SimNodeKind::Security)
                .unwrap()
                .with_criticality(5),
        )
        .unwrap();
        g.add_edge(SimEdge::new("a", "sec", SimEdgeKind::Calls).unwrap())
            .unwrap();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        assert!(out
            .required_verifications
            .iter()
            .any(|v| matches!(v.kind, VerificationKind::RunSecurityReview)));
    }

    #[test]
    fn database_impact_demands_migration_test() {
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("a", "a", SimNodeKind::Symbol).unwrap())
            .unwrap();
        g.add_node(
            SimNode::new("db", "db", SimNodeKind::Database)
                .unwrap()
                .with_criticality(5),
        )
        .unwrap();
        g.add_edge(SimEdge::new("a", "db", SimEdgeKind::Writes).unwrap())
            .unwrap();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        assert!(out
            .required_verifications
            .iter()
            .any(|v| matches!(v.kind, VerificationKind::RunMigrationTest)));
    }

    // ---------------------------------------------------------------
    // Aggregate risk
    // ---------------------------------------------------------------

    #[test]
    fn aggregate_risk_thresholds_are_monotone() {
        assert_eq!(AggregateRisk::from_score(0), AggregateRisk::None);
        assert_eq!(AggregateRisk::from_score(5), AggregateRisk::Low);
        assert_eq!(AggregateRisk::from_score(20), AggregateRisk::Medium);
        assert_eq!(AggregateRisk::from_score(80), AggregateRisk::High);
        assert_eq!(AggregateRisk::from_score(200), AggregateRisk::Critical);
    }

    #[test]
    fn simulate_with_no_impact_has_none_risk() {
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("isolated", "x", SimNodeKind::Symbol).unwrap())
            .unwrap();
        let change = ProposedChange::new("edit").with_modified("isolated");
        let out = simulate(&g, change).unwrap();
        assert_eq!(out.aggregate_risk, AggregateRisk::None);
        assert_eq!(out.aggregate_risk_score, 0);
    }

    #[test]
    fn simulate_load_bearing_change_has_higher_risk() {
        // Ceteris-paribus: the same chain, only the database's
        // criticality/irreversibility differs. A previous version of
        // this test compared the 4-node chain below (which itself ends
        // in a critical irreversible DB) against a smaller 2-node graph
        // and demanded the smaller graph win — a false premise, not a
        // scoring bug: the aggregate sums over impacted nodes, so more
        // critical nodes MUST score higher. Scores observed for the old
        // pair: 7968 (chain) vs 2400 (small graph), correctly ordered.
        let heavy = mk_graph_chain();
        let out_heavy = simulate(&heavy, ProposedChange::new("edit a").with_modified("a")).unwrap();

        let mut light = SimulationGraph::new();
        light
            .add_node(SimNode::new("a", "mod a", SimNodeKind::Module).unwrap())
            .unwrap();
        light
            .add_node(SimNode::new("b", "sym b", SimNodeKind::Symbol).unwrap())
            .unwrap();
        light
            .add_node(SimNode::new("c", "api c", SimNodeKind::PublicApi).unwrap())
            .unwrap();
        light
            .add_node(SimNode::new("d", "db d", SimNodeKind::Database).unwrap())
            .unwrap();
        light
            .add_edge(SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap())
            .unwrap();
        light
            .add_edge(SimEdge::new("b", "c", SimEdgeKind::Implements).unwrap())
            .unwrap();
        light
            .add_edge(SimEdge::new("c", "d", SimEdgeKind::Writes).unwrap())
            .unwrap();
        let out_light = simulate(&light, ProposedChange::new("edit a").with_modified("a")).unwrap();

        assert!(
            out_heavy.aggregate_risk_score > out_light.aggregate_risk_score,
            "critical irreversible database must raise the score: {} vs {}",
            out_heavy.aggregate_risk_score,
            out_light.aggregate_risk_score
        );
    }

    // ---------------------------------------------------------------
    // Determinism and fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn simulate_is_deterministic() {
        let g = mk_graph_chain();
        let make = || ProposedChange::new("edit a").with_modified("a");
        let a = simulate(&g, make()).unwrap();
        let b = simulate(&g, make()).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.aggregate_risk_score, b.aggregate_risk_score);
    }

    #[test]
    fn outcome_fingerprint_detects_tamper() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a").with_modified("a");
        let mut out = simulate(&g, change).unwrap();
        assert!(out.verify());
        out.aggregate_risk_score = 0;
        assert!(!out.verify());
    }

    #[test]
    fn graph_fingerprint_is_deterministic() {
        let a = mk_graph_chain();
        let b = mk_graph_chain();
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn graph_fingerprint_changes_with_structure() {
        let a = mk_graph_chain();
        let b = mk_graph_diamond();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    // ---------------------------------------------------------------
    // Warnings
    // ---------------------------------------------------------------

    #[test]
    fn simulate_warns_on_unknown_modified_node() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit").with_modified("nonexistent");
        let out = simulate(&g, change).unwrap();
        assert!(out.warnings.iter().any(|w| w.contains("nonexistent")));
    }

    #[test]
    fn simulate_warns_when_all_modified_nodes_are_unknown() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit").with_modified("x");
        let out = simulate(&g, change).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| w.contains("no modified node exists")));
    }

    // ---------------------------------------------------------------
    // Render / JSON
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        let s = out.render();
        assert!(s.contains("simulation:"));
        assert!(s.contains("risk score:"));
        assert!(s.contains("fingerprint:"));
    }

    #[test]
    fn json_is_valid() {
        let g = mk_graph_chain();
        let change = ProposedChange::new("edit a").with_modified("a");
        let out = simulate(&g, change).unwrap();
        let j = out.export_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["schema"], SCHEMA_VERSION);
        assert!(v.get("direct_impact").is_some());
        assert!(v.get("aggregate_risk").is_some());
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn graph_is_bounded() {
        let mut g = SimulationGraph::new();
        for i in 0..1_000 {
            g.add_node(
                SimNode::new(format!("n{i:06}"), format!("n{i}"), SimNodeKind::Symbol).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(g.node_count(), 1_000);
    }

    #[test]
    fn simulate_bounds_direct_impact() {
        // Create a fan-out of 10_000 nodes from a single modified
        // node. Direct impact must be bounded at MAX_IMPACT_ENTRIES.
        let mut g = SimulationGraph::new();
        g.add_node(SimNode::new("hub", "hub", SimNodeKind::Module).unwrap())
            .unwrap();
        for i in 0..10_000 {
            let id = format!("leaf{i:05}");
            g.add_node(SimNode::new(&id, &id, SimNodeKind::Symbol).unwrap())
                .unwrap();
            g.add_edge(SimEdge::new("hub", &id, SimEdgeKind::Calls).unwrap())
                .unwrap();
        }
        let change = ProposedChange::new("edit hub").with_modified("hub");
        let out = simulate(&g, change).unwrap();
        assert!(out.direct_impact.len() <= MAX_IMPACT_ENTRIES);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn edge_factor_is_product() {
        let e = SimEdge::new("a", "b", SimEdgeKind::Writes)
            .unwrap()
            .with_strength(4);
        // Writes multiplier is 5, strength 4 → 20.
        assert_eq!(e.factor(), 20);
    }

    #[test]
    fn node_risk_weight_doubles_for_irreversible() {
        let r = SimNode::new("a", "a", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(3);
        let ir = SimNode::new("a", "a", SimNodeKind::Symbol)
            .unwrap()
            .with_criticality(3)
            .irreversible();
        assert_eq!(r.risk_weight(), 3);
        assert_eq!(ir.risk_weight(), 6);
    }

    #[test]
    fn edge_key_is_deterministic() {
        let e1 = SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap();
        let e2 = SimEdge::new("a", "b", SimEdgeKind::Calls).unwrap();
        assert_eq!(e1.key(), e2.key());
    }

    #[test]
    fn truncate_handles_utf8_boundary() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
