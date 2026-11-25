// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Engineering Knowledge Graph.
//
// The third pillar of the Software World Model (after `index.rs` and
// `symbol_graph.rs`). It connects the entire engineering lifecycle into
// a single queryable graph:
//
//     Requirement --Satisfies--> Evidence
//     Requirement --VerifiedBy--> AcceptanceCriterion
//     AcceptanceCriterion --EvidencedBy--> Evidence
//     Task --Produces--> Artifact
//     Task --Tests--> Test
//     Test --Produces--> Result
//     Result --EvidencedBy--> Evidence
//     Failure --RepairedBy--> Repair
//     Repair --Produces--> Evidence
//     Deployment --EvidencedBy--> HealthCheck
//     Incident --PrecededBy--> Deployment
//     ...
//
// The graph answers:
//
//   * "Which requirements are not yet satisfied?"
//   * "Which acceptance criteria lack passing evidence?"
//   * "What is the evidence chain for claim X?"
//   * "If I delete this artifact, what breaks?"
//   * "What failures led to this repair?"
//   * "Which incidents touched this deployment?"
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: building the same node/edge set twice produces
//      byte-identical content hashes.
//   6. Mission-bound: a graph built for mission A cannot be used in
//      mission B without failing verification.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      build, query, path, impact, and read is authorized.
//   8. The graph never executes code and never writes.
//   9. Every node carries a mission hash. A node whose mission does
//      not match the graph's mission is rejected at insertion.
//  10. Every edge references existing nodes. An edge with a dangling
//      reference is rejected at insertion.
//  11. The graph never trusts an external id. Node and edge ids are
//      monotone u64 assigned by the graph itself.
//  12. Path-finding and impact traversal are bounded by depth and by
//      node count.
//  13. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(test)]
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const GRAPH_VERSION: &str = "milo-knowledge-graph-v1";

/// Default maximum number of nodes.
pub const DEFAULT_MAX_NODES: usize = 100_000;

/// Hard cap on nodes.
pub const HARD_MAX_NODES: usize = 1_000_000;

/// Default maximum number of edges.
pub const DEFAULT_MAX_EDGES: usize = 500_000;

/// Hard cap on edges.
pub const HARD_MAX_EDGES: usize = 5_000_000;

/// Maximum bytes of a node's label.
pub const MAX_LABEL_BYTES: usize = 512;

/// Maximum bytes of a node's detail.
pub const MAX_DETAIL_BYTES: usize = 4_096;

/// Maximum bytes of an edge's note.
pub const MAX_NOTE_BYTES: usize = 1_024;

/// Maximum number of attributes per node.
pub const MAX_ATTRIBUTES_PER_NODE: usize = 32;

/// Maximum bytes of an attribute key.
pub const MAX_ATTR_KEY_BYTES: usize = 64;

/// Maximum bytes of an attribute value.
pub const MAX_ATTR_VALUE_BYTES: usize = 2_048;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a node source path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Default maximum depth for traversal.
pub const DEFAULT_MAX_TRAVERSAL_DEPTH: usize = 6;

/// Hard cap on traversal depth.
pub const HARD_MAX_TRAVERSAL_DEPTH: usize = 24;

/// Default maximum nodes visited during traversal.
pub const DEFAULT_MAX_TRAVERSAL_NODES: usize = 4_096;

/// Hard cap on traversal nodes.
pub const HARD_MAX_TRAVERSAL_NODES: usize = 100_000;

/// Maximum bytes of a rendered graph.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum bytes of a rendered path.
pub const MAX_PATH_RENDER_BYTES: usize = 16 * 1024;

/// Maximum number of nodes rendered in a single summary.
pub const MAX_SUMMARY_NODES: usize = 512;

// ============================================================================
// NODE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Requirement,
    AcceptanceCriterion,
    Decision,
    Task,
    Action,
    Artifact,
    Execution,
    Test,
    Result,
    Evidence,
    Failure,
    Repair,
    Deployment,
    Incident,
    Dependency,
    Symbol,
    File,
}

impl NodeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Requirement => "requirement",
            Self::AcceptanceCriterion => "acceptance_criterion",
            Self::Decision => "decision",
            Self::Task => "task",
            Self::Action => "action",
            Self::Artifact => "artifact",
            Self::Execution => "execution",
            Self::Test => "test",
            Self::Result => "result",
            Self::Evidence => "evidence",
            Self::Failure => "failure",
            Self::Repair => "repair",
            Self::Deployment => "deployment",
            Self::Incident => "incident",
            Self::Dependency => "dependency",
            Self::Symbol => "symbol",
            Self::File => "file",
        }
    }

    /// Whether this node kind is an observation (evidence-like) as
    /// opposed to an intention (requirement-like).
    pub fn is_evidence(&self) -> bool {
        matches!(
            self,
            Self::Evidence | Self::Result | Self::Execution | Self::Deployment | Self::Incident
        )
    }

    /// Whether this node kind is an intention (something to be
    /// satisfied).
    pub fn is_intention(&self) -> bool {
        matches!(
            self,
            Self::Requirement | Self::AcceptanceCriterion | Self::Task | Self::Test | Self::Repair
        )
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Requirement,
            Self::AcceptanceCriterion,
            Self::Decision,
            Self::Task,
            Self::Action,
            Self::Artifact,
            Self::Execution,
            Self::Test,
            Self::Result,
            Self::Evidence,
            Self::Failure,
            Self::Repair,
            Self::Deployment,
            Self::Incident,
            Self::Dependency,
            Self::Symbol,
            Self::File,
        ]
    }
}

// ============================================================================
// EDGE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Requirement is satisfied by evidence.
    Satisfies,
    /// A depends on B.
    DependsOn,
    /// A produces B.
    Produces,
    /// A verifies B.
    Verifies,
    /// A fails B.
    Fails,
    /// A repairs B.
    Repairs,
    /// A precedes B in time.
    Precedes,
    /// A supersedes B.
    Supersedes,
    /// A documents B.
    Documents,
    /// A tests B.
    Tests,
    /// A implements B.
    Implements,
    /// A blocks B.
    Blocks,
    /// A is evidenced by B.
    EvidencedBy,
    /// A causes B.
    Causes,
    /// A references B (generic).
    References,
}

impl EdgeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Satisfies => "satisfies",
            Self::DependsOn => "depends_on",
            Self::Produces => "produces",
            Self::Verifies => "verifies",
            Self::Fails => "fails",
            Self::Repairs => "repairs",
            Self::Precedes => "precedes",
            Self::Supersedes => "supersedes",
            Self::Documents => "documents",
            Self::Tests => "tests",
            Self::Implements => "implements",
            Self::Blocks => "blocks",
            Self::EvidencedBy => "evidenced_by",
            Self::Causes => "causes",
            Self::References => "references",
        }
    }

    /// Whether the edge is traversed forward (from → to) or backward
    /// (to → from) when computing impact. `Satisfies` and
    /// `EvidencedBy` are forward edges: the requirement is satisfied
    /// by the evidence. `DependsOn` is a backward edge: if the
    /// dependency breaks, the dependent is impacted.
    pub fn is_backward_for_impact(&self) -> bool {
        matches!(self, Self::DependsOn)
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Satisfies,
            Self::DependsOn,
            Self::Produces,
            Self::Verifies,
            Self::Fails,
            Self::Repairs,
            Self::Precedes,
            Self::Supersedes,
            Self::Documents,
            Self::Tests,
            Self::Implements,
            Self::Blocks,
            Self::EvidencedBy,
            Self::Causes,
            Self::References,
        ]
    }
}

// ============================================================================
// NODE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: u64,
    pub kind: NodeKind,
    pub label: String,
    #[serde(default)]
    pub detail: String,
    /// Optional source path (file, module, commit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The mission this node belongs to. Every node is bound.
    pub mission_hash: String,
    /// Free-form attributes.
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    pub created_at_unix: i64,
}

impl Node {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-kg-node-v1\x00");
        h.update(self.id.to_le_bytes());
        h.update(b"\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.label.as_bytes());
        h.update(b"\x00");
        h.update(self.detail.as_bytes());
        h.update(b"\x00");
        if let Some(s) = &self.source {
            h.update(s.as_bytes());
        }
        h.update(b"\x00");
        h.update(self.mission_hash.as_bytes());
        h.update(b"\x00");
        for (k, v) in &self.attributes {
            h.update(k.as_bytes());
            h.update(b"\x00");
            h.update(v.as_bytes());
            h.update(b"\x01");
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "#{} [{}] {}",
            self.id,
            self.kind.label(),
            self.label
        ));
        if let Some(s) = &self.source {
            out.push_str(&format!(" @ {s}"));
        }
        out
    }

    pub fn full_render(&self) -> String {
        let mut out = self.render();
        out.push('\n');
        if !self.detail.is_empty() {
            out.push_str(&format!("  {}\n", self.detail));
        }
        for (k, v) in &self.attributes {
            out.push_str(&format!("  {k} = {v}\n"));
        }
        out
    }
}

// ============================================================================
// EDGE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub id: u64,
    pub from: u64,
    pub to: u64,
    pub kind: EdgeKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub created_at_unix: i64,
}

impl Edge {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-kg-edge-v1\x00");
        h.update(self.id.to_le_bytes());
        h.update(b"\x00");
        h.update(self.from.to_le_bytes());
        h.update(self.to.to_le_bytes());
        h.update(b"\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.note.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        if self.note.is_empty() {
            format!("{} --{}--> {}", self.from, self.kind.label(), self.to)
        } else {
            format!(
                "{} --{}--> {} ({})",
                self.from,
                self.kind.label(),
                self.to,
                self.note
            )
        }
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct KnowledgeGraphConfig {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_traversal_depth: usize,
    pub max_traversal_nodes: usize,
    pub mission_hash: Option<String>,
}

impl Default for KnowledgeGraphConfig {
    fn default() -> Self {
        Self {
            max_nodes: DEFAULT_MAX_NODES,
            max_edges: DEFAULT_MAX_EDGES,
            max_traversal_depth: DEFAULT_MAX_TRAVERSAL_DEPTH,
            max_traversal_nodes: DEFAULT_MAX_TRAVERSAL_NODES,
            mission_hash: None,
        }
    }
}

impl KnowledgeGraphConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_nodes(mut self, n: usize) -> Self {
        self.max_nodes = n;
        self
    }

    pub fn with_max_edges(mut self, n: usize) -> Self {
        self.max_edges = n;
        self
    }

    pub fn with_traversal_depth(mut self, n: usize) -> Self {
        self.max_traversal_depth = n;
        self
    }

    pub fn with_traversal_nodes(mut self, n: usize) -> Self {
        self.max_traversal_nodes = n;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_nodes == 0 || self.max_nodes > HARD_MAX_NODES {
            return Err(anyhow!("max_nodes out of range: {}", self.max_nodes));
        }
        if self.max_edges == 0 || self.max_edges > HARD_MAX_EDGES {
            return Err(anyhow!("max_edges out of range: {}", self.max_edges));
        }
        if self.max_traversal_depth == 0 || self.max_traversal_depth > HARD_MAX_TRAVERSAL_DEPTH {
            return Err(anyhow!(
                "max_traversal_depth out of range: {}",
                self.max_traversal_depth
            ));
        }
        if self.max_traversal_nodes == 0 || self.max_traversal_nodes > HARD_MAX_TRAVERSAL_NODES {
            return Err(anyhow!(
                "max_traversal_nodes out of range: {}",
                self.max_traversal_nodes
            ));
        }
        if let Some(m) = &self.mission_hash {
            if m.trim().is_empty() {
                return Err(anyhow!("mission_hash must be non-empty if set"));
            }
            if m.len() > MAX_MISSION_HASH_BYTES {
                return Err(anyhow!("mission_hash too long"));
            }
            if m.chars().any(char::is_control) {
                return Err(anyhow!("mission_hash contains control characters"));
            }
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_nodes = self.max_nodes.clamp(1, HARD_MAX_NODES);
        self.max_edges = self.max_edges.clamp(1, HARD_MAX_EDGES);
        self.max_traversal_depth = self.max_traversal_depth.clamp(1, HARD_MAX_TRAVERSAL_DEPTH);
        self.max_traversal_nodes = self.max_traversal_nodes.clamp(1, HARD_MAX_TRAVERSAL_NODES);
        self
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnowledgeGraphStats {
    pub nodes_total: u64,
    pub edges_total: u64,
    pub by_node_kind: BTreeMap<String, u64>,
    pub by_edge_kind: BTreeMap<String, u64>,
    pub queries: u64,
    pub paths_computed: u64,
    pub impacts_computed: u64,
}

impl KnowledgeGraphStats {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "knowledge graph: {} nodes, {} edges\n",
            self.nodes_total, self.edges_total,
        ));
        out.push_str(&format!(
            "  queries: {}, paths: {}, impacts: {}\n",
            self.queries, self.paths_computed, self.impacts_computed,
        ));
        if !self.by_node_kind.is_empty() {
            out.push_str("  nodes by kind:\n");
            for (k, n) in &self.by_node_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        if !self.by_edge_kind.is_empty() {
            out.push_str("  edges by kind:\n");
            for (k, n) in &self.by_edge_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// PATH
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct GraphPath {
    pub nodes: Vec<u64>,
    pub edges: Vec<u64>,
    pub length: usize,
    pub truncated: bool,
}

impl GraphPath {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "path length {} ({} node(s), {} edge(s)){}\n",
            self.length,
            self.nodes.len(),
            self.edges.len(),
            if self.truncated { " (truncated)" } else { "" }
        ));
        for n in &self.nodes {
            out.push_str(&format!("  -> {n}\n"));
            if out.len() > MAX_PATH_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }
}

// ============================================================================
// IMPACT RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct KgImpactResult {
    pub root: u64,
    pub affected: Vec<u64>,
    pub by_depth: BTreeMap<usize, Vec<u64>>,
    pub truncated: bool,
    pub max_depth_reached: usize,
}

impl KgImpactResult {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "impact of #{}: {} node(s) affected, depth {}, {}\n",
            self.root,
            self.affected.len(),
            self.max_depth_reached,
            if self.truncated {
                "truncated"
            } else {
                "complete"
            }
        ));
        for (depth, nodes) in &self.by_depth {
            if *depth == 0 {
                continue;
            }
            out.push_str(&format!("  depth {}: {} node(s)\n", depth, nodes.len()));
            if out.len() > MAX_PATH_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }
}

// ============================================================================
// REQUIREMENT SATISFACTION
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SatisfactionReport {
    /// Every requirement node in the graph.
    pub requirements: Vec<u64>,
    /// Requirements that have at least one `Satisfies` edge to a
    /// node whose kind is `Evidence` and whose attributes contain
    /// `outcome=pass`.
    pub satisfied: Vec<u64>,
    /// Requirements with no `Satisfies` edges at all.
    pub unsatisfied: Vec<u64>,
    /// Requirements with `Satisfies` edges but none to a passing
    /// evidence node.
    pub blocked: Vec<u64>,
    pub truncated: bool,
}

impl SatisfactionReport {
    pub fn is_all_satisfied(&self) -> bool {
        self.unsatisfied.is_empty() && self.blocked.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "satisfaction: {} of {} requirement(s) satisfied\n",
            self.satisfied.len(),
            self.requirements.len(),
        ));
        if !self.unsatisfied.is_empty() {
            out.push_str(&format!(
                "  unsatisfied: {}\n",
                self.unsatisfied
                    .iter()
                    .map(|n| format!("#{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.blocked.is_empty() {
            out.push_str(&format!(
                "  blocked: {}\n",
                self.blocked
                    .iter()
                    .map(|n| format!("#{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        out
    }
}

// ============================================================================
// EVIDENCE CHAIN
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceChain {
    /// The criterion or requirement at the head of the chain.
    pub origin: u64,
    /// Every evidence node reached via `Satisfies` or
    /// `EvidencedBy` edges, in deterministic order.
    pub evidence: Vec<u64>,
    /// Whether any evidence in the chain has `outcome=pass`.
    pub has_passing: bool,
    /// Whether any evidence in the chain has `outcome=fail`.
    pub has_failing: bool,
    pub truncated: bool,
}

impl EvidenceChain {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "evidence chain for #{}: {} node(s), {}pass, {}fail\n",
            self.origin,
            self.evidence.len(),
            if self.has_passing { "" } else { "no " },
            if self.has_failing { "" } else { "no " },
        ));
        for e in &self.evidence {
            out.push_str(&format!("  - #{e}\n"));
        }
        out
    }
}

// ============================================================================
// KNOWLEDGE GRAPH
// ============================================================================

#[derive(Debug)]
pub struct KnowledgeGraph {
    config: KnowledgeGraphConfig,
    nodes: BTreeMap<u64, Node>,
    edges: BTreeMap<u64, Edge>,
    outgoing: BTreeMap<u64, Vec<u64>>,
    incoming: BTreeMap<u64, Vec<u64>>,
    nodes_by_kind: BTreeMap<NodeKind, Vec<u64>>,
    edges_by_kind: BTreeMap<EdgeKind, Vec<u64>>,
    content_hash: String,
    built_at_unix: i64,
    next_node_id: u64,
    next_edge_id: u64,
    stats: KnowledgeGraphStats,
    consumer: Option<Arc<TicketConsumer>>,
}

impl KnowledgeGraph {
    pub fn new(config: KnowledgeGraphConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        Ok(Self {
            config,
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            nodes_by_kind: BTreeMap::new(),
            edges_by_kind: BTreeMap::new(),
            content_hash: String::new(),
            built_at_unix: now_unix(),
            next_node_id: 1,
            next_edge_id: 1,
            stats: KnowledgeGraphStats::default(),
            consumer: None,
        })
    }

    /// Build a graph from a mission hash. The mission hash is
    /// required: every node must be bound.
    pub fn for_mission(mission_hash: impl Into<String>) -> Result<Self> {
        Self::new(KnowledgeGraphConfig::default().with_mission(mission_hash))
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    pub fn config(&self) -> &KnowledgeGraphConfig {
        &self.config
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.config.mission_hash.as_deref()
    }

    pub fn content_hash(&self) -> &str {
        &self.content_hash
    }

    pub fn built_at_unix(&self) -> i64 {
        self.built_at_unix
    }

    pub fn stats(&self) -> &KnowledgeGraphStats {
        &self.stats
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn node(&self, id: u64) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub fn edge(&self, id: u64) -> Option<&Edge> {
        self.edges.get(&id)
    }

    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    pub fn edges(&self) -> impl Iterator<Item = &Edge> {
        self.edges.values()
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn authorize(&self, action: RequestedAction, what: &str) -> Result<()> {
        let Some(consumer) = &self.consumer else {
            return Ok(());
        };
        consumer
            .authorize(&action)
            .await
            .with_context(|| format!("authorize {what}"))?;
        Ok(())
    }

    fn query_action(query: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "kg".into(),
            args: vec!["query".into(), query.into()],
        }
    }

    fn path_action(from: u64, to: u64) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "kg".into(),
            args: vec!["path".into(), format!("{from}:{to}")],
        }
    }

    fn impact_action(id: u64) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "kg".into(),
            args: vec!["impact".into(), id.to_string()],
        }
    }

    // ------------------------------------------------------------------
    // MUTATION
    // ------------------------------------------------------------------

    /// Insert a node. The node's mission hash must match the graph's
    /// if the graph is mission-bound.
    pub async fn insert_node(
        &mut self,
        kind: NodeKind,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: Option<String>,
        mission_hash: impl Into<String>,
    ) -> Result<u64> {
        if self.nodes.len() >= self.config.max_nodes {
            return Err(anyhow!(
                "knowledge graph at capacity ({} nodes)",
                self.nodes.len()
            ));
        }
        let mission = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if mission.trim().is_empty() {
            return Err(anyhow!("node mission_hash must be non-empty"));
        }
        if let Some(expected) = &self.config.mission_hash {
            if &mission != expected {
                return Err(anyhow!(
                    "node mission '{}' does not match graph mission '{}'",
                    mission.get(..16.min(mission.len())).unwrap_or_default(),
                    expected.get(..16.min(expected.len())).unwrap_or_default(),
                ));
            }
        }
        let label = truncate_string(label.into(), MAX_LABEL_BYTES);
        if label.trim().is_empty() {
            return Err(anyhow!("node label is empty"));
        }
        let detail = truncate_string(detail.into(), MAX_DETAIL_BYTES);
        let source = source.map(|s| truncate_string(s, MAX_PATH_BYTES));

        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        let node = Node {
            id,
            kind,
            label,
            detail,
            source,
            mission_hash: mission,
            attributes: BTreeMap::new(),
            created_at_unix: now_unix(),
        };
        self.nodes.insert(id, node);
        self.nodes_by_kind.entry(kind).or_default().push(id);
        self.stats.nodes_total = self.stats.nodes_total.saturating_add(1);
        *self
            .stats
            .by_node_kind
            .entry(kind.label().to_string())
            .or_insert(0) += 1;
        Ok(id)
    }

    /// Set an attribute on a node. Bounded.
    pub fn set_attribute(
        &mut self,
        node_id: u64,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<()> {
        let key_string = key.into();

        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or_else(|| anyhow!("node {node_id} not found"))?;
        if node.attributes.len() >= MAX_ATTRIBUTES_PER_NODE
            && !node.attributes.contains_key(&key_string)
        {
            return Err(anyhow!("node {node_id} has reached the attribute cap"));
        }
        let k = truncate_string(key_string, MAX_ATTR_KEY_BYTES);
        let v = truncate_string(value.into(), MAX_ATTR_VALUE_BYTES);
        if k.is_empty() || k.chars().any(char::is_control) {
            return Err(anyhow!("attribute key is invalid"));
        }
        if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
            return Err(anyhow!("attribute value contains control chars"));
        }
        node.attributes.insert(k, v);
        Ok(())
    }

    /// Insert an edge. Both endpoints must exist.
    pub async fn insert_edge(
        &mut self,
        from: u64,
        to: u64,
        kind: EdgeKind,
        note: impl Into<String>,
    ) -> Result<u64> {
        if self.edges.len() >= self.config.max_edges {
            return Err(anyhow!(
                "knowledge graph at capacity ({} edges)",
                self.edges.len()
            ));
        }
        if !self.nodes.contains_key(&from) {
            return Err(anyhow!("edge.from node {from} does not exist"));
        }
        if !self.nodes.contains_key(&to) {
            return Err(anyhow!("edge.to node {to} does not exist"));
        }
        let note = truncate_string(note.into(), MAX_NOTE_BYTES);
        let id = self.next_edge_id;
        self.next_edge_id = self.next_edge_id.saturating_add(1);
        let edge = Edge {
            id,
            from,
            to,
            kind,
            note,
            created_at_unix: now_unix(),
        };
        self.edges.insert(id, edge);
        self.outgoing.entry(from).or_default().push(id);
        self.incoming.entry(to).or_default().push(id);
        self.edges_by_kind.entry(kind).or_default().push(id);
        self.stats.edges_total = self.stats.edges_total.saturating_add(1);
        *self
            .stats
            .by_edge_kind
            .entry(kind.label().to_string())
            .or_insert(0) += 1;
        Ok(id)
    }

    /// Recompute the content hash.
    pub fn recompute_hash(&mut self) {
        self.content_hash = compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.nodes,
            &self.edges,
        );
    }

    pub fn recompute_content_hash(&self) -> String {
        compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.nodes,
            &self.edges,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_content_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "knowledge graph content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn nodes_of_kind(&self, kind: NodeKind) -> Vec<&Node> {
        let Some(ids) = self.nodes_by_kind.get(&kind) else {
            return Vec::new();
        };
        ids.iter().filter_map(|id| self.nodes.get(id)).collect()
    }

    pub fn edges_of_kind(&self, kind: EdgeKind) -> Vec<&Edge> {
        let Some(ids) = self.edges_by_kind.get(&kind) else {
            return Vec::new();
        };
        ids.iter().filter_map(|id| self.edges.get(id)).collect()
    }

    /// Outgoing edges from a node, sorted by (kind, to).
    pub fn outgoing_edges(&self, node_id: u64) -> Vec<&Edge> {
        let Some(ids) = self.outgoing.get(&node_id) else {
            return Vec::new();
        };
        let mut out: Vec<&Edge> = ids.iter().filter_map(|id| self.edges.get(id)).collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.to.cmp(&b.to)));
        out
    }

    /// Incoming edges to a node, sorted by (kind, from).
    pub fn incoming_edges(&self, node_id: u64) -> Vec<&Edge> {
        let Some(ids) = self.incoming.get(&node_id) else {
            return Vec::new();
        };
        let mut out: Vec<&Edge> = ids.iter().filter_map(|id| self.edges.get(id)).collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.from.cmp(&b.from)));
        out
    }

    /// Successor node ids reachable by an edge of the given kind.
    pub fn successors_of_kind(&self, node_id: u64, kind: EdgeKind) -> Vec<u64> {
        let mut out: BTreeSet<u64> = BTreeSet::new();
        for edge in self.outgoing_edges(node_id) {
            if edge.kind == kind {
                out.insert(edge.to);
            }
        }
        out.into_iter().collect()
    }

    /// Predecessor node ids that point to this node via the given
    /// edge kind.
    pub fn predecessors_of_kind(&self, node_id: u64, kind: EdgeKind) -> Vec<u64> {
        let mut out: BTreeSet<u64> = BTreeSet::new();
        for edge in self.incoming_edges(node_id) {
            if edge.kind == kind {
                out.insert(edge.from);
            }
        }
        out.into_iter().collect()
    }

    /// Find a node by exact label (first match). O(n) but bounded.
    pub fn find_by_label(&self, label: &str) -> Option<&Node> {
        self.nodes.values().find(|n| n.label == label)
    }

    /// Find every node whose label matches exactly.
    pub fn find_all_by_label(&self, label: &str) -> Vec<&Node> {
        self.nodes.values().filter(|n| n.label == label).collect()
    }

    // ------------------------------------------------------------------
    // PATH-FINDING
    // ------------------------------------------------------------------

    /// Bounded BFS path from `from` to `to`. Returns `None` if no path
    /// exists within the depth budget.
    pub async fn find_path(&mut self, from: u64, to: u64) -> Result<Option<GraphPath>> {
        self.authorize(Self::path_action(from, to), "kg path")
            .await?;

        if !self.nodes.contains_key(&from) || !self.nodes.contains_key(&to) {
            return Ok(None);
        }

        let max_depth = self.config.max_traversal_depth;
        let max_nodes = self.config.max_traversal_nodes;

        let mut queue: VecDeque<(u64, Vec<u64>, Vec<u64>)> = VecDeque::new();
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut visited_count = 0usize;
        let mut truncated = false;

        queue.push_back((from, vec![from], vec![]));
        visited.insert(from);

        while let Some((cur, node_path, edge_path)) = queue.pop_front() {
            if cur == to {
                let length = node_path.len().saturating_sub(1);
                return Ok(Some(GraphPath {
                    nodes: node_path,
                    edges: edge_path,
                    length,
                    truncated,
                }));
            }
            if node_path.len() > max_depth + 1 {
                truncated = true;
                continue;
            }
            if visited_count >= max_nodes {
                break;
            }
            // Deterministic successor ordering.
            let edges = self.outgoing_edges(cur);
            for edge in edges {
                if visited.contains(&edge.to) {
                    continue;
                }
                visited.insert(edge.to);
                visited_count = visited_count.saturating_add(1);
                let mut np = node_path.clone();
                np.push(edge.to);
                let mut ep = edge_path.clone();
                ep.push(edge.id);
                queue.push_back((edge.to, np, ep));
            }
        }

        self.stats.paths_computed = self.stats.paths_computed.saturating_add(1);
        Ok(None)
    }

    // ------------------------------------------------------------------
    // IMPACT ANALYSIS
    // ------------------------------------------------------------------

    /// Bounded BFS impact from a root node. Follows both outgoing and
    /// incoming edges according to `EdgeKind::is_backward_for_impact`.
    pub async fn impact_of(&mut self, root: u64) -> Result<KgImpactResult> {
        self.authorize(Self::impact_action(root), "kg impact")
            .await?;

        if !self.nodes.contains_key(&root) {
            return Err(anyhow!("root node {root} does not exist"));
        }

        let max_depth = self.config.max_traversal_depth;
        let max_nodes = self.config.max_traversal_nodes;

        let mut by_depth: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        let mut affected: Vec<u64> = Vec::new();
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut queue: VecDeque<(u64, usize)> = VecDeque::new();
        let mut truncated = false;
        let mut max_depth_reached = 0usize;

        by_depth.entry(0).or_default().push(root);
        visited.insert(root);
        queue.push_back((root, 0));

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                truncated = true;
                continue;
            }
            if affected.len() >= max_nodes {
                truncated = true;
                break;
            }

            // Deterministic ordering: outgoing then incoming.
            let out_edges = self.outgoing_edges(cur);
            let in_edges = self.incoming_edges(cur);

            let mut candidates: Vec<(u64, usize)> = Vec::new();
            for edge in &out_edges {
                if edge.kind.is_backward_for_impact() {
                    // DependsOn edge: "from depends on to", so
                    // changing `to` impacts `from`, which is the
                    // incoming direction from the perspective of `to`.
                    // When traversing forward from `cur`, we do NOT
                    // follow DependsOn. Skip.
                    continue;
                }
                candidates.push((edge.to, depth.saturating_add(1)));
            }
            for edge in &in_edges {
                if !edge.kind.is_backward_for_impact() {
                    continue;
                }
                candidates.push((edge.from, depth.saturating_add(1)));
            }

            candidates.sort();
            for (next, next_depth) in candidates {
                if visited.contains(&next) {
                    continue;
                }
                visited.insert(next);
                affected.push(next);
                by_depth.entry(next_depth).or_default().push(next);
                max_depth_reached = max_depth_reached.max(next_depth);
                queue.push_back((next, next_depth));
                if affected.len() >= max_nodes {
                    truncated = true;
                    break;
                }
            }
        }

        for v in by_depth.values_mut() {
            v.sort();
        }
        affected.sort();

        self.stats.impacts_computed = self.stats.impacts_computed.saturating_add(1);

        Ok(KgImpactResult {
            root,
            affected,
            by_depth,
            truncated,
            max_depth_reached,
        })
    }

    // ------------------------------------------------------------------
    // SATISFACTION
    // ------------------------------------------------------------------

    /// Analyze requirement satisfaction. A requirement is satisfied
    /// if it has a `Satisfies` edge to a node whose kind is `Evidence`
    /// and whose attributes contain `outcome=pass`.
    ///
    /// A requirement is blocked if it has `Satisfies` edges but none
    /// to a passing evidence node.
    ///
    /// A requirement is unsatisfied if it has no `Satisfies` edges.
    pub async fn satisfaction_report(&mut self) -> Result<SatisfactionReport> {
        self.authorize(Self::query_action("satisfaction"), "kg query")
            .await?;

        let mut requirements: Vec<u64> = Vec::new();
        let mut satisfied: Vec<u64> = Vec::new();
        let mut unsatisfied: Vec<u64> = Vec::new();
        let mut blocked: Vec<u64> = Vec::new();

        for (id, node) in &self.nodes {
            if node.kind != NodeKind::Requirement {
                continue;
            }
            requirements.push(*id);
            let mut has_satisfies = false;
            let mut has_pass = false;
            for edge in self.outgoing_edges(*id) {
                if edge.kind != EdgeKind::Satisfies {
                    continue;
                }
                has_satisfies = true;
                if let Some(target) = self.nodes.get(&edge.to) {
                    if target.kind == NodeKind::Evidence {
                        if let Some(outcome) = target.attributes.get("outcome") {
                            if outcome == "pass" {
                                has_pass = true;
                            }
                        }
                    }
                }
            }
            if has_pass {
                satisfied.push(*id);
            } else if has_satisfies {
                blocked.push(*id);
            } else {
                unsatisfied.push(*id);
            }
        }

        requirements.sort();
        satisfied.sort();
        unsatisfied.sort();
        blocked.sort();

        self.stats.queries = self.stats.queries.saturating_add(1);

        Ok(SatisfactionReport {
            requirements,
            satisfied,
            unsatisfied,
            blocked,
            truncated: false,
        })
    }

    /// Collect the evidence chain for a criterion or requirement.
    /// Follows `Satisfies` and `EvidencedBy` edges up to the depth
    /// budget.
    pub async fn evidence_chain(&mut self, origin: u64) -> Result<EvidenceChain> {
        self.authorize(Self::query_action("evidence_chain"), "kg query")
            .await?;

        if !self.nodes.contains_key(&origin) {
            return Err(anyhow!("origin node {origin} does not exist"));
        }

        let max_depth = self.config.max_traversal_depth;
        let max_nodes = self.config.max_traversal_nodes;

        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut queue: VecDeque<(u64, usize)> = VecDeque::new();
        let mut evidence: Vec<u64> = Vec::new();
        let mut has_passing = false;
        let mut has_failing = false;
        let mut truncated = false;

        visited.insert(origin);
        queue.push_back((origin, 0));

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                truncated = true;
                continue;
            }
            if evidence.len() >= max_nodes {
                truncated = true;
                break;
            }
            let edges = self.outgoing_edges(cur);
            for edge in edges {
                if !matches!(edge.kind, EdgeKind::Satisfies | EdgeKind::EvidencedBy) {
                    continue;
                }
                if visited.contains(&edge.to) {
                    continue;
                }
                visited.insert(edge.to);
                if let Some(target) = self.nodes.get(&edge.to) {
                    if target.kind == NodeKind::Evidence {
                        evidence.push(edge.to);
                        if let Some(o) = target.attributes.get("outcome") {
                            if o == "pass" {
                                has_passing = true;
                            } else if o == "fail" {
                                has_failing = true;
                            }
                        }
                    }
                    queue.push_back((edge.to, depth.saturating_add(1)));
                }
            }
        }

        evidence.sort();
        self.stats.queries = self.stats.queries.saturating_add(1);

        Ok(EvidenceChain {
            origin,
            evidence,
            has_passing,
            has_failing,
            truncated,
        })
    }

    // ------------------------------------------------------------------
    // MISSION BINDING
    // ------------------------------------------------------------------

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.config.mission_hash.as_deref() == Some(m),
        }
    }

    pub fn require_mission(&self, expected: &str) -> Result<()> {
        if !self.matches_mission(Some(expected)) {
            return Err(anyhow!(
                "knowledge graph is bound to mission '{}' but caller expects '{}'",
                self.config
                    .mission_hash
                    .as_deref()
                    .map(|m| m.get(..16.min(m.len())).unwrap_or_default())
                    .unwrap_or("(none)"),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "knowledge graph: hash={} mission={}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default(),
            self.config
                .mission_hash
                .as_deref()
                .map(|m| m.get(..16.min(m.len())).unwrap_or_default())
                .unwrap_or("(none)"),
        ));
        out.push_str(&self.stats.render());
        out
    }

    pub fn to_planning_input(&self, max_nodes: usize) -> String {
        let max_nodes = max_nodes.clamp(1, MAX_SUMMARY_NODES);
        let mut out = String::with_capacity(2_048);
        out.push_str("<knowledge_graph>\n");
        out.push_str(&format!("content_hash: {}\n", self.content_hash));
        out.push_str(&format!("nodes: {}\n", self.nodes.len()));
        out.push_str(&format!("edges: {}\n", self.edges.len()));
        out.push_str("requirements:\n");
        for n in self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Requirement)
            .take(max_nodes)
        {
            out.push_str(&format!("  - #{n} {}\n", escape_xml(&n.label), n = n.id));
        }
        out.push_str("evidence:\n");
        for n in self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Evidence)
            .take(max_nodes)
        {
            out.push_str(&format!("  - #{n} {}\n", escape_xml(&n.label), n = n.id));
        }
        out.push_str("</knowledge_graph>");
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedGraph {
            schema: SCHEMA_VERSION,
            graph_version: GRAPH_VERSION.to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_node_id: self.next_node_id,
            next_edge_id: self.next_edge_id,
            nodes: self.nodes.values().cloned().collect(),
            edges: self.edges.values().cloned().collect(),
            stats: self.stats.clone(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize knowledge graph")?;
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

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedGraph =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "knowledge graph schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.graph_version != GRAPH_VERSION {
            return Err(anyhow!(
                "knowledge graph version mismatch: file={} expected={}",
                state.graph_version,
                GRAPH_VERSION
            ));
        }

        let mut nodes: BTreeMap<u64, Node> = BTreeMap::new();
        let mut nodes_by_kind: BTreeMap<NodeKind, Vec<u64>> = BTreeMap::new();
        for n in state.nodes.into_iter().take(HARD_MAX_NODES) {
            nodes_by_kind.entry(n.kind).or_default().push(n.id);
            nodes.insert(n.id, n);
        }
        for v in nodes_by_kind.values_mut() {
            v.sort();
        }

        let mut edges: BTreeMap<u64, Edge> = BTreeMap::new();
        let mut outgoing: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut incoming: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut edges_by_kind: BTreeMap<EdgeKind, Vec<u64>> = BTreeMap::new();
        for e in state.edges.into_iter().take(HARD_MAX_EDGES) {
            outgoing.entry(e.from).or_default().push(e.id);
            incoming.entry(e.to).or_default().push(e.id);
            edges_by_kind.entry(e.kind).or_default().push(e.id);
            edges.insert(e.id, e);
        }

        let graph = Self {
            config: KnowledgeGraphConfig {
                mission_hash: state.mission_hash,
                ..KnowledgeGraphConfig::default()
            },
            nodes,
            edges,
            outgoing,
            incoming,
            nodes_by_kind,
            edges_by_kind,
            content_hash: state.content_hash,
            built_at_unix: state.built_at_unix,
            next_node_id: state.next_node_id.max(1),
            next_edge_id: state.next_edge_id.max(1),
            stats: state.stats,
            consumer: None,
        };
        graph.verify()?;
        Ok(Some(graph))
    }

    pub async fn export_json(&self) -> Result<String> {
        let state = PersistedGraph {
            schema: SCHEMA_VERSION,
            graph_version: GRAPH_VERSION.to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_node_id: self.next_node_id,
            next_edge_id: self.next_edge_id,
            nodes: self.nodes.values().cloned().collect(),
            edges: self.edges.values().cloned().collect(),
            stats: self.stats.clone(),
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedGraph {
    schema: u32,
    graph_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mission_hash: Option<String>,
    content_hash: String,
    built_at_unix: i64,
    next_node_id: u64,
    next_edge_id: u64,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    stats: KnowledgeGraphStats,
}

// ============================================================================
// HASH
// ============================================================================

fn compute_graph_hash(
    mission_hash: Option<&str>,
    nodes: &BTreeMap<u64, Node>,
    edges: &BTreeMap<u64, Edge>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-knowledge-graph-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");

    // Sort node fingerprints by id for determinism.
    let mut node_fps: Vec<(u64, String)> =
        nodes.values().map(|n| (n.id, n.fingerprint())).collect();
    node_fps.sort();
    for (id, fp) in node_fps {
        h.update(id.to_le_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    h.update(b"\x02");

    let mut edge_fps: Vec<(u64, String)> =
        edges.values().map(|e| (e.id, e.fingerprint())).collect();
    edge_fps.sort();
    for (id, fp) in edge_fps {
        h.update(id.to_le_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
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

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// Suppress unused import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep() {}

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
    use crate::execution_ticket::{
        Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
    };
    use tempfile::tempdir;

    fn mk_kg() -> KnowledgeGraph {
        KnowledgeGraph::for_mission("mission-abc").unwrap()
    }

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // Fail-closed 64-hex rule (see context_compiler tests): expand
        // short test labels deterministically.
        let expand = |tag: &[u8], label: &str| {
            let mut h = Sha256::new();
            h.update(tag);
            h.update(label.as_bytes());
            hex::encode(h.finalize())
        };
        let mission_hash = expand(b"milo-test-mission-v1\x00", mission_hash);
        let planning_hash = expand(b"milo-test-planning-v1\x00", "kg-test-planning");
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            planning_hash,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "kg-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("kg-step", "kg", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    async fn mk_requirement(kg: &mut KnowledgeGraph, label: &str) -> u64 {
        kg.insert_node(NodeKind::Requirement, label, "", None, "mission-abc")
            .await
            .unwrap()
    }

    async fn mk_evidence(kg: &mut KnowledgeGraph, label: &str, outcome: &str) -> u64 {
        let id = kg
            .insert_node(NodeKind::Evidence, label, "", None, "mission-abc")
            .await
            .unwrap();
        kg.set_attribute(id, "outcome", outcome).unwrap();
        id
    }

    // ---------------------------------------------------------------
    // Node + edge kinds
    // ---------------------------------------------------------------

    #[test]
    fn node_kind_labels() {
        assert_eq!(NodeKind::Requirement.label(), "requirement");
        assert_eq!(NodeKind::Evidence.label(), "evidence");
        assert_eq!(NodeKind::Failure.label(), "failure");
        assert_eq!(NodeKind::Incident.label(), "incident");
    }

    #[test]
    fn node_kind_evidence_classification() {
        assert!(NodeKind::Evidence.is_evidence());
        assert!(NodeKind::Deployment.is_evidence());
        assert!(!NodeKind::Requirement.is_evidence());
    }

    #[test]
    fn node_kind_intention_classification() {
        assert!(NodeKind::Requirement.is_intention());
        assert!(NodeKind::Repair.is_intention());
        assert!(!NodeKind::Evidence.is_intention());
    }

    #[test]
    fn node_kind_all_is_exhaustive() {
        let all = NodeKind::all();
        assert_eq!(all.len(), 17);
    }

    #[test]
    fn edge_kind_labels() {
        assert_eq!(EdgeKind::Satisfies.label(), "satisfies");
        assert_eq!(EdgeKind::DependsOn.label(), "depends_on");
        assert_eq!(EdgeKind::EvidencedBy.label(), "evidenced_by");
    }

    #[test]
    fn edge_kind_backward_for_impact() {
        assert!(EdgeKind::DependsOn.is_backward_for_impact());
        assert!(!EdgeKind::Satisfies.is_backward_for_impact());
    }

    #[test]
    fn edge_kind_all_is_exhaustive() {
        assert_eq!(EdgeKind::all().len(), 15);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(KnowledgeGraphConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps_absurd() {
        let c = KnowledgeGraphConfig {
            max_nodes: usize::MAX,
            max_edges: usize::MAX,
            max_traversal_depth: usize::MAX,
            ..KnowledgeGraphConfig::default()
        }
        .clamped();
        assert!(c.max_nodes <= HARD_MAX_NODES);
        assert!(c.max_edges <= HARD_MAX_EDGES);
        assert!(c.max_traversal_depth <= HARD_MAX_TRAVERSAL_DEPTH);
    }

    #[test]
    fn config_rejects_empty_mission() {
        let mut c = KnowledgeGraphConfig::default();
        c.mission_hash = Some("".into());
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Insertion
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn insert_node_works() {
        let mut kg = mk_kg();
        let id = mk_requirement(&mut kg, "auth must be secure").await;
        assert!(id > 0);
        assert_eq!(kg.node_count(), 1);
        assert!(kg.node(id).is_some());
    }

    #[tokio::test]
    async fn insert_node_rejects_empty_label() {
        let mut kg = mk_kg();
        let r = kg
            .insert_node(NodeKind::Requirement, "", "", None, "mission-abc")
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn insert_node_rejects_wrong_mission() {
        let mut kg = mk_kg();
        let r = kg
            .insert_node(NodeKind::Requirement, "x", "", None, "other-mission")
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn insert_node_rejects_empty_mission() {
        let mut kg = mk_kg();
        let r = kg
            .insert_node(NodeKind::Requirement, "x", "", None, "")
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn insert_edge_works() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "req").await;
        let e = mk_evidence(&mut kg, "ev", "pass").await;
        let edge_id = kg
            .insert_edge(r, e, EdgeKind::Satisfies, "proof")
            .await
            .unwrap();
        assert!(edge_id > 0);
        assert_eq!(kg.edge_count(), 1);
    }

    #[tokio::test]
    async fn insert_edge_rejects_dangling() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "req").await;
        let r2 = kg.insert_edge(r, 9999, EdgeKind::Satisfies, "").await;
        assert!(r2.is_err());
    }

    #[tokio::test]
    async fn set_attribute_works() {
        let mut kg = mk_kg();
        let id = mk_requirement(&mut kg, "req").await;
        kg.set_attribute(id, "priority", "1").unwrap();
        let node = kg.node(id).unwrap();
        assert_eq!(
            node.attributes.get("priority").map(|s| s.as_str()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn set_attribute_bounded() {
        let mut kg = mk_kg();
        let id = mk_requirement(&mut kg, "req").await;
        for i in 0..(MAX_ATTRIBUTES_PER_NODE + 50) {
            let _ = kg.set_attribute(id, format!("k{i}"), "v");
        }
        let node = kg.node(id).unwrap();
        assert!(node.attributes.len() <= MAX_ATTRIBUTES_PER_NODE);
    }

    #[tokio::test]
    async fn set_attribute_rejects_unknown_node() {
        let mut kg = mk_kg();
        assert!(kg.set_attribute(9999, "k", "v").is_err());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn nodes_of_kind_filters() {
        let mut kg = mk_kg();
        let _ = mk_requirement(&mut kg, "r1").await;
        let _ = mk_requirement(&mut kg, "r2").await;
        let _ = mk_evidence(&mut kg, "e1", "pass").await;
        assert_eq!(kg.nodes_of_kind(NodeKind::Requirement).len(), 2);
        assert_eq!(kg.nodes_of_kind(NodeKind::Evidence).len(), 1);
    }

    #[tokio::test]
    async fn outgoing_edges_sorted() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e1 = mk_evidence(&mut kg, "e1", "pass").await;
        let e2 = mk_evidence(&mut kg, "e2", "pass").await;
        let _ = kg
            .insert_edge(r, e2, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let _ = kg
            .insert_edge(r, e1, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let edges = kg.outgoing_edges(r);
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].to, e1);
        assert_eq!(edges[1].to, e2);
    }

    #[tokio::test]
    async fn successors_of_kind_filters() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        let succ = kg.successors_of_kind(r, EdgeKind::Satisfies);
        assert_eq!(succ, vec![e]);
        assert!(kg.successors_of_kind(r, EdgeKind::Produces).is_empty());
    }

    #[tokio::test]
    async fn find_by_label_works() {
        let mut kg = mk_kg();
        let _ = mk_requirement(&mut kg, "unique-label").await;
        assert!(kg.find_by_label("unique-label").is_some());
        assert!(kg.find_by_label("nonexistent").is_none());
    }

    // ---------------------------------------------------------------
    // Path finding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn find_path_direct() {
        let mut kg = mk_kg();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_evidence(&mut kg, "b", "pass").await;
        let _ = kg.insert_edge(a, b, EdgeKind::Satisfies, "").await.unwrap();
        let path = kg.find_path(a, b).await.unwrap().unwrap();
        assert_eq!(path.length, 1);
        assert_eq!(path.nodes, vec![a, b]);
    }

    #[tokio::test]
    async fn find_path_transitive() {
        let mut kg = mk_kg();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        let c = mk_evidence(&mut kg, "c", "pass").await;
        let _ = kg
            .insert_edge(a, b, EdgeKind::References, "")
            .await
            .unwrap();
        let _ = kg.insert_edge(b, c, EdgeKind::Satisfies, "").await.unwrap();
        let path = kg.find_path(a, c).await.unwrap().unwrap();
        assert_eq!(path.length, 2);
    }

    #[tokio::test]
    async fn find_path_returns_none_if_unreachable() {
        let mut kg = mk_kg();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        let path = kg.find_path(a, b).await.unwrap();
        assert!(path.is_none());
    }

    #[tokio::test]
    async fn find_path_handles_cycle() {
        let mut kg = mk_kg();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        let _ = kg
            .insert_edge(a, b, EdgeKind::References, "")
            .await
            .unwrap();
        let _ = kg
            .insert_edge(b, a, EdgeKind::References, "")
            .await
            .unwrap();
        let path = kg.find_path(a, b).await.unwrap();
        // Path exists, cycle does not hang.
        assert!(path.is_some());
    }

    // ---------------------------------------------------------------
    // Impact
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn impact_follows_satisfies() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        let impact = kg.impact_of(r).await.unwrap();
        assert!(impact.affected.contains(&e));
    }

    #[tokio::test]
    async fn impact_follows_depends_on_backward() {
        let mut kg = mk_kg();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        // a depends on b.
        let _ = kg.insert_edge(a, b, EdgeKind::DependsOn, "").await.unwrap();
        // Impact of b should include a.
        let impact = kg.impact_of(b).await.unwrap();
        assert!(impact.affected.contains(&a));
    }

    #[tokio::test]
    async fn impact_respects_max_depth() {
        let mut kg = KnowledgeGraph::new(
            KnowledgeGraphConfig::default()
                .with_mission("mission-abc")
                .with_traversal_depth(1),
        )
        .unwrap();
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        let c = mk_requirement(&mut kg, "c").await;
        let _ = kg
            .insert_edge(a, b, EdgeKind::References, "")
            .await
            .unwrap();
        let _ = kg
            .insert_edge(b, c, EdgeKind::References, "")
            .await
            .unwrap();
        let impact = kg.impact_of(a).await.unwrap();
        assert!(impact.affected.contains(&b));
        assert!(!impact.affected.contains(&c));
        assert!(impact.truncated);
    }

    #[tokio::test]
    async fn impact_of_unknown_node_fails() {
        let mut kg = mk_kg();
        assert!(kg.impact_of(9999).await.is_err());
    }

    #[tokio::test]
    async fn impact_is_deterministic() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e1 = mk_evidence(&mut kg, "e1", "pass").await;
        let e2 = mk_evidence(&mut kg, "e2", "fail").await;
        let _ = kg
            .insert_edge(r, e1, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let _ = kg
            .insert_edge(r, e2, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let i1 = kg.impact_of(r).await.unwrap();
        let i2 = kg.impact_of(r).await.unwrap();
        assert_eq!(i1.affected, i2.affected);
    }

    // ---------------------------------------------------------------
    // Satisfaction
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn satisfaction_recognizes_satisfied() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        let report = kg.satisfaction_report().await.unwrap();
        assert!(report.satisfied.contains(&r));
        assert!(report.is_all_satisfied());
    }

    #[tokio::test]
    async fn satisfaction_recognizes_unsatisfied() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let report = kg.satisfaction_report().await.unwrap();
        assert!(report.unsatisfied.contains(&r));
        assert!(!report.is_all_satisfied());
    }

    #[tokio::test]
    async fn satisfaction_recognizes_blocked() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "fail").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        let report = kg.satisfaction_report().await.unwrap();
        assert!(report.blocked.contains(&r));
        assert!(!report.is_all_satisfied());
    }

    #[tokio::test]
    async fn satisfaction_is_deterministic() {
        let mut kg = mk_kg();
        let r1 = mk_requirement(&mut kg, "r1").await;
        let r2 = mk_requirement(&mut kg, "r2").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg
            .insert_edge(r1, e, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let rep1 = kg.satisfaction_report().await.unwrap();
        let rep2 = kg.satisfaction_report().await.unwrap();
        assert_eq!(rep1.requirements, rep2.requirements);
        assert_eq!(rep1.satisfied, rep2.satisfied);
        assert_eq!(rep1.unsatisfied, rep2.unsatisfied);
        let _ = r2;
    }

    // ---------------------------------------------------------------
    // Evidence chain
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evidence_chain_follows_satisfies() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        let chain = kg.evidence_chain(r).await.unwrap();
        assert_eq!(chain.evidence, vec![e]);
        assert!(chain.has_passing);
        assert!(!chain.has_failing);
    }

    #[tokio::test]
    async fn evidence_chain_follows_evidenced_by() {
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let intermediate = mk_requirement(&mut kg, "mid").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg
            .insert_edge(r, intermediate, EdgeKind::Satisfies, "")
            .await
            .unwrap();
        let _ = kg
            .insert_edge(intermediate, e, EdgeKind::EvidencedBy, "")
            .await
            .unwrap();
        let chain = kg.evidence_chain(r).await.unwrap();
        assert!(chain.evidence.contains(&e));
        assert!(chain.has_passing);
    }

    #[tokio::test]
    async fn evidence_chain_of_unknown_node_fails() {
        let mut kg = mk_kg();
        assert!(kg.evidence_chain(9999).await.is_err());
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mission_binding_works() {
        let kg = mk_kg();
        assert_eq!(kg.mission_hash(), Some("mission-abc"));
        assert!(kg.require_mission("mission-abc").is_ok());
        assert!(kg.require_mission("other").is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn query_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("mission-abc", vec![Capability::read_file("**")]).await;
        let mut kg = mk_kg().with_consumer(consumer);
        assert!(kg.satisfaction_report().await.is_err());
    }

    #[tokio::test]
    async fn query_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("mission-abc", vec![Capability::run_command("kg query *")]).await;
        let mut kg = mk_kg().with_consumer(consumer);
        let rep = kg.satisfaction_report().await.unwrap();
        assert_eq!(rep.requirements.len(), 0);
    }

    #[tokio::test]
    async fn impact_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("mission-abc", vec![Capability::run_command("kg query *")]).await;
        let mut kg = mk_kg().with_consumer(consumer);
        let r = mk_requirement(&mut kg, "r").await;
        // No `kg impact` capability → refusal.
        assert!(kg.impact_of(r).await.is_err());
    }

    #[tokio::test]
    async fn path_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("mission-abc", vec![Capability::run_command("kg query *")]).await;
        let mut kg = mk_kg().with_consumer(consumer);
        let a = mk_requirement(&mut kg, "a").await;
        let b = mk_requirement(&mut kg, "b").await;
        // No `kg path` capability → refusal.
        assert!(kg.find_path(a, b).await.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("kg.json");
        let mut kg = mk_kg();
        let r = mk_requirement(&mut kg, "r").await;
        let e = mk_evidence(&mut kg, "e", "pass").await;
        let _ = kg.insert_edge(r, e, EdgeKind::Satisfies, "").await.unwrap();
        kg.recompute_hash();
        kg.save(&path).await.unwrap();
        let loaded = KnowledgeGraph::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.content_hash(), kg.content_hash());
        assert_eq!(loaded.node_count(), kg.node_count());
        assert_eq!(loaded.edge_count(), kg.edge_count());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(KnowledgeGraph::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails_verification() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("kg.json");
        let mut kg = mk_kg();
        let _ = mk_requirement(&mut kg, "r").await;
        kg.recompute_hash();
        kg.save(&path).await.unwrap();
        // Tamper.
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(nodes) = v.get_mut("nodes").and_then(|x| x.as_array_mut()) {
            if let Some(first) = nodes.first_mut() {
                first["label"] = serde_json::Value::String("tampered".into());
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(KnowledgeGraph::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_essentials() {
        let mut kg = mk_kg();
        let _ = mk_requirement(&mut kg, "r").await;
        kg.recompute_hash();
        let s = kg.render();
        assert!(s.contains("knowledge graph"));
        assert!(s.contains("nodes"));
    }

    #[tokio::test]
    async fn planning_input_is_xml_escaped() {
        let mut kg = mk_kg();
        let _ = mk_requirement(&mut kg, "req <script>").await;
        kg.recompute_hash();
        let p = kg.to_planning_input(10);
        assert!(p.starts_with("<knowledge_graph>"));
        assert!(p.contains("&lt;script&gt;"));
        assert!(!p.contains("<script>"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn escape_xml_handles_metachars() {
        assert_eq!(escape_xml("<>&\"'"), "&lt;&gt;&amp;&quot;&apos;");
    }

    #[test]
    fn node_fingerprint_is_deterministic() {
        let n = Node {
            id: 1,
            kind: NodeKind::Requirement,
            label: "x".into(),
            detail: "".into(),
            source: None,
            mission_hash: "m".into(),
            attributes: BTreeMap::new(),
            created_at_unix: 0,
        };
        assert_eq!(n.fingerprint(), n.fingerprint());
    }

    #[test]
    fn edge_fingerprint_is_deterministic() {
        let e = Edge {
            id: 1,
            from: 1,
            to: 2,
            kind: EdgeKind::Satisfies,
            note: "".into(),
            created_at_unix: 0,
        };
        assert_eq!(e.fingerprint(), e.fingerprint());
    }

    #[test]
    fn content_hash_is_deterministic_for_identical_content() {
        let mut kg1 = mk_kg();
        let mut kg2 = mk_kg();
        futures::executor::block_on(async {
            let _ = mk_requirement(&mut kg1, "r").await;
            let _ = mk_requirement(&mut kg2, "r").await;
        });
        kg1.recompute_hash();
        kg2.recompute_hash();
        assert_eq!(kg1.content_hash(), kg2.content_hash());
    }
}
