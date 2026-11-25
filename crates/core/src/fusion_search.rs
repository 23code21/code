// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Fusion Search.
//
// Unifies the three sources of the Software World Model into a
// single deterministic query interface:
//
//   * `RepoIndex`     — chunks of text, grouped by file.
//   * `SymbolGraph`   — symbol definitions and references.
//   * `KnowledgeGraph`— requirements, evidence, findings.
//
// The engine accepts a query in one of four modes and returns a
// ranked list of `FusionHit`s. Each hit names its source, carries a
// normalized score in [0, 1], and includes a bounded preview so the
// consumer can render the result without reading the underlying
// artifact.
//
// The engine is a *pure* query layer: it never mutates the sources
// and never persists anything. It is deterministic: given the same
// query and the same graph state, the result list is byte-identical.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same query against the same sources
//      produces the same ordered list.
//   6. Mission-bound: when sources are mission-bound, they must all
//      carry the same mission. A mismatch is an `Err`.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      query is authorized as `fusion query <mode>`.
//   8. The engine never executes code and never writes.
//   9. Query length is bounded. An over-long query is rejected, not
//      truncated.
//  10. The result count is bounded. The list is truncated from the
//      tail (lowest score first).
//  11. Cross-source scoring uses a stable, documented formula.
//  12. The engine's output is stable across runs of the process.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::index::{Language, RepoIndex};
use crate::knowledge_graph::{KnowledgeGraph, NodeKind};
use crate::symbol_graph::{SymbolGraph, SymbolKind, Visibility};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const FUSION_VERSION: &str = "milo-fusion-search-v1";

/// Maximum bytes of a query.
pub const MAX_QUERY_BYTES: usize = 512;

/// Maximum number of results returned by a query.
pub const MAX_RESULTS: usize = 512;

/// Default number of results returned by a query.
pub const DEFAULT_RESULTS: usize = 32;

/// Maximum number of hits pulled from any single source before
/// cross-source ranking. Prevents a single dominant source from
/// consuming the entire budget.
pub const MAX_PER_SOURCE: usize = 256;

/// Maximum bytes of a result's preview.
pub const MAX_PREVIEW_BYTES: usize = 512;

/// Maximum bytes of a result's path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a rendered result list.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of warnings retained.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

// ============================================================================
// QUERY MODE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryMode {
    /// Search every source and let the ranking decide. Best when the
    /// caller does not know what they are looking for.
    Auto,
    /// Search chunks and previews (text-heavy). Best for comments,
    /// strings, and documentation.
    Text,
    /// Search symbol names and definitions. Best for identifiers.
    Symbol,
    /// Search the knowledge graph (requirements, evidence). Best for
    /// "which requirement covers this?" and "which evidence proves
    /// this?".
    Requirement,
}

impl QueryMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Text => "text",
            Self::Symbol => "symbol",
            Self::Requirement => "requirement",
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::Auto, Self::Text, Self::Symbol, Self::Requirement]
    }
}

// ============================================================================
// SOURCE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    IndexChunk,
    SymbolDefinition,
    SymbolReference,
    KnowledgeNode,
    KnowledgeEdge,
}

impl Source {
    pub fn label(&self) -> &'static str {
        match self {
            Self::IndexChunk => "index_chunk",
            Self::SymbolDefinition => "symbol_definition",
            Self::SymbolReference => "symbol_reference",
            Self::KnowledgeNode => "knowledge_node",
            Self::KnowledgeEdge => "knowledge_edge",
        }
    }

    /// The default weight for this source in the cross-source score.
    /// Higher = more trustworthy. Chunks are weighted lower than
    /// structural sources because they are the most voluminous.
    pub fn default_weight(&self) -> f32 {
        match self {
            Self::IndexChunk => 0.55,
            Self::SymbolDefinition => 1.00,
            Self::SymbolReference => 0.85,
            Self::KnowledgeNode => 1.00,
            Self::KnowledgeEdge => 0.60,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::IndexChunk,
            Self::SymbolDefinition,
            Self::SymbolReference,
            Self::KnowledgeNode,
            Self::KnowledgeEdge,
        ]
    }
}

// ============================================================================
// FUSION HIT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionHit {
    pub source: Source,
    /// Raw score from the source before weighting, in [0, 1].
    pub raw_score: f32,
    /// Weighted score after cross-source normalization, in [0, 1].
    pub score: f32,
    /// A stable identifier within the source: a chunk id, a symbol
    /// id, or a knowledge node id. `None` for edges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// A file path or node label.
    pub path: String,
    /// An optional line number for symbol and chunk hits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// A bounded, single-line preview of the hit.
    pub preview: String,
    /// An optional kind label (e.g. `function`, `requirement`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Which query token(s) matched, for the caller's transparency.
    #[serde(default)]
    pub matched_terms: Vec<String>,
}

impl FusionHit {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-fusion-hit-v1\x00");
        h.update(self.source.label().as_bytes());
        h.update(b"\x00");
        h.update(self.path.as_bytes());
        h.update(b"\x00");
        if let Some(id) = self.id {
            h.update(id.to_le_bytes());
        }
        h.update(b"\x00");
        if let Some(line) = self.line {
            h.update(line.to_le_bytes());
        }
        h.update(b"\x00");
        h.update(self.preview.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let line = self.line.map(|l| format!(":{l}")).unwrap_or_default();
        let kind = self
            .kind
            .as_deref()
            .map(|k| format!(" [{k}]"))
            .unwrap_or_default();
        format!(
            "[{:.3}] {}{} {}{} — {}",
            self.score,
            self.source.label(),
            kind,
            self.path,
            line,
            self.preview,
        )
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionReport {
    pub schema: u32,
    pub fusion_version: String,
    pub query: String,
    pub mode: QueryMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    pub content_hash: String,
    pub run_at_unix: i64,
    pub hits: Vec<FusionHit>,
    pub by_source: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
    /// Number of raw candidates considered before ranking.
    pub candidates_considered: usize,
    /// Whether the per-source cap was hit.
    pub truncated: bool,
}

impl FusionReport {
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    pub fn top(&self, n: usize) -> &[FusionHit] {
        let n = n.min(self.hits.len());
        &self.hits[..n]
    }

    pub fn recompute_hash(&self) -> String {
        compute_content_hash(
            self.mission_hash.as_deref(),
            &self.query,
            self.mode,
            &self.hits,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "fusion report content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!(
            "fusion search [{}]: '{}' -> {} hit(s){}\n",
            self.mode.label(),
            truncate(&self.query, 64),
            self.hits.len(),
            if self.truncated { " (truncated)" } else { "" },
        ));
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        if !self.by_source.is_empty() {
            out.push_str("  by source:\n");
            for (s, n) in &self.by_source {
                out.push_str(&format!("    {s}: {n}\n"));
            }
        }
        for h in &self.hits {
            out.push_str(&format!("  {}\n", h.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct FusionConfig {
    pub default_results: usize,
    pub max_results: usize,
    pub max_per_source: usize,
    pub chunk_weight: f32,
    pub symbol_def_weight: f32,
    pub symbol_ref_weight: f32,
    pub knowledge_node_weight: f32,
    pub knowledge_edge_weight: f32,
    pub mission_hash: Option<String>,
}

impl Default for FusionConfig {
    fn default() -> Self {
        Self {
            default_results: DEFAULT_RESULTS,
            max_results: MAX_RESULTS,
            max_per_source: MAX_PER_SOURCE,
            chunk_weight: Source::IndexChunk.default_weight(),
            symbol_def_weight: Source::SymbolDefinition.default_weight(),
            symbol_ref_weight: Source::SymbolReference.default_weight(),
            knowledge_node_weight: Source::KnowledgeNode.default_weight(),
            knowledge_edge_weight: Source::KnowledgeEdge.default_weight(),
            mission_hash: None,
        }
    }
}

impl FusionConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_results(mut self, n: usize) -> Self {
        self.max_results = n.clamp(1, MAX_RESULTS);
        self
    }

    pub fn with_max_per_source(mut self, n: usize) -> Self {
        self.max_per_source = n.clamp(1, MAX_PER_SOURCE);
        self
    }

    pub fn weight_of(&self, source: Source) -> f32 {
        let w = match source {
            Source::IndexChunk => self.chunk_weight,
            Source::SymbolDefinition => self.symbol_def_weight,
            Source::SymbolReference => self.symbol_ref_weight,
            Source::KnowledgeNode => self.knowledge_node_weight,
            Source::KnowledgeEdge => self.knowledge_edge_weight,
        };
        if w.is_finite() {
            w.clamp(0.0, 1.0)
        } else {
            0.5
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.default_results == 0 || self.default_results > MAX_RESULTS {
            return Err(anyhow!(
                "default_results out of range: {}",
                self.default_results
            ));
        }
        if self.max_results == 0 || self.max_results > MAX_RESULTS {
            return Err(anyhow!("max_results out of range: {}", self.max_results));
        }
        if self.max_per_source == 0 || self.max_per_source > MAX_PER_SOURCE {
            return Err(anyhow!(
                "max_per_source out of range: {}",
                self.max_per_source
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
        self.default_results = self.default_results.clamp(1, MAX_RESULTS);
        self.max_results = self.max_results.clamp(1, MAX_RESULTS);
        self.max_per_source = self.max_per_source.clamp(1, MAX_PER_SOURCE);
        self
    }
}

// ============================================================================
// FUSION SEARCH ENGINE
// ============================================================================

/// The fusion search engine. It holds optional references to the
/// three sources and exposes a single `search` entry point.
///
/// Sources are optional; the engine adapts to whatever is available.
/// A search that has no sources at all is legal and returns an empty
/// result set with a warning.
#[derive(Debug)]
pub struct FusionSearch {
    index: Option<Arc<RepoIndex>>,
    symbols: Option<Arc<SymbolGraph>>,
    knowledge: Option<Arc<KnowledgeGraph>>,
    config: FusionConfig,
    consumer: Option<Arc<TicketConsumer>>,
}

impl FusionSearch {
    pub fn new(config: FusionConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        Ok(Self {
            index: None,
            symbols: None,
            knowledge: None,
            config,
            consumer: None,
        })
    }

    pub fn with_index(mut self, index: Arc<RepoIndex>) -> Self {
        self.index = Some(index);
        self
    }

    pub fn with_symbol_graph(mut self, symbols: Arc<SymbolGraph>) -> Self {
        self.symbols = Some(symbols);
        self
    }

    pub fn with_knowledge_graph(mut self, kg: Arc<KnowledgeGraph>) -> Self {
        self.knowledge = Some(kg);
        self
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn config(&self) -> &FusionConfig {
        &self.config
    }

    pub fn has_index(&self) -> bool {
        self.index.is_some()
    }

    pub fn has_symbols(&self) -> bool {
        self.symbols.is_some()
    }

    pub fn has_knowledge(&self) -> bool {
        self.knowledge.is_some()
    }

    pub fn source_count(&self) -> usize {
        self.index.is_some() as usize
            + self.symbols.is_some() as usize
            + self.knowledge.is_some() as usize
    }

    // ------------------------------------------------------------------
    // PUBLIC ENTRY
    // ------------------------------------------------------------------

    /// Run a query.
    ///
    /// * `query` — the search string. Length-bounded.
    /// * `mode` — the query mode. Use `Auto` for a broad search.
    /// * `limit` — the maximum number of results. `0` means "use the
    ///   config's default".
    pub async fn search(&self, query: &str, mode: QueryMode, limit: usize) -> Result<FusionReport> {
        let query = query.trim();
        if query.is_empty() {
            return Err(anyhow!("query is empty"));
        }
        if query.len() > MAX_QUERY_BYTES {
            return Err(anyhow!("query exceeds {MAX_QUERY_BYTES} bytes"));
        }
        let limit = if limit == 0 {
            self.config.default_results
        } else {
            limit.min(self.config.max_results).min(MAX_RESULTS)
        };

        // Mission consistency check.
        self.check_missions()?;

        // Authorize.
        if let Some(c) = &self.consumer {
            let action = RequestedAction::RunCommand {
                cmd: "fusion".into(),
                args: vec!["query".into(), mode.label().into()],
            };
            c.authorize(&action)
                .await
                .map_err(|e| anyhow!("authorize fusion query: {e:#}"))?;
        }

        let mut warnings: Vec<String> = Vec::new();
        if self.source_count() == 0 {
            warnings.push(truncate_string(
                "no sources attached; result is empty".into(),
                MAX_WARNING_BYTES,
            ));
        }

        let needle = query.to_ascii_lowercase();
        let tokens: Vec<String> = tokenize(&needle);

        let mut hits: Vec<FusionHit> = Vec::new();
        let mut candidates_considered = 0usize;
        let mut truncated = false;

        // Query the index.
        if should_query(Source::IndexChunk, mode) {
            if let Some(idx) = &self.index {
                let per_source_limit = self
                    .config
                    .max_per_source
                    .min(limit.saturating_mul(4).max(32));
                match idx.search(query, per_source_limit).await {
                    Ok(index_hits) => {
                        for h in index_hits {
                            candidates_considered = candidates_considered.saturating_add(1);
                            hits.push(index_to_fusion(
                                h,
                                self.config.weight_of(Source::IndexChunk),
                            ));
                        }
                    }
                    Err(e) => {
                        warnings.push(truncate_string(
                            format!("index search failed: {e:#}"),
                            MAX_WARNING_BYTES,
                        ));
                    }
                }
                if candidates_considered >= self.config.max_per_source {
                    truncated = true;
                }
            }
        }

        // Query the symbol graph.
        if should_query(Source::SymbolDefinition, mode) {
            if let Some(sg) = &self.symbols {
                // Definitions: exact or substring match on symbol name.
                let mut count = 0usize;
                for sym in sg.symbols() {
                    if count >= self.config.max_per_source {
                        truncated = true;
                        break;
                    }
                    let name_lower = sym.name.to_ascii_lowercase();
                    let matched = tokens.iter().any(|t| name_lower.contains(t));
                    if !matched {
                        continue;
                    }
                    let score = score_symbol_match(&sym.name, &tokens, false);
                    candidates_considered = candidates_considered.saturating_add(1);
                    hits.push(FusionHit {
                        source: Source::SymbolDefinition,
                        raw_score: score,
                        score: score * self.config.weight_of(Source::SymbolDefinition),
                        id: Some(sym.id),
                        path: sym.file_path.clone(),
                        line: Some(sym.start_line),
                        preview: truncate_string(sym.signature.clone(), MAX_PREVIEW_BYTES),
                        kind: Some(sym.kind.label().to_string()),
                        matched_terms: matched_terms(&tokens, &name_lower),
                    });
                    count = count.saturating_add(1);
                }
            }
        }

        // Query the symbol graph for references.
        if should_query(Source::SymbolReference, mode) {
            if let Some(sg) = &self.symbols {
                let mut count = 0usize;
                for r in sg.references() {
                    if count >= self.config.max_per_source {
                        truncated = true;
                        break;
                    }
                    let name_lower = r.name.to_ascii_lowercase();
                    let matched = tokens.iter().any(|t| name_lower.contains(t));
                    if !matched {
                        continue;
                    }
                    let score = score_symbol_match(&r.name, &tokens, true);
                    candidates_considered = candidates_considered.saturating_add(1);
                    hits.push(FusionHit {
                        source: Source::SymbolReference,
                        raw_score: score,
                        score: score * self.config.weight_of(Source::SymbolReference),
                        id: None,
                        path: r.file_path.clone(),
                        line: Some(r.line),
                        preview: truncate_string(r.preview.clone(), MAX_PREVIEW_BYTES),
                        kind: Some(r.kind.label().to_string()),
                        matched_terms: matched_terms(&tokens, &name_lower),
                    });
                    count = count.saturating_add(1);
                }
            }
        }

        // Query the knowledge graph.
        if should_query(Source::KnowledgeNode, mode) {
            if let Some(kg) = &self.knowledge {
                let mut count = 0usize;
                for node in kg.nodes() {
                    if count >= self.config.max_per_source {
                        truncated = true;
                        break;
                    }
                    let label_lower = node.label.to_ascii_lowercase();
                    let detail_lower = node.detail.to_ascii_lowercase();
                    let matched = tokens
                        .iter()
                        .any(|t| label_lower.contains(t) || detail_lower.contains(t));
                    if !matched {
                        continue;
                    }
                    let score = score_knowledge_match(&label_lower, &detail_lower, &tokens);
                    candidates_considered = candidates_considered.saturating_add(1);
                    let preview = if node.detail.is_empty() {
                        node.label.clone()
                    } else {
                        truncate_string(node.detail.clone(), MAX_PREVIEW_BYTES)
                    };
                    hits.push(FusionHit {
                        source: Source::KnowledgeNode,
                        raw_score: score,
                        score: score * self.config.weight_of(Source::KnowledgeNode),
                        id: Some(node.id),
                        path: node.source.clone().unwrap_or_else(|| node.label.clone()),
                        line: None,
                        preview: truncate_string(preview, MAX_PREVIEW_BYTES),
                        kind: Some(node.kind.label().to_string()),
                        matched_terms: matched_terms(&tokens, &label_lower),
                    });
                    count = count.saturating_add(1);
                }
            }
        }

        // Cross-source ranking: score desc, source asc, path asc,
        // line asc, id asc. This is a total order, so the result
        // list is deterministic.
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.id.cmp(&b.id))
        });

        // Deduplicate: same source + same path + same line + same
        // preview is the same hit.
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        hits.retain(|h| seen.insert(h.fingerprint()));

        // Truncate.
        if hits.len() > limit {
            hits.truncate(limit);
            truncated = true;
        }

        // Tally by source.
        let mut by_source: BTreeMap<String, u64> = BTreeMap::new();
        for h in &hits {
            *by_source.entry(h.source.label().to_string()).or_insert(0) += 1;
        }

        warnings.truncate(MAX_WARNINGS);

        // Build the report.
        let mission_hash = self.effective_mission_hash();
        let content_hash = compute_content_hash(mission_hash.as_deref(), query, mode, &hits);

        Ok(FusionReport {
            schema: SCHEMA_VERSION,
            fusion_version: FUSION_VERSION.to_string(),
            query: query.to_string(),
            mode,
            mission_hash,
            content_hash,
            run_at_unix: now_unix(),
            hits,
            by_source,
            warnings,
            candidates_considered,
            truncated,
        })
    }

    /// Convenience: search in `Auto` mode with the default limit.
    pub async fn auto(&self, query: &str) -> Result<FusionReport> {
        self.search(query, QueryMode::Auto, 0).await
    }

    /// Convenience: search in `Text` mode.
    pub async fn text(&self, query: &str) -> Result<FusionReport> {
        self.search(query, QueryMode::Text, 0).await
    }

    /// Convenience: search in `Symbol` mode.
    pub async fn symbol(&self, query: &str) -> Result<FusionReport> {
        self.search(query, QueryMode::Symbol, 0).await
    }

    /// Convenience: search in `Requirement` mode.
    pub async fn requirement(&self, query: &str) -> Result<FusionReport> {
        self.search(query, QueryMode::Requirement, 0).await
    }

    // ------------------------------------------------------------------
    // INTERNALS
    // ------------------------------------------------------------------

    /// Check that every attached source agrees on the mission. A
    /// source that is unbound is ignored for this check.
    fn check_missions(&self) -> Result<()> {
        let mut missions: Vec<Option<&str>> = Vec::new();
        if let Some(i) = &self.index {
            missions.push(i.mission_hash());
        }
        if let Some(s) = &self.symbols {
            missions.push(s.mission_hash());
        }
        if let Some(k) = &self.knowledge {
            missions.push(k.mission_hash());
        }
        let mut bound: Option<&str> = None;
        for m in missions.into_iter().flatten() {
            match bound {
                None => bound = Some(m),
                Some(b) => {
                    if b != m {
                        return Err(anyhow!(
                            "attached sources disagree on mission: '{}' vs '{}'",
                            b.get(..16.min(b.len())).unwrap_or_default(),
                            m.get(..16.min(m.len())).unwrap_or_default(),
                        ));
                    }
                }
            }
        }
        if let Some(expected) = &self.config.mission_hash {
            if let Some(b) = bound {
                if b != expected.as_str() {
                    return Err(anyhow!(
                        "sources are bound to mission '{}' but config expects '{}'",
                        b.get(..16.min(b.len())).unwrap_or_default(),
                        expected.get(..16.min(expected.len())).unwrap_or_default(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// The effective mission hash for the report. Prefers the
    /// config's binding; falls back to the sources' binding.
    fn effective_mission_hash(&self) -> Option<String> {
        if let Some(m) = &self.config.mission_hash {
            return Some(m.clone());
        }
        if let Some(i) = &self.index {
            if let Some(m) = i.mission_hash() {
                return Some(m.to_string());
            }
        }
        if let Some(s) = &self.symbols {
            if let Some(m) = s.mission_hash() {
                return Some(m.to_string());
            }
        }
        if let Some(k) = &self.knowledge {
            if let Some(m) = k.mission_hash() {
                return Some(m.to_string());
            }
        }
        None
    }
}

// ============================================================================
// SCORING HELPERS
// ============================================================================

fn index_to_fusion(h: crate::index::SearchHit, weight: f32) -> FusionHit {
    // The index's score is already in [0, 1].
    let raw = h.score.clamp(0.0, 1.0);
    let preview = truncate_string(h.match_line.clone(), MAX_PREVIEW_BYTES);
    FusionHit {
        source: Source::IndexChunk,
        raw_score: raw,
        score: raw * weight,
        id: Some(h.chunk_id),
        path: h.file_path.clone(),
        line: Some(h.start_line),
        preview,
        kind: Some(h.kind.label().to_string()),
        matched_terms: Vec::new(),
    }
}

fn score_symbol_match(name: &str, tokens: &[String], is_reference: bool) -> f32 {
    if tokens.is_empty() {
        return 0.0;
    }
    let name_lower = name.to_ascii_lowercase();
    let mut best = 0.0f32;
    for t in tokens {
        let exact = name_lower == *t;
        let prefix = name_lower.starts_with(t);
        let suffix = name_lower.ends_with(t);
        let contains = name_lower.contains(t);
        let length_ratio = if name_lower.is_empty() {
            0.0
        } else {
            (t.len() as f32 / name_lower.len() as f32).min(1.0)
        };
        let s = if exact {
            1.0
        } else if prefix {
            0.85 + 0.15 * length_ratio
        } else if suffix {
            0.75 + 0.15 * length_ratio
        } else if contains {
            0.55 + 0.20 * length_ratio
        } else {
            0.0
        };
        if s > best {
            best = s;
        }
    }
    // References are slightly less authoritative than definitions.
    if is_reference {
        (best * 0.9).clamp(0.0, 1.0)
    } else {
        best.clamp(0.0, 1.0)
    }
}

fn score_knowledge_match(label: &str, detail: &str, tokens: &[String]) -> f32 {
    if tokens.is_empty() {
        return 0.0;
    }
    let mut best = 0.0f32;
    for t in tokens {
        let in_label = label.contains(t);
        let in_detail = detail.contains(t);
        let exact = label == t;
        let s = if exact {
            1.0
        } else if in_label {
            0.75
        } else if in_detail {
            0.45
        } else {
            0.0
        };
        if s > best {
            best = s;
        }
    }
    best.clamp(0.0, 1.0)
}

fn matched_terms(tokens: &[String], text: &str) -> Vec<String> {
    let mut out: Vec<String> = tokens
        .iter()
        .filter(|t| text.contains(t.as_str()))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

fn should_query(source: Source, mode: QueryMode) -> bool {
    match mode {
        QueryMode::Auto => true,
        QueryMode::Text => matches!(source, Source::IndexChunk),
        QueryMode::Symbol => {
            matches!(source, Source::SymbolDefinition | Source::SymbolReference)
        }
        QueryMode::Requirement => matches!(source, Source::KnowledgeNode),
    }
}

fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':' {
            current.push(c);
        } else {
            if current.len() >= 2 {
                out.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
        if out.len() >= 16 {
            return out;
        }
    }
    if current.len() >= 2 && out.len() < 16 {
        out.push(current);
    }
    out
}

// ============================================================================
// HASH
// ============================================================================

fn compute_content_hash(
    mission_hash: Option<&str>,
    query: &str,
    mode: QueryMode,
    hits: &[FusionHit],
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-fusion-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(mode.label().as_bytes());
    h.update(b"\x00");
    h.update(query.as_bytes());
    h.update(b"\x00");
    // The hits are already deterministically sorted; hash them in
    // order.
    for hit in hits {
        h.update(hit.fingerprint().as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", s.get(..cut).unwrap_or_default())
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

// Suppress unused import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep(_: Language, _: SymbolKind, _: Visibility, _: NodeKind) {}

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
        expand_test_hash, Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer,
        TicketIssuerConfig,
    };
    use crate::index::IndexConfig;
    use crate::knowledge_graph::KnowledgeGraphConfig;
    use crate::symbol_graph::SymbolGraphConfig;
    use tempfile::tempdir;
    use tokio::sync::Mutex;

    fn mk_config() -> FusionConfig {
        FusionConfig::default().with_mission("mission-abc")
    }

    async fn mk_index(dir: &std::path::Path) -> Arc<RepoIndex> {
        Arc::new(
            RepoIndex::build(dir, IndexConfig::default().with_mission("mission-abc"))
                .await
                .unwrap(),
        )
    }

    async fn mk_symbol_graph(dir: &std::path::Path) -> Arc<SymbolGraph> {
        Arc::new(
            SymbolGraph::build(
                dir,
                SymbolGraphConfig::default().with_mission("mission-abc"),
            )
            .await
            .unwrap(),
        )
    }

    fn mk_knowledge_graph() -> Arc<KnowledgeGraph> {
        Arc::new(
            KnowledgeGraph::new(KnowledgeGraphConfig::default().with_mission("mission-abc"))
                .unwrap(),
        )
    }

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // `expand_test_hash`: the issuer fail-closes on short labels.
        let mission_hash = expand_test_hash(mission_hash);
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            expand_test_hash("fs-test-planning"),
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "fusion-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("fusion-step", "fusion", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Query mode
    // ---------------------------------------------------------------

    #[test]
    fn query_mode_labels() {
        assert_eq!(QueryMode::Auto.label(), "auto");
        assert_eq!(QueryMode::Text.label(), "text");
        assert_eq!(QueryMode::Symbol.label(), "symbol");
        assert_eq!(QueryMode::Requirement.label(), "requirement");
    }

    #[test]
    fn query_mode_all_is_exhaustive() {
        assert_eq!(QueryMode::all().len(), 4);
    }

    // ---------------------------------------------------------------
    // Source
    // ---------------------------------------------------------------

    #[test]
    fn source_labels() {
        assert_eq!(Source::IndexChunk.label(), "index_chunk");
        assert_eq!(Source::SymbolDefinition.label(), "symbol_definition");
        assert_eq!(Source::SymbolReference.label(), "symbol_reference");
        assert_eq!(Source::KnowledgeNode.label(), "knowledge_node");
    }

    #[test]
    fn source_weights_are_bounded() {
        for s in Source::all() {
            let w = s.default_weight();
            assert!((0.0..=1.0).contains(&w));
        }
    }

    #[test]
    fn source_all_is_exhaustive() {
        assert_eq!(Source::all().len(), 5);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(FusionConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps_absurd() {
        let c = FusionConfig {
            default_results: usize::MAX,
            max_results: usize::MAX,
            max_per_source: usize::MAX,
            ..FusionConfig::default()
        }
        .clamped();
        assert!(c.default_results <= MAX_RESULTS);
        assert!(c.max_results <= MAX_RESULTS);
        assert!(c.max_per_source <= MAX_PER_SOURCE);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_rejects_empty_mission() {
        let mut c = FusionConfig::default();
        c.mission_hash = Some("".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_weight_of_bounded() {
        let c = FusionConfig {
            chunk_weight: f32::NAN,
            symbol_def_weight: 5.0,
            ..FusionConfig::default()
        };
        assert!(c.weight_of(Source::IndexChunk).is_finite());
        assert!(c.weight_of(Source::SymbolDefinition) <= 1.0);
    }

    // ---------------------------------------------------------------
    // Engine construction
    // ---------------------------------------------------------------

    #[test]
    fn engine_new_works() {
        let e = FusionSearch::new(mk_config()).unwrap();
        assert_eq!(e.source_count(), 0);
        assert!(!e.has_index());
        assert!(!e.has_symbols());
        assert!(!e.has_knowledge());
    }

    #[tokio::test]
    async fn engine_with_sources_counts() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let sg = mk_symbol_graph(dir.path()).await;
        let kg = mk_knowledge_graph();
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_index(idx)
            .with_symbol_graph(sg)
            .with_knowledge_graph(kg);
        assert_eq!(e.source_count(), 3);
    }

    // ---------------------------------------------------------------
    // Search: validation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_rejects_empty_query() {
        let e = FusionSearch::new(mk_config()).unwrap();
        assert!(e.search("", QueryMode::Auto, 0).await.is_err());
        assert!(e.search("   ", QueryMode::Auto, 0).await.is_err());
    }

    #[tokio::test]
    async fn search_rejects_oversized_query() {
        let e = FusionSearch::new(mk_config()).unwrap();
        let big = "x".repeat(MAX_QUERY_BYTES + 10);
        assert!(e.search(&big, QueryMode::Auto, 0).await.is_err());
    }

    // ---------------------------------------------------------------
    // Search: empty sources
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_with_no_sources_returns_empty() {
        let e = FusionSearch::new(mk_config()).unwrap();
        let r = e.auto("anything").await.unwrap();
        assert!(r.is_empty());
        assert!(r.warnings.iter().any(|w| w.contains("no sources")));
    }

    // ---------------------------------------------------------------
    // Search: index only
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_text_in_index() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn unique_marker_name() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let r = e.text("unique_marker_name").await.unwrap();
        assert!(!r.is_empty());
        assert!(r.hits.iter().any(|h| h.path == "a.rs"));
    }

    #[tokio::test]
    async fn symbol_mode_skips_index() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn marker_name() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let r = e.symbol("marker_name").await.unwrap();
        // Index is skipped in Symbol mode.
        assert!(r.hits.iter().all(|h| h.source != Source::IndexChunk));
    }

    // ---------------------------------------------------------------
    // Search: symbol graph
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_symbol_definitions() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn unique_symbol() {}\n").unwrap();
        let sg = mk_symbol_graph(dir.path()).await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_symbol_graph(sg);
        let r = e.symbol("unique_symbol").await.unwrap();
        assert!(!r.is_empty());
        assert!(r.hits.iter().any(|h| h.source == Source::SymbolDefinition));
    }

    #[tokio::test]
    async fn search_finds_symbol_references() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn ref_symbol() {}\n").unwrap();
        std::fs::write(dir.path().join("user.rs"), "fn main() { ref_symbol(); }\n").unwrap();
        let sg = mk_symbol_graph(dir.path()).await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_symbol_graph(sg);
        let r = e.symbol("ref_symbol").await.unwrap();
        assert!(r.hits.iter().any(|h| h.source == Source::SymbolReference));
    }

    // ---------------------------------------------------------------
    // Search: knowledge graph
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_knowledge_nodes() {
        // Use Arc mutation.
        let kg_inner = mk_knowledge_graph();
        // Since KnowledgeGraph methods take &mut self, we need a
        // mutable Arc. Simpler: build a fresh graph.
        let mut kg =
            KnowledgeGraph::new(KnowledgeGraphConfig::default().with_mission("mission-abc"))
                .unwrap();
        let _ = kg
            .insert_node(
                NodeKind::Requirement,
                "auth must be secure",
                "the system must encrypt credentials at rest",
                None,
                "mission-abc",
            )
            .await
            .unwrap();
        kg.recompute_hash();
        let kg = Arc::new(kg);
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_knowledge_graph(kg);
        let r = e.requirement("encrypt").await.unwrap();
        assert!(!r.is_empty());
        assert!(r.hits.iter().any(|h| h.source == Source::KnowledgeNode));
        // Silence the unused vars.
        let _ = kg_inner;
    }

    // ---------------------------------------------------------------
    // Search: cross-source
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn auto_mode_queries_every_source() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn marker_name() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let sg = mk_symbol_graph(dir.path()).await;
        let mut kg =
            KnowledgeGraph::new(KnowledgeGraphConfig::default().with_mission("mission-abc"))
                .unwrap();
        let _ = kg
            .insert_node(
                NodeKind::Requirement,
                "marker_name requirement",
                "",
                None,
                "mission-abc",
            )
            .await
            .unwrap();
        kg.recompute_hash();
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_index(idx)
            .with_symbol_graph(sg)
            .with_knowledge_graph(Arc::new(kg));
        let r = e.auto("marker_name").await.unwrap();
        assert!(!r.is_empty());
        // Should have hits from at least two sources.
        assert!(r.by_source.len() >= 2);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn marker() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn other() { marker(); }\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let sg = mk_symbol_graph(dir.path()).await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_index(idx)
            .with_symbol_graph(sg);
        let r1 = e.auto("marker").await.unwrap();
        let r2 = e.auto("marker").await.unwrap();
        assert_eq!(r1.hits.len(), r2.hits.len());
        for (a, b) in r1.hits.iter().zip(r2.hits.iter()) {
            assert_eq!(a.fingerprint(), b.fingerprint());
        }
        assert_eq!(r1.content_hash, r2.content_hash);
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_rejects_mismatched_source_missions() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = Arc::new(
            RepoIndex::build(dir.path(), IndexConfig::default().with_mission("m1"))
                .await
                .unwrap(),
        );
        let sg = Arc::new(
            SymbolGraph::build(dir.path(), SymbolGraphConfig::default().with_mission("m2"))
                .await
                .unwrap(),
        );
        let e = FusionSearch::new(FusionConfig::default())
            .unwrap()
            .with_index(idx)
            .with_symbol_graph(sg);
        let r = e.auto("foo").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn search_rejects_config_mission_mismatch() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = Arc::new(
            RepoIndex::build(dir.path(), IndexConfig::default().with_mission("m1"))
                .await
                .unwrap(),
        );
        let e = FusionSearch::new(FusionConfig::default().with_mission("m2"))
            .unwrap()
            .with_index(idx);
        let r = e.auto("foo").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn search_succeeds_with_matching_missions() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let sg = mk_symbol_graph(dir.path()).await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_index(idx)
            .with_symbol_graph(sg);
        assert!(e.auto("foo").await.is_ok());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("mission-abc", vec![Capability::read_file("**")]).await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_consumer(consumer);
        assert!(e.auto("x").await.is_err());
    }

    #[tokio::test]
    async fn search_allowed_with_capability() {
        let consumer = mk_consumer_with_caps(
            "mission-abc",
            vec![Capability::run_command("fusion query *")],
        )
        .await;
        let e = FusionSearch::new(mk_config())
            .unwrap()
            .with_consumer(consumer);
        let r = e.auto("x").await.unwrap();
        assert!(r.is_empty()); // no sources, but authorized
    }

    // ---------------------------------------------------------------
    // Report rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn report_render_contains_essentials() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn marker() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let r = e.text("marker").await.unwrap();
        let s = r.render();
        assert!(s.contains("fusion search"));
        assert!(s.contains("text"));
    }

    #[tokio::test]
    async fn report_top_returns_prefix() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn marker() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let r = e.text("marker").await.unwrap();
        let top = r.top(1);
        assert!(top.len() <= 1);
    }

    // ---------------------------------------------------------------
    // Scoring helpers
    // ---------------------------------------------------------------

    #[test]
    fn score_symbol_match_exact() {
        let tokens = vec!["foo".into()];
        assert_eq!(score_symbol_match("foo", &tokens, false), 1.0);
    }

    #[test]
    fn score_symbol_match_prefix() {
        let tokens = vec!["foo".into()];
        let s = score_symbol_match("foobar", &tokens, false);
        assert!(s > 0.5 && s < 1.0);
    }

    #[test]
    fn score_symbol_match_none() {
        let tokens = vec!["foo".into()];
        assert_eq!(score_symbol_match("bar", &tokens, false), 0.0);
    }

    #[test]
    fn score_symbol_match_reference_penalty() {
        let tokens = vec!["foo".into()];
        let def = score_symbol_match("foo", &tokens, false);
        let refr = score_symbol_match("foo", &tokens, true);
        assert!(refr < def);
    }

    #[test]
    fn score_knowledge_match_exact() {
        let tokens = vec!["auth".into()];
        assert_eq!(score_knowledge_match("auth", "", &tokens), 1.0);
    }

    #[test]
    fn score_knowledge_match_label_contains() {
        let tokens = vec!["auth".into()];
        let s = score_knowledge_match("auth must be secure", "", &tokens);
        assert!(s > 0.5 && s < 1.0);
    }

    #[test]
    fn score_knowledge_match_detail_only() {
        let tokens = vec!["auth".into()];
        let s = score_knowledge_match("something", "auth is required", &tokens);
        assert!(s > 0.0 && s < 0.5);
    }

    #[test]
    fn tokenize_keeps_identifiers() {
        let t = tokenize("foo_bar baz-qux obj::method");
        assert!(t.contains(&"foo_bar".to_string()));
        assert!(t.contains(&"baz-qux".to_string()));
        assert!(t.contains(&"obj::method".to_string()));
    }

    #[test]
    fn tokenize_skips_short() {
        let t = tokenize("a bc def");
        assert!(!t.contains(&"a".to_string()));
        assert!(t.contains(&"bc".to_string()));
        assert!(t.contains(&"def".to_string()));
    }

    #[test]
    fn should_query_auto_returns_true() {
        for s in Source::all() {
            assert!(should_query(*s, QueryMode::Auto));
        }
    }

    #[test]
    fn should_query_text_only_chunks() {
        assert!(should_query(Source::IndexChunk, QueryMode::Text));
        assert!(!should_query(Source::SymbolDefinition, QueryMode::Text));
    }

    #[test]
    fn should_query_symbol_only_symbols() {
        assert!(should_query(Source::SymbolDefinition, QueryMode::Symbol));
        assert!(should_query(Source::SymbolReference, QueryMode::Symbol));
        assert!(!should_query(Source::IndexChunk, QueryMode::Symbol));
    }

    #[test]
    fn should_query_requirement_only_knowledge() {
        assert!(should_query(Source::KnowledgeNode, QueryMode::Requirement));
        assert!(!should_query(Source::IndexChunk, QueryMode::Requirement));
    }

    // ---------------------------------------------------------------
    // Hash verification
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn report_verify_succeeds_on_fresh_report() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let r = e.auto("foo").await.unwrap();
        assert!(r.verify().is_ok());
    }

    #[tokio::test]
    async fn report_verify_fails_on_tampered_hits() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let e = FusionSearch::new(mk_config()).unwrap().with_index(idx);
        let mut r = e.auto("foo").await.unwrap();
        if !r.hits.is_empty() {
            r.hits[0].preview = "tampered".into();
        }
        assert!(r.verify().is_err());
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_respects_utf8() {
        let s = "grüß dich";
        let t = truncate(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.ends_with('…'));
    }

    #[test]
    fn fusion_hit_fingerprint_is_deterministic() {
        let h = FusionHit {
            source: Source::SymbolDefinition,
            raw_score: 0.8,
            score: 0.8,
            id: Some(1),
            path: "a.rs".into(),
            line: Some(10),
            preview: "pub fn foo".into(),
            kind: Some("function".into()),
            matched_terms: vec!["foo".into()],
        };
        assert_eq!(h.fingerprint(), h.fingerprint());
    }
}
