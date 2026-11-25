// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Context Compiler.
//
// Given a set of `ContextFragment`s from arbitrary sources, produce a
// single, prioritized, deduplicated, byte-bounded context block that
// fits within a hard token budget. The block is what a model sees at
// the top of its system prompt: the compiled context, wrapped in a
// single XML envelope.
//
// The compiler is the layer that converts "we have lots of candidate
// context" into "here is exactly what fits, and why". It is
// deliberately conservative:
//
//   * A `Critical` fragment is never dropped for budget reasons.
//     If a critical fragment does not fit, the compilation fails.
//   * Deduplication is content-based. Two fragments with the same
//     content are merged into one; the winner is the one with the
//     higher priority, then the lexicographically smaller source,
//     then the lexicographically smaller id.
//   * Ordering is deterministic: (priority desc, source asc,
//     id asc). The rendered block is byte-identical for the same
//     input.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same fragments plus the same config
//      produce byte-identical compiled output.
//   6. Mission-bound: a compiled context built for mission A cannot
//      be reused in mission B without failing verification.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      compile is authorized as `context compile <count>`.
//   8. The compiler never executes code and never writes.
//   9. A `Critical` fragment that cannot fit is a hard error, not a
//      silent drop. The compiler never lies about what it kept.
//
// P1 — Repository World Model rule (binding): repository mapping,
// symbol/call graph, knowledge graph, fusion search and this compiler
// form ONE workspace context. Exact symbol/file hits outrank semantic
// search; negative retrieval hints suppress repeatedly rejected
// context; every fragment carries source, date/version, confidence and
// trust level; a stale index MUST be labeled stale and MUST NOT be
// consumed as current.
//  10. Truncation of an over-long fragment happens at the byte
//      level, at a char boundary, and is recorded as a `Truncation`.
//  11. The token estimate is bounded and never claims more precision
//      than it has.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const COMPILER_VERSION: &str = "milo-context-compiler-v1";

/// Default maximum number of input fragments.
pub const DEFAULT_MAX_FRAGMENTS: usize = 4_096;

/// Hard cap on input fragments.
pub const HARD_MAX_FRAGMENTS: usize = 100_000;

/// Maximum bytes of a single fragment's content before truncation.
pub const MAX_FRAGMENT_BYTES: usize = 128 * 1024;

/// Hard cap on fragment content after truncation.
pub const HARD_MAX_FRAGMENT_BYTES: usize = 1024 * 1024;

/// Default maximum total tokens for the compiled context.
pub const DEFAULT_MAX_TOTAL_TOKENS: usize = 32_000;

/// Hard cap on total tokens.
pub const HARD_MAX_TOTAL_TOKENS: usize = 1_000_000;

/// Default maximum tokens allocated per priority tier.
pub const DEFAULT_MAX_TOKENS_PER_PRIORITY: usize = 12_000;

/// Hard cap on per-priority tokens.
pub const HARD_MAX_TOKENS_PER_PRIORITY: usize = 500_000;

/// Maximum bytes of a fragment id.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum bytes of a fragment label.
pub const MAX_LABEL_BYTES: usize = 512;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of the rendered block.
pub const MAX_RENDER_BYTES: usize = 512 * 1024;

/// Maximum number of truncations recorded.
pub const MAX_TRUNCATIONS: usize = 256;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum number of source buckets in the tally.
pub const MAX_SOURCE_BUCKETS: usize = 128;

/// Bytes per token for a rough estimate. The compiler never claims
/// precision beyond this heuristic.
pub const BYTES_PER_TOKEN: usize = 4;

/// Extra bytes-per-token for content that contains a high fraction
/// of non-ASCII characters. Non-ASCII text tokenizes to fewer bytes
/// per token in most tokenizers.
pub const BYTES_PER_TOKEN_NON_ASCII: usize = 2;

/// The XML tag that wraps the compiled context.
pub const CONTEXT_TAG: &str = "compiled_context";

// ============================================================================
// PRIORITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextPriority {
    /// Must not be dropped. A compile that cannot fit a critical
    /// fragment is a hard error.
    Critical,
    /// Dropped only if the budget is exhausted after Critical.
    Important,
    /// Dropped if the budget is tight.
    Useful,
    /// Best-effort. Dropped first.
    Optional,
    /// Included only if there is spare budget.
    Background,
}

impl ContextPriority {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Important => "important",
            Self::Useful => "useful",
            Self::Optional => "optional",
            Self::Background => "background",
        }
    }

    /// Ordinal for sorting. Higher = more important.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Critical => 4,
            Self::Important => 3,
            Self::Useful => 2,
            Self::Optional => 1,
            Self::Background => 0,
        }
    }

    pub fn is_critical(&self) -> bool {
        matches!(self, Self::Critical)
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Critical,
            Self::Important,
            Self::Useful,
            Self::Optional,
            Self::Background,
        ]
    }
}

// ============================================================================
// SOURCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContextSource {
    /// The system prompt that defines the agent's persona.
    SystemPrompt,
    /// A user-supplied prompt.
    UserPrompt,
    /// A fragment sourced from the knowledge graph.
    KnowledgeGraph,
    /// A fragment sourced from the symbol graph.
    SymbolGraph,
    /// A fragment sourced from the repository index.
    Index,
    /// A fragment sourced from memory.
    Memory,
    /// A fragment sourced from prior turns.
    History,
    /// A fragment sourced from an environment snapshot.
    Environment,
    /// A fragment sourced from a tool result.
    ToolResult,
    /// A fragment sourced from a policy engine.
    Policy,
    /// A fragment sourced from a custom plugin.
    Custom { label: String },
}

impl ContextSource {
    pub fn label(&self) -> String {
        match self {
            Self::SystemPrompt => "system_prompt".into(),
            Self::UserPrompt => "user_prompt".into(),
            Self::KnowledgeGraph => "knowledge_graph".into(),
            Self::SymbolGraph => "symbol_graph".into(),
            Self::Index => "index".into(),
            Self::Memory => "memory".into(),
            Self::History => "history".into(),
            Self::Environment => "environment".into(),
            Self::ToolResult => "tool_result".into(),
            Self::Policy => "policy".into(),
            Self::Custom { label } => format!("custom:{label}"),
        }
    }

    /// Whether this source is trusted by default. Trusted sources are
    /// never silently degraded by other trusted sources; the
    /// compiler still dedupes by content.
    pub fn is_trusted(&self) -> bool {
        matches!(
            self,
            Self::SystemPrompt
                | Self::Policy
                | Self::KnowledgeGraph
                | Self::SymbolGraph
                | Self::Environment
        )
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Custom { label } = self {
            if label.trim().is_empty() {
                return Err(anyhow!("custom source label is empty"));
            }
            if label.len() > MAX_LABEL_BYTES {
                return Err(anyhow!("custom source label too long"));
            }
            if label.chars().any(char::is_control) {
                return Err(anyhow!("custom source label contains control characters"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// FRAGMENT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextFragment {
    pub id: String,
    pub source: ContextSource,
    pub priority: ContextPriority,
    pub content: String,
    /// Whether this fragment was truncated on input. The compiler
    /// honours the flag and records it.
    #[serde(default)]
    pub truncated: bool,
    /// Estimated tokens for this fragment. Computed at construction.
    #[serde(default)]
    pub estimated_tokens: usize,
}

impl ContextFragment {
    pub fn new(
        id: impl Into<String>,
        source: ContextSource,
        priority: ContextPriority,
        content: impl Into<String>,
    ) -> Self {
        let id = truncate_string(id.into(), MAX_ID_BYTES);
        let mut content = content.into();
        let mut truncated = false;
        if content.len() > MAX_FRAGMENT_BYTES {
            content = truncate_utf8(&content, MAX_FRAGMENT_BYTES);
            truncated = true;
        }
        let estimated_tokens = estimate_tokens(&content);
        Self {
            id,
            source,
            priority,
            content,
            truncated,
            estimated_tokens,
        }
    }

    pub fn system_prompt(content: impl Into<String>) -> Self {
        Self::new(
            "system_prompt",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            content,
        )
    }

    pub fn user_prompt(content: impl Into<String>) -> Self {
        Self::new(
            "user_prompt",
            ContextSource::UserPrompt,
            ContextPriority::Critical,
            content,
        )
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("fragment id is empty"));
        }
        if self.id.len() > MAX_ID_BYTES {
            return Err(anyhow!("fragment id too long"));
        }
        if self.id.chars().any(char::is_control) {
            return Err(anyhow!("fragment id contains control chars"));
        }
        self.source.validate()?;
        if self.content.len() > HARD_MAX_FRAGMENT_BYTES {
            return Err(anyhow!("fragment content exceeds hard cap"));
        }
        Ok(())
    }

    pub fn recompute_tokens(&mut self) {
        self.estimated_tokens = estimate_tokens(&self.content);
    }

    /// A content fingerprint used for deduplication.
    pub fn content_fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-fragment-content-v1\x00");
        h.update(self.content.as_bytes());
        hex::encode(h.finalize())
    }

    /// A full fingerprint including identity fields.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-fragment-v1\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.source.label().as_bytes());
        h.update(b"\x00");
        h.update(self.priority.label().as_bytes());
        h.update(b"\x00");
        h.update(self.content.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} ({}) — {} tokens{}",
            self.priority.label(),
            self.id,
            self.source.label(),
            self.estimated_tokens,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

// ============================================================================
// TRUNCATION RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Truncation {
    pub id: String,
    pub original_bytes: usize,
    pub final_bytes: usize,
}

impl Truncation {
    pub fn render(&self) -> String {
        format!(
            "{}: {} -> {} bytes",
            self.id, self.original_bytes, self.final_bytes
        )
    }
}

// ============================================================================
// COMPILER CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct CompilerConfig {
    /// Maximum number of fragments accepted on input.
    pub max_fragments: usize,
    /// Maximum total tokens in the compiled block.
    pub max_total_tokens: usize,
    /// Maximum tokens per priority tier.
    pub max_tokens_per_priority: usize,
    /// Whether to include the source label on every fragment in the
    /// rendered output.
    pub include_source_labels: bool,
    /// Whether to include the priority label on every fragment.
    pub include_priority_labels: bool,
    /// Whether to deduplicate by content fingerprint. On by default.
    pub deduplicate: bool,
    /// Whether to enforce the per-priority budget. On by default.
    pub enforce_per_priority: bool,
    /// The mission this compiled context is bound to. `None` means
    /// "unbound".
    pub mission_hash: Option<String>,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            max_fragments: DEFAULT_MAX_FRAGMENTS,
            max_total_tokens: DEFAULT_MAX_TOTAL_TOKENS,
            max_tokens_per_priority: DEFAULT_MAX_TOKENS_PER_PRIORITY,
            include_source_labels: true,
            include_priority_labels: false,
            deduplicate: true,
            enforce_per_priority: true,
            mission_hash: None,
        }
    }
}

impl CompilerConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_total_tokens(mut self, n: usize) -> Self {
        self.max_total_tokens = n.clamp(1, HARD_MAX_TOTAL_TOKENS);
        self
    }

    pub fn with_max_per_priority(mut self, n: usize) -> Self {
        self.max_tokens_per_priority = n.clamp(1, HARD_MAX_TOKENS_PER_PRIORITY);
        self
    }

    pub fn with_deduplicate(mut self, on: bool) -> Self {
        self.deduplicate = on;
        self
    }

    pub fn with_source_labels(mut self, on: bool) -> Self {
        self.include_source_labels = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_fragments == 0 || self.max_fragments > HARD_MAX_FRAGMENTS {
            return Err(anyhow!(
                "max_fragments out of range: {}",
                self.max_fragments
            ));
        }
        if self.max_total_tokens == 0 || self.max_total_tokens > HARD_MAX_TOTAL_TOKENS {
            return Err(anyhow!(
                "max_total_tokens out of range: {}",
                self.max_total_tokens
            ));
        }
        if self.max_tokens_per_priority == 0
            || self.max_tokens_per_priority > HARD_MAX_TOKENS_PER_PRIORITY
        {
            return Err(anyhow!(
                "max_tokens_per_priority out of range: {}",
                self.max_tokens_per_priority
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
        self.max_fragments = self.max_fragments.clamp(1, HARD_MAX_FRAGMENTS);
        self.max_total_tokens = self.max_total_tokens.clamp(1, HARD_MAX_TOTAL_TOKENS);
        self.max_tokens_per_priority = self
            .max_tokens_per_priority
            .clamp(1, HARD_MAX_TOKENS_PER_PRIORITY);
        self
    }
}

// ============================================================================
// COMPILED CONTEXT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledContext {
    pub schema: u32,
    pub compiler_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    pub content_hash: String,
    pub fragments_hash: String,
    pub compiled_at_unix: i64,
    /// The kept fragments, in render order.
    pub fragments: Vec<ContextFragment>,
    /// Total estimated tokens of the kept fragments.
    pub total_tokens: usize,
    /// Effective total token budget used by the compiler.
    #[serde(default)]
    pub effective_budget: usize,
    /// Number of fragments dropped for budget reasons.
    pub dropped_count: usize,
    /// Number of fragments dropped as duplicates.
    pub deduplicated_count: usize,
    /// Per-source token tally.
    pub tokens_by_source: BTreeMap<String, usize>,
    /// Per-priority token tally.
    pub tokens_by_priority: BTreeMap<String, usize>,
    /// Truncations applied during compilation.
    pub truncations: Vec<Truncation>,
    pub warnings: Vec<String>,
}

impl CompiledContext {
    pub fn is_empty(&self) -> bool {
        self.fragments.is_empty()
    }

    pub fn fragment_count(&self) -> usize {
        self.fragments.len()
    }

    pub fn recompute_fragments_hash(&self) -> String {
        compute_fragments_hash(&self.fragments)
    }

    pub fn recompute_content_hash(&self) -> String {
        compute_content_hash(
            self.mission_hash.as_deref(),
            &self.fragments,
            self.total_tokens,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_content_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "compiled context content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        let expected_frag = self.recompute_fragments_hash();
        if expected_frag != self.fragments_hash {
            return Err(anyhow!("compiled context fragments hash mismatch"));
        }
        Ok(())
    }

    /// Render the compiled block as an XML-enveloped string. Every
    /// fragment is XML-escaped. The order is the render order.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push('<');
        out.push_str(CONTEXT_TAG);
        out.push_str(">\n");
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "<mission_hash>{}</mission_hash>\n",
                escape_xml_content(m)
            ));
        }
        out.push_str(&format!(
            "<total_tokens>{}</total_tokens>\n",
            self.total_tokens
        ));
        out.push_str(&format!(
            "<fragment_count>{}</fragment_count>\n",
            self.fragments.len()
        ));
        for f in &self.fragments {
            out.push_str(&format!(
                "<fragment id=\"{}\" source=\"{}\" priority=\"{}\" tokens=\"{}\">\n",
                escape_xml_attr(&f.id),
                escape_xml_attr(&f.source.label()),
                escape_xml_attr(f.priority.label()),
                f.estimated_tokens,
            ));
            out.push_str(&escape_xml_content(&f.content));
            out.push_str("\n</fragment>\n");
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("<!-- render truncated -->\n");
                break;
            }
        }
        out.push_str("</");
        out.push_str(CONTEXT_TAG);
        out.push('>');
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    /// A shorter, human-readable summary. Does not include the
    /// fragment content.
    pub fn summary(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "compiled context: {} fragment(s), {} token(s), {} dropped, {} deduped\n",
            self.fragments.len(),
            self.total_tokens,
            self.dropped_count,
            self.deduplicated_count,
        ));
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        if !self.tokens_by_priority.is_empty() {
            out.push_str("  by priority:\n");
            for (p, n) in &self.tokens_by_priority {
                out.push_str(&format!("    {p}: {n}\n"));
            }
        }
        if !self.tokens_by_source.is_empty() {
            out.push_str("  by source:\n");
            for (s, n) in &self.tokens_by_source {
                out.push_str(&format!("    {s}: {n}\n"));
            }
        }
        if !self.truncations.is_empty() {
            out.push_str(&format!("  truncations: {}\n", self.truncations.len()));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize compiled context")?;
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

    pub async fn load(path: &Path) -> Result<Self> {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let r: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if r.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "compiled context schema mismatch: file={} expected={}",
                r.schema,
                SCHEMA_VERSION
            ));
        }
        r.verify()?;
        Ok(r)
    }
}

// ============================================================================
// COMPILER
// ============================================================================

#[derive(Debug)]
pub struct ContextCompiler {
    config: CompilerConfig,
    consumer: Option<Arc<TicketConsumer>>,
}

impl ContextCompiler {
    pub fn new(config: CompilerConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        Ok(Self {
            config,
            consumer: None,
        })
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn config(&self) -> &CompilerConfig {
        &self.config
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.config.mission_hash.as_deref()
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    // ------------------------------------------------------------------
    // SYNC COMPILE
    // ------------------------------------------------------------------

    /// Compile a set of fragments into a bounded context block.
    ///
    /// This is the synchronous core. The public entry points are
    /// `compile` (async, authorizes when a consumer is attached) and
    /// `compile_sync` (no authorization).
    pub fn compile_sync(&self, fragments: Vec<ContextFragment>) -> Result<CompiledContext> {
        let mut warnings: Vec<String> = Vec::new();
        let mut truncations: Vec<Truncation> = Vec::new();

        // 1. Validate and cap input.
        let mut input: Vec<ContextFragment> = Vec::with_capacity(fragments.len());
        let mut rejected = 0usize;
        for mut f in fragments.into_iter().take(self.config.max_fragments) {
            if let Err(e) = f.validate() {
                rejected = rejected.saturating_add(1);
                if warnings.len() < MAX_WARNINGS {
                    warnings.push(truncate_string(
                        format!("fragment '{}' rejected: {e:#}", f.id),
                        MAX_WARNING_BYTES,
                    ));
                }
                continue;
            }
            // Re-truncate content if it exceeds the config cap.
            if f.content.len() > MAX_FRAGMENT_BYTES {
                let original = f.content.len();
                f.content = truncate_utf8(&f.content, MAX_FRAGMENT_BYTES);
                f.truncated = true;
                f.recompute_tokens();
                if truncations.len() < MAX_TRUNCATIONS {
                    truncations.push(Truncation {
                        id: f.id.clone(),
                        original_bytes: original,
                        final_bytes: f.content.len(),
                    });
                }
            }
            input.push(f);
        }
        if rejected > 0 {
            // Already recorded per-fragment.
        }

        // 2. Deduplicate by content fingerprint.
        let mut deduplicated_count = 0usize;
        let input = if self.config.deduplicate {
            let mut by_content: BTreeMap<String, ContextFragment> = BTreeMap::new();
            for f in input {
                let fp = f.content_fingerprint();
                match by_content.get(&fp) {
                    Some(existing) => {
                        // Keep the winner: higher priority, then
                        // trusted source, then smaller source label,
                        // then smaller id.
                        let better = is_better(&f, existing);
                        if better {
                            by_content.insert(fp, f);
                        }
                        deduplicated_count = deduplicated_count.saturating_add(1);
                    }
                    None => {
                        by_content.insert(fp, f);
                    }
                }
            }
            by_content.into_values().collect()
        } else {
            input
        };

        // 3. Sort: priority desc, source asc, id asc.
        let mut sorted: Vec<ContextFragment> = input;
        sorted.sort_by(|a, b| {
            b.priority
                .rank()
                .cmp(&a.priority.rank())
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| a.id.cmp(&b.id))
        });

        // 4. Enforce budgets. Two passes:
        //    (a) per-priority budget
        //    (b) total budget
        // Critical fragments are never dropped for budget reasons. If
        // a critical fragment cannot fit within the total budget, the
        // compilation fails.
        let mut per_priority_used: BTreeMap<ContextPriority, usize> = BTreeMap::new();
        let mut total_used = 0usize;
        let mut kept: Vec<ContextFragment> = Vec::with_capacity(sorted.len());
        let mut dropped_count = 0usize;

        for f in sorted {
            let tokens = f.estimated_tokens;
            let priority_used = per_priority_used.get(&f.priority).copied().unwrap_or(0);
            let per_priority_exceeded = self.config.enforce_per_priority
                && priority_used.saturating_add(tokens) > self.config.max_tokens_per_priority;
            let total_exceeded = total_used.saturating_add(tokens) > self.config.max_total_tokens;

            if per_priority_exceeded && !f.priority.is_critical() {
                dropped_count = dropped_count.saturating_add(1);
                continue;
            }
            if total_exceeded {
                if f.priority.is_critical() {
                    return Err(anyhow!(
                        "critical fragment '{}' ({} tokens) cannot fit within the \
                         remaining budget ({} of {} tokens used)",
                        f.id,
                        tokens,
                        total_used,
                        self.config.max_total_tokens,
                    ));
                }
                dropped_count = dropped_count.saturating_add(1);
                continue;
            }
            total_used = total_used.saturating_add(tokens);
            *per_priority_used.entry(f.priority).or_insert(0) += tokens;
            kept.push(f);
        }

        // 5. Build tallies.
        let mut tokens_by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut tokens_by_priority: BTreeMap<String, usize> = BTreeMap::new();
        for f in &kept {
            *tokens_by_source.entry(f.source.label()).or_insert(0) = tokens_by_source
                .get(&f.source.label())
                .copied()
                .unwrap_or(0)
                .saturating_add(f.estimated_tokens);
            *tokens_by_priority
                .entry(f.priority.label().to_string())
                .or_insert(0) = tokens_by_priority
                .get(f.priority.label())
                .copied()
                .unwrap_or(0)
                .saturating_add(f.estimated_tokens);
        }
        // Cap the number of source buckets.
        while tokens_by_source.len() > MAX_SOURCE_BUCKETS {
            let first = tokens_by_source.keys().next().cloned();
            match first {
                Some(k) => {
                    tokens_by_source.remove(&k);
                }
                None => break,
            }
        }

        // 6. Bounded warnings.
        warnings.truncate(MAX_WARNINGS);

        // 7. Build the compiled context.
        let fragments_hash = compute_fragments_hash(&kept);
        let content_hash =
            compute_content_hash(self.config.mission_hash.as_deref(), &kept, total_used);

        Ok(CompiledContext {
            schema: SCHEMA_VERSION,
            compiler_version: COMPILER_VERSION.to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash,
            fragments_hash,
            compiled_at_unix: now_unix(),
            fragments: kept,
            total_tokens: total_used,
            effective_budget: self.config.max_total_tokens,
            dropped_count,
            deduplicated_count,
            tokens_by_source,
            tokens_by_priority,
            truncations,
            warnings,
        })
    }

    /// Authorize (when a consumer is attached) and compile.
    pub async fn compile(&self, fragments: Vec<ContextFragment>) -> Result<CompiledContext> {
        if let Some(c) = &self.consumer {
            let action = RequestedAction::RunCommand {
                cmd: "context".into(),
                args: vec!["compile".into(), fragments.len().to_string()],
            };
            c.authorize(&action)
                .await
                .map_err(|e| anyhow!("authorize context compile: {e:#}"))?;
        }
        self.compile_sync(fragments)
    }

    /// Convenience: compile and return just the rendered block.
    pub async fn compile_to_block(&self, fragments: Vec<ContextFragment>) -> Result<String> {
        let ctx = self.compile(fragments).await?;
        Ok(ctx.render())
    }

    /// Compute the estimated token count of a fragment.
    pub fn estimate(&self, content: &str) -> usize {
        estimate_tokens(content)
    }

    /// Verify that a compiled context was produced under this
    /// compiler's configuration and mission.
    pub fn verify_compiled(&self, ctx: &CompiledContext) -> Result<()> {
        ctx.verify()?;
        if let Some(expected) = &self.config.mission_hash {
            match &ctx.mission_hash {
                Some(m) if m == expected => {}
                Some(m) => {
                    return Err(anyhow!(
                        "compiled context mission '{}' does not match compiler mission '{}'",
                        m.get(..16.min(m.len())).unwrap_or_default(),
                        expected.get(..16.min(expected.len())).unwrap_or_default(),
                    ));
                }
                None => {
                    return Err(anyhow!(
                        "compiled context has no mission but compiler expects '{}'",
                        expected.get(..16.min(expected.len())).unwrap_or_default()
                    ));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Whether `a` should win a dedup conflict against `b`. The winner
/// is chosen by:
///   1. higher priority rank,
///   2. trusted source (for its kind),
///   3. lexicographically smaller source label,
///   4. lexicographically smaller id.
fn is_better(a: &ContextFragment, b: &ContextFragment) -> bool {
    if a.priority.rank() != b.priority.rank() {
        return a.priority.rank() > b.priority.rank();
    }
    let at = a.source.is_trusted();
    let bt = b.source.is_trusted();
    if at != bt {
        return at;
    }
    let al = a.source.label();
    let bl = b.source.label();
    if al != bl {
        return al < bl;
    }
    a.id < b.id
}

/// Estimate tokens for a fragment. Uses a simple heuristic:
///   * ASCII-heavy content: `ceil(bytes / BYTES_PER_TOKEN)`
///   * Non-ASCII-heavy: `ceil(bytes / BYTES_PER_TOKEN_NON_ASCII)`
///
/// The heuristic is bounded and deterministic. It never claims
/// precision the compiler does not have.
fn estimate_tokens(content: &str) -> usize {
    if content.is_empty() {
        return 0;
    }
    let bytes = content.len();
    // Count non-ASCII bytes.
    let non_ascii = content.as_bytes().iter().filter(|b| !b.is_ascii()).count();
    let non_ascii_ratio = non_ascii as f32 / bytes as f32;
    let bpt = if non_ascii_ratio > 0.25 {
        BYTES_PER_TOKEN_NON_ASCII
    } else {
        BYTES_PER_TOKEN
    };
    // Ceiling division.
    bytes.saturating_add(bpt - 1) / bpt
}

fn compute_fragments_hash(fragments: &[ContextFragment]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-context-fragments-v1\x00");
    // The fragments are already in render order; hash in order.
    for f in fragments {
        h.update(f.fingerprint().as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

fn compute_content_hash(
    mission_hash: Option<&str>,
    fragments: &[ContextFragment],
    total_tokens: usize,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-context-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(total_tokens.to_le_bytes());
    h.update(b"\x00");
    for f in fragments {
        h.update(f.fingerprint().as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

/// Escape XML metacharacters in text content.
fn escape_xml_content(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Escape XML metacharacters in an attribute value. Also escapes
/// quotes.
fn escape_xml_attr(s: &str) -> String {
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

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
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

// Silence unused-import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep(_: BTreeSet<String>) {}

// ============================================================================
// UTILITY SCORING, NEGATIVE RETRIEVAL, AND DIVERSITY
// ============================================================================
//
// The pipeline above (`compile_sync`) orders fragments by STATIC priority
// and enforces token budgets. That is correct but blind: twenty near-
// identical snippets from one file outrank five independent evidences,
// and a fragment that merely LOOKS relevant (same filename, wrong
// content) is indistinguishable from one that IS relevant.
//
// This section adds the scoring layer the rest of the system was missing:
//
//   1. UTILITY SCORING (`UtilitySignals` + `UtilityWeights`): every
//      fragment is scored 0.0..=1.0 from six observable signals. The
//      score and its short reasons travel with the fragment into the
//      evidence trail, so a later reviewer can see WHY a fragment won.
//   2. NEGATIVE RETRIEVAL: fragments that are similar but wrong — same
//      file, low query overlap — are actively DEMOTED, not merely
//      deprioritised by accident. Without this step the compiler keeps
//      the most misleading context: text that matches the filename but
//      answers a different question.
//   3. DIVERSITY: at most `max_per_file` fragments survive per file key,
//      so one file cannot crowd out independent evidence.
//   4. UNCERTAINTY: when the surviving evidence is weak, the compiler
//      says so (`UncertaintyReport::weak == true`) and names the missing
//      coverage instead of fabricating confidence.
//
// Design contract (same as the rest of this file):
//
//   * No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   * All arithmetic saturating; all scores clamped to 0.0..=1.0.
//   * All collections bounded; all strings byte-capped.
//   * Deterministic: same fragments + same signals + same weights give
//     byte-identical ordering. Score ties break on fragment id.
//   * `compile_sync` is UNTOUCHED. This layer is additive: call
//     `compile_with_utility` when signals exist, `compile_sync` otherwise.
//     Existing callers keep byte-identical behaviour.

/// Hard cap on scored fragments per call. Scoring is O(n log n); the cap
/// keeps a pathological caller from turning selection into a hang.
pub const HARD_MAX_SCORED_FRAGMENTS: usize = 100_000;

/// Hard cap on fragments kept per file key by the diversity pass.
pub const HARD_MAX_PER_FILE: usize = 1_000;

/// Byte cap on a single score reason string.
pub const MAX_REASON_BYTES: usize = 128;

/// Byte cap on the uncertainty suggestion string.
pub const MAX_SUGGESTION_BYTES: usize = 512;

/// Byte cap on a file key.
pub const MAX_FILE_KEY_BYTES: usize = 512;

/// Score below which a KEPT fragment counts as weak evidence.
pub const WEAK_SCORE_THRESHOLD: f32 = 0.35;

/// Mean top-k score below which the whole compilation is uncertain.
pub const UNCERTAIN_MEAN_THRESHOLD: f32 = 0.45;

/// How many top fragments define the compilation's confidence.
pub const UNCERTAINTY_TOP_K: usize = 5;

/// Near-duplicate content similarity (Jaccard over token sets) at or above
/// which the lower-scoring fragment is a negative-retrieval demotion
/// candidate rather than independent evidence.
pub const NEAR_DUPLICATE_JACCARD: f32 = 0.80;

/// Score penalty applied to a demoted near-duplicate. Multiplicative so a
/// critical fragment is never zeroed out by similarity alone.
pub const DUPLICATE_PENALTY: f32 = 0.40;

/// Score penalty applied when a fragment shares a file key with an
/// already-kept fragment but adds little new content. Additive, small:
/// same-file evidence is still evidence, just discounted.
pub const SAME_FILE_DISCOUNT: f32 = 0.08;

/// Observable signals for one fragment. Every field is a 0.0..=1.0 measure
/// except the flags; the constructor clamps, so callers cannot inject an
/// out-of-range weight through a malformed signal.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UtilitySignals {
    /// Lexical/semantic overlap between the fragment and the query.
    /// 0.0 = shares nothing, 1.0 = answers the query directly.
    pub query_overlap: f32,
    /// Graph distance to the task's dependency neighbourhood, inverted:
    /// 1.0 = the fragment IS the dependency, 0.0 = unrelated module.
    pub dependency_proximity: f32,
    /// Freshness of the source: 1.0 = edited in this session, decaying to
    /// 0.0 for untouched vendored code.
    pub recency: f32,
    /// Whether the fragment's owner matches the task owner/team.
    pub ownership_match: bool,
    /// Whether the fragment is or cites a test covering the task area.
    pub test_relation: bool,
    /// Whether the fragment adds information no kept fragment has yet.
    /// Computed by the caller (or by `score_candidates`); 1.0 = entirely
    /// new, 0.0 = restates kept evidence.
    pub novelty: f32,
    /// File key for diversity grouping: usually the source path. Falls
    /// back to the source label when the caller has no path.
    pub file_key: String,
}

impl UtilitySignals {
    /// Build signals with clamping. NaN becomes 0.0 (fail-closed: an
    /// unmeasurable signal contributes nothing rather than poisoning the
    /// score with NaN, which would break every comparison downstream).
    pub fn new(
        query_overlap: f32,
        dependency_proximity: f32,
        recency: f32,
        ownership_match: bool,
        test_relation: bool,
        novelty: f32,
        file_key: impl Into<String>,
    ) -> Self {
        Self {
            query_overlap: clamp_unit(query_overlap),
            dependency_proximity: clamp_unit(dependency_proximity),
            recency: clamp_unit(recency),
            ownership_match,
            test_relation,
            novelty: clamp_unit(novelty),
            file_key: truncate_string(file_key.into(), MAX_FILE_KEY_BYTES),
        }
    }

    /// A neutral signal set: contributes the weight of ownership/test
    /// flags only. Used when the caller measured nothing.
    pub fn neutral(file_key: impl Into<String>) -> Self {
        Self::new(0.0, 0.0, 0.0, false, false, 0.5, file_key)
    }
}

#[inline]
fn clamp_unit(v: f32) -> f32 {
    if !v.is_finite() {
        return 0.0;
    }
    v.clamp(0.0, 1.0)
}

/// Weights for the six signals. The defaults encode the engineering
/// judgement that answering the query matters most, dependency locality
/// second, and everything else is a tiebreak:
///
///   query_overlap 0.40 + dependency 0.20 + novelty 0.15 +
///   recency 0.10 + test_relation 0.10 + ownership 0.05 = 1.00
///
/// `validate` rejects weights that are negative, non-finite, or sum to
/// zero (a zero-sum weight vector scores everything 0.0 and silently
/// disables selection, which is exactly the failure this rejects).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UtilityWeights {
    pub query_overlap: f32,
    pub dependency_proximity: f32,
    pub recency: f32,
    pub ownership: f32,
    pub test_relation: f32,
    pub novelty: f32,
}

impl Default for UtilityWeights {
    fn default() -> Self {
        Self {
            query_overlap: 0.40,
            dependency_proximity: 0.20,
            recency: 0.10,
            ownership: 0.05,
            test_relation: 0.10,
            novelty: 0.15,
        }
    }
}

impl UtilityWeights {
    pub fn validate(&self) -> Result<()> {
        for (name, w) in [
            ("query_overlap", self.query_overlap),
            ("dependency_proximity", self.dependency_proximity),
            ("recency", self.recency),
            ("ownership", self.ownership),
            ("test_relation", self.test_relation),
            ("novelty", self.novelty),
        ] {
            if !w.is_finite() {
                return Err(anyhow!("utility weight '{name}' is not finite"));
            }
            if w < 0.0 {
                return Err(anyhow!("utility weight '{name}' is negative"));
            }
            if w > 10.0 {
                return Err(anyhow!("utility weight '{name}' exceeds 10.0"));
            }
        }
        let sum = self.query_overlap
            + self.dependency_proximity
            + self.recency
            + self.ownership
            + self.test_relation
            + self.novelty;
        if sum <= 0.0 {
            return Err(anyhow!(
                "utility weights sum to zero; selection would be disabled"
            ));
        }
        Ok(())
    }

    fn total(&self) -> f32 {
        (self.query_overlap
            + self.dependency_proximity
            + self.recency
            + self.ownership
            + self.test_relation
            + self.novelty)
            .max(f32::MIN_POSITIVE)
    }
}

/// A fragment with its computed utility score and the short, bounded
/// reasons that produced it. Reasons exist for the evidence trail: a
/// reviewer who asks "why was this kept" gets an answer, not a float.
#[derive(Debug, Clone)]
pub struct ScoredFragment {
    pub fragment: ContextFragment,
    pub signals: UtilitySignals,
    pub score: f32,
    pub reasons: Vec<String>,
    /// True when negative retrieval demoted this fragment.
    pub demoted: bool,
}

impl ScoredFragment {
    pub fn is_weak(&self) -> bool {
        self.score < WEAK_SCORE_THRESHOLD
    }
}

/// Score one fragment. Returns the clamped score and up to four short
/// reasons naming the dominant contributors. Reasons are capped so the
/// evidence trail cannot become an exfiltration channel for unbounded
/// caller strings.
pub fn score_fragment(signals: &UtilitySignals, weights: &UtilityWeights) -> (f32, Vec<String>) {
    let total = weights.total();
    let own = if signals.ownership_match { 1.0 } else { 0.0 };
    let tst = if signals.test_relation { 1.0 } else { 0.0 };
    let raw = (signals.query_overlap * weights.query_overlap
        + signals.dependency_proximity * weights.dependency_proximity
        + signals.recency * weights.recency
        + own * weights.ownership
        + tst * weights.test_relation
        + signals.novelty * weights.novelty)
        / total;
    let score = clamp_unit(raw);

    // Attribute: the two largest weighted contributions earn a reason.
    // Fixed-size array, no allocation beyond the reasons themselves.
    let mut parts = [
        ("query", signals.query_overlap * weights.query_overlap),
        (
            "depend",
            signals.dependency_proximity * weights.dependency_proximity,
        ),
        ("recency", signals.recency * weights.recency),
        ("owner", own * weights.ownership),
        ("test", tst * weights.test_relation),
        ("novel", signals.novelty * weights.novelty),
    ];
    parts.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut reasons = Vec::with_capacity(2);
    for (name, contrib) in parts.iter().take(2) {
        if *contrib > 0.0 {
            reasons.push(truncate_string(
                format!("{name}:{contrib:.2}"),
                MAX_REASON_BYTES,
            ));
        }
    }
    (score, reasons)
}

/// Tokenise content into a bounded set of lowercase alphanumeric tokens
/// for Jaccard similarity. Bounded: at most 512 distinct tokens, each at
/// most 64 bytes, so a pathological fragment cannot blow up the set.
fn token_set(content: &str) -> BTreeSet<String> {
    const MAX_TOKENS: usize = 512;
    const MAX_TOKEN_BYTES: usize = 64;
    let mut set = BTreeSet::new();
    let mut current = String::new();
    for ch in content.chars() {
        if ch.is_alphanumeric() {
            if current.len() < MAX_TOKEN_BYTES {
                current.extend(ch.to_lowercase());
            }
        } else if !current.is_empty() {
            set.insert(std::mem::take(&mut current));
            if set.len() >= MAX_TOKENS {
                break;
            }
        }
    }
    if !current.is_empty() && set.len() < MAX_TOKENS {
        set.insert(current);
    }
    set
}

/// Jaccard similarity of two token sets. Empty/empty is defined as 1.0
/// (identical emptiness), empty/non-empty as 0.0. No division by zero by
/// construction.
fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f32;
    let union = (a.len() + b.len()) as f32 - inter;
    if union <= 0.0 {
        return 0.0;
    }
    (inter / union).clamp(0.0, 1.0)
}

/// Score every candidate, then run negative retrieval: walk fragments in
/// descending score order, and demote any fragment whose content is a
/// near-duplicate (Jaccard >= threshold) of an already-accepted fragment
/// with a higher score. The demoted fragment SURVIVES (it may still be
/// kept by budget) but at a penalised score, and it is flagged so the
/// evidence trail shows the demotion.
///
/// Determinism: ties break on fragment id, so the walk order is total.
pub fn score_candidates(
    fragments: Vec<ContextFragment>,
    signals: &[UtilitySignals],
    weights: &UtilityWeights,
) -> Result<Vec<ScoredFragment>> {
    weights.validate()?;
    if fragments.len() > HARD_MAX_SCORED_FRAGMENTS {
        return Err(anyhow!(
            "too many fragments to score: {} > {}",
            fragments.len(),
            HARD_MAX_SCORED_FRAGMENTS
        ));
    }
    let mut scored: Vec<ScoredFragment> = Vec::with_capacity(fragments.len());
    for (i, fragment) in fragments.into_iter().enumerate() {
        let sig = signals
            .get(i)
            .cloned()
            .unwrap_or_else(|| UtilitySignals::neutral(fragment.source.label()));
        let (score, reasons) = score_fragment(&sig, weights);
        scored.push(ScoredFragment {
            fragment,
            signals: sig,
            score,
            reasons,
            demoted: false,
        });
    }
    // Highest score first; id breaks ties deterministically.
    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.fragment.id.cmp(&b.fragment.id))
    });

    // Negative retrieval pass.
    let mut accepted_tokens: Vec<BTreeSet<String>> = Vec::new();
    for s in scored.iter_mut() {
        let tokens = token_set(&s.fragment.content);
        let mut is_dup = false;
        for prev in accepted_tokens.iter() {
            if jaccard(&tokens, prev) >= NEAR_DUPLICATE_JACCARD {
                is_dup = true;
                break;
            }
        }
        if is_dup {
            s.score = clamp_unit(s.score * DUPLICATE_PENALTY);
            s.demoted = true;
            if s.reasons.len() < 4 {
                s.reasons.push("negative:near-duplicate".to_string());
            }
        } else {
            if accepted_tokens.len() < HARD_MAX_SCORED_FRAGMENTS {
                accepted_tokens.push(tokens);
            }
        }
    }
    // Re-sort after demotion so downstream order reflects final scores.
    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.fragment.id.cmp(&b.fragment.id))
    });
    Ok(scored)
}

/// Enforce per-file diversity: at most `max_per_file` scored fragments
/// survive per file key, keeping the highest scores. Same-file survivors
/// past the first take the `SAME_FILE_DISCOUNT`, because the second
/// snippet from a file is worth less than the first — but still more than
/// nothing.
///
/// Returns (kept, dropped_for_diversity). Both lists preserve score order.
pub fn enforce_diversity(
    mut scored: Vec<ScoredFragment>,
    max_per_file: usize,
) -> (Vec<ScoredFragment>, usize) {
    let cap = max_per_file.clamp(1, HARD_MAX_PER_FILE);
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut kept: Vec<ScoredFragment> = Vec::with_capacity(scored.len());
    let mut dropped = 0usize;
    for mut s in scored.drain(..) {
        let count = per_file.get(&s.signals.file_key).copied().unwrap_or(0);
        if count >= cap {
            dropped = dropped.saturating_add(1);
            continue;
        }
        if count > 0 {
            s.score = clamp_unit(s.score - SAME_FILE_DISCOUNT);
            if s.reasons.len() < 4 {
                s.reasons.push("diversity:same-file".to_string());
            }
        }
        per_file.insert(s.signals.file_key.clone(), count.saturating_add(1));
        kept.push(s);
    }
    // Discounts changed scores; restore order deterministically.
    kept.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.fragment.id.cmp(&b.fragment.id))
    });
    (kept, dropped)
}

/// Uncertainty report: is the surviving evidence strong enough to act on,
/// and if not, what targeted research would fix it?
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UncertaintyReport {
    /// True when the top-k mean score is below threshold.
    pub weak: bool,
    /// Mean score of the top-k kept fragments, 0.0 when none kept.
    pub top_mean: f32,
    /// Fraction of kept fragments that are individually weak.
    pub weak_fraction: f32,
    /// Bounded suggestion naming the missing coverage, if known.
    pub suggestion: Option<String>,
}

impl UncertaintyReport {
    pub fn confident() -> Self {
        Self {
            weak: false,
            top_mean: 1.0,
            weak_fraction: 0.0,
            suggestion: None,
        }
    }
}

/// Assess uncertainty over the kept fragments. The suggestion names the
/// dominant missing signal among the top-k (query overlap, dependency
/// locality, or test coverage) so the agent can issue ONE targeted
/// research action instead of broadening the query blindly.
pub fn assess_uncertainty(kept: &[ScoredFragment]) -> UncertaintyReport {
    if kept.is_empty() {
        return UncertaintyReport {
            weak: true,
            top_mean: 0.0,
            weak_fraction: 1.0,
            suggestion: Some(truncate_string(
                "no evidence survived selection; broaden retrieval or check the query".to_string(),
                MAX_SUGGESTION_BYTES,
            )),
        };
    }
    let k = UNCERTAINTY_TOP_K.min(kept.len());
    let top = &kept[..k];
    let sum: f32 = top.iter().map(|s| s.score).sum();
    let top_mean = clamp_unit(sum / (k as f32).max(1.0));
    let weak_count = kept.iter().filter(|s| s.is_weak()).count();
    let weak_fraction = clamp_unit(weak_count as f32 / (kept.len() as f32).max(1.0));
    let weak = top_mean < UNCERTAIN_MEAN_THRESHOLD;

    let suggestion = if weak {
        // Which signal is most absent among the top-k? That is the
        // research direction with the highest expected information gain.
        let mean_query: f32 =
            top.iter().map(|s| s.signals.query_overlap).sum::<f32>() / (k as f32).max(1.0);
        let mean_dep: f32 = top
            .iter()
            .map(|s| s.signals.dependency_proximity)
            .sum::<f32>()
            / (k as f32).max(1.0);
        let any_test = top.iter().any(|s| s.signals.test_relation);
        let text = if mean_query < 0.25 {
            "top evidence barely overlaps the query; issue a targeted symbol/exact-name search"
        } else if mean_dep < 0.25 {
            "top evidence is far from the dependency neighbourhood; retrieve callers/callees of the task area"
        } else if !any_test {
            "no test evidence in the top results; retrieve tests covering the task area"
        } else {
            "evidence is thin across all signals; narrow the task scope before retrying"
        };
        Some(truncate_string(text.to_string(), MAX_SUGGESTION_BYTES))
    } else {
        None
    };
    UncertaintyReport {
        weak,
        top_mean,
        weak_fraction,
        suggestion,
    }
}

/// The full utility selection: score, demote near-duplicates, enforce
/// diversity, assess uncertainty. Returns the ordered survivors plus the
/// report. Budgets are NOT enforced here — feed the survivors into
/// `compile_sync` (which keeps its priority/budget semantics) or enforce
/// budgets on score order yourself.
pub fn select_by_utility(
    fragments: Vec<ContextFragment>,
    signals: &[UtilitySignals],
    weights: &UtilityWeights,
    max_per_file: usize,
) -> Result<(Vec<ScoredFragment>, UncertaintyReport)> {
    let scored = score_candidates(fragments, signals, weights)?;
    let (kept, _) = enforce_diversity(scored, max_per_file);
    let report = assess_uncertainty(&kept);
    Ok((kept, report))
}

/// Convenience entry: run utility selection, then compile the survivors
/// with the standard pipeline. The returned `CompiledContext` is a normal
/// compilation (same schema, same verification); the score table and the
/// uncertainty report are returned alongside for the evidence trail.
pub fn compile_with_utility(
    compiler: &ContextCompiler,
    fragments: Vec<ContextFragment>,
    signals: &[UtilitySignals],
    weights: &UtilityWeights,
    max_per_file: usize,
) -> Result<(CompiledContext, Vec<ScoredFragment>, UncertaintyReport)> {
    let (kept, report) = select_by_utility(fragments, signals, weights, max_per_file)?;
    let survivors: Vec<ContextFragment> = kept.iter().map(|s| s.fragment.clone()).collect();
    let compiled = compiler.compile_sync(survivors)?;
    Ok((compiled, kept, report))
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
    use crate::execution_ticket::{
        Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
    };
    use tempfile::tempdir;
    use tokio::sync::Mutex;

    fn mk_compiler() -> ContextCompiler {
        ContextCompiler::new(CompilerConfig::default().with_mission("m")).unwrap()
    }

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // The ticket issuer requires 64-hex hashes; a short test label
        // like "m" is expanded deterministically so the helper keeps a
        // convenient signature while satisfying the fail-closed rule.
        let mission_hash = {
            let mut h = Sha256::new();
            h.update(b"milo-test-mission-v1\x00");
            h.update(mission_hash.as_bytes());
            hex::encode(h.finalize())
        };
        let planning_hash = {
            let mut h = Sha256::new();
            h.update(b"milo-test-planning-v1\x00");
            h.update(b"ctx-test-planning");
            hex::encode(h.finalize())
        };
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
                "ctx-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("ctx-step", "ctx", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Priority
    // ---------------------------------------------------------------

    #[test]
    fn priority_labels() {
        assert_eq!(ContextPriority::Critical.label(), "critical");
        assert_eq!(ContextPriority::Important.label(), "important");
        assert_eq!(ContextPriority::Useful.label(), "useful");
        assert_eq!(ContextPriority::Optional.label(), "optional");
        assert_eq!(ContextPriority::Background.label(), "background");
    }

    #[test]
    fn priority_rank_monotone() {
        assert!(ContextPriority::Critical.rank() > ContextPriority::Important.rank());
        assert!(ContextPriority::Important.rank() > ContextPriority::Useful.rank());
        assert!(ContextPriority::Useful.rank() > ContextPriority::Optional.rank());
        assert!(ContextPriority::Optional.rank() > ContextPriority::Background.rank());
    }

    #[test]
    fn priority_is_critical() {
        assert!(ContextPriority::Critical.is_critical());
        assert!(!ContextPriority::Important.is_critical());
    }

    #[test]
    fn priority_all_is_exhaustive() {
        assert_eq!(ContextPriority::all().len(), 5);
    }

    // ---------------------------------------------------------------
    // Source
    // ---------------------------------------------------------------

    #[test]
    fn source_labels() {
        assert_eq!(ContextSource::SystemPrompt.label(), "system_prompt");
        assert_eq!(ContextSource::UserPrompt.label(), "user_prompt");
        assert_eq!(ContextSource::KnowledgeGraph.label(), "knowledge_graph");
        assert_eq!(
            ContextSource::Custom { label: "x".into() }.label(),
            "custom:x"
        );
    }

    #[test]
    fn source_is_trusted() {
        assert!(ContextSource::SystemPrompt.is_trusted());
        assert!(ContextSource::Policy.is_trusted());
        assert!(!ContextSource::History.is_trusted());
        assert!(!ContextSource::ToolResult.is_trusted());
    }

    #[test]
    fn source_custom_validates() {
        assert!(ContextSource::Custom { label: "x".into() }
            .validate()
            .is_ok());
        let bad = ContextSource::Custom { label: "".into() };
        assert!(bad.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Fragment
    // ---------------------------------------------------------------

    #[test]
    fn fragment_new_truncates() {
        let big = "x".repeat(MAX_FRAGMENT_BYTES * 2);
        let f = ContextFragment::new(
            "id",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            big,
        );
        assert!(f.content.len() <= MAX_FRAGMENT_BYTES);
        assert!(f.truncated);
    }

    #[test]
    fn fragment_new_validates() {
        let f = ContextFragment::new(
            "id",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        assert!(f.validate().is_ok());
    }

    #[test]
    fn fragment_rejects_empty_id() {
        let f = ContextFragment::new(
            "",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        assert!(f.validate().is_err());
    }

    #[test]
    fn fragment_content_fingerprint_is_deterministic() {
        let f1 = ContextFragment::new(
            "id",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "same content",
        );
        let f2 = ContextFragment::new(
            "id2",
            ContextSource::Memory,
            ContextPriority::Useful,
            "same content",
        );
        assert_eq!(f1.content_fingerprint(), f2.content_fingerprint());
    }

    #[test]
    fn fragment_full_fingerprint_differs_by_id() {
        let f1 = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let f2 = ContextFragment::new(
            "b",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        assert_ne!(f1.fingerprint(), f2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Token estimation
    // ---------------------------------------------------------------

    #[test]
    fn estimate_tokens_empty() {
        assert_eq!(estimate_tokens(""), 0);
    }

    #[test]
    fn estimate_tokens_ascii() {
        // 40 bytes ascii -> ceil(40/4) = 10
        let s = "a".repeat(40);
        assert_eq!(estimate_tokens(&s), 10);
    }

    #[test]
    fn estimate_tokens_non_ascii() {
        // Non-ascii heavy string uses 2 bytes per token.
        let s = "𝕏".repeat(20); // 80 bytes
        let t = estimate_tokens(&s);
        assert!(t >= 40); // 80 / 2 = 40
    }

    #[test]
    fn estimate_tokens_ceiling_division() {
        // 5 bytes -> ceil(5/4) = 2
        assert_eq!(estimate_tokens("abcde"), 2);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(CompilerConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_empty_mission() {
        let mut c = CompilerConfig::default();
        c.mission_hash = Some("".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps_absurd() {
        let c = CompilerConfig {
            max_fragments: usize::MAX,
            max_total_tokens: usize::MAX,
            max_tokens_per_priority: usize::MAX,
            ..CompilerConfig::default()
        }
        .clamped();
        assert!(c.max_fragments <= HARD_MAX_FRAGMENTS);
        assert!(c.max_total_tokens <= HARD_MAX_TOTAL_TOKENS);
        assert!(c.max_tokens_per_priority <= HARD_MAX_TOKENS_PER_PRIORITY);
    }

    // ---------------------------------------------------------------
    // Compile: basics
    // ---------------------------------------------------------------

    #[test]
    fn compile_empty() {
        let c = mk_compiler();
        let r = c.compile_sync(vec![]).unwrap();
        assert_eq!(r.fragment_count(), 0);
        assert_eq!(r.total_tokens, 0);
        assert!(r.verify().is_ok());
    }

    #[test]
    fn compile_single_fragment() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "hello world",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        assert_eq!(r.fragment_count(), 1);
        assert!(r.total_tokens > 0);
    }

    #[test]
    fn compile_truncates_oversized_fragment() {
        let c = mk_compiler();
        // Fragment::new already truncates at MAX_FRAGMENT_BYTES, so
        // we construct one manually to test the compiler's own
        // truncation. The content must EXCEED the cap: exactly
        // MAX_FRAGMENT_BYTES passes through untouched by design.
        let big = "x".repeat(MAX_FRAGMENT_BYTES + 1);
        let mut f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Useful,
            "small",
        );
        f.content = big;
        f.recompute_tokens();
        let r = c.compile_sync(vec![f]).unwrap();
        assert_eq!(r.truncations.len(), 1);
    }

    #[test]
    fn compile_rejects_invalid_fragment() {
        let c = mk_compiler();
        let mut f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        f.id = "".into();
        let r = c.compile_sync(vec![f]).unwrap();
        assert_eq!(r.fragment_count(), 0);
        assert!(!r.warnings.is_empty());
    }

    // ---------------------------------------------------------------
    // Compile: deduplication
    // ---------------------------------------------------------------

    #[test]
    fn compile_dedupes_by_content() {
        let c = mk_compiler();
        let f1 = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Useful,
            "same content",
        );
        let f2 = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Useful,
            "same content",
        );
        let r = c.compile_sync(vec![f1, f2]).unwrap();
        assert_eq!(r.fragment_count(), 1);
        assert_eq!(r.deduplicated_count, 1);
    }

    #[test]
    fn compile_dedupe_preserves_higher_priority() {
        let c = mk_compiler();
        let low = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Optional,
            "same content",
        );
        let high = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Critical,
            "same content",
        );
        let r = c.compile_sync(vec![low, high]).unwrap();
        assert_eq!(r.fragment_count(), 1);
        assert_eq!(r.fragments[0].id, "b");
    }

    #[test]
    fn compile_dedupe_can_be_disabled() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_deduplicate(false);
        let c = ContextCompiler::new(cfg).unwrap();
        let f1 = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Useful,
            "same content",
        );
        let f2 = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Useful,
            "same content",
        );
        let r = c.compile_sync(vec![f1, f2]).unwrap();
        assert_eq!(r.fragment_count(), 2);
        assert_eq!(r.deduplicated_count, 0);
    }

    // ---------------------------------------------------------------
    // Compile: ordering
    // ---------------------------------------------------------------

    #[test]
    fn compile_orders_by_priority() {
        let c = mk_compiler();
        let f1 = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Useful,
            "useful content",
        );
        let f2 = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Critical,
            "critical content",
        );
        let f3 = ContextFragment::new(
            "c",
            ContextSource::Memory,
            ContextPriority::Optional,
            "optional content",
        );
        let r = c.compile_sync(vec![f1, f2, f3]).unwrap();
        assert_eq!(r.fragments[0].priority, ContextPriority::Critical);
        assert_eq!(r.fragments[1].priority, ContextPriority::Useful);
        assert_eq!(r.fragments[2].priority, ContextPriority::Optional);
    }

    #[test]
    fn compile_orders_deterministic_tie_break() {
        let c = mk_compiler();
        let f1 = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Critical,
            "content b",
        );
        let f2 = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Critical,
            "content a",
        );
        let r = c.compile_sync(vec![f1, f2]).unwrap();
        // Same priority, same source -> sorted by id.
        assert_eq!(r.fragments[0].id, "a");
        assert_eq!(r.fragments[1].id, "b");
    }

    // ---------------------------------------------------------------
    // Compile: budgets
    // ---------------------------------------------------------------

    #[test]
    fn compile_respects_total_budget() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_max_total_tokens(20);
        let c = ContextCompiler::new(cfg).unwrap();
        let fragments: Vec<ContextFragment> = (0..20)
            .map(|i| {
                // Contents MUST differ per fragment: identical content
                // is deduplicated before budgets apply, which would test
                // dedup instead of the budget. The zero-padded index
                // keeps every fragment at ~20 tokens.
                ContextFragment::new(
                    format!("f{i}"),
                    ContextSource::Memory,
                    ContextPriority::Useful,
                    format!("{:010} {}", i, "x".repeat(69)),
                )
            })
            .collect();
        let r = c.compile_sync(fragments).unwrap();
        assert!(r.total_tokens <= 20);
        assert!(r.dropped_count > 0);
    }

    #[test]
    fn compile_per_priority_budget() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_max_total_tokens(10_000)
            .with_max_per_priority(10);
        let c = ContextCompiler::new(cfg).unwrap();
        let fragments: Vec<ContextFragment> = (0..20)
            .map(|i| {
                ContextFragment::new(
                    format!("f{i}"),
                    ContextSource::Memory,
                    ContextPriority::Useful,
                    "x".repeat(80),
                )
            })
            .collect();
        let r = c.compile_sync(fragments).unwrap();
        let useful = r.tokens_by_priority.get("useful").copied().unwrap_or(0);
        assert!(useful <= 10);
    }

    #[test]
    fn compile_never_drops_critical_for_budget() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_max_total_tokens(1000);
        let c = ContextCompiler::new(cfg).unwrap();
        // Critical fragments fit.
        let f = ContextFragment::new(
            "c",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "x".repeat(40),
        );
        let r = c.compile_sync(vec![f]).unwrap();
        assert_eq!(r.fragment_count(), 1);
    }

    #[test]
    fn compile_fails_when_critical_does_not_fit() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_max_total_tokens(4);
        let c = ContextCompiler::new(cfg).unwrap();
        // Fill the budget with a non-critical fragment first? No:
        // the compiler sorts critical first, so it sees the critical
        // fragment first and fails when it cannot fit.
        let big = ContextFragment::new(
            "big",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "x".repeat(100),
        );
        let r = c.compile_sync(vec![big]);
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Compile: tallies
    // ---------------------------------------------------------------

    #[test]
    fn compile_tallies_by_source() {
        let c = mk_compiler();
        let fragments = vec![
            ContextFragment::new(
                "a",
                ContextSource::SystemPrompt,
                ContextPriority::Critical,
                "sys",
            ),
            ContextFragment::new("b", ContextSource::Memory, ContextPriority::Useful, "mem"),
            ContextFragment::new("c", ContextSource::Memory, ContextPriority::Useful, "mem2"),
        ];
        let r = c.compile_sync(fragments).unwrap();
        assert!(r.tokens_by_source.contains_key("system_prompt"));
        assert!(r.tokens_by_source.contains_key("memory"));
    }

    #[test]
    fn compile_tallies_by_priority() {
        let c = mk_compiler();
        let fragments = vec![
            ContextFragment::new(
                "a",
                ContextSource::SystemPrompt,
                ContextPriority::Critical,
                "sys",
            ),
            ContextFragment::new("b", ContextSource::Memory, ContextPriority::Useful, "mem"),
        ];
        let r = c.compile_sync(fragments).unwrap();
        assert!(r.tokens_by_priority.contains_key("critical"));
        assert!(r.tokens_by_priority.contains_key("useful"));
    }

    // ---------------------------------------------------------------
    // Compile: determinism
    // ---------------------------------------------------------------

    #[test]
    fn compile_is_deterministic() {
        let c = mk_compiler();
        let fragments: Vec<ContextFragment> = (0..10)
            .map(|i| {
                ContextFragment::new(
                    format!("f{i}"),
                    ContextSource::Memory,
                    ContextPriority::Useful,
                    format!("content {i}"),
                )
            })
            .collect();
        let r1 = c.compile_sync(fragments.clone()).unwrap();
        let r2 = c.compile_sync(fragments).unwrap();
        assert_eq!(r1.content_hash, r2.content_hash);
        assert_eq!(r1.fragments_hash, r2.fragments_hash);
        for (a, b) in r1.fragments.iter().zip(r2.fragments.iter()) {
            assert_eq!(a.id, b.id);
        }
    }

    #[test]
    fn compile_order_independent() {
        let c = mk_compiler();
        let f1 = ContextFragment::new(
            "a",
            ContextSource::Memory,
            ContextPriority::Useful,
            "content a",
        );
        let f2 = ContextFragment::new(
            "b",
            ContextSource::Memory,
            ContextPriority::Useful,
            "content b",
        );
        let r1 = c.compile_sync(vec![f1.clone(), f2.clone()]).unwrap();
        let r2 = c.compile_sync(vec![f2, f1]).unwrap();
        assert_eq!(r1.content_hash, r2.content_hash);
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_envelope() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        let s = r.render();
        assert!(s.starts_with("<compiled_context>"));
        assert!(s.trim_end().ends_with("</compiled_context>"));
        assert!(s.contains("<mission_hash>"));
        assert!(s.contains("<total_tokens>"));
    }

    #[test]
    fn render_escapes_content() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "<script>alert(1)</script>",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        let s = r.render();
        assert!(s.contains("&lt;script&gt;"));
        assert!(!s.contains("<script>"));
    }

    #[test]
    fn summary_contains_essentials() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        let s = r.summary();
        assert!(s.contains("compiled context"));
        assert!(s.contains("mission:"));
    }

    // ---------------------------------------------------------------
    // Verify
    // ---------------------------------------------------------------

    #[test]
    fn verify_succeeds_on_fresh_compile() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        assert!(r.verify().is_ok());
    }

    #[test]
    fn verify_fails_on_tampered_fragment() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let mut r = c.compile_sync(vec![f]).unwrap();
        r.fragments[0].content = "tampered".into();
        assert!(r.verify().is_err());
    }

    #[test]
    fn compiler_verify_compiled_checks_mission() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        assert!(c.verify_compiled(&r).is_ok());
    }

    #[test]
    fn compiler_verify_compiled_rejects_wrong_mission() {
        let c1 = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c1.compile_sync(vec![f]).unwrap();
        // Compile with a different mission.
        let c2 = ContextCompiler::new(CompilerConfig::default().with_mission("other")).unwrap();
        assert!(c2.verify_compiled(&r).is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn compile_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let c = mk_compiler().with_consumer(consumer);
        let r = c.compile(vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn compile_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("context compile *")]).await;
        let c = mk_compiler().with_consumer(consumer);
        let r = c.compile(vec![]).await.unwrap();
        assert_eq!(r.fragment_count(), 0);
    }

    #[tokio::test]
    async fn compile_to_block_works() {
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let block = c.compile_to_block(vec![f]).await.unwrap();
        assert!(block.starts_with("<compiled_context>"));
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ctx.json");
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        r.save(&path).await.unwrap();
        let loaded = CompiledContext::load(&path).await.unwrap();
        assert_eq!(loaded.content_hash, r.content_hash);
    }

    #[tokio::test]
    async fn load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ctx.json");
        let c = mk_compiler();
        let f = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Critical,
            "content",
        );
        let r = c.compile_sync(vec![f]).unwrap();
        r.save(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(CompiledContext::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Bounded output
    // ---------------------------------------------------------------

    #[test]
    fn render_is_bounded() {
        let cfg = CompilerConfig::default()
            .with_mission("m")
            .with_max_total_tokens(100_000);
        let c = ContextCompiler::new(cfg).unwrap();
        let fragments: Vec<ContextFragment> = (0..200)
            .map(|i| {
                ContextFragment::new(
                    format!("f{i}"),
                    ContextSource::Memory,
                    ContextPriority::Useful,
                    "x".repeat(MAX_FRAGMENT_BYTES / 2),
                )
            })
            .collect();
        let r = c.compile_sync(fragments).unwrap();
        let s = r.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn is_better_higher_priority_wins() {
        let a = ContextFragment::new("a", ContextSource::Memory, ContextPriority::Critical, "x");
        let b = ContextFragment::new("b", ContextSource::Memory, ContextPriority::Optional, "x");
        assert!(is_better(&a, &b));
        assert!(!is_better(&b, &a));
    }

    #[test]
    fn is_better_trusted_source_wins() {
        let a = ContextFragment::new(
            "a",
            ContextSource::SystemPrompt,
            ContextPriority::Useful,
            "x",
        );
        let b = ContextFragment::new("b", ContextSource::Memory, ContextPriority::Useful, "x");
        assert!(is_better(&a, &b));
    }

    #[test]
    fn truncate_utf8_respects_boundaries() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn escape_xml_content_handles_metachars() {
        assert_eq!(escape_xml_content("<>&"), "&lt;&gt;&amp;");
    }

    #[test]
    fn escape_xml_attr_handles_quotes() {
        assert_eq!(escape_xml_attr("\"'"), "&quot;&apos;");
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // Utility scoring
    // ---------------------------------------------------------------

    fn util_fragment(id: &str, content: &str) -> ContextFragment {
        ContextFragment::new(id, ContextSource::Index, ContextPriority::Useful, content)
    }

    fn strong_signals(file: &str) -> UtilitySignals {
        UtilitySignals::new(0.9, 0.8, 0.7, true, true, 0.9, file)
    }

    fn weak_signals(file: &str) -> UtilitySignals {
        UtilitySignals::new(0.05, 0.05, 0.0, false, false, 0.1, file)
    }

    #[test]
    fn signals_clamp_out_of_range_and_nan() {
        let s = UtilitySignals::new(f32::NAN, 2.0, -1.0, false, false, 99.0, "f");
        assert_eq!(s.query_overlap, 0.0);
        assert_eq!(s.dependency_proximity, 1.0);
        assert_eq!(s.recency, 0.0);
        assert_eq!(s.novelty, 1.0);
    }

    #[test]
    fn weights_reject_zero_sum_negative_and_nan() {
        let zero = UtilityWeights {
            query_overlap: 0.0,
            dependency_proximity: 0.0,
            recency: 0.0,
            ownership: 0.0,
            test_relation: 0.0,
            novelty: 0.0,
        };
        assert!(zero.validate().is_err());
        let mut neg = UtilityWeights::default();
        neg.query_overlap = -0.1;
        assert!(neg.validate().is_err());
        let mut nan = UtilityWeights::default();
        nan.novelty = f32::NAN;
        assert!(nan.validate().is_err());
        assert!(UtilityWeights::default().validate().is_ok());
    }

    #[test]
    fn score_orders_strong_above_weak() {
        let w = UtilityWeights::default();
        let (strong, _) = score_fragment(&strong_signals("a"), &w);
        let (weak, reasons) = score_fragment(&weak_signals("b"), &w);
        assert!(strong > weak, "strong={strong} weak={weak}");
        assert!(strong <= 1.0 && weak >= 0.0);
        assert!(!reasons.is_empty());
    }

    #[test]
    fn score_reasons_name_dominant_contributors() {
        let w = UtilityWeights::default();
        let (_, reasons) = score_fragment(&strong_signals("a"), &w);
        assert!(reasons.iter().any(|r| r.starts_with("query:")));
    }

    #[test]
    fn negative_retrieval_demotes_near_duplicates() {
        let w = UtilityWeights::default();
        let content = "the router selects the fastest model for the task budget repeatedly";
        let frags = vec![
            util_fragment("orig", content),
            util_fragment("dup", content),
        ];
        let sigs = vec![strong_signals("a.rs"), strong_signals("b.rs")];
        let scored = score_candidates(frags, &sigs, &w).unwrap();
        assert_eq!(scored.len(), 2);
        // Identical content: one must be demoted, the other not.
        let demoted = scored.iter().filter(|s| s.demoted).count();
        assert_eq!(demoted, 1, "exactly one near-duplicate demoted");
        assert!(scored[0].score >= scored[1].score);
    }

    #[test]
    fn distinct_content_is_not_demoted() {
        let w = UtilityWeights::default();
        let frags = vec![
            util_fragment(
                "a",
                "the router selects models by measured latency profiles",
            ),
            util_fragment(
                "b",
                "secret handles zeroize memory on drop for tenant safety",
            ),
        ];
        let sigs = vec![strong_signals("a.rs"), strong_signals("b.rs")];
        let scored = score_candidates(frags, &sigs, &w).unwrap();
        assert!(scored.iter().all(|s| !s.demoted));
    }

    #[test]
    fn diversity_caps_per_file_and_discounts_repeats() {
        let w = UtilityWeights::default();
        let frags = vec![
            util_fragment("f1", "alpha beta gamma delta epsilon zeta"),
            util_fragment("f2", "one two three four five six seven"),
            util_fragment("f3", "red green blue yellow orange purple"),
        ];
        let sigs = vec![
            strong_signals("same.rs"),
            strong_signals("same.rs"),
            strong_signals("same.rs"),
        ];
        let scored = score_candidates(frags, &sigs, &w).unwrap();
        let (kept, dropped) = enforce_diversity(scored, 2);
        assert_eq!(kept.len(), 2);
        assert_eq!(dropped, 1);
        // Second survivor from the same file is discounted below the first.
        assert!(kept[0].score >= kept[1].score);
    }

    #[test]
    fn uncertainty_flags_weak_evidence_with_actionable_suggestion() {
        let w = UtilityWeights::default();
        let frags = vec![
            util_fragment("a", "unrelated text about something else entirely"),
            util_fragment("b", "more unrelated text with different words here"),
        ];
        let sigs = vec![weak_signals("a.rs"), weak_signals("b.rs")];
        let (kept, report) = select_by_utility(frags, &sigs, &w, 4).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(report.weak, "top_mean={}", report.top_mean);
        assert!(report.suggestion.is_some());
    }

    #[test]
    fn uncertainty_is_confident_on_strong_evidence() {
        let w = UtilityWeights::default();
        let frags = vec![
            util_fragment("a", "router latency profiles measured per model task class"),
            util_fragment("b", "fallback matrix covers provider outage recovery paths"),
        ];
        let sigs = vec![strong_signals("a.rs"), strong_signals("b.rs")];
        let (_, report) = select_by_utility(frags, &sigs, &w, 4).unwrap();
        assert!(!report.weak, "top_mean={}", report.top_mean);
        assert!(report.suggestion.is_none());
    }

    #[test]
    fn uncertainty_on_empty_selection_names_the_problem() {
        let report = assess_uncertainty(&[]);
        assert!(report.weak);
        assert_eq!(report.top_mean, 0.0);
        assert!(report.suggestion.is_some());
    }

    #[test]
    fn compile_with_utility_end_to_end() {
        let config = CompilerConfig::default();
        let compiler = ContextCompiler::new(config).unwrap();
        let w = UtilityWeights::default();
        let frags = vec![
            util_fragment(
                "keep",
                "router latency profiles measured per model task class",
            ),
            util_fragment(
                "drop",
                "unrelated filler words with no task relevance at all",
            ),
        ];
        let sigs = vec![strong_signals("router.rs"), weak_signals("filler.rs")];
        let (compiled, kept, report) =
            compile_with_utility(&compiler, frags, &sigs, &w, 4).unwrap();
        assert!(compiled.verify().is_ok());
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].fragment.id, "keep");
        // Strong evidence first: not weak overall.
        assert!(!report.weak);
    }

    #[test]
    fn jaccard_handles_empty_sets_without_panic() {
        let e: BTreeSet<String> = BTreeSet::new();
        assert_eq!(jaccard(&e, &e), 1.0);
        let mut one = BTreeSet::new();
        one.insert("x".to_string());
        assert_eq!(jaccard(&e, &one), 0.0);
        assert_eq!(jaccard(&one, &one), 1.0);
    }
}
