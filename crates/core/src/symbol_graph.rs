// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Symbol Graph.
//
// A deterministic, mission-bound index of symbol definitions and
// references across a repository. This is the second pillar of the
// Software World Model (after `index.rs`). It answers:
//
//   * "Where is `foo` defined?" (definitions_of)
//   * "Who calls `bar`?"        (references_to)
//   * "If I change `baz`, which files might break?" (impact_of)
//   * "What symbols does this file expose?" (symbols_in_file)
//   * "What is the blast radius of editing this file?" (blast_radius)
//
// Extraction is deliberately lightweight: line-based, language-aware
// but not AST-based. This keeps the graph deterministic, fast, and
// safe to build on an untrusted repository. It is not a substitute
// for a language server; it is a structural prior.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: indexing the same tree twice with the same
//      config produces byte-identical content hashes.
//   6. Mission-bound: a graph built for mission A cannot be used in
//      mission B without failing verification.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      build, query, and impact walk is authorized.
//   8. The graph never executes code and never writes.
//   9. The walker never follows symlinks and never leaves the root.
//  10. Symbol extraction is conservative: a false positive is
//      worse than a false negative. When in doubt, skip.
//  11. Reference extraction uses whole-word identifier matching.
//      A reference to `foo` does NOT match `foobar` or `_foo_`.
//  12. Impact traversal is bounded by depth and by file count.
//  13. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tracing::debug;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::index::{Language, RepoIndex};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const GRAPH_VERSION: &str = "milo-symbol-graph-v1";

/// Default maximum number of symbols.
pub const DEFAULT_MAX_SYMBOLS: usize = 100_000;

/// Hard cap on symbols.
pub const HARD_MAX_SYMBOLS: usize = 1_000_000;

/// Default maximum number of references.
pub const DEFAULT_MAX_REFERENCES: usize = 500_000;

/// Hard cap on references.
pub const HARD_MAX_REFERENCES: usize = 5_000_000;

/// Maximum bytes of a symbol name.
pub const MAX_SYMBOL_NAME_BYTES: usize = 256;

/// Maximum bytes of a symbol signature.
pub const MAX_SIGNATURE_BYTES: usize = 512;

/// Maximum bytes of a reference name.
pub const MAX_REFERENCE_NAME_BYTES: usize = 256;

/// Default maximum depth of impact traversal.
pub const DEFAULT_MAX_IMPACT_DEPTH: usize = 4;

/// Hard cap on impact depth.
pub const HARD_MAX_IMPACT_DEPTH: usize = 12;

/// Default maximum number of files returned by impact.
pub const DEFAULT_MAX_IMPACT_FILES: usize = 512;

/// Hard cap on impact files.
pub const HARD_MAX_IMPACT_FILES: usize = 4_096;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a file path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Default maximum file size to read.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1_048_576;

/// Hard cap on file size.
pub const HARD_MAX_FILE_BYTES: u64 = 16 * 1_048_576;

/// Default maximum total bytes.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1_048_576;

/// Hard cap on total bytes.
pub const HARD_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1_048_576;

/// Default maximum concurrent reads.
pub const DEFAULT_MAX_CONCURRENT_READS: usize = 8;

/// Hard cap on concurrent reads.
pub const HARD_MAX_CONCURRENT_READS: usize = 64;

/// Maximum depth of the walker.
pub const MAX_WALK_DEPTH: usize = 64;

/// Maximum bytes of a rendered graph.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum bytes of a rendered impact result.
pub const MAX_IMPACT_RENDER_BYTES: usize = 16 * 1024;

/// Directories pruned by the walker.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".milo",
];

// ============================================================================
// SYMBOL KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Impl,
    Class,
    Interface,
    TypeAlias,
    Const,
    Static,
    Module,
    Macro,
    Test,
    Other,
}

impl SymbolKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Impl => "impl",
            Self::Class => "class",
            Self::Interface => "interface",
            Self::TypeAlias => "type_alias",
            Self::Const => "const",
            Self::Static => "static",
            Self::Module => "module",
            Self::Macro => "macro",
            Self::Test => "test",
            Self::Other => "other",
        }
    }

    /// Whether this kind is typically callable or constructible.
    pub fn is_callable(&self) -> bool {
        matches!(
            self,
            Self::Function | Self::Method | Self::Macro | Self::Class | Self::Struct
        )
    }
}

// ============================================================================
// VISIBILITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Crate,
    Private,
    Other,
}

impl Visibility {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Crate => "crate",
            Self::Private => "private",
            Self::Other => "other",
        }
    }
}

// ============================================================================
// SYMBOL
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub id: u64,
    pub name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub file_path: String,
    pub language: Language,
    pub start_line: u32,
    pub end_line: u32,
    /// A bounded, single-line signature or declaration preview.
    pub signature: String,
    /// Whether this symbol lives inside a `#[test]` / `#[cfg(test)]`
    /// block or a test module.
    pub in_test: bool,
}

impl Symbol {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-symbol-v1\x00");
        h.update(self.name.as_bytes());
        h.update(b"\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.visibility.label().as_bytes());
        h.update(b"\x00");
        h.update(self.file_path.as_bytes());
        h.update(b"\x00");
        h.update(self.start_line.to_le_bytes());
        h.update(self.end_line.to_le_bytes());
        h.update(b"\x00");
        h.update(self.signature.as_bytes());
        h.update(b"\x00");
        h.update([self.in_test as u8]);
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} {} {} @ {}:{}-{} [{}]{}",
            self.visibility.label(),
            self.kind.label(),
            self.name,
            self.file_path,
            self.start_line,
            self.end_line,
            self.language.label(),
            if self.in_test { " (test)" } else { "" },
        )
    }

    /// A stable key that identifies this symbol across re-indexing.
    /// Two symbols from the same file with the same name and kind
    /// have the same key.
    pub fn key(&self) -> String {
        format!("{}::{}::{}", self.file_path, self.kind.label(), self.name)
    }
}

// ============================================================================
// REFERENCE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    /// Appears as a function call: `foo(...)`.
    Call,
    /// Appears as an identifier in an expression or assignment.
    Use,
    /// Appears in a type position: `Foo<...>`.
    Type,
    /// Appears after `::` or `.` as a path segment.
    Path,
    /// Appears in a macro invocation: `foo!(...)`.
    Macro,
    /// A definition of the same name in another file (imports,
    /// re-exports, `use` statements).
    Import,
    /// Unclassified.
    Other,
}

impl ReferenceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Use => "use",
            Self::Type => "type",
            Self::Path => "path",
            Self::Macro => "macro",
            Self::Import => "import",
            Self::Other => "other",
        }
    }
}

// ============================================================================
// REFERENCE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub name: String,
    pub kind: ReferenceKind,
    pub file_path: String,
    pub line: u32,
    /// A bounded preview of the line for human inspection.
    pub preview: String,
}

impl Reference {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-reference-v1\x00");
        h.update(self.name.as_bytes());
        h.update(b"\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.file_path.as_bytes());
        h.update(b"\x00");
        h.update(self.line.to_le_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} {} @ {}:{} — {}",
            self.kind.label(),
            self.name,
            self.file_path,
            self.line,
            self.preview,
        )
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SymbolGraphConfig {
    pub max_symbols: usize,
    pub max_references: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_concurrent_reads: usize,
    pub max_impact_depth: usize,
    pub max_impact_files: usize,
    pub extra_skip_dirs: Vec<String>,
    /// The mission this graph is bound to. `None` = unbound.
    pub mission_hash: Option<String>,
}

impl Default for SymbolGraphConfig {
    fn default() -> Self {
        Self {
            max_symbols: DEFAULT_MAX_SYMBOLS,
            max_references: DEFAULT_MAX_REFERENCES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_concurrent_reads: DEFAULT_MAX_CONCURRENT_READS,
            max_impact_depth: DEFAULT_MAX_IMPACT_DEPTH,
            max_impact_files: DEFAULT_MAX_IMPACT_FILES,
            extra_skip_dirs: Vec::new(),
            mission_hash: None,
        }
    }
}

impl SymbolGraphConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_symbols(mut self, n: usize) -> Self {
        self.max_symbols = n;
        self
    }

    pub fn with_max_references(mut self, n: usize) -> Self {
        self.max_references = n;
        self
    }

    pub fn with_impact_depth(mut self, n: usize) -> Self {
        self.max_impact_depth = n;
        self
    }

    pub fn with_impact_files(mut self, n: usize) -> Self {
        self.max_impact_files = n;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_symbols == 0 || self.max_symbols > HARD_MAX_SYMBOLS {
            return Err(anyhow!("max_symbols out of range: {}", self.max_symbols));
        }
        if self.max_references == 0 || self.max_references > HARD_MAX_REFERENCES {
            return Err(anyhow!(
                "max_references out of range: {}",
                self.max_references
            ));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > HARD_MAX_FILE_BYTES {
            return Err(anyhow!(
                "max_file_bytes out of range: {}",
                self.max_file_bytes
            ));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > HARD_MAX_TOTAL_BYTES {
            return Err(anyhow!(
                "max_total_bytes out of range: {}",
                self.max_total_bytes
            ));
        }
        if self.max_concurrent_reads == 0 || self.max_concurrent_reads > HARD_MAX_CONCURRENT_READS {
            return Err(anyhow!(
                "max_concurrent_reads out of range: {}",
                self.max_concurrent_reads
            ));
        }
        if self.max_impact_depth == 0 || self.max_impact_depth > HARD_MAX_IMPACT_DEPTH {
            return Err(anyhow!(
                "max_impact_depth out of range: {}",
                self.max_impact_depth
            ));
        }
        if self.max_impact_files == 0 || self.max_impact_files > HARD_MAX_IMPACT_FILES {
            return Err(anyhow!(
                "max_impact_files out of range: {}",
                self.max_impact_files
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
        self.max_symbols = self.max_symbols.clamp(1, HARD_MAX_SYMBOLS);
        self.max_references = self.max_references.clamp(1, HARD_MAX_REFERENCES);
        self.max_file_bytes = self.max_file_bytes.clamp(1, HARD_MAX_FILE_BYTES);
        self.max_total_bytes = self.max_total_bytes.clamp(1, HARD_MAX_TOTAL_BYTES);
        self.max_concurrent_reads = self
            .max_concurrent_reads
            .clamp(1, HARD_MAX_CONCURRENT_READS);
        self.max_impact_depth = self.max_impact_depth.clamp(1, HARD_MAX_IMPACT_DEPTH);
        self.max_impact_files = self.max_impact_files.clamp(1, HARD_MAX_IMPACT_FILES);
        self
    }

    fn should_skip_dir(&self, name: &str) -> bool {
        if SKIP_DIRS.contains(&name) {
            return true;
        }
        if self.extra_skip_dirs.iter().any(|d| d == name) {
            return true;
        }
        if name.starts_with('.') {
            if name == ".github" {
                return false;
            }
            return true;
        }
        false
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolGraphStats {
    pub files_scanned: u64,
    pub symbols_extracted: u64,
    pub references_extracted: u64,
    pub files_skipped_size: u64,
    pub files_skipped_binary: u64,
    pub files_failed: u64,
    pub by_kind: BTreeMap<String, u64>,
    pub by_language: BTreeMap<String, u64>,
}

impl SymbolGraphStats {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "symbol graph: {} files, {} symbols, {} references\n",
            self.files_scanned, self.symbols_extracted, self.references_extracted,
        ));
        out.push_str(&format!(
            "  skipped: {} size, {} binary, {} failed\n",
            self.files_skipped_size, self.files_skipped_binary, self.files_failed,
        ));
        if !self.by_kind.is_empty() {
            out.push_str("  by kind:\n");
            for (k, n) in &self.by_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// IMPACT RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ImpactResult {
    /// The files reachable from the origin via reference chains.
    /// Sorted, deduplicated, and excluding the origin itself.
    pub files: Vec<String>,
    /// Files at each depth. `depth_0` is the origin's file.
    pub by_depth: BTreeMap<usize, Vec<String>>,
    /// Whether the traversal hit `max_impact_depth` or
    /// `max_impact_files` before exhausting the graph.
    pub truncated: bool,
    /// Whether the origin file was found in the graph.
    pub origin_found: bool,
    /// Symbols in the origin file that were used as the traversal
    /// start.
    pub origin_symbols: Vec<String>,
    pub max_depth_reached: usize,
}

impl ImpactResult {
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "impact: {} file(s) reachable, depth {}, {}\n",
            self.files.len(),
            self.max_depth_reached,
            if self.truncated {
                "truncated"
            } else {
                "complete"
            }
        ));
        if !self.origin_symbols.is_empty() {
            out.push_str(&format!(
                "  origin symbols: {}\n",
                self.origin_symbols.join(", ")
            ));
        }
        for (depth, files) in &self.by_depth {
            if *depth == 0 {
                continue;
            }
            out.push_str(&format!("  depth {depth}:\n"));
            for f in files {
                out.push_str(&format!("    {f}\n"));
            }
            if out.len() > MAX_IMPACT_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }
}

// ============================================================================
// SYMBOL GRAPH
// ============================================================================
pub struct SymbolGraph {
    root: PathBuf,
    config: SymbolGraphConfig,
    symbols: BTreeMap<u64, Symbol>,
    by_name: BTreeMap<String, Vec<u64>>,
    references: Vec<Reference>,
    references_by_name: BTreeMap<String, Vec<usize>>,
    file_symbols: BTreeMap<String, Vec<u64>>,
    files: BTreeSet<String>,
    content_hash: String,
    built_at_unix: i64,
    next_symbol_id: u64,
    stats: SymbolGraphStats,
    consumer: Option<Arc<TicketConsumer>>,
}

impl std::fmt::Debug for SymbolGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SymbolGraph")
            .field("root", &self.root)
            .field("symbol_count", &self.symbols.len())
            .field("reference_count", &self.references.len())
            .field("file_count", &self.files.len())
            .field("content_hash", &self.content_hash)
            .field("built_at_unix", &self.built_at_unix)
            .field("next_symbol_id", &self.next_symbol_id)
            .field("consumer_present", &self.consumer.is_some())
            .finish()
    }
}

impl SymbolGraph {
    /// Build a symbol graph by walking the given root.
    pub async fn build(root: impl Into<PathBuf>, config: SymbolGraphConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let root = root.into();
        let canonical = root
            .canonicalize()
            .with_context(|| format!("canonicalize {}", root.display()))?;
        if !canonical.is_dir() {
            return Err(anyhow!("root is not a directory: {}", canonical.display()));
        }

        let mut graph = Self {
            root: canonical.clone(),
            config,
            symbols: BTreeMap::new(),
            by_name: BTreeMap::new(),
            references: Vec::new(),
            references_by_name: BTreeMap::new(),
            file_symbols: BTreeMap::new(),
            files: BTreeSet::new(),
            content_hash: String::new(),
            built_at_unix: now_unix(),
            next_symbol_id: 1,
            stats: SymbolGraphStats::default(),
            consumer: None,
        };

        graph.run_walk().await?;
        graph.recompute_hash();
        Ok(graph)
    }

    /// Build a graph from an existing index. The index provides the
    /// file list; the graph re-reads files to extract symbols with
    /// its own rules. The index's mission must match the graph's
    /// mission, if both are set.
    pub async fn build_from_index(index: &RepoIndex, config: SymbolGraphConfig) -> Result<Self> {
        // If both are mission-bound, they must agree.
        if let (Some(im), Some(gm)) = (index.mission_hash(), config.mission_hash.as_deref()) {
            if im != gm {
                return Err(anyhow!(
                    "index mission '{}' does not match graph mission '{}'",
                    im.get(..16.min(im.len())).unwrap_or_default(),
                    gm.get(..16.min(gm.len())).unwrap_or_default(),
                ));
            }
        }
        // Inherit the mission from the index if the graph has none.
        let mut config = config;
        if config.mission_hash.is_none() {
            if let Some(m) = index.mission_hash() {
                config = config.with_mission(m);
            }
        }
        Self::build(index.root(), config).await
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &SymbolGraphConfig {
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

    pub fn stats(&self) -> &SymbolGraphStats {
        &self.stats
    }

    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    pub fn reference_count(&self) -> usize {
        self.references.len()
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn symbols(&self) -> impl Iterator<Item = &Symbol> {
        self.symbols.values()
    }

    pub fn references(&self) -> impl Iterator<Item = &Reference> {
        self.references.iter()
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

    fn build_action(root: &Path) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "symbol".into(),
            args: vec!["build".into(), root.to_string_lossy().to_string()],
        }
    }

    fn query_action(name: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "symbol".into(),
            args: vec!["query".into(), name.into()],
        }
    }

    fn impact_action(path: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "symbol".into(),
            args: vec!["impact".into(), path.into()],
        }
    }

    // ------------------------------------------------------------------
    // WALK
    // ------------------------------------------------------------------

    async fn run_walk(&mut self) -> Result<()> {
        // Pre-authorize the build.
        let action = Self::build_action(&self.root);
        self.authorize(action, "symbol build").await?;

        let mut paths: Vec<PathBuf> = Vec::new();
        self.collect_paths(&mut paths);

        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_reads));
        let mut handles: VecDeque<tokio::task::JoinHandle<FileExtractResult>> = VecDeque::new();
        let mut total_bytes = 0u64;

        for path in paths {
            let Some(rel) = self.rel_of(&path) else {
                continue;
            };
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let language = detect_language(&rel, ext);
            if !is_supported_language(language) {
                self.stats.files_skipped_binary = self.stats.files_skipped_binary.saturating_add(1);
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                continue;
            };
            let size = meta.len();
            if size > self.config.max_file_bytes {
                self.stats.files_skipped_size = self.stats.files_skipped_size.saturating_add(1);
                continue;
            }
            if total_bytes.saturating_add(size) > self.config.max_total_bytes {
                self.stats.files_skipped_size = self.stats.files_skipped_size.saturating_add(1);
                continue;
            }
            total_bytes = total_bytes.saturating_add(size);

            let permit = semaphore.clone().acquire_owned().await?;
            let path_clone = path.clone();
            let rel_clone = rel.clone();
            let max_file_bytes = self.config.max_file_bytes;
            let task = tokio::spawn(async move {
                let _permit = permit;
                let Ok(bytes) = tokio::fs::read(&path_clone).await else {
                    return FileExtractResult::Error;
                };
                if bytes.len() as u64 > max_file_bytes {
                    return FileExtractResult::SkipSize;
                }
                if is_binary(&bytes) {
                    return FileExtractResult::SkipBinary;
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    return FileExtractResult::SkipBinary;
                };
                FileExtractResult::Ok {
                    rel: rel_clone,
                    language,
                    text,
                }
            });
            handles.push_back(task);
        }

        while let Some(handle) = handles.pop_front() {
            let result = match handle.await {
                Ok(r) => r,
                Err(e) => {
                    debug!("symbol task join error: {e}");
                    self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                    continue;
                }
            };

            match result {
                FileExtractResult::Ok {
                    rel,
                    language,
                    text,
                } => {
                    self.stats.files_scanned = self.stats.files_scanned.saturating_add(1);
                    self.files.insert(rel.clone());
                    self.extract_file(&rel, language, &text);
                }
                FileExtractResult::SkipSize => {
                    self.stats.files_skipped_size = self.stats.files_skipped_size.saturating_add(1);
                }
                FileExtractResult::SkipBinary => {
                    self.stats.files_skipped_binary =
                        self.stats.files_skipped_binary.saturating_add(1);
                }
                FileExtractResult::Error => {
                    self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                }
            }
        }

        // Second pass: reference extraction. Build the symbol name set
        // and scan every file's lines.
        self.extract_references();

        self.stats.symbols_extracted = self.symbols.len() as u64;
        self.stats.references_extracted = self.references.len() as u64;
        Ok(())
    }

    fn collect_paths(&self, out: &mut Vec<PathBuf>) {
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.root.clone(), 0)];
        let mut visited: BTreeSet<PathBuf> = BTreeSet::new();

        'walk: while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH {
                continue;
            }
            if !visited.insert(dir.clone()) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if out.len() >= self.config.max_symbols {
                    break 'walk;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy().to_string();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if self.config.should_skip_dir(&name_str) {
                        continue;
                    }
                    stack.push((entry.path(), depth.saturating_add(1)));
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if name_str.ends_with(".json.tmp") {
                    continue;
                }
                out.push(entry.path());
            }
        }

        out.sort();
    }

    fn rel_of(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(&self.root).ok()?;
        let s = rel.to_string_lossy().replace('\\', "/");
        if s.is_empty() || s.len() > MAX_PATH_BYTES {
            return None;
        }
        Some(s)
    }

    // ------------------------------------------------------------------
    // EXTRACTION — definitions
    // ------------------------------------------------------------------

    fn extract_file(&mut self, rel: &str, language: Language, text: &str) {
        let lines: Vec<&str> = text.lines().collect();
        let mut in_test_block = false;
        let mut brace_depth: i32 = 0;
        let mut test_depth_marker: Option<i32> = None;

        for (idx, line) in lines.iter().enumerate() {
            if self.symbols.len() >= self.config.max_symbols {
                break;
            }
            let trimmed = line.trim_start();
            let line_no = u32::try_from(idx).unwrap_or(u32::MAX) + 1;

            // Track test blocks: `#[cfg(test)]` followed by `mod tests {`.
            if trimmed.starts_with("#[cfg(test)]")
                || trimmed.starts_with("#[test]")
                || trimmed.starts_with("mod tests")
                || trimmed.contains("describe(")
                || trimmed.contains("def test_")
                || trimmed.starts_with("def test_")
            {
                if test_depth_marker.is_none() {
                    test_depth_marker = Some(brace_depth);
                }
                in_test_block = true;
            }

            // Update brace depth after processing this line.
            let opens = i32::try_from(line.matches('{').count()).unwrap_or(i32::MAX);
            let closes = i32::try_from(line.matches('}').count()).unwrap_or(i32::MAX);
            brace_depth = brace_depth.saturating_add(opens - closes);

            if let Some(marker) = test_depth_marker {
                if brace_depth <= marker && trimmed.starts_with('}') {
                    in_test_block = false;
                    test_depth_marker = None;
                }
            }

            if let Some(mut sym) = parse_symbol_from_line(trimmed, language) {
                if sym.name.is_empty()
                    || sym.name.len() > MAX_SYMBOL_NAME_BYTES
                    || !is_valid_identifier(&sym.name)
                {
                    continue;
                }
                sym.in_test =
                    in_test_block || sym.name.starts_with("test_") || sym.name.ends_with("_test");
                let id = self.next_symbol_id;
                self.next_symbol_id = self.next_symbol_id.saturating_add(1);

                // Estimate end line: scan forward for a matching close
                // brace or dedent, bounded.
                let end_line = estimate_end_line(&lines, idx, language);

                let signature = truncate_string(trimmed.to_string(), MAX_SIGNATURE_BYTES);

                let symbol = Symbol {
                    id,
                    name: sym.name.clone(),
                    kind: sym.kind,
                    visibility: sym.visibility,
                    file_path: rel.to_string(),
                    language,
                    start_line: line_no,
                    end_line,
                    signature,
                    in_test: sym.in_test,
                };

                self.symbols.insert(id, symbol);
                self.by_name.entry(sym.name.clone()).or_default().push(id);
                self.file_symbols
                    .entry(rel.to_string())
                    .or_default()
                    .push(id);

                *self
                    .stats
                    .by_kind
                    .entry(sym.kind.label().to_string())
                    .or_insert(0) += 1;
                *self
                    .stats
                    .by_language
                    .entry(language.label().to_string())
                    .or_insert(0) += 1;
            }
        }
    }

    // ------------------------------------------------------------------
    // EXTRACTION — references
    // ------------------------------------------------------------------

    fn extract_references(&mut self) {
        // Build a fast lookup from symbol name to its definitions.
        let symbol_names: BTreeSet<String> = self.by_name.keys().cloned().collect();
        if symbol_names.is_empty() {
            return;
        }

        // Collect all files once.
        let files: Vec<String> = self.files.iter().cloned().collect();
        let root = self.root.clone();

        for file in files {
            if self.references.len() >= self.config.max_references {
                break;
            }
            let full = root.join(&file);
            let Ok(text) = std::fs::read_to_string(&full) else {
                continue;
            };
            for (line_no, line) in text.lines().enumerate() {
                if self.references.len() >= self.config.max_references {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                // No line-level definition skip here: a line can both
                // define one symbol and reference another
                // (`fn main() { ref_symbol(); }`). Self-references are
                // excluded per token by `is_local_definition` below,
                // which is precise where a prefix match is lossy.
                for token in extract_tokens(line) {
                    if !symbol_names.contains(&token) {
                        continue;
                    }
                    // Skip tokens that match a symbol defined in the
                    // same file on the same line (self-reference).
                    if self.is_local_definition(
                        &file,
                        u32::try_from(line_no).unwrap_or(u32::MAX) + 1,
                        &token,
                    ) {
                        continue;
                    }
                    let kind = classify_reference(line, &token);
                    let preview = truncate_string(trimmed.to_string(), 256);
                    let reference = Reference {
                        name: token.clone(),
                        kind,
                        file_path: file.clone(),
                        line: u32::try_from(line_no).unwrap_or(u32::MAX) + 1,
                        preview,
                    };
                    let idx = self.references.len();
                    self.references.push(reference);
                    self.references_by_name.entry(token).or_default().push(idx);
                }
            }
        }
    }

    fn is_local_definition(&self, file: &str, line: u32, name: &str) -> bool {
        let Some(ids) = self.by_name.get(name) else {
            return false;
        };
        for id in ids {
            if let Some(sym) = self.symbols.get(id) {
                if sym.file_path == file && sym.start_line == line {
                    return true;
                }
            }
        }
        false
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    /// All definitions of a symbol name. Sorted by (file, start_line).
    pub async fn definitions_of(&self, name: &str) -> Result<Vec<&Symbol>> {
        if name.is_empty() || name.len() > MAX_SYMBOL_NAME_BYTES {
            return Err(anyhow!("symbol name length out of range"));
        }
        self.authorize(Self::query_action(name), "symbol query")
            .await?;

        let Some(ids) = self.by_name.get(name) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<&Symbol> = ids.iter().filter_map(|id| self.symbols.get(id)).collect();
        out.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });
        Ok(out)
    }

    /// All references to a symbol name. Sorted by (file, line).
    pub async fn references_to(&self, name: &str) -> Result<Vec<&Reference>> {
        if name.is_empty() || name.len() > MAX_SYMBOL_NAME_BYTES {
            return Err(anyhow!("symbol name length out of range"));
        }
        self.authorize(Self::query_action(name), "symbol query")
            .await?;

        let Some(indices) = self.references_by_name.get(name) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<&Reference> = indices
            .iter()
            .filter_map(|&i| self.references.get(i))
            .collect();
        out.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.line.cmp(&b.line))
        });
        Ok(out)
    }

    /// All symbols defined in a file, in declaration order.
    pub fn symbols_in_file(&self, path: &str) -> Vec<&Symbol> {
        let Some(ids) = self.file_symbols.get(path) else {
            return Vec::new();
        };
        let mut out: Vec<&Symbol> = ids.iter().filter_map(|id| self.symbols.get(id)).collect();
        out.sort_by_key(|s| s.start_line);
        out
    }

    /// Which files import or reference symbols defined in the given
    /// file.
    pub fn direct_importers_of(&self, path: &str) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        let symbols = self.symbols_in_file(path);
        for sym in symbols {
            if let Some(indices) = self.references_by_name.get(&sym.name) {
                for &i in indices {
                    if let Some(r) = self.references.get(i) {
                        if r.file_path != path {
                            out.insert(r.file_path.clone());
                        }
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    // ------------------------------------------------------------------
    // IMPACT ANALYSIS
    // ------------------------------------------------------------------

    /// Compute the blast radius of editing a file. The traversal
    /// starts at the file's symbols and walks references in reverse:
    /// any file that references a symbol defined in `path` is at
    /// depth 1; any file that references a symbol defined in a
    /// depth-1 file is at depth 2, and so on.
    pub async fn impact_of(&self, path: &str, symbol_names: &[String]) -> Result<ImpactResult> {
        self.authorize(Self::impact_action(path), "symbol impact")
            .await?;

        let mut by_depth: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        let mut files: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut max_depth_reached = 0usize;
        let mut truncated = false;

        // Determine the origin symbols.
        let origin_symbols: Vec<String> = if symbol_names.is_empty() {
            self.symbols_in_file(path)
                .into_iter()
                .map(|s| s.name.clone())
                .collect()
        } else {
            symbol_names.to_vec()
        };

        let origin_found = self.files.contains(path);

        // Depth 0.
        by_depth.entry(0).or_default().push(path.to_string());
        visited.insert(path.to_string());

        // Seed the queue with the origin at depth 0.
        queue.push_back((path.to_string(), 0));

        // Files directly referencing the origin's symbols are at
        // depth 1.
        let mut depth0_files: BTreeSet<String> = BTreeSet::new();
        for name in &origin_symbols {
            if let Some(indices) = self.references_by_name.get(name) {
                for &i in indices {
                    if let Some(r) = self.references.get(i) {
                        if r.file_path != path {
                            depth0_files.insert(r.file_path.clone());
                        }
                    }
                }
            }
        }
        for f in depth0_files {
            queue.push_back((f, 1));
        }

        while let Some((file, depth)) = queue.pop_front() {
            if depth > self.config.max_impact_depth {
                truncated = true;
                continue;
            }
            if visited.contains(&file) {
                continue;
            }
            if files.len() >= self.config.max_impact_files {
                truncated = true;
                break;
            }
            visited.insert(file.clone());
            files.insert(file.clone());
            by_depth.entry(depth).or_default().push(file.clone());
            max_depth_reached = max_depth_reached.max(depth);

            // Find the symbols defined in this file, then find who
            // references them.
            let syms = self.symbols_in_file(&file);
            let mut next_files: BTreeSet<String> = BTreeSet::new();
            for sym in syms {
                if let Some(indices) = self.references_by_name.get(&sym.name) {
                    for &i in indices {
                        if let Some(r) = self.references.get(i) {
                            if r.file_path != file && !visited.contains(&r.file_path) {
                                next_files.insert(r.file_path.clone());
                            }
                        }
                    }
                }
            }
            for f in next_files {
                queue.push_back((f, depth.saturating_add(1)));
            }
        }

        // Normalize by_depth slices.
        let mut files_vec: Vec<String> = files.into_iter().collect();
        files_vec.sort();
        for v in by_depth.values_mut() {
            v.sort();
        }

        Ok(ImpactResult {
            files: files_vec,
            by_depth,
            truncated,
            origin_found,
            origin_symbols,
            max_depth_reached,
        })
    }

    /// Convenience: impact of editing a file, using all symbols
    /// defined in it.
    pub async fn blast_radius(&self, path: &str) -> Result<ImpactResult> {
        self.impact_of(path, &[]).await
    }

    // ------------------------------------------------------------------
    // HASH + BINDING
    // ------------------------------------------------------------------

    fn recompute_hash(&mut self) {
        self.content_hash = compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.symbols,
            &self.references,
        );
    }

    pub fn recompute_content_hash(&self) -> String {
        compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.symbols,
            &self.references,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_content_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "symbol graph content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.config.mission_hash.as_deref() == Some(m),
        }
    }

    pub fn require_mission(&self, expected: &str) -> Result<()> {
        if !self.matches_mission(Some(expected)) {
            return Err(anyhow!(
                "symbol graph is bound to mission '{}' but caller expects '{}'",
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
            "symbol graph: root={} hash={} mission={}\n",
            self.root.display(),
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

    /// A prompt-ready block for the planner. Contains the most
    /// impactful symbols and their locations, plus a summary.
    pub fn to_planning_input(&self, max_symbols: usize) -> String {
        let max_symbols = max_symbols.clamp(1, 512);
        let mut out = String::with_capacity(2_048);
        out.push_str("<symbol_graph>\n");
        out.push_str(&format!("content_hash: {}\n", self.content_hash));
        out.push_str(&format!("symbols: {}\n", self.symbols.len()));
        out.push_str(&format!("references: {}\n", self.references.len()));
        out.push_str("sample_symbols:\n");
        // Sample: public functions first, then others.
        let mut sampled: Vec<&Symbol> = self
            .symbols
            .values()
            .filter(|s| s.visibility == Visibility::Public && !s.in_test)
            .collect();
        sampled.truncate(max_symbols);
        if sampled.is_empty() {
            sampled = self.symbols.values().take(max_symbols).collect();
        }
        for s in sampled {
            out.push_str(&format!(
                "  - {} {} @ {}:{}\n",
                escape_xml(s.kind.label()),
                escape_xml(&s.name),
                escape_xml(&s.file_path),
                s.start_line,
            ));
        }
        out.push_str("</symbol_graph>");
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
            root: self.root.to_string_lossy().to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_symbol_id: self.next_symbol_id,
            symbols: self.symbols.values().cloned().collect(),
            references: self.references.clone(),
            stats: self.stats.clone(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize symbol graph")?;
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
                "symbol graph schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.graph_version != GRAPH_VERSION {
            return Err(anyhow!(
                "symbol graph version mismatch: file={} expected={}",
                state.graph_version,
                GRAPH_VERSION
            ));
        }

        let mut symbols: BTreeMap<u64, Symbol> = BTreeMap::new();
        let mut by_name: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut file_symbols: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut files: BTreeSet<String> = BTreeSet::new();

        for s in state.symbols.into_iter().take(HARD_MAX_SYMBOLS) {
            files.insert(s.file_path.clone());
            by_name.entry(s.name.clone()).or_default().push(s.id);
            file_symbols
                .entry(s.file_path.clone())
                .or_default()
                .push(s.id);
            symbols.insert(s.id, s);
        }
        for v in by_name.values_mut() {
            v.sort();
        }
        for v in file_symbols.values_mut() {
            v.sort();
        }

        let references: Vec<Reference> = state
            .references
            .into_iter()
            .take(HARD_MAX_REFERENCES)
            .collect();
        let mut references_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, r) in references.iter().enumerate() {
            references_by_name
                .entry(r.name.clone())
                .or_default()
                .push(idx);
        }

        let graph = Self {
            root: PathBuf::from(state.root),
            config: SymbolGraphConfig {
                mission_hash: state.mission_hash,
                ..SymbolGraphConfig::default()
            },
            symbols,
            by_name,
            references,
            references_by_name,
            file_symbols,
            files,
            content_hash: state.content_hash,
            built_at_unix: state.built_at_unix,
            next_symbol_id: state.next_symbol_id.max(1),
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
            root: self.root.to_string_lossy().to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_symbol_id: self.next_symbol_id,
            symbols: self.symbols.values().cloned().collect(),
            references: self.references.clone(),
            stats: self.stats.clone(),
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// WORKER RESULT
// ============================================================================

enum FileExtractResult {
    Ok {
        rel: String,
        language: Language,
        text: String,
    },
    SkipSize,
    SkipBinary,
    Error,
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedGraph {
    schema: u32,
    graph_version: String,
    root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mission_hash: Option<String>,
    content_hash: String,
    built_at_unix: i64,
    next_symbol_id: u64,
    symbols: Vec<Symbol>,
    references: Vec<Reference>,
    stats: SymbolGraphStats,
}

// ============================================================================
// PARSING HELPERS
// ============================================================================

#[derive(Debug, Clone)]
struct RawSymbol {
    name: String,
    kind: SymbolKind,
    visibility: Visibility,
    in_test: bool,
}

/// Try to extract a symbol definition from a single line.
fn parse_symbol_from_line(line: &str, language: Language) -> Option<RawSymbol> {
    let line = line.trim_start();
    if line.is_empty() {
        return None;
    }
    // Skip comments.
    if line.starts_with("//")
        || line.starts_with('#') && !line.starts_with("#[")
        || line.starts_with("/*")
        || line.starts_with('*')
    {
        return None;
    }
    // Skip attributes on their own line for Rust.
    if language == Language::Rust && line.starts_with("#[") {
        return None;
    }

    match language {
        Language::Rust => parse_rust(line),
        Language::Python => parse_python(line),
        Language::TypeScript | Language::JavaScript => parse_ts(line),
        Language::Go => parse_go(line),
        Language::Java | Language::Kotlin | Language::CSharp => parse_java(line),
        Language::C | Language::Cpp => parse_c(line),
        Language::Ruby => parse_ruby(line),
        Language::Php => parse_php(line),
        Language::Swift => parse_swift(line),
        Language::Shell
        | Language::Markdown
        | Language::Toml
        | Language::Yaml
        | Language::Json
        | Language::Xml
        | Language::Html
        | Language::Css
        | Language::Sql
        | Language::Dockerfile
        | Language::Makefile
        | Language::Other => None,
    }
}

fn parse_rust(line: &str) -> Option<RawSymbol> {
    let mut visibility = Visibility::Private;
    let mut rest = line;
    if let Some(r) = rest.strip_prefix("pub(crate) ") {
        visibility = Visibility::Crate;
        rest = r;
    } else if let Some(r) = rest.strip_prefix("pub ") {
        visibility = Visibility::Public;
        rest = r;
    }
    for (prefix, kind) in [
        ("async fn ", SymbolKind::Function),
        ("fn ", SymbolKind::Function),
        ("struct ", SymbolKind::Struct),
        ("enum ", SymbolKind::Enum),
        ("trait ", SymbolKind::Trait),
        ("impl ", SymbolKind::Impl),
        ("type ", SymbolKind::TypeAlias),
        ("const ", SymbolKind::Const),
        ("static ", SymbolKind::Static),
        ("mod ", SymbolKind::Module),
        ("macro_rules! ", SymbolKind::Macro),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            // For `impl`, take the type name (skip generics).
            let name = if kind == SymbolKind::Impl {
                r.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .find(|s| !s.is_empty())
                    .unwrap_or("")
                    .to_string()
            } else {
                r.chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect()
            };
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility,
                in_test: false,
            });
        }
    }
    None
}

fn parse_python(line: &str) -> Option<RawSymbol> {
    let mut visibility = Visibility::Private;
    let mut rest = line;
    if let Some(r) = rest.strip_prefix("async ") {
        rest = r;
    }
    if let Some(r) = rest.strip_prefix("def ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        // Public if it doesn't start with an underscore.
        if !name.starts_with('_') {
            visibility = Visibility::Public;
        }
        return Some(RawSymbol {
            name,
            kind: SymbolKind::Function,
            visibility,
            in_test: false,
        });
    }
    if let Some(r) = rest.strip_prefix("class ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        if !name.starts_with('_') {
            visibility = Visibility::Public;
        }
        return Some(RawSymbol {
            name,
            kind: SymbolKind::Class,
            visibility,
            in_test: false,
        });
    }
    None
}

fn parse_ts(line: &str) -> Option<RawSymbol> {
    let mut visibility = Visibility::Private;
    let mut rest = line;
    if let Some(r) = rest.strip_prefix("export default ") {
        visibility = Visibility::Public;
        rest = r;
    } else if let Some(r) = rest.strip_prefix("export ") {
        visibility = Visibility::Public;
        rest = r;
    }
    if let Some(r) = rest.strip_prefix("async ") {
        rest = r;
    }
    for (prefix, kind) in [
        ("function ", SymbolKind::Function),
        ("class ", SymbolKind::Class),
        ("interface ", SymbolKind::Interface),
        ("type ", SymbolKind::TypeAlias),
        ("const ", SymbolKind::Const),
        ("let ", SymbolKind::Const),
        ("var ", SymbolKind::Const),
        ("enum ", SymbolKind::Enum),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility,
                in_test: false,
            });
        }
    }
    None
}

fn parse_go(line: &str) -> Option<RawSymbol> {
    let mut visibility = Visibility::Private;
    let rest = line;
    if let Some(r) = rest.strip_prefix("func ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        if name.chars().next().map(char::is_uppercase).unwrap_or(false) {
            visibility = Visibility::Public;
        }
        let kind = if r.starts_with('(') {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        };
        return Some(RawSymbol {
            name,
            kind,
            visibility,
            in_test: false,
        });
    }
    if let Some(r) = rest.strip_prefix("type ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        if name.chars().next().map(char::is_uppercase).unwrap_or(false) {
            visibility = Visibility::Public;
        }
        return Some(RawSymbol {
            name,
            kind: SymbolKind::TypeAlias,
            visibility,
            in_test: false,
        });
    }
    None
}

fn parse_java(line: &str) -> Option<RawSymbol> {
    let mut visibility = Visibility::Private;
    let mut rest = line;
    for (prefix, vis) in [
        ("public ", Visibility::Public),
        ("protected ", Visibility::Other),
        ("private ", Visibility::Private),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            visibility = vis;
            rest = r;
            break;
        }
    }
    // Skip modifiers.
    for m in ["static ", "final ", "abstract ", "synchronized ", "async "] {
        if let Some(r) = rest.strip_prefix(m) {
            rest = r;
        }
    }
    for (prefix, kind) in [
        ("class ", SymbolKind::Class),
        ("interface ", SymbolKind::Interface),
        ("enum ", SymbolKind::Enum),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility,
                in_test: false,
            });
        }
    }
    // Method detection: `Type name(...)` roughly.
    if rest.contains('(') && rest.ends_with('{') {
        let before_paren = rest.split('(').next()?;
        let name: String = before_paren
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !name.is_empty() && name != "if" && name != "for" && name != "while" {
            return Some(RawSymbol {
                name,
                kind: SymbolKind::Method,
                visibility,
                in_test: false,
            });
        }
    }
    None
}

fn parse_c(line: &str) -> Option<RawSymbol> {
    let rest = line;
    for (prefix, kind) in [
        ("struct ", SymbolKind::Struct),
        ("class ", SymbolKind::Class),
        ("enum ", SymbolKind::Enum),
        ("typedef ", SymbolKind::TypeAlias),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility: Visibility::Other,
                in_test: false,
            });
        }
    }
    None
}

fn parse_ruby(line: &str) -> Option<RawSymbol> {
    for (prefix, kind) in [
        ("def ", SymbolKind::Function),
        ("class ", SymbolKind::Class),
        ("module ", SymbolKind::Module),
    ] {
        if let Some(r) = line.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '?')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility: Visibility::Other,
                in_test: false,
            });
        }
    }
    None
}

fn parse_php(line: &str) -> Option<RawSymbol> {
    let mut rest = line;
    let mut visibility = Visibility::Private;
    if let Some(r) = rest.strip_prefix("public ") {
        visibility = Visibility::Public;
        rest = r;
    }
    for (prefix, kind) in [
        ("function ", SymbolKind::Function),
        ("class ", SymbolKind::Class),
        ("interface ", SymbolKind::Interface),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility,
                in_test: false,
            });
        }
    }
    None
}

fn parse_swift(line: &str) -> Option<RawSymbol> {
    let mut rest = line;
    let mut visibility = Visibility::Private;
    for (prefix, vis) in [
        ("public ", Visibility::Public),
        ("internal ", Visibility::Other),
        ("private ", Visibility::Private),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            visibility = vis;
            rest = r;
            break;
        }
    }
    for (prefix, kind) in [
        ("func ", SymbolKind::Function),
        ("class ", SymbolKind::Class),
        ("struct ", SymbolKind::Struct),
        ("enum ", SymbolKind::Enum),
        ("protocol ", SymbolKind::Interface),
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                return None;
            }
            return Some(RawSymbol {
                name,
                kind,
                visibility,
                in_test: false,
            });
        }
    }
    None
}

/// Estimate the end line of a symbol starting at `idx`. Uses brace
/// counting for brace-based languages, and indentation for Python.
fn estimate_end_line(lines: &[&str], idx: usize, language: Language) -> u32 {
    if language == Language::Python || language == Language::Ruby {
        // Indent-based: find the first line with a smaller indent
        // than the definition's indent.
        let Some(def_line) = lines.get(idx) else {
            return u32::try_from(idx + 1).unwrap_or(u32::MAX);
        };
        let def_indent = def_line.len() - def_line.trim_start().len();
        let mut end = idx;
        for (i, line) in lines.iter().enumerate().skip(idx + 1) {
            if line.trim().is_empty() {
                end = i;
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent <= def_indent {
                break;
            }
            end = i;
        }
        return u32::try_from(end + 1).unwrap_or(u32::MAX);
    }

    // Brace counting.
    let mut depth = 0i32;
    let mut started = false;
    for (i, line) in lines.iter().enumerate().skip(idx) {
        let opens = i32::try_from(line.matches('{').count()).unwrap_or(i32::MAX);
        let closes = i32::try_from(line.matches('}').count()).unwrap_or(i32::MAX);
        if opens > 0 {
            started = true;
        }
        depth += opens - closes;
        if started && depth <= 0 {
            return u32::try_from(i + 1).unwrap_or(u32::MAX);
        }
        if i - idx > 500 {
            // Bound: don't scan more than 500 lines.
            return u32::try_from(i + 1).unwrap_or(u32::MAX);
        }
    }
    u32::try_from(lines.len().max(idx + 1)).unwrap_or(u32::MAX)
}

// ============================================================================
// TOKEN EXTRACTION
// ============================================================================

/// Extract identifier tokens from a line. A token starts with an
/// ASCII letter or `_` and continues with alphanumerics or `_`.
fn extract_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for c in line.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            current.push(c);
        } else {
            if !current.is_empty() {
                if current
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                    && current.len() >= 3
                {
                    out.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
            }
        }
    }
    if !current.is_empty()
        && current
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && current.len() >= 3
    {
        out.push(current);
    }
    out
}

/// Classify a reference based on its surroundings.
fn classify_reference(line: &str, name: &str) -> ReferenceKind {
    // Find the occurrence of `name` in the line and inspect the
    // following non-whitespace character.
    if let Some(pos) = line.find(name) {
        // Check for import context FIRST: a `use`/`import`/`from`
        // line is an import even though the path contains `::`.
        // Checking `::` first misclassified every `use foo::bar`
        // as a Path.
        let before = line.get(..pos).unwrap_or_default();
        let before_trimmed = before.trim_start();
        if before_trimmed.starts_with("use ")
            || before_trimmed.starts_with("import ")
            || before_trimmed.starts_with("from ")
            || before_trimmed.contains("require(")
        {
            return ReferenceKind::Import;
        }
        let after = line.get(pos + name.len()..).unwrap_or_default();
        let after = after.trim_start();
        if after.starts_with("!(") || after.starts_with("!") {
            return ReferenceKind::Macro;
        }
        if after.starts_with('(') {
            return ReferenceKind::Call;
        }
        if after.starts_with("<") {
            return ReferenceKind::Type;
        }
        if after.starts_with("::") {
            return ReferenceKind::Path;
        }
        if after.starts_with(".") {
            return ReferenceKind::Path;
        }
    }
    ReferenceKind::Use
}

// ============================================================================
// LANGUAGE + FILE HELPERS
// ============================================================================

fn detect_language(rel: &str, ext: &str) -> Language {
    if ext.is_empty() {
        if let Some(name) = Path::new(rel).file_name().and_then(|n| n.to_str()) {
            if let Some(l) = Language::from_filename(name) {
                return l;
            }
        }
    }
    Language::from_extension(ext)
}

fn is_supported_language(language: Language) -> bool {
    matches!(
        language,
        Language::Rust
            | Language::TypeScript
            | Language::JavaScript
            | Language::Python
            | Language::Go
            | Language::Java
            | Language::Kotlin
            | Language::CSharp
            | Language::C
            | Language::Cpp
            | Language::Ruby
            | Language::Php
            | Language::Swift
    )
}

fn is_binary(bytes: &[u8]) -> bool {
    let limit = bytes.len().min(8 * 1024);
    bytes[..limit].contains(&0u8)
}

fn is_valid_identifier(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

// ============================================================================
// HASH
// ============================================================================

fn compute_graph_hash(
    mission_hash: Option<&str>,
    symbols: &BTreeMap<u64, Symbol>,
    references: &[Reference],
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-symbol-graph-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");

    // Sort symbols by key for deterministic ordering independent of
    // insertion order.
    let mut symbol_fps: Vec<(String, String)> = symbols
        .values()
        .map(|s| (s.key(), s.fingerprint()))
        .collect();
    symbol_fps.sort();
    for (key, fp) in symbol_fps {
        h.update(key.as_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    h.update(b"\x02");

    let mut ref_fps: Vec<String> = references.iter().map(Reference::fingerprint).collect();
    ref_fps.sort();
    for fp in ref_fps {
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

    fn mk_config() -> SymbolGraphConfig {
        SymbolGraphConfig::default()
            .with_max_symbols(10_000)
            .with_max_references(50_000)
    }

    async fn mk_graph(root: &Path) -> SymbolGraph {
        SymbolGraph::build(root, mk_config()).await.unwrap()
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
        let planning_hash = expand(b"milo-test-planning-v1\x00", "symbol-test-planning");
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
                "symbol-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("sym-step", "symbol", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Symbol kind + visibility
    // ---------------------------------------------------------------

    #[test]
    fn symbol_kind_labels() {
        assert_eq!(SymbolKind::Function.label(), "function");
        assert_eq!(SymbolKind::Struct.label(), "struct");
        assert_eq!(SymbolKind::Test.label(), "test");
    }

    #[test]
    fn symbol_kind_is_callable() {
        assert!(SymbolKind::Function.is_callable());
        assert!(SymbolKind::Class.is_callable());
        assert!(!SymbolKind::TypeAlias.is_callable());
    }

    #[test]
    fn visibility_labels() {
        assert_eq!(Visibility::Public.label(), "public");
        assert_eq!(Visibility::Private.label(), "private");
    }

    // ---------------------------------------------------------------
    // Rust parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_rust_function() {
        let s = parse_symbol_from_line("pub fn foo() {}", Language::Rust).unwrap();
        assert_eq!(s.name, "foo");
        assert_eq!(s.kind, SymbolKind::Function);
        assert_eq!(s.visibility, Visibility::Public);
    }

    #[test]
    fn parse_rust_private_function() {
        let s = parse_symbol_from_line("fn bar() {}", Language::Rust).unwrap();
        assert_eq!(s.name, "bar");
        assert_eq!(s.visibility, Visibility::Private);
    }

    #[test]
    fn parse_rust_struct() {
        let s = parse_symbol_from_line("pub struct Baz { x: i32 }", Language::Rust).unwrap();
        assert_eq!(s.name, "Baz");
        assert_eq!(s.kind, SymbolKind::Struct);
    }

    #[test]
    fn parse_rust_impl() {
        let s = parse_symbol_from_line("impl Foo { }", Language::Rust).unwrap();
        assert_eq!(s.name, "Foo");
        assert_eq!(s.kind, SymbolKind::Impl);
    }

    #[test]
    fn parse_rust_skips_comments() {
        assert!(parse_symbol_from_line("// pub fn foo()", Language::Rust).is_none());
    }

    #[test]
    fn parse_rust_skips_attributes() {
        assert!(parse_symbol_from_line("#[derive(Debug)]", Language::Rust).is_none());
    }

    // ---------------------------------------------------------------
    // Python parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_python_function() {
        let s = parse_symbol_from_line("def foo():", Language::Python).unwrap();
        assert_eq!(s.name, "foo");
        assert_eq!(s.kind, SymbolKind::Function);
        assert_eq!(s.visibility, Visibility::Public);
    }

    #[test]
    fn parse_python_private_function() {
        let s = parse_symbol_from_line("def _internal():", Language::Python).unwrap();
        assert_eq!(s.visibility, Visibility::Private);
    }

    #[test]
    fn parse_python_class() {
        let s = parse_symbol_from_line("class Bar:", Language::Python).unwrap();
        assert_eq!(s.name, "Bar");
        assert_eq!(s.kind, SymbolKind::Class);
    }

    // ---------------------------------------------------------------
    // TypeScript parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_ts_exported_function() {
        let s = parse_symbol_from_line("export function foo() {", Language::TypeScript).unwrap();
        assert_eq!(s.name, "foo");
        assert_eq!(s.visibility, Visibility::Public);
    }

    #[test]
    fn parse_ts_interface() {
        let s = parse_symbol_from_line("export interface Foo {", Language::TypeScript).unwrap();
        assert_eq!(s.kind, SymbolKind::Interface);
    }

    // ---------------------------------------------------------------
    // Go parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_go_public_function() {
        let s = parse_symbol_from_line("func Foo() {", Language::Go).unwrap();
        assert_eq!(s.name, "Foo");
        assert_eq!(s.visibility, Visibility::Public);
    }

    #[test]
    fn parse_go_private_function() {
        let s = parse_symbol_from_line("func bar() {", Language::Go).unwrap();
        assert_eq!(s.visibility, Visibility::Private);
    }

    // ---------------------------------------------------------------
    // Token extraction
    // ---------------------------------------------------------------

    #[test]
    fn extract_tokens_finds_identifiers() {
        let tokens = extract_tokens("let x = foo_bar + baz;");
        assert!(tokens.contains(&"foo_bar".to_string()));
        assert!(tokens.contains(&"baz".to_string()));
    }

    #[test]
    fn extract_tokens_skips_short() {
        let tokens = extract_tokens("a + bc + def");
        assert!(!tokens.contains(&"a".to_string()));
        assert!(!tokens.contains(&"bc".to_string()));
        assert!(tokens.contains(&"def".to_string()));
    }

    #[test]
    fn extract_tokens_skips_numbers() {
        let tokens = extract_tokens("123 abc");
        assert!(!tokens.contains(&"123".to_string()));
        assert!(tokens.contains(&"abc".to_string()));
    }

    // ---------------------------------------------------------------
    // Classification
    // ---------------------------------------------------------------

    #[test]
    fn classify_call() {
        let k = classify_reference("let x = foo(1, 2);", "foo");
        assert_eq!(k, ReferenceKind::Call);
    }

    #[test]
    fn classify_type() {
        let k = classify_reference("let x: Foo<Bar>", "Foo");
        assert_eq!(k, ReferenceKind::Type);
    }

    #[test]
    fn classify_path() {
        let k = classify_reference("Foo::bar()", "Foo");
        assert_eq!(k, ReferenceKind::Path);
    }

    #[test]
    fn classify_macro() {
        let k = classify_reference("println!(...)", "println");
        assert_eq!(k, ReferenceKind::Macro);
    }

    #[test]
    fn classify_import() {
        let k = classify_reference("use foo::bar;", "foo");
        assert_eq!(k, ReferenceKind::Import);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(SymbolGraphConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps_absurd() {
        let c = SymbolGraphConfig {
            max_symbols: usize::MAX,
            max_references: usize::MAX,
            max_impact_depth: usize::MAX,
            ..SymbolGraphConfig::default()
        }
        .clamped();
        assert!(c.max_symbols <= HARD_MAX_SYMBOLS);
        assert!(c.max_references <= HARD_MAX_REFERENCES);
        assert!(c.max_impact_depth <= HARD_MAX_IMPACT_DEPTH);
    }

    #[test]
    fn config_rejects_empty_mission() {
        let mut c = SymbolGraphConfig::default();
        c.mission_hash = Some("".into());
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Build
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn build_empty_dir() {
        let dir = tempdir().unwrap();
        let g = mk_graph(dir.path()).await;
        assert_eq!(g.symbol_count(), 0);
        assert_eq!(g.reference_count(), 0);
        assert!(g.verify().is_ok());
    }

    #[tokio::test]
    async fn build_extracts_rust_symbols() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.rs"),
            "pub fn foo() {}\nfn bar() {}\nstruct Baz {}\n",
        )
        .unwrap();
        let g = mk_graph(dir.path()).await;
        assert!(g.symbol_count() >= 3);
    }

    #[tokio::test]
    async fn build_extracts_python_symbols() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.py"),
            "def foo():\n    pass\n\nclass Bar:\n    pass\n",
        )
        .unwrap();
        let g = mk_graph(dir.path()).await;
        assert!(g.symbol_count() >= 2);
    }

    #[tokio::test]
    async fn build_skips_unsupported_languages() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "# Title\n").unwrap();
        let g = mk_graph(dir.path()).await;
        assert_eq!(g.symbol_count(), 0);
    }

    #[tokio::test]
    async fn build_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn bar() {}\n").unwrap();
        let g1 = mk_graph(dir.path()).await;
        let g2 = mk_graph(dir.path()).await;
        assert_eq!(g1.content_hash(), g2.content_hash());
    }

    #[tokio::test]
    async fn build_skips_binary() {
        let dir = tempdir().unwrap();
        let binary_data: Vec<u8> = vec![0u8, 1, 2, 3, 4, 5];
        std::fs::write(dir.path().join("a.rs"), &binary_data).unwrap();
        let g = mk_graph(dir.path()).await;
        assert_eq!(g.symbol_count(), 0);
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mission_hash_changes_content_hash() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let g1 = SymbolGraph::build(dir.path(), mk_config().with_mission("m1"))
            .await
            .unwrap();
        let g2 = SymbolGraph::build(dir.path(), mk_config().with_mission("m2"))
            .await
            .unwrap();
        assert_ne!(g1.content_hash(), g2.content_hash());
    }

    #[tokio::test]
    async fn require_mission_succeeds_when_matching() {
        let dir = tempdir().unwrap();
        let g = SymbolGraph::build(dir.path(), mk_config().with_mission("m"))
            .await
            .unwrap();
        assert!(g.require_mission("m").is_ok());
    }

    #[tokio::test]
    async fn require_mission_fails_when_mismatched() {
        let dir = tempdir().unwrap();
        let g = SymbolGraph::build(dir.path(), mk_config().with_mission("m"))
            .await
            .unwrap();
        assert!(g.require_mission("other").is_err());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn definitions_of_returns_matches() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "pub fn foo() {}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let defs = g.definitions_of("foo").await.unwrap();
        assert_eq!(defs.len(), 2);
    }

    #[tokio::test]
    async fn definitions_of_rejects_bad_name() {
        let dir = tempdir().unwrap();
        let g = mk_graph(dir.path()).await;
        assert!(g.definitions_of("").await.is_err());
    }

    #[tokio::test]
    async fn references_to_finds_calls() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() {\n    foo();\n}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let refs = g.references_to("foo").await.unwrap();
        assert!(!refs.is_empty());
        assert!(refs.iter().any(|r| r.file_path == "main.rs"));
    }

    #[tokio::test]
    async fn references_to_finds_call_on_single_line_definition() {
        // Regression: the extractor once skipped every line starting
        // with a definition prefix, so `fn main() { foo(); }` lost the
        // call. Self-references are excluded per token instead.
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() { foo(); }\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let refs = g.references_to("foo").await.unwrap();
        assert!(refs.iter().any(|r| r.file_path == "main.rs" && r.line == 1));
    }

    #[tokio::test]
    async fn references_skip_self_definition() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let refs = g.references_to("foo").await.unwrap();
        // The definition line itself is not a reference.
        assert!(refs.iter().all(|r| r.line != 1));
    }

    #[tokio::test]
    async fn symbols_in_file_returns_in_order() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.rs"),
            "pub fn first() {}\npub fn second() {}\n",
        )
        .unwrap();
        let g = mk_graph(dir.path()).await;
        let syms = g.symbols_in_file("a.rs");
        assert_eq!(syms.len(), 2);
        assert!(syms[0].start_line < syms[1].start_line);
    }

    #[tokio::test]
    async fn direct_importers_of_finds_users() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("user.rs"), "fn main() {\n    foo();\n}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let importers = g.direct_importers_of("lib.rs");
        assert!(importers.contains(&"user.rs".to_string()));
    }

    // ---------------------------------------------------------------
    // Impact
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn impact_finds_direct_dependents() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("user.rs"), "fn main() {\n    foo();\n}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let r = g.blast_radius("lib.rs").await.unwrap();
        assert!(r.files.contains(&"user.rs".to_string()));
        assert!(r.origin_found);
    }

    #[tokio::test]
    async fn impact_respects_max_depth() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn alpha() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn beta() {\n    alpha();\n}\n").unwrap();
        std::fs::write(dir.path().join("c.rs"), "fn gamma() {\n    beta();\n}\n").unwrap();
        let cfg = mk_config().with_impact_depth(1);
        let g = SymbolGraph::build(dir.path(), cfg).await.unwrap();
        let r = g.blast_radius("a.rs").await.unwrap();
        // depth 1 finds b.rs but not c.rs (which is at depth 2).
        assert!(r.files.contains(&"b.rs".to_string()));
        assert!(!r.files.contains(&"c.rs".to_string()));
        assert!(r.truncated);
    }

    #[tokio::test]
    async fn impact_on_unknown_file_is_empty() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn f() {}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let r = g.blast_radius("nonexistent.rs").await.unwrap();
        assert!(!r.origin_found);
    }

    #[tokio::test]
    async fn impact_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn a() { foo(); }\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn b() { foo(); }\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let r1 = g.blast_radius("lib.rs").await.unwrap();
        let r2 = g.blast_radius("lib.rs").await.unwrap();
        assert_eq!(r1.files, r2.files);
        assert_eq!(r1.by_depth, r2.by_depth);
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn definitions_refused_without_capability() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let g = mk_graph(dir.path()).await.with_consumer(consumer);
        // No symbol.query capability → refusal.
        assert!(g.definitions_of("foo").await.is_err());
    }

    #[tokio::test]
    async fn definitions_allowed_with_query_capability() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("symbol query *")]).await;
        let g = mk_graph(dir.path()).await.with_consumer(consumer);
        let defs = g.definitions_of("foo").await.unwrap();
        assert_eq!(defs.len(), 1);
    }

    #[tokio::test]
    async fn impact_refused_without_capability() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("symbol query *")]).await;
        let g = mk_graph(dir.path()).await.with_consumer(consumer);
        // No symbol.impact capability → refusal.
        assert!(g.blast_radius("a.rs").await.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn b() { foo(); }\n").unwrap();
        let path = dir.path().join("graph.json");
        let g = SymbolGraph::build(dir.path(), mk_config().with_mission("m"))
            .await
            .unwrap();
        g.save(&path).await.unwrap();
        let loaded = SymbolGraph::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.content_hash(), g.content_hash());
        assert_eq!(loaded.mission_hash(), Some("m"));
        assert_eq!(loaded.symbol_count(), g.symbol_count());
        assert_eq!(loaded.reference_count(), g.reference_count());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(SymbolGraph::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails_verification() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let path = dir.path().join("graph.json");
        let g = mk_graph(dir.path()).await;
        g.save(&path).await.unwrap();
        // Tamper with a symbol name.
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(symbols) = v.get_mut("symbols").and_then(|x| x.as_array_mut()) {
            if let Some(first) = symbols.first_mut() {
                first["name"] = serde_json::Value::String("tampered".into());
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(SymbolGraph::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_essentials() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let s = g.render();
        assert!(s.contains("symbol graph"));
        assert!(s.contains("symbols"));
    }

    #[tokio::test]
    async fn planning_input_is_xml_escaped() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let g = mk_graph(dir.path()).await;
        let p = g.to_planning_input(10);
        assert!(p.starts_with("<symbol_graph>"));
        assert!(p.trim_end().ends_with("</symbol_graph>"));
    }

    // ---------------------------------------------------------------
    // Helper functions
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_identifier_works() {
        assert!(is_valid_identifier("foo"));
        assert!(is_valid_identifier("_foo"));
        assert!(is_valid_identifier("Foo123"));
        assert!(!is_valid_identifier("123abc"));
        assert!(!is_valid_identifier("foo-bar"));
        assert!(!is_valid_identifier(""));
    }

    #[test]
    fn estimate_end_line_braces() {
        let lines: Vec<&str> = vec!["fn foo() {", "    let x = 1;", "}"];
        let end = estimate_end_line(&lines, 0, Language::Rust);
        assert_eq!(end, 3);
    }

    #[test]
    fn estimate_end_line_indent() {
        let lines: Vec<&str> = vec![
            "def foo():",
            "    x = 1",
            "    y = 2",
            "",
            "def bar():",
            "    pass",
        ];
        let end = estimate_end_line(&lines, 0, Language::Python);
        // Should stop before `def bar():`.
        assert!(end <= 4);
    }

    #[test]
    fn symbol_fingerprint_is_deterministic() {
        let s = Symbol {
            id: 1,
            name: "foo".into(),
            kind: SymbolKind::Function,
            visibility: Visibility::Public,
            file_path: "a.rs".into(),
            language: Language::Rust,
            start_line: 1,
            end_line: 3,
            signature: "pub fn foo()".into(),
            in_test: false,
        };
        assert_eq!(s.fingerprint(), s.fingerprint());
    }

    #[test]
    fn reference_fingerprint_is_deterministic() {
        let r = Reference {
            name: "foo".into(),
            kind: ReferenceKind::Call,
            file_path: "a.rs".into(),
            line: 1,
            preview: "foo()".into(),
        };
        assert_eq!(r.fingerprint(), r.fingerprint());
    }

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

    // ---------------------------------------------------------------
    // Cross-check with index
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn build_from_index_works() {
        use crate::index::{IndexConfig, RepoIndex};
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = RepoIndex::build(dir.path(), IndexConfig::default().with_mission("m"))
            .await
            .unwrap();
        let g = SymbolGraph::build_from_index(&idx, mk_config())
            .await
            .unwrap();
        assert_eq!(g.mission_hash(), Some("m"));
        assert!(g.symbol_count() >= 1);
    }

    #[tokio::test]
    async fn build_from_index_rejects_mission_mismatch() {
        use crate::index::{IndexConfig, RepoIndex};
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "pub fn foo() {}\n").unwrap();
        let idx = RepoIndex::build(dir.path(), IndexConfig::default().with_mission("m1"))
            .await
            .unwrap();
        let r = SymbolGraph::build_from_index(&idx, mk_config().with_mission("m2")).await;
        assert!(r.is_err());
    }
}
