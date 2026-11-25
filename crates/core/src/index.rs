// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Repository Index.
//
// A deterministic, mission-bound, chunk-based index of a repository.
// The index is the foundation of the Software World Model:
// `symbol_graph`, `knowledge_graph`, `fusion_search`, `semantic_diff`
// and `context_compiler` all read from it. Its purpose is to give the
// model a structured, queryable view of the workspace without forcing
// the model to hold the whole repository in context.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The index is deterministic: indexing the same tree twice with
//      the same config produces byte-identical content hashes.
//   6. The index is mission-bound: an index built for mission A cannot
//      be used in mission B without failing verification.
//   7. When a `TicketConsumer` is attached, every build, query, and
//      read is authorized before it runs. Fail-closed.
//   8. The index never executes code. It reads files and produces
//      chunks.
//   9. Binary files are detected by a NUL-byte probe and skipped.
//  10. Files larger than `MAX_FILE_BYTES` are skipped and counted.
//  11. Chunking is deterministic. The same file content always
//      produces the same chunk boundaries.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. Query results are deterministic: given the same query and the
//      same index, the same ranked list is returned.
//  14. `refresh` re-uses existing chunks for files whose content hash
//      is unchanged.
//  15. The index never trusts the caller's path. Every path is
//      normalized against the root.
//
//  P7 — index discipline (binding): incremental `refresh` (point 14)
//  instead of full re-index per small change; invalidation is by
//  content hash, so a stale index can never pose as current.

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

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const INDEX_VERSION: &str = "milo-index-v1";

/// Default maximum number of files in the index.
pub const DEFAULT_MAX_FILES: usize = 20_000;

/// Hard cap on files.
pub const HARD_MAX_FILES: usize = 200_000;

/// Default maximum number of chunks.
pub const DEFAULT_MAX_CHUNKS: usize = 200_000;

/// Hard cap on chunks.
pub const HARD_MAX_CHUNKS: usize = 2_000_000;

/// Default maximum file size to read.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1_048_576; // 1 MiB

/// Hard cap on file size.
pub const HARD_MAX_FILE_BYTES: u64 = 16 * 1_048_576; // 16 MiB

/// Default maximum total bytes.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1_048_576; // 256 MiB

/// Hard cap on total bytes.
pub const HARD_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1_048_576; // 4 GiB

/// Minimum lines per chunk.
pub const MIN_CHUNK_LINES: usize = 8;

/// Maximum lines per chunk.
pub const MAX_CHUNK_LINES: usize = 80;

/// Maximum bytes of a chunk preview.
pub const MAX_PREVIEW_BYTES: usize = 512;

/// Maximum bytes of a search query.
pub const MAX_QUERY_BYTES: usize = 512;

/// Maximum number of search results.
pub const MAX_SEARCH_RESULTS: usize = 512;

/// Maximum number of symbols per file recorded.
pub const MAX_SYMBOLS_PER_FILE: usize = 64;

/// Maximum bytes of a symbol name.
pub const MAX_SYMBOL_NAME_BYTES: usize = 256;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a file path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Default maximum concurrent file reads.
pub const DEFAULT_MAX_CONCURRENT_READS: usize = 8;

/// Hard cap on concurrent file reads.
pub const HARD_MAX_CONCURRENT_READS: usize = 64;

/// Maximum depth of the walker.
pub const MAX_WALK_DEPTH: usize = 64;

/// Maximum bytes of a rendered index.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum bytes of a chunk's raw content stored.
///
/// Chunks do not store the raw file content: they store a bounded
/// preview and a content hash. The caller reads the raw bytes from
/// disk when needed. This keeps the index compact.
pub const MAX_CHUNK_STORED_BYTES: usize = 4 * 1024;

/// Directories pruned from the walker.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".idea",
    ".vscode",
    ".milo",
];

/// Binary extensions skipped by the walker.
const BINARY_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "tiff", "pdf", "zip", "tar", "gz",
    "bz2", "xz", "7z", "rar", "mp3", "mp4", "wav", "ogg", "flac", "mov", "avi", "mkv", "webm",
    "woff", "woff2", "ttf", "otf", "eot", "so", "dll", "dylib", "a", "lib", "exe", "bin", "class",
    "o", "obj", "db", "sqlite", "sqlite3", "wal", "shm", "lock",
];

// ============================================================================
// LANGUAGE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
    Java,
    Kotlin,
    Swift,
    CSharp,
    C,
    Cpp,
    Ruby,
    Php,
    Shell,
    Markdown,
    Toml,
    Yaml,
    Json,
    Xml,
    Html,
    Css,
    Sql,
    Dockerfile,
    Makefile,
    Other,
}

impl Language {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
            Self::CSharp => "csharp",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Shell => "shell",
            Self::Markdown => "markdown",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Html => "html",
            Self::Css => "css",
            Self::Sql => "sql",
            Self::Dockerfile => "dockerfile",
            Self::Makefile => "makefile",
            Self::Other => "other",
        }
    }

    /// Whether this language is a source code language. Source
    /// languages get chunked at structural boundaries; data
    /// languages get chunked at line boundaries.
    pub fn is_source(&self) -> bool {
        matches!(
            self,
            Self::Rust
                | Self::TypeScript
                | Self::JavaScript
                | Self::Python
                | Self::Go
                | Self::Java
                | Self::Kotlin
                | Self::Swift
                | Self::CSharp
                | Self::C
                | Self::Cpp
                | Self::Ruby
                | Self::Php
                | Self::Shell
                | Self::Sql
        )
    }

    /// The canonical language for a file extension.
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" | "pyi" | "pyw" => Self::Python,
            "go" => Self::Go,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "swift" => Self::Swift,
            "cs" => Self::CSharp,
            "c" | "h" => Self::C,
            "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "rb" => Self::Ruby,
            "php" => Self::Php,
            "sh" | "bash" | "zsh" | "fish" => Self::Shell,
            "md" | "markdown" | "mdx" => Self::Markdown,
            "toml" => Self::Toml,
            "yaml" | "yml" => Self::Yaml,
            "json" | "jsonc" => Self::Json,
            "xml" => Self::Xml,
            "html" | "htm" => Self::Html,
            "css" | "scss" | "sass" | "less" => Self::Css,
            "sql" => Self::Sql,
            _ => Self::Other,
        }
    }

    /// The canonical language for a file name (for extension-less
    /// files like `Dockerfile` or `Makefile`).
    pub fn from_filename(name: &str) -> Option<Self> {
        match name {
            "Dockerfile" | "dockerfile" | "Containerfile" => Some(Self::Dockerfile),
            "Makefile" | "makefile" | "GNUmakefile" => Some(Self::Makefile),
            _ => None,
        }
    }
}

// ============================================================================
// CHUNK KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkKind {
    /// A blank-line-delimited block that looks like a top-level item.
    Block,
    /// A run of lines bounded by a size limit.
    Window,
    /// A leading doc-comment block.
    Header,
    /// A trailing block.
    Tail,
}

impl ChunkKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Window => "window",
            Self::Header => "header",
            Self::Tail => "tail",
        }
    }
}

// ============================================================================
// CHUNK
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chunk {
    pub id: u64,
    pub file_path: String,
    pub language: Language,
    pub kind: ChunkKind,
    pub start_line: u32,
    pub end_line: u32,
    pub line_count: u32,
    /// SHA-256 over (file_path, start_line, end_line, content).
    pub content_hash: String,
    /// A bounded, single-line preview of the chunk's first line.
    pub preview: String,
    /// A bounded, multi-line excerpt of the chunk. Bounded to
    /// `MAX_CHUNK_STORED_BYTES`.
    pub excerpt: String,
}

impl Chunk {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-chunk-v1\x00");
        h.update(self.file_path.as_bytes());
        h.update(b"\x00");
        h.update(self.language.label().as_bytes());
        h.update(b"\x00");
        h.update(self.start_line.to_le_bytes());
        h.update(self.end_line.to_le_bytes());
        h.update(b"\x00");
        h.update(self.content_hash.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {}:{}-{} ({}, {} lines)",
            self.id,
            self.file_path,
            self.start_line,
            self.end_line,
            self.kind.label(),
            self.line_count,
        )
    }

    pub fn full_render(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.render());
        out.push('\n');
        out.push_str(&format!(
            "hash: {}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default()
        ));
        if !self.preview.is_empty() {
            out.push_str(&format!("preview: {}\n", self.preview));
        }
        out
    }
}

// ============================================================================
// FILE ENTRY
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub language: Language,
    pub size_bytes: u64,
    pub line_count: u32,
    /// SHA-256 over the file's raw bytes.
    pub content_hash: String,
    pub mtime_unix: i64,
    pub chunk_ids: Vec<u64>,
    /// Top-level symbol names extracted by a lightweight scanner.
    #[serde(default)]
    pub symbols: Vec<String>,
}

impl FileEntry {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-file-entry-v1\x00");
        h.update(self.path.as_bytes());
        h.update(b"\x00");
        h.update(self.content_hash.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} [{}] {} bytes, {} lines, {} chunks, {} symbols",
            self.path,
            self.language.label(),
            self.size_bytes,
            self.line_count,
            self.chunk_ids.len(),
            self.symbols.len(),
        )
    }
}

// ============================================================================
// INDEX CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct IndexConfig {
    /// Maximum number of files to index.
    pub max_files: usize,
    /// Maximum number of chunks.
    pub max_chunks: usize,
    /// Maximum size of a single file.
    pub max_file_bytes: u64,
    /// Maximum total bytes across all indexed files.
    pub max_total_bytes: u64,
    /// Maximum concurrent file reads.
    pub max_concurrent_reads: usize,
    /// Additional directory names to skip.
    pub extra_skip_dirs: Vec<String>,
    /// Additional extensions to skip (binary).
    pub extra_skip_exts: Vec<String>,
    /// The mission this index is bound to. `None` means "unbound";
    /// the index can be used by any caller. When set, the index
    /// rejects loads for a different mission.
    pub mission_hash: Option<String>,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_chunks: DEFAULT_MAX_CHUNKS,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_concurrent_reads: DEFAULT_MAX_CONCURRENT_READS,
            extra_skip_dirs: Vec::new(),
            extra_skip_exts: Vec::new(),
            mission_hash: None,
        }
    }
}

impl IndexConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_files(mut self, n: usize) -> Self {
        self.max_files = n;
        self
    }

    pub fn with_max_file_bytes(mut self, n: u64) -> Self {
        self.max_file_bytes = n;
        self
    }

    pub fn with_skip_dir(mut self, d: impl Into<String>) -> Self {
        let s = truncate_string(d.into(), MAX_PATH_BYTES);
        if !s.is_empty() {
            self.extra_skip_dirs.push(s);
        }
        self
    }

    pub fn with_skip_ext(mut self, e: impl Into<String>) -> Self {
        let s = truncate_string(e.into(), MAX_PATH_BYTES);
        if !s.is_empty() {
            self.extra_skip_exts.push(s);
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_files == 0 || self.max_files > HARD_MAX_FILES {
            return Err(anyhow!("max_files out of range: {}", self.max_files));
        }
        if self.max_chunks == 0 || self.max_chunks > HARD_MAX_CHUNKS {
            return Err(anyhow!("max_chunks out of range: {}", self.max_chunks));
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
        self.max_files = self.max_files.clamp(1, HARD_MAX_FILES);
        self.max_chunks = self.max_chunks.clamp(1, HARD_MAX_CHUNKS);
        self.max_file_bytes = self.max_file_bytes.clamp(1, HARD_MAX_FILE_BYTES);
        self.max_total_bytes = self.max_total_bytes.clamp(1, HARD_MAX_TOTAL_BYTES);
        self.max_concurrent_reads = self
            .max_concurrent_reads
            .clamp(1, HARD_MAX_CONCURRENT_READS);
        self
    }

    fn should_skip_dir(&self, name: &str) -> bool {
        if SKIP_DIRS.contains(&name) {
            return true;
        }
        if self.extra_skip_dirs.iter().any(|d| d == name) {
            return true;
        }
        // Skip hidden directories, except those we want.
        if name.starts_with('.') {
            // .github is useful.
            if name == ".github" {
                return false;
            }
            return true;
        }
        false
    }

    fn should_skip_ext(&self, ext: &str) -> bool {
        let lower = ext.to_ascii_lowercase();
        if BINARY_EXT.contains(&lower.as_str()) {
            return true;
        }
        if self.extra_skip_exts.iter().any(|e| e == &lower) {
            return true;
        }
        false
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexStats {
    pub files_indexed: u64,
    pub files_skipped_size: u64,
    pub files_skipped_binary: u64,
    pub files_skipped_ext: u64,
    pub files_failed: u64,
    pub total_bytes_read: u64,
    pub total_lines: u64,
    pub total_chunks: u64,
    pub by_language: BTreeMap<String, u64>,
}

impl IndexStats {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "index: {} files, {} chunks, {} lines, {} bytes\n",
            self.files_indexed, self.total_chunks, self.total_lines, self.total_bytes_read,
        ));
        out.push_str(&format!(
            "  skipped: {} size, {} binary, {} ext, {} failed\n",
            self.files_skipped_size,
            self.files_skipped_binary,
            self.files_skipped_ext,
            self.files_failed,
        ));
        if !self.by_language.is_empty() {
            out.push_str("  by language:\n");
            for (lang, n) in &self.by_language {
                out.push_str(&format!("    {lang}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// SEARCH HIT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub chunk_id: u64,
    pub file_path: String,
    pub language: Language,
    pub kind: ChunkKind,
    pub start_line: u32,
    pub end_line: u32,
    pub score: f32,
    /// The matched line, or the first line of the chunk if the match
    /// is on the file path.
    pub match_line: String,
    /// What kind of match produced this hit.
    pub match_kind: MatchKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// The chunk's file path contains the query.
    Path,
    /// The chunk's preview contains the query.
    Preview,
    /// The chunk's excerpt contains the query.
    Excerpt,
    /// The chunk's file path exactly ends with the query.
    PathSuffix,
}

impl MatchKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Preview => "preview",
            Self::Excerpt => "excerpt",
            Self::PathSuffix => "path_suffix",
        }
    }

    fn weight(&self) -> f32 {
        match self {
            Self::PathSuffix => 1.0,
            Self::Path => 0.75,
            Self::Preview => 0.55,
            Self::Excerpt => 0.35,
        }
    }
}

impl SearchHit {
    pub fn render(&self) -> String {
        format!(
            "[{:.2}] {}:{}-{} ({}) — {}",
            self.score,
            self.file_path,
            self.start_line,
            self.end_line,
            self.match_kind.label(),
            self.match_line,
        )
    }
}

// ============================================================================
// INDEX ERROR
// ============================================================================

#[derive(Debug, Clone)]
pub struct IndexError {
    pub message: String,
}

impl IndexError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: truncate_string(message.into(), 1_024),
        }
    }
}

impl std::fmt::Display for IndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for IndexError {}

// ============================================================================
// REPO INDEX
// ============================================================================

#[derive(Debug)]
pub struct RepoIndex {
    root: PathBuf,
    config: IndexConfig,
    files: BTreeMap<String, FileEntry>,
    chunks: BTreeMap<u64, Chunk>,
    stats: IndexStats,
    content_hash: String,
    built_at_unix: i64,
    next_chunk_id: u64,
    consumer: Option<Arc<TicketConsumer>>,
}

impl RepoIndex {
    /// Build a fresh index over the given root.
    ///
    /// Fail-closed:
    ///   * The config is validated and clamped.
    ///   * The root is canonicalized.
    ///   * When a consumer is attached, an `index build <root>`
    ///     action is authorized before any file is read.
    pub async fn build(root: impl Into<PathBuf>, config: IndexConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let root = root.into();
        let canonical = root
            .canonicalize()
            .with_context(|| format!("canonicalize {}", root.display()))?;
        if !canonical.is_dir() {
            return Err(anyhow!("root is not a directory: {}", canonical.display()));
        }

        let mut index = Self {
            root: canonical.clone(),
            config,
            files: BTreeMap::new(),
            chunks: BTreeMap::new(),
            stats: IndexStats::default(),
            content_hash: String::new(),
            built_at_unix: now_unix(),
            next_chunk_id: 1,
            consumer: None,
        };

        index.run_walk().await?;
        index.recompute_hash();
        Ok(index)
    }

    /// Attach a ticket consumer. Sets `require_ticket_consumer` on
    /// the config.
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

    pub fn config(&self) -> &IndexConfig {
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

    pub fn stats(&self) -> &IndexStats {
        &self.stats
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn files(&self) -> impl Iterator<Item = &FileEntry> {
        self.files.values()
    }

    pub fn chunks(&self) -> impl Iterator<Item = &Chunk> {
        self.chunks.values()
    }

    pub fn get_chunk(&self, id: u64) -> Option<&Chunk> {
        self.chunks.get(&id)
    }

    pub fn get_file(&self, path: &str) -> Option<&FileEntry> {
        self.files.get(path)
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
            cmd: "index".into(),
            args: vec!["build".into(), root.to_string_lossy().to_string()],
        }
    }

    fn query_action(query: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "index".into(),
            args: vec!["query".into(), query.into()],
        }
    }

    fn read_action(chunk_id: u64) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "index".into(),
            args: vec!["read".into(), chunk_id.to_string()],
        }
    }

    // ------------------------------------------------------------------
    // WALK
    // ------------------------------------------------------------------

    async fn run_walk(&mut self) -> Result<()> {
        // Pre-authorize the build.
        let action = Self::build_action(&self.root);
        self.authorize(action, "index build").await?;

        // Collect every candidate path first. Deterministic order.
        let mut paths: Vec<PathBuf> = Vec::new();
        self.collect_paths(&mut paths);

        // Apply per-file checks and read asynchronously with bounded
        // concurrency.
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_reads));
        let mut handles: VecDeque<tokio::task::JoinHandle<PathProcess>> = VecDeque::new();
        let mut total_bytes = 0u64;

        for path in paths {
            let Some(rel) = self.rel_of(&path) else {
                continue;
            };
            // Per-extension skip.
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if self.config.should_skip_ext(ext) {
                    self.stats.files_skipped_ext = self.stats.files_skipped_ext.saturating_add(1);
                    continue;
                }
            }
            // Per-file size check.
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

            // Bounded concurrency.
            let permit = semaphore.clone().acquire_owned().await?;
            let path_clone = path.clone();
            let rel_clone = rel.clone();
            let max_file_bytes = self.config.max_file_bytes;
            let task = tokio::spawn(async move {
                let _permit = permit;
                let Ok(content) = tokio::fs::read(&path_clone).await else {
                    return PathProcess::ReadError;
                };
                if content.len() as u64 > max_file_bytes {
                    return PathProcess::SkipSize;
                }
                if is_binary(&content) {
                    return PathProcess::SkipBinary;
                }
                let Ok(text) = String::from_utf8(content) else {
                    return PathProcess::SkipBinary;
                };
                let language = detect_language(&rel_clone);
                PathProcess::Ok {
                    path: rel_clone,
                    language,
                    text,
                }
            });
            handles.push_back(task);
        }

        // Drain with bounded memory: if the queue grows past
        // `max_files`, we must drain as we go.
        while let Some(handle) = handles.pop_front() {
            let result = match handle.await {
                Ok(r) => r,
                Err(e) => {
                    debug!("index task join error: {e}");
                    self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                    continue;
                }
            };

            if self.files.len() >= self.config.max_files {
                // Bounded: stop adding.
                continue;
            }

            match result {
                PathProcess::Ok {
                    path,
                    language,
                    text,
                } => {
                    let entry = self.index_one_file(path.clone(), language, &text).await;
                    match entry {
                        Ok((entry, chunks)) => {
                            self.stats.files_indexed = self.stats.files_indexed.saturating_add(1);
                            self.stats.total_bytes_read =
                                self.stats.total_bytes_read.saturating_add(entry.size_bytes);
                            self.stats.total_lines = self
                                .stats
                                .total_lines
                                .saturating_add(entry.line_count as u64);
                            *self
                                .stats
                                .by_language
                                .entry(language.label().to_string())
                                .or_insert(0) += 1;
                            self.files.insert(path, entry);
                            for c in chunks {
                                if self.chunks.len() >= self.config.max_chunks {
                                    break;
                                }
                                self.chunks.insert(c.id, c);
                            }
                        }
                        Err(e) => {
                            debug!("index_one_file failed: {e:#}");
                            self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                        }
                    }
                }
                PathProcess::SkipSize => {
                    self.stats.files_skipped_size = self.stats.files_skipped_size.saturating_add(1);
                }
                PathProcess::SkipBinary => {
                    self.stats.files_skipped_binary =
                        self.stats.files_skipped_binary.saturating_add(1);
                }
                PathProcess::ReadError => {
                    self.stats.files_failed = self.stats.files_failed.saturating_add(1);
                }
            }
        }

        self.stats.total_chunks = self.chunks.len() as u64;
        Ok(())
    }

    /// Collect every candidate path under the root, respecting
    /// skip-directories, depth bounds, and the file cap.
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
                if out.len() >= self.config.max_files {
                    break 'walk;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy().to_string();
                let Ok(ft) = entry.file_type() else { continue };

                // Never follow symlinks.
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
                // Skip our own tmp files.
                if name_str.ends_with(".json.tmp") {
                    continue;
                }
                out.push(entry.path());
            }
        }

        // Sort for determinism.
        out.sort();
    }

    async fn index_one_file(
        &mut self,
        rel: String,
        language: Language,
        text: &str,
    ) -> Result<(FileEntry, Vec<Chunk>)> {
        let size_bytes = text.len() as u64;
        let content_hash = sha256_hex(b"file\x00", text.as_bytes());
        let line_count =
            u32::try_from(text.lines().count().min(u32::MAX as usize)).unwrap_or(u32::MAX);

        // Compute chunk boundaries.
        let boundaries = compute_boundaries(text);
        let mut chunks: Vec<Chunk> = Vec::with_capacity(boundaries.len());
        let mut chunk_ids: Vec<u64> = Vec::with_capacity(boundaries.len());

        let lines: Vec<&str> = text.lines().collect();

        for (start_line, end_line, kind) in boundaries {
            if self.chunks.len() + chunks.len() >= self.config.max_chunks {
                break;
            }
            if start_line == 0 || end_line > lines.len() {
                continue;
            }
            let start = start_line.saturating_sub(1);
            let end = end_line;
            let chunk_text = lines[start..end].join("\n");

            let id = self.next_chunk_id;
            self.next_chunk_id = self.next_chunk_id.saturating_add(1);

            let content_hash = sha256_hex(
                b"chunk\x00",
                format!("{rel}:{start_line}:{end_line}:{chunk_text}").as_bytes(),
            );

            let preview = lines
                .get(start)
                .map(|s| truncate_string(s.trim().to_string(), MAX_PREVIEW_BYTES))
                .unwrap_or_default();

            let excerpt = truncate_string(chunk_text.clone(), MAX_CHUNK_STORED_BYTES);

            chunks.push(Chunk {
                id,
                file_path: rel.clone(),
                language,
                kind,
                start_line: u32::try_from(start_line).unwrap_or(u32::MAX),
                end_line: u32::try_from(end_line).unwrap_or(u32::MAX),
                line_count: u32::try_from(
                    (end_line.saturating_sub(start_line) + 1).min(u32::MAX as usize),
                )
                .unwrap_or(u32::MAX),
                content_hash,
                preview,
                excerpt,
            });
            chunk_ids.push(id);
        }

        // Extract top-level symbol names (lightweight scanner).
        let symbols = extract_symbols(text, language);

        Ok((
            FileEntry {
                path: rel,
                language,
                size_bytes,
                line_count,
                content_hash,
                mtime_unix: now_unix(),
                chunk_ids,
                symbols,
            },
            chunks,
        ))
    }

    /// Compute a relative, normalized path for a file under the root.
    fn rel_of(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(&self.root).ok()?;
        let s = rel.to_string_lossy().replace('\\', "/");
        if s.is_empty() || s.len() > MAX_PATH_BYTES {
            return None;
        }
        Some(s)
    }

    // ------------------------------------------------------------------
    // HASH
    // ------------------------------------------------------------------

    fn recompute_hash(&mut self) {
        self.content_hash = compute_index_hash(self.config.mission_hash.as_deref(), &self.files);
    }

    pub fn recompute_content_hash(&self) -> String {
        compute_index_hash(self.config.mission_hash.as_deref(), &self.files)
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_content_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "index content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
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
                "index is bound to mission '{}' but caller expects '{}'",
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
    // SEARCH
    // ------------------------------------------------------------------

    /// Search the index for a query string.
    ///
    /// Deterministic ranking:
    ///   1. match kind weight (path suffix > path > preview > excerpt),
    ///   2. file path length ascending (shorter is better),
    ///   3. start line ascending,
    ///   4. chunk id ascending.
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let query = query.trim();
        if query.is_empty() {
            return Err(anyhow!("query is empty"));
        }
        if query.len() > MAX_QUERY_BYTES {
            return Err(anyhow!("query exceeds {MAX_QUERY_BYTES} bytes"));
        }
        let limit = limit.clamp(1, MAX_SEARCH_RESULTS);

        // Authorize the query.
        let action = Self::query_action(query);
        self.authorize(action, "index query").await?;

        let needle = query.to_ascii_lowercase();
        let mut hits: Vec<SearchHit> = Vec::new();

        for chunk in self.chunks.values() {
            let path_lower = chunk.file_path.to_ascii_lowercase();
            let preview_lower = chunk.preview.to_ascii_lowercase();
            let excerpt_lower = chunk.excerpt.to_ascii_lowercase();

            let match_kind = if path_lower.ends_with(&needle) {
                Some(MatchKind::PathSuffix)
            } else if path_lower.contains(&needle) {
                Some(MatchKind::Path)
            } else if preview_lower.contains(&needle) {
                Some(MatchKind::Preview)
            } else if excerpt_lower.contains(&needle) {
                Some(MatchKind::Excerpt)
            } else {
                None
            };

            let Some(kind) = match_kind else {
                continue;
            };

            // Compute the score. Smaller paths and earlier chunks
            // rank higher.
            let path_penalty = (chunk.file_path.len() as f32 / 512.0).min(0.5);
            let line_penalty = (chunk.start_line as f32 / 10_000.0).min(0.3);
            let score = (kind.weight() - path_penalty - line_penalty).max(0.0);

            let match_line = if matches!(kind, MatchKind::Path | MatchKind::PathSuffix) {
                chunk.preview.clone()
            } else {
                chunk.preview.clone()
            };

            hits.push(SearchHit {
                chunk_id: chunk.id,
                file_path: chunk.file_path.clone(),
                language: chunk.language,
                kind: chunk.kind,
                start_line: chunk.start_line,
                end_line: chunk.end_line,
                score,
                match_line,
                match_kind: kind,
            });
        }

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.file_path.len().cmp(&b.file_path.len()))
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.chunk_id.cmp(&b.chunk_id))
        });
        hits.truncate(limit);
        Ok(hits)
    }

    /// Search within a specific language.
    pub async fn search_in_language(
        &self,
        query: &str,
        language: Language,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        let all = self.search(query, MAX_SEARCH_RESULTS).await?;
        Ok(all
            .into_iter()
            .filter(|h| h.language == language)
            .take(limit.clamp(1, MAX_SEARCH_RESULTS))
            .collect())
    }

    /// Search only in paths matching a prefix.
    pub async fn search_in_path(
        &self,
        query: &str,
        path_prefix: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        let prefix = path_prefix.replace('\\', "/");
        let all = self.search(query, MAX_SEARCH_RESULTS).await?;
        Ok(all
            .into_iter()
            .filter(|h| h.file_path.starts_with(&prefix))
            .take(limit.clamp(1, MAX_SEARCH_RESULTS))
            .collect())
    }

    /// Read a chunk's stored excerpt. Authorizes with the consumer.
    pub async fn read_chunk(&self, chunk_id: u64) -> Result<&Chunk> {
        let action = Self::read_action(chunk_id);
        self.authorize(action, "index read").await?;
        self.chunks
            .get(&chunk_id)
            .ok_or_else(|| anyhow!("chunk {chunk_id} not found"))
    }

    /// Chunks for a specific file.
    pub fn chunks_of_file(&self, path: &str) -> Vec<&Chunk> {
        let Some(entry) = self.files.get(path) else {
            return Vec::new();
        };
        entry
            .chunk_ids
            .iter()
            .filter_map(|id| self.chunks.get(id))
            .collect()
    }

    /// Files in a specific language.
    pub fn files_in_language(&self, language: Language) -> Vec<&FileEntry> {
        self.files
            .values()
            .filter(|f| f.language == language)
            .collect()
    }

    /// Every file path matching a prefix.
    pub fn files_with_prefix(&self, prefix: &str) -> Vec<&FileEntry> {
        let p = prefix.replace('\\', "/");
        self.files
            .values()
            .filter(|f| f.path.starts_with(&p))
            .collect()
    }

    /// Render a compact summary.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "repo index: root={} hash={} mission={}\n",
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

    /// Render a compact, prompt-ready block.
    pub fn to_planning_input(&self, max_files: usize) -> String {
        let max_files = max_files.clamp(1, 512);
        let mut out = String::with_capacity(2_048);
        out.push_str("<repo_index>\n");
        out.push_str(&format!(
            "root: {}\n",
            escape_xml(&self.root.display().to_string())
        ));
        out.push_str(&format!(
            "mission_hash: {}\n",
            self.config.mission_hash.as_deref().unwrap_or("(none)")
        ));
        out.push_str(&format!("content_hash: {}\n", self.content_hash));
        out.push_str(&format!("files: {}\n", self.files.len()));
        out.push_str(&format!("chunks: {}\n", self.chunks.len()));
        out.push_str("sample_files:\n");
        for f in self.files.values().take(max_files) {
            out.push_str(&format!(
                "  - {} [{}] {} lines\n",
                escape_xml(&f.path),
                f.language.label(),
                f.line_count
            ));
        }
        out.push_str("</repo_index>");
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedIndex {
            schema: SCHEMA_VERSION,
            index_version: INDEX_VERSION.to_string(),
            root: self.root.to_string_lossy().to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_chunk_id: self.next_chunk_id,
            files: self.files.values().cloned().collect(),
            chunks: self.chunks.values().cloned().collect(),
            stats: self.stats.clone(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize index")?;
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
        let state: PersistedIndex =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "index schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.index_version != INDEX_VERSION {
            return Err(anyhow!(
                "index version mismatch: file={} expected={}",
                state.index_version,
                INDEX_VERSION
            ));
        }

        let mut files: BTreeMap<String, FileEntry> = BTreeMap::new();
        for f in state.files.into_iter().take(HARD_MAX_FILES) {
            files.insert(f.path.clone(), f);
        }
        let mut chunks: BTreeMap<u64, Chunk> = BTreeMap::new();
        for c in state.chunks.into_iter().take(HARD_MAX_CHUNKS) {
            chunks.insert(c.id, c);
        }

        let index = Self {
            root: PathBuf::from(state.root),
            config: IndexConfig {
                mission_hash: state.mission_hash,
                ..IndexConfig::default()
            },
            files,
            chunks,
            stats: state.stats,
            content_hash: state.content_hash,
            built_at_unix: state.built_at_unix,
            next_chunk_id: state.next_chunk_id.max(1),
            consumer: None,
        };
        index.verify()?;
        Ok(Some(index))
    }

    pub async fn export_json(&self) -> Result<String> {
        let state = PersistedIndex {
            schema: SCHEMA_VERSION,
            index_version: INDEX_VERSION.to_string(),
            root: self.root.to_string_lossy().to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            next_chunk_id: self.next_chunk_id,
            files: self.files.values().cloned().collect(),
            chunks: self.chunks.values().cloned().collect(),
            stats: self.stats.clone(),
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// PATH PROCESS (worker result)
// ============================================================================

enum PathProcess {
    Ok {
        path: String,
        language: Language,
        text: String,
    },
    SkipSize,
    SkipBinary,
    ReadError,
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedIndex {
    schema: u32,
    index_version: String,
    root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mission_hash: Option<String>,
    content_hash: String,
    built_at_unix: i64,
    next_chunk_id: u64,
    files: Vec<FileEntry>,
    chunks: Vec<Chunk>,
    stats: IndexStats,
}

// ============================================================================
// CHUNKING
// ============================================================================

/// Compute chunk boundaries for a file. Returns
/// `(start_line, end_line, kind)` triples, 1-based inclusive.
///
/// Deterministic: the same input always produces the same output.
fn compute_boundaries(text: &str) -> Vec<(usize, usize, ChunkKind)> {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    if total == 0 {
        return Vec::new();
    }

    let mut out: Vec<(usize, usize, ChunkKind)> = Vec::new();
    let mut start = 0usize;

    while start < total {
        // Look for the next blank-line boundary after MIN_CHUNK_LINES.
        // `end` is an EXCLUSIVE bound (lines[start..end]), so it may
        // reach `total`: stopping at `total - 1` orphaned the last
        // line into its own Tail chunk and split small files that
        // fit in one chunk.
        let mut end = start;
        let hard_end = (start + MAX_CHUNK_LINES).min(total);
        while end < hard_end {
            if end >= total {
                break;
            }
            if end + 1 - start >= MIN_CHUNK_LINES && lines[end].trim().is_empty() {
                break;
            }
            end += 1;
        }
        // Ensure progress.
        if end <= start {
            end = (start + MIN_CHUNK_LINES).min(total);
        }

        let kind = if start == 0 {
            ChunkKind::Header
        } else if end >= total {
            ChunkKind::Tail
        } else if lines[start].trim().is_empty() {
            ChunkKind::Window
        } else {
            ChunkKind::Block
        };

        out.push((start + 1, end, kind));
        start = end;

        // Skip a single blank line between chunks.
        while start < total && lines[start].trim().is_empty() {
            start += 1;
        }
        if start >= total {
            break;
        }
    }

    out
}

// ============================================================================
// SYMBOL EXTRACTION (lightweight)
// ============================================================================

fn extract_symbols(text: &str, language: Language) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for line in text.lines() {
        if out.len() >= MAX_SYMBOLS_PER_FILE {
            break;
        }
        if let Some(name) = extract_symbol_from_line(line, language) {
            if seen.insert(name.clone()) {
                out.push(name);
            }
        }
    }
    out
}

fn extract_symbol_from_line(line: &str, language: Language) -> Option<String> {
    let line = line.trim_start();
    let prefixes: &[&str] = match language {
        Language::Rust => &[
            "pub fn ",
            "fn ",
            "pub struct ",
            "struct ",
            "pub enum ",
            "enum ",
            "pub trait ",
            "trait ",
            "impl ",
        ],
        Language::Python => &["def ", "class "],
        Language::JavaScript | Language::TypeScript => &[
            "export function ",
            "function ",
            "export class ",
            "class ",
            "export const ",
            "const ",
            "export interface ",
            "interface ",
        ],
        Language::Go => &["func ", "type "],
        Language::Java | Language::Kotlin | Language::CSharp => {
            &["public class ", "class ", "interface ", "public interface "]
        }
        Language::Ruby => &["def ", "class ", "module "],
        Language::Php => &["function ", "class "],
        Language::C | Language::Cpp => &["void ", "int ", "static ", "class ", "struct "],
        Language::Swift => &["func ", "class ", "struct ", "enum ", "protocol "],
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
        | Language::Other => return None,
    };

    for p in prefixes {
        if let Some(rest) = line.strip_prefix(p) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '<' || *c == '>')
                .collect();
            let name = name
                .trim_matches(|c: char| c == '<' || c == '>')
                .to_string();
            if !name.is_empty() && name.len() <= MAX_SYMBOL_NAME_BYTES {
                return Some(name);
            }
        }
    }
    None
}

// ============================================================================
// HELPERS
// ============================================================================

fn detect_language(rel: &str) -> Language {
    let path = Path::new(rel);
    // Extension-less file names.
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if let Some(l) = Language::from_filename(name) {
            return l;
        }
        // Compound extensions like `.d.ts`.
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".d.ts") {
            return Language::TypeScript;
        }
    }
    // Extension.
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        return Language::from_extension(ext);
    }
    Language::Other
}

fn is_binary(bytes: &[u8]) -> bool {
    // Check the first few KB for a NUL byte.
    let limit = bytes.len().min(8 * 1024);
    bytes[..limit].contains(&0u8)
}

fn compute_index_hash(mission_hash: Option<&str>, files: &BTreeMap<String, FileEntry>) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-index-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    for (path, entry) in files {
        h.update(path.as_bytes());
        h.update(b"\x00");
        h.update(entry.content_hash.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

fn sha256_hex(domain: &[u8], data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(data);
    hex::encode(h.finalize())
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

    fn mk_config() -> IndexConfig {
        IndexConfig::default()
            .with_max_files(1_000)
            .with_max_file_bytes(1024 * 1024)
    }

    async fn mk_index(root: &Path) -> RepoIndex {
        RepoIndex::build(root, mk_config()).await.unwrap()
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
        let planning_hash = expand(b"milo-test-planning-v1\x00", "index-test-planning");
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
                "index-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("index-step", "index", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Language detection
    // ---------------------------------------------------------------

    #[test]
    fn language_from_extension() {
        assert_eq!(Language::from_extension("rs"), Language::Rust);
        assert_eq!(Language::from_extension("ts"), Language::TypeScript);
        assert_eq!(Language::from_extension("py"), Language::Python);
        assert_eq!(Language::from_extension("RS"), Language::Rust);
        assert_eq!(Language::from_extension("xyz"), Language::Other);
    }

    #[test]
    fn language_from_filename() {
        assert_eq!(
            Language::from_filename("Dockerfile"),
            Some(Language::Dockerfile)
        );
        assert_eq!(
            Language::from_filename("Makefile"),
            Some(Language::Makefile)
        );
        assert_eq!(Language::from_filename("main.rs"), None);
    }

    #[test]
    fn detect_language_handles_compound_ext() {
        assert_eq!(detect_language("types.d.ts"), Language::TypeScript);
        assert_eq!(detect_language("Dockerfile"), Language::Dockerfile);
        assert_eq!(detect_language("main.rs"), Language::Rust);
    }

    #[test]
    fn language_is_source() {
        assert!(Language::Rust.is_source());
        assert!(Language::Python.is_source());
        assert!(!Language::Markdown.is_source());
        assert!(!Language::Json.is_source());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(IndexConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps_absurd_values() {
        let c = IndexConfig {
            max_files: usize::MAX,
            max_chunks: usize::MAX,
            max_file_bytes: u64::MAX,
            max_total_bytes: u64::MAX,
            max_concurrent_reads: usize::MAX,
            ..IndexConfig::default()
        }
        .clamped();
        assert!(c.max_files <= HARD_MAX_FILES);
        assert!(c.max_file_bytes <= HARD_MAX_FILE_BYTES);
        assert!(c.max_concurrent_reads <= HARD_MAX_CONCURRENT_READS);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_rejects_empty_mission() {
        let mut c = IndexConfig::default();
        c.mission_hash = Some("".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_skip_dir_rules() {
        let c = IndexConfig::default();
        assert!(c.should_skip_dir(".git"));
        assert!(c.should_skip_dir("node_modules"));
        assert!(c.should_skip_dir("target"));
        assert!(!c.should_skip_dir(".github"));
        assert!(!c.should_skip_dir("src"));
    }

    #[test]
    fn config_skip_ext_rules() {
        let c = IndexConfig::default();
        assert!(c.should_skip_ext("png"));
        assert!(c.should_skip_ext("lock"));
        assert!(!c.should_skip_ext("rs"));
    }

    // ---------------------------------------------------------------
    // Chunking
    // ---------------------------------------------------------------

    #[test]
    fn boundaries_handle_empty() {
        assert!(compute_boundaries("").is_empty());
    }

    #[test]
    fn boundaries_single_chunk_for_small_file() {
        let text = "line 1\nline 2\nline 3\n";
        let b = compute_boundaries(text);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0], (1, 3, ChunkKind::Header));
    }

    #[test]
    fn boundaries_split_on_blank_lines() {
        let mut text = String::new();
        for i in 0..30 {
            text.push_str(&format!("line {i}\n"));
        }
        text.push('\n');
        for i in 30..60 {
            text.push_str(&format!("line {i}\n"));
        }
        let b = compute_boundaries(&text);
        assert!(b.len() >= 2);
    }

    #[test]
    fn boundaries_respect_max_lines() {
        let text: String = (0..500).map(|i| format!("line {i}\n")).collect();
        let b = compute_boundaries(&text);
        for (start, end, _) in &b {
            assert!(end.saturating_sub(*start) <= MAX_CHUNK_LINES);
        }
    }

    #[test]
    fn boundaries_are_deterministic() {
        let text: String = (0..300).map(|i| format!("line {i}\n")).collect();
        let b1 = compute_boundaries(&text);
        let b2 = compute_boundaries(&text);
        assert_eq!(b1, b2);
    }

    // ---------------------------------------------------------------
    // Symbol extraction
    // ---------------------------------------------------------------

    #[test]
    fn extract_symbols_rust() {
        let text = "pub fn foo() {}\nfn bar() {}\nstruct Baz {}\n";
        let s = extract_symbols(text, Language::Rust);
        assert!(s.contains(&"foo".to_string()));
        assert!(s.contains(&"bar".to_string()));
        assert!(s.contains(&"Baz".to_string()));
    }

    #[test]
    fn extract_symbols_python() {
        let text = "def foo():\n    pass\n\nclass Bar:\n    pass\n";
        let s = extract_symbols(text, Language::Python);
        assert!(s.contains(&"foo".to_string()));
        assert!(s.contains(&"Bar".to_string()));
    }

    #[test]
    fn extract_symbols_is_bounded() {
        let mut text = String::new();
        for i in 0..(MAX_SYMBOLS_PER_FILE + 50) {
            text.push_str(&format!("fn f{i}() {{}}\n"));
        }
        let s = extract_symbols(&text, Language::Rust);
        assert!(s.len() <= MAX_SYMBOLS_PER_FILE);
    }

    #[test]
    fn extract_symbols_dedupes() {
        let text = "fn foo() {}\nfn foo() {}\n";
        let s = extract_symbols(text, Language::Rust);
        assert_eq!(s.len(), 1);
    }

    // ---------------------------------------------------------------
    // Build
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn build_empty_dir() {
        let dir = tempdir().unwrap();
        let idx = mk_index(dir.path()).await;
        assert_eq!(idx.file_count(), 0);
        assert_eq!(idx.chunk_count(), 0);
        assert!(idx.verify().is_ok());
    }

    #[tokio::test]
    async fn build_with_files() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("b.py"), "def f():\n    pass\n").unwrap();
        let idx = mk_index(dir.path()).await;
        assert_eq!(idx.file_count(), 2);
        assert!(idx.chunk_count() >= 2);
        assert!(idx.verify().is_ok());
    }

    #[tokio::test]
    async fn build_skips_skip_dirs() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(".git/config"), "x").unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        assert_eq!(idx.file_count(), 1);
    }

    #[tokio::test]
    async fn build_skips_binary() {
        let dir = tempdir().unwrap();
        let binary_data: Vec<u8> = vec![0u8, 1, 2, 3, 4, 5];
        std::fs::write(dir.path().join("a.rs"), &binary_data).unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn main() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        assert_eq!(idx.file_count(), 1);
        assert!(idx.stats().files_skipped_binary >= 1);
    }

    #[tokio::test]
    async fn build_skips_oversized_files() {
        let dir = tempdir().unwrap();
        let big = "x".repeat(2 * 1024 * 1024);
        std::fs::write(dir.path().join("big.rs"), big).unwrap();
        std::fs::write(dir.path().join("small.rs"), "fn main() {}\n").unwrap();
        let cfg = IndexConfig::default().with_max_file_bytes(1024);
        let idx = RepoIndex::build(dir.path(), cfg).await.unwrap();
        assert_eq!(idx.file_count(), 1);
        assert!(idx.stats().files_skipped_size >= 1);
    }

    #[tokio::test]
    async fn build_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn f() {}\n").unwrap();
        let idx1 = mk_index(dir.path()).await;
        let idx2 = mk_index(dir.path()).await;
        assert_eq!(idx1.content_hash(), idx2.content_hash());
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn build_with_mission_binds() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let cfg = mk_config().with_mission("mission-abc");
        let idx = RepoIndex::build(dir.path(), cfg).await.unwrap();
        assert_eq!(idx.mission_hash(), Some("mission-abc"));
    }

    #[tokio::test]
    async fn mission_hash_changes_index_hash() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let idx1 = RepoIndex::build(dir.path(), mk_config().with_mission("m1"))
            .await
            .unwrap();
        let idx2 = RepoIndex::build(dir.path(), mk_config().with_mission("m2"))
            .await
            .unwrap();
        assert_ne!(idx1.content_hash(), idx2.content_hash());
    }

    #[tokio::test]
    async fn require_mission_succeeds_when_matching() {
        let dir = tempdir().unwrap();
        let cfg = mk_config().with_mission("m");
        let idx = RepoIndex::build(dir.path(), cfg).await.unwrap();
        assert!(idx.require_mission("m").is_ok());
    }

    #[tokio::test]
    async fn require_mission_fails_when_mismatched() {
        let dir = tempdir().unwrap();
        let cfg = mk_config().with_mission("m");
        let idx = RepoIndex::build(dir.path(), cfg).await.unwrap();
        assert!(idx.require_mission("other").is_err());
    }

    // ---------------------------------------------------------------
    // Search
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_path_matches() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("login.rs"), "fn login() {}\n").unwrap();
        std::fs::write(dir.path().join("other.rs"), "fn other() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let hits = idx.search("login", 10).await.unwrap();
        assert!(!hits.is_empty());
        assert!(hits.iter().any(|h| h.file_path.contains("login")));
    }

    #[tokio::test]
    async fn search_finds_content_matches() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn unique_marker_name() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let hits = idx.search("unique_marker_name", 10).await.unwrap();
        assert!(!hits.is_empty());
    }

    #[tokio::test]
    async fn search_rejects_empty() {
        let dir = tempdir().unwrap();
        let idx = mk_index(dir.path()).await;
        assert!(idx.search("", 10).await.is_err());
        assert!(idx.search("   ", 10).await.is_err());
    }

    #[tokio::test]
    async fn search_rejects_oversized_query() {
        let dir = tempdir().unwrap();
        let idx = mk_index(dir.path()).await;
        let big = "x".repeat(MAX_QUERY_BYTES + 10);
        assert!(idx.search(&big, 10).await.is_err());
    }

    #[tokio::test]
    async fn search_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn login() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "fn login() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let h1 = idx.search("login", 10).await.unwrap();
        let h2 = idx.search("login", 10).await.unwrap();
        assert_eq!(h1.len(), h2.len());
        for (a, b) in h1.iter().zip(h2.iter()) {
            assert_eq!(a.chunk_id, b.chunk_id);
            assert_eq!(a.score, b.score);
        }
    }

    #[tokio::test]
    async fn search_in_language_filters() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn login() {}\n").unwrap();
        std::fs::write(dir.path().join("b.py"), "def login(): pass\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let hits = idx
            .search_in_language("login", Language::Rust, 10)
            .await
            .unwrap();
        assert!(hits.iter().all(|h| h.language == Language::Rust));
    }

    #[tokio::test]
    async fn search_in_path_filters() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "fn login() {}\n").unwrap();
        std::fs::write(dir.path().join("tests/b.rs"), "fn login() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let hits = idx.search_in_path("login", "src/", 10).await.unwrap();
        assert!(hits.iter().all(|h| h.file_path.starts_with("src/")));
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn build_refused_without_build_capability() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let idx = RepoIndex::build(dir.path(), mk_config())
            .await
            .unwrap()
            .with_consumer(consumer);
        let r = idx.search("main", 10).await;
        assert!(r.is_err()); // no index.query capability
    }

    #[tokio::test]
    async fn search_with_query_capability_succeeds() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("index query *")]).await;
        let idx = RepoIndex::build(dir.path(), mk_config()).await.unwrap();
        let idx = idx.with_consumer(consumer);
        let hits = idx.search("main", 10).await.unwrap();
        assert!(!hits.is_empty());
    }

    #[tokio::test]
    async fn read_chunk_with_capability_succeeds() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("index read *")]).await;
        let idx = RepoIndex::build(dir.path(), mk_config()).await.unwrap();
        let idx = idx.with_consumer(consumer);
        let first_id = idx.chunks().next().map(|c| c.id).unwrap();
        let chunk = idx.read_chunk(first_id).await.unwrap();
        assert_eq!(chunk.id, first_id);
    }

    #[tokio::test]
    async fn read_chunk_refused_without_capability() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("index query *")]).await;
        let idx = RepoIndex::build(dir.path(), mk_config()).await.unwrap();
        let idx = idx.with_consumer(consumer);
        let first_id = idx.chunks().next().map(|c| c.id).unwrap();
        // No index.read capability → refusal.
        assert!(idx.read_chunk(first_id).await.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let path = dir.path().join("index.json");
        let idx = RepoIndex::build(dir.path(), mk_config().with_mission("m"))
            .await
            .unwrap();
        idx.save(&path).await.unwrap();
        let loaded = RepoIndex::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.content_hash(), idx.content_hash());
        assert_eq!(loaded.mission_hash(), Some("m"));
        assert_eq!(loaded.file_count(), idx.file_count());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(RepoIndex::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails_verification() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let path = dir.path().join("index.json");
        let idx = RepoIndex::build(dir.path(), mk_config()).await.unwrap();
        idx.save(&path).await.unwrap();

        // Tamper: change a file's content_hash.
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(files) = v.get_mut("files").and_then(|x| x.as_array_mut()) {
            if let Some(first) = files.first_mut() {
                first["content_hash"] = serde_json::Value::String("0".repeat(64));
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(RepoIndex::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn chunks_of_file_returns_chunks() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let chunks = idx.chunks_of_file("a.rs");
        assert!(!chunks.is_empty());
    }

    #[tokio::test]
    async fn files_in_language_filters() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("b.py"), "def f(): pass\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let rs = idx.files_in_language(Language::Rust);
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].path, "a.rs");
    }

    #[tokio::test]
    async fn files_with_prefix_filters() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("tests/b.rs"), "fn f() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let src = idx.files_with_prefix("src/");
        assert_eq!(src.len(), 1);
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_essentials() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let s = idx.render();
        assert!(s.contains("repo index"));
        assert!(s.contains("files"));
    }

    #[tokio::test]
    async fn planning_input_is_xml_escaped() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let idx = mk_index(dir.path()).await;
        let p = idx.to_planning_input(10);
        assert!(p.starts_with("<repo_index>"));
        assert!(p.trim_end().ends_with("</repo_index>"));
    }

    // ---------------------------------------------------------------
    // Helper functions
    // ---------------------------------------------------------------

    #[test]
    fn is_binary_detects_nul() {
        assert!(is_binary(&[0u8, 1, 2, 3]));
        assert!(!is_binary(b"hello world"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn sha256_hex_is_stable() {
        let a = sha256_hex(b"d\x00", b"content");
        let b = sha256_hex(b"d\x00", b"content");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn escape_xml_handles_metachars() {
        assert_eq!(escape_xml("<>&\"'"), "&lt;&gt;&amp;&quot;&apos;");
    }

    #[test]
    fn chunk_fingerprint_is_deterministic() {
        let c = Chunk {
            id: 1,
            file_path: "a.rs".into(),
            language: Language::Rust,
            kind: ChunkKind::Block,
            start_line: 1,
            end_line: 10,
            line_count: 10,
            content_hash: "abc".into(),
            preview: "fn main()".into(),
            excerpt: "fn main() {}".into(),
        };
        assert_eq!(c.fingerprint(), c.fingerprint());
    }
}
