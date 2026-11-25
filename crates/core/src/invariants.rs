// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Invariants — Phase 1, Tier E.
//
// Invariants are workspace-wide rules that must hold *after* every
// modification. They are declarative: an invariant is data, not code.
// The registry loads them from `.milo/invariants.toml`, and the
// `check_all` function evaluates every invariant against the current
// workspace.
//
// Invariants are the workspace's *constitution*. They are the
// difference between "the tests pass" and "the project is still what
// we said it was". An invariant might say:
//
//     * every `.rs` file in `src/` must begin with a copyright header,
//     * no file under `src/` may contain `unwrap()`,
//     * no file may exceed 1 MiB,
//     * no `.tmp` file may exist under `src/`,
//     * the directory depth may not exceed 16,
//     * the workspace must contain `LICENSE` and `README.md`.
//
// The registry is deliberately small: it does not need to express
// every conceivable rule. It needs to express the *high-signal* rules
// that catch drift.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `check_all` is deterministic: the same registry and the same
//      workspace produce the same report byte for byte.
//   6. `check_all` never mutates the workspace.
//   7. The walk is depth-bounded, file-count-bounded, and symlink-
//      avoiding. A pathological tree cannot pin the walker.
//   8. Path traversal is rejected at validation time. A glob that
//      could escape the workspace is refused.
//   9. Every invariant produces at most `MAX_VIOLATIONS` violations.
//      Beyond that, the report records a truncation warning.
//  10. Content checks read at most `MAX_FILE_SIZE_READ` bytes per
//      file. Larger files are skipped and recorded as a warning.
//  11. Binary files are detected by extension and by a NUL-byte
//      probe, and are skipped by content checks.
//  12. `is_clean()` returns true iff no violation at Warning or
//      Error severity exists. Info violations are recorded but do
//      not block.
//  13. `walk_workspace_sync` returns a `WalkOutcome` directly. It
//      does not convert through a tuple. The `WalkOutcome` type is
//      the single interface between the walker and the caller.
//  14. `save_toml` writes atomically. The temp file is uniquely
//      named, opened with `create_new(true)`, `fsync`ed, and
//      `rename`d into place. The parent directory is `fsync`ed
//      after the rename. A symlink at the destination is refused
//      explicitly. Two concurrent `save_toml` calls targeting the
//      same path cannot interleave their bytes.
//  15. **Every `String::truncate` call is preceded by a
//      char-boundary walk.** `String::truncate` panics on a
//      non-boundary index; `truncate_string` handles this, but a
//      direct call in a render path must walk down to a boundary
//      itself.
//  16. **`load_from_toml_file` / `load_from_toml_file_async` bound
//      the file size.** The reader refuses to load a file larger
//      than `MAX_REGISTRY_FILE_BYTES`. A hostile registry cannot
//      exhaust memory.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (panic, critical): `Violation::render` walks down to
//     a char boundary before truncating.** The previous revision
//     called `out.truncate(MAX_REASON_BYTES + 64)` directly. If
//     the index landed inside a multi-byte UTF-8 sequence — a
//     likely outcome for an invariant id or reason with a
//     non-ASCII terminator near the boundary — `String::truncate`
//     panicked. The panic propagated through
//     `InvariantReport::render`, which calls `v.render()` inside a
//     `push` closure and cannot catch it. The fix uses a
//     `char_boundary_floor` helper that walks down to the nearest
//     boundary before calling `truncate`.
//
//   * **FIXED (unbounded allocation, moderate):
//     `load_from_toml_file` and `load_from_toml_file_async` now
//     check the file size before reading.** The previous revision
//     read the entire file with `read_to_string`, so a hostile
//     `.milo/invariants.toml` of arbitrary size would be loaded
//     into memory. The fix checks `metadata().len()` against
//     `MAX_REGISTRY_FILE_BYTES` and refuses larger files.
//
//   * **ADDED: `MAX_REGISTRY_FILE_BYTES` constant** (16 MiB). Chosen
//     to be large enough for a realistic registry (many thousands
//     of invariants) and small enough to bound memory.
//
//   * **FIXED (documentation drift, minor): the comment in
//     `invariant_rejects_bad_extension` now states the actual
//     behavior.** The previous comment claimed `with_extension`
//     silently drops an invalid extension; in fact the builder
//     accepts any non-empty, non-duplicate string, and `validate`
//     is what refuses an invalid one.
//
//   * **ADDED (regression tests):**
//     `violation_render_does_not_panic_on_utf8_boundary`,
//     `load_from_toml_file_rejects_oversized`,
//     `char_boundary_floor_is_safe`.
//
// All previous hardening preserved:
//
//   * `save_toml` atomic write with randomized temp path.
//   * `MAX_RESOLUTIONS`-style capacity semantics on registries.
//   * Every `check_all` bound is enforced.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of invariants in a registry.
pub const MAX_INVARIANTS: usize = 512;

/// Hard cap on registry capacity.
pub const HARD_MAX_INVARIANTS: usize = 4_096;

/// Maximum size of a registry file that `load_from_toml_file` will
/// read. A larger file is refused before any bytes are read into
/// memory.
pub const MAX_REGISTRY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of files the walker will visit.
pub const MAX_FILES_SCANNED: usize = 50_000;

/// Maximum directory depth.
pub const MAX_WALK_DEPTH: usize = 32;

/// Maximum violations retained in a report.
pub const MAX_VIOLATIONS: usize = 1_024;

/// Maximum bytes read from a single file for content checks.
pub const MAX_FILE_SIZE_READ: u64 = 4 * 1024 * 1024;

/// Maximum bytes of an invariant id.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum bytes of a description.
pub const MAX_DESCRIPTION_BYTES: usize = 1_024;

/// Maximum bytes of a glob pattern.
pub const MAX_PATTERN_BYTES: usize = 512;

/// Maximum bytes of a path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum number of entries in a `paths` list.
pub const MAX_PATHS: usize = 128;

/// Maximum number of entries in an `extensions` list.
pub const MAX_EXTENSIONS: usize = 64;

/// Maximum number of entries in a `scope` list.
pub const MAX_SCOPE_DIRS: usize = 64;

/// Maximum number of entries in an `exclude` list.
pub const MAX_EXCLUDE_DIRS: usize = 128;

/// Maximum bytes of a violation reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Maximum recursion steps for a single glob match.
pub const MAX_GLOB_STEPS: u32 = 1_000_000;

/// Maximum warnings retained in a report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Directories that are always skipped.
const SKIP_DIRS: &[&str] = &[
    ".git",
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

/// File extensions considered binary and skipped by content checks.
const BINARY_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "pdf", "zip", "tar", "gz", "bz2",
    "7z", "rar", "xz", "mp3", "mp4", "wav", "ogg", "mov", "avi", "mkv", "flac", "woff", "woff2",
    "ttf", "otf", "eot", "lock", "sum", "db", "sqlite", "sqlite3", "so", "dll", "dylib", "exe",
    "bin", "class", "o", "a", "rlib", "wasm", "pyc", "pyo",
];

// (RESERVED_WINDOWS_NAMES removed with the validate_rel_path copy it served:
//  the canonical list lives in plan.rs and is applied there. Leaving a
//  private const with no reader would be a dead_code warning, and this
//  build treats warnings as errors.)

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum Severity {
    Info,
    #[default]
    Warning,
    Error,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "note" => Self::Info,
            "error" | "err" | "fatal" => Self::Error,
            _ => Self::Warning,
        }
    }

    /// Whether a violation at this severity makes the report unclean.
    pub fn blocks(&self) -> bool {
        matches!(self, Self::Warning | Self::Error)
    }
}

// ============================================================================
// INVARIANT KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantKind {
    /// The listed paths must exist.
    FileExists,
    /// The listed paths must not exist.
    FileAbsent,
    /// At least one file matching `path_glob` must exist.
    FilePatternExists,
    /// No file matching `path_glob` may exist. Each match is one
    /// violation.
    FilePatternAbsent,
    /// Every file matching `path_glob` must be at most `max_bytes`.
    MaxFileSize,
    /// The workspace must not have a directory depth greater than
    /// `max_depth`.
    MaxDirectoryDepth,
    /// No file matching `path_glob` may contain `pattern` (substring
    /// match, case-sensitive). One violation per matching line.
    ContentForbidden,
    /// Every file matching `path_glob` must contain `pattern`
    /// (substring match, case-sensitive). One violation per file
    /// that lacks it.
    ContentRequired,
    /// Every file matching `path_glob` must start with `pattern`
    /// after trimming leading whitespace.
    HeaderRequired,
    /// Files matching `path_glob` may only have extensions in
    /// `extensions`.
    ExtensionAllowlist,
    /// Files matching `path_glob` must not have extensions in
    /// `extensions`.
    ExtensionDenylist,
}

impl InvariantKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FileExists => "file_exists",
            Self::FileAbsent => "file_absent",
            Self::FilePatternExists => "file_pattern_exists",
            Self::FilePatternAbsent => "file_pattern_absent",
            Self::MaxFileSize => "max_file_size",
            Self::MaxDirectoryDepth => "max_directory_depth",
            Self::ContentForbidden => "content_forbidden",
            Self::ContentRequired => "content_required",
            Self::HeaderRequired => "header_required",
            Self::ExtensionAllowlist => "extension_allowlist",
            Self::ExtensionDenylist => "extension_denylist",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "file_exists" => Self::FileExists,
            "file_absent" => Self::FileAbsent,
            "file_pattern_exists" => Self::FilePatternExists,
            "file_pattern_absent" => Self::FilePatternAbsent,
            "max_file_size" => Self::MaxFileSize,
            "max_directory_depth" => Self::MaxDirectoryDepth,
            "content_forbidden" => Self::ContentForbidden,
            "content_required" => Self::ContentRequired,
            "header_required" => Self::HeaderRequired,
            "extension_allowlist" => Self::ExtensionAllowlist,
            "extension_denylist" => Self::ExtensionDenylist,
            _ => Self::ContentForbidden,
        }
    }

    /// Whether this invariant can only be evaluated after walking the
    /// workspace.
    pub fn needs_walk(&self) -> bool {
        !matches!(self, Self::FileExists | Self::FileAbsent)
    }

    /// Whether this invariant requires reading file contents.
    pub fn needs_content(&self) -> bool {
        matches!(
            self,
            Self::ContentForbidden | Self::ContentRequired | Self::HeaderRequired
        )
    }

    /// Whether this invariant operates on the workspace as a whole
    /// rather than per-file.
    pub fn is_workspace_level(&self) -> bool {
        matches!(
            self,
            Self::FilePatternExists | Self::MaxDirectoryDepth | Self::FileExists | Self::FileAbsent
        )
    }
}

// ============================================================================
// INVARIANT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub id: String,
    pub kind: InvariantKind,
    pub description: String,
    #[serde(default)]
    pub severity: Severity,
    /// Glob pattern for paths. Required for per-file kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<String>,
    /// Substring pattern for content. Required for content kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Size limit in bytes. Required for `MaxFileSize`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Depth limit. Required for `MaxDirectoryDepth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    /// Required / forbidden extensions. Required for extension kinds.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Required / forbidden paths. Required for `FileExists` /
    /// `FileAbsent`.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional scope. If non-empty, the walker only visits these
    /// directories.
    #[serde(default)]
    pub scope: Vec<String>,
    /// Optional exclusion list. Files under these directories are
    /// skipped.
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Invariant {
    pub fn new(id: impl Into<String>, kind: InvariantKind, description: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            kind,
            description: truncate_string(description.into(), MAX_DESCRIPTION_BYTES),
            severity: Severity::default(),
            path_glob: None,
            pattern: None,
            max_bytes: None,
            max_depth: None,
            extensions: Vec::new(),
            paths: Vec::new(),
            scope: Vec::new(),
            exclude: Vec::new(),
        }
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn with_severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    pub fn with_path_glob(mut self, g: impl Into<String>) -> Self {
        self.path_glob = Some(truncate_string(g.into(), MAX_PATTERN_BYTES));
        self
    }

    pub fn with_pattern(mut self, p: impl Into<String>) -> Self {
        self.pattern = Some(truncate_string(p.into(), MAX_PATTERN_BYTES));
        self
    }

    pub fn with_max_bytes(mut self, n: u64) -> Self {
        self.max_bytes = Some(n);
        self
    }

    pub fn with_max_depth(mut self, n: usize) -> Self {
        self.max_depth = Some(n);
        self
    }

    pub fn with_extension(mut self, e: impl Into<String>) -> Self {
        if self.extensions.len() < MAX_EXTENSIONS {
            let e = normalize_extension(&e.into());
            if !e.is_empty() && !self.extensions.iter().any(|x| x == &e) {
                self.extensions.push(e);
            }
        }
        self
    }

    pub fn with_extensions(mut self, es: Vec<String>) -> Self {
        for e in es.into_iter().take(MAX_EXTENSIONS) {
            self = self.with_extension(e);
        }
        self
    }

    pub fn with_path(mut self, p: impl Into<String>) -> Self {
        if self.paths.len() < MAX_PATHS {
            let p = truncate_string(p.into(), MAX_PATH_BYTES);
            if !p.is_empty() && !self.paths.iter().any(|x| x == &p) {
                self.paths.push(p);
            }
        }
        self
    }

    pub fn with_paths(mut self, ps: Vec<String>) -> Self {
        for p in ps.into_iter().take(MAX_PATHS) {
            self = self.with_path(p);
        }
        self
    }

    pub fn with_scope(mut self, s: impl Into<String>) -> Self {
        if self.scope.len() < MAX_SCOPE_DIRS {
            let s = truncate_string(s.into(), MAX_PATH_BYTES);
            if !s.is_empty() && !self.scope.iter().any(|x| x == &s) {
                self.scope.push(s);
            }
        }
        self
    }

    pub fn with_exclude(mut self, e: impl Into<String>) -> Self {
        if self.exclude.len() < MAX_EXCLUDE_DIRS {
            let e = truncate_string(e.into(), MAX_PATH_BYTES);
            if !e.is_empty() && !self.exclude.iter().any(|x| x == &e) {
                self.exclude.push(e);
            }
        }
        self
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("invariant id is empty"));
        }
        if self.id.len() > MAX_ID_BYTES {
            return Err(anyhow!("invariant id exceeds {MAX_ID_BYTES} bytes"));
        }
        if self.id.chars().any(char::is_control) {
            return Err(anyhow!("invariant id contains control characters"));
        }
        if self.description.trim().is_empty() {
            return Err(anyhow!("invariant '{}' has an empty description", self.id));
        }
        if self.description.len() > MAX_DESCRIPTION_BYTES {
            return Err(anyhow!(
                "invariant '{}' description exceeds {MAX_DESCRIPTION_BYTES} bytes",
                self.id
            ));
        }

        // Per-kind required-field checks.
        match self.kind {
            InvariantKind::FileExists | InvariantKind::FileAbsent => {
                if self.paths.is_empty() {
                    return Err(anyhow!(
                        "invariant '{}' of kind {} requires at least one path",
                        self.id,
                        self.kind.label()
                    ));
                }
            }
            InvariantKind::FilePatternExists | InvariantKind::FilePatternAbsent => {
                if self.path_glob.is_none() {
                    return Err(anyhow!(
                        "invariant '{}' of kind {} requires path_glob",
                        self.id,
                        self.kind.label()
                    ));
                }
            }
            InvariantKind::MaxFileSize => {
                if self.path_glob.is_none() {
                    return Err(anyhow!(
                        "invariant '{}' of kind MaxFileSize requires path_glob",
                        self.id
                    ));
                }
                let n = self.max_bytes.ok_or_else(|| {
                    anyhow!(
                        "invariant '{}' of kind MaxFileSize requires max_bytes",
                        self.id
                    )
                })?;
                if n == 0 {
                    return Err(anyhow!("invariant '{}' max_bytes must be > 0", self.id));
                }
            }
            InvariantKind::MaxDirectoryDepth => {
                let n = self.max_depth.ok_or_else(|| {
                    anyhow!(
                        "invariant '{}' of kind MaxDirectoryDepth requires max_depth",
                        self.id
                    )
                })?;
                if n == 0 || n > MAX_WALK_DEPTH {
                    return Err(anyhow!(
                        "invariant '{}' max_depth out of range [1, {MAX_WALK_DEPTH}]: {}",
                        self.id,
                        n
                    ));
                }
            }
            InvariantKind::ContentForbidden
            | InvariantKind::ContentRequired
            | InvariantKind::HeaderRequired => {
                if self.path_glob.is_none() {
                    return Err(anyhow!(
                        "invariant '{}' of kind {} requires path_glob",
                        self.id,
                        self.kind.label()
                    ));
                }
                let p = self.pattern.as_deref().ok_or_else(|| {
                    anyhow!(
                        "invariant '{}' of kind {} requires pattern",
                        self.id,
                        self.kind.label()
                    )
                })?;
                if p.is_empty() {
                    return Err(anyhow!("invariant '{}' pattern must be non-empty", self.id));
                }
                if p.len() > MAX_PATTERN_BYTES {
                    return Err(anyhow!(
                        "invariant '{}' pattern exceeds {MAX_PATTERN_BYTES} bytes",
                        self.id
                    ));
                }
            }
            InvariantKind::ExtensionAllowlist | InvariantKind::ExtensionDenylist => {
                if self.path_glob.is_none() {
                    return Err(anyhow!(
                        "invariant '{}' of kind {} requires path_glob",
                        self.id,
                        self.kind.label()
                    ));
                }
                if self.extensions.is_empty() {
                    return Err(anyhow!(
                        "invariant '{}' of kind {} requires extensions",
                        self.id,
                        self.kind.label()
                    ));
                }
            }
        }

        // Length checks.
        if let Some(g) = &self.path_glob {
            if g.len() > MAX_PATTERN_BYTES {
                return Err(anyhow!(
                    "invariant '{}' path_glob exceeds {MAX_PATTERN_BYTES} bytes",
                    self.id
                ));
            }
            if g.chars().any(char::is_control) {
                return Err(anyhow!(
                    "invariant '{}' path_glob contains control characters",
                    self.id
                ));
            }
            // The glob must not start with `/` (absolute) or contain
            // `..` segments. The segment split is normalized the
            // same way the glob matcher splits, so a `..` introduced
            // via a backslash separator is caught here too.
            if g.starts_with('/') || g.starts_with('\\') {
                return Err(anyhow!(
                    "invariant '{}' path_glob must not be absolute",
                    self.id
                ));
            }
            let normalized = g.replace('\\', "/");
            if normalized.split('/').any(|seg| seg == "..") {
                return Err(anyhow!(
                    "invariant '{}' path_glob contains traversal",
                    self.id
                ));
            }
        }
        if let Some(p) = &self.pattern {
            if p.len() > MAX_PATTERN_BYTES {
                return Err(anyhow!(
                    "invariant '{}' pattern exceeds {MAX_PATTERN_BYTES} bytes",
                    self.id
                ));
            }
            if p.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(anyhow!(
                    "invariant '{}' pattern contains control characters",
                    self.id
                ));
            }
        }
        if self.extensions.len() > MAX_EXTENSIONS {
            return Err(anyhow!(
                "invariant '{}' has {} extensions, cap is {MAX_EXTENSIONS}",
                self.id,
                self.extensions.len()
            ));
        }
        for e in &self.extensions {
            if !is_valid_extension(e) {
                return Err(anyhow!(
                    "invariant '{}' has invalid extension '{}'",
                    self.id,
                    e
                ));
            }
        }
        if self.paths.len() > MAX_PATHS {
            return Err(anyhow!(
                "invariant '{}' has {} paths, cap is {MAX_PATHS}",
                self.id,
                self.paths.len()
            ));
        }
        for p in &self.paths {
            validate_rel_path(p)
                .map_err(|e| anyhow!("invariant '{}' path '{}': {e}", self.id, p))?;
        }
        if self.scope.len() > MAX_SCOPE_DIRS {
            return Err(anyhow!(
                "invariant '{}' has {} scope entries, cap is {MAX_SCOPE_DIRS}",
                self.id,
                self.scope.len()
            ));
        }
        for s in &self.scope {
            validate_rel_path(s)
                .map_err(|e| anyhow!("invariant '{}' scope '{}': {e}", self.id, s))?;
        }
        if self.exclude.len() > MAX_EXCLUDE_DIRS {
            return Err(anyhow!(
                "invariant '{}' has {} exclude entries, cap is {MAX_EXCLUDE_DIRS}",
                self.id,
                self.exclude.len()
            ));
        }
        for s in &self.exclude {
            validate_rel_path(s)
                .map_err(|e| anyhow!("invariant '{}' exclude '{}': {e}", self.id, s))?;
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} — {}",
            self.severity.label(),
            self.id,
            self.description,
        )
    }

    /// Whether this invariant's path glob matches the given
    /// workspace-relative path.
    fn path_matches(&self, rel: &str) -> bool {
        match &self.path_glob {
            Some(g) => glob_match(g, rel),
            None => false,
        }
    }

    /// Whether this invariant's scope permits the given path.
    fn scope_permits(&self, rel: &str) -> bool {
        // If scope is empty, everything is permitted.
        if self.scope.is_empty() {
            return true;
        }
        for s in &self.scope {
            if rel == s || rel.starts_with(&format!("{s}/")) {
                return true;
            }
        }
        false
    }

    /// Whether this invariant's exclude list forbids the given path.
    fn exclude_forbids(&self, rel: &str) -> bool {
        for e in &self.exclude {
            if rel == e || rel.starts_with(&format!("{e}/")) {
                return true;
            }
        }
        false
    }
}

// ============================================================================
// REGISTRY
// ============================================================================

#[derive(Debug, Clone)]
pub struct InvariantRegistry {
    invariants: Vec<Invariant>,
    capacity: usize,
}

impl InvariantRegistry {
    pub fn new() -> Self {
        Self {
            invariants: Vec::with_capacity(16),
            capacity: MAX_INVARIANTS,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            invariants: Vec::with_capacity(16),
            capacity: capacity.clamp(1, HARD_MAX_INVARIANTS),
        }
    }

    pub fn len(&self) -> usize {
        self.invariants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.invariants.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn invariants(&self) -> &[Invariant] {
        &self.invariants
    }

    /// Add an invariant. Validates it first.
    pub fn add(&mut self, inv: Invariant) -> Result<()> {
        inv.validate()?;
        if self.invariants.len() >= self.capacity {
            return Err(anyhow!(
                "invariant registry is at capacity ({})",
                self.capacity
            ));
        }
        if self.invariants.iter().any(|x| x.id == inv.id) {
            return Err(anyhow!("duplicate invariant id: {}", inv.id));
        }
        self.invariants.push(inv);
        Ok(())
    }

    /// Add an invariant, dropping the previous one with the same id.
    pub fn upsert(&mut self, inv: Invariant) -> Result<()> {
        inv.validate()?;
        if let Some(pos) = self.invariants.iter().position(|x| x.id == inv.id) {
            self.invariants[pos] = inv;
            return Ok(());
        }
        self.add(inv)
    }

    /// Builder pattern: consume the registry and add one invariant.
    pub fn with(mut self, inv: Invariant) -> Self {
        let _ = self.add(inv);
        self
    }

    pub fn remove(&mut self, id: &str) -> Option<Invariant> {
        if let Some(pos) = self.invariants.iter().position(|x| x.id == id) {
            Some(self.invariants.remove(pos))
        } else {
            None
        }
    }

    pub fn get(&self, id: &str) -> Option<&Invariant> {
        self.invariants.iter().find(|x| x.id == id)
    }

    pub fn clear(&mut self) {
        self.invariants.clear();
    }

    pub fn validate(&self) -> Result<()> {
        if self.invariants.len() > self.capacity {
            return Err(anyhow!(
                "registry has {} invariants, cap is {}",
                self.invariants.len(),
                self.capacity
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for inv in &self.invariants {
            inv.validate()?;
            if !seen.insert(inv.id.as_str()) {
                return Err(anyhow!("duplicate invariant id: {}", inv.id));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "invariant registry: {} invariant(s) (cap {})\n",
            self.invariants.len(),
            self.capacity,
        ));
        for inv in &self.invariants {
            out.push_str(&format!("  {}\n", inv.render()));
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    /// Load from a `.milo/invariants.toml` string.
    pub fn load_from_toml_str(s: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TomlFile {
            #[serde(default)]
            invariant: Vec<Invariant>,
        }
        let parsed: TomlFile =
            toml::from_str(s).map_err(|e| anyhow!("parse invariants TOML: {e}"))?;
        let mut reg = Self::new();
        for inv in parsed.invariant.into_iter().take(HARD_MAX_INVARIANTS) {
            reg.add(inv)?;
        }
        reg.validate()?;
        Ok(reg)
    }

    /// Load from a `.milo/invariants.toml` file.
    ///
    /// **Refuses a file larger than `MAX_REGISTRY_FILE_BYTES`.**
    /// The size is checked against the file's metadata before any
    /// bytes are read, so a hostile registry cannot exhaust memory.
    pub fn load_from_toml_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if meta.len() > MAX_REGISTRY_FILE_BYTES {
            return Err(anyhow!(
                "invariants file {} exceeds {MAX_REGISTRY_FILE_BYTES} bytes",
                path.display()
            ));
        }
        let s =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::load_from_toml_str(&s)
    }

    /// Async variant of `load_from_toml_file`. Same size guard.
    pub async fn load_from_toml_file_async(path: &Path) -> Result<Self> {
        let meta = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        if meta.len() > MAX_REGISTRY_FILE_BYTES {
            return Err(anyhow!(
                "invariants file {} exceeds {MAX_REGISTRY_FILE_BYTES} bytes",
                path.display()
            ));
        }
        let s = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        Self::load_from_toml_str(&s)
    }

    /// Load from a workspace's `.milo/invariants.toml`, if present.
    pub async fn load_from_workspace(workspace: &Path) -> Result<Option<Self>> {
        let path = workspace.join(".milo").join("invariants.toml");
        match tokio::fs::metadata(&path).await {
            Ok(meta) => {
                if meta.len() > MAX_REGISTRY_FILE_BYTES {
                    return Err(anyhow!(
                        "invariants file {} exceeds {MAX_REGISTRY_FILE_BYTES} bytes",
                        path.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        }
        match tokio::fs::read_to_string(&path).await {
            Ok(s) => Ok(Some(Self::load_from_toml_str(&s)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow!("read {}: {e}", path.display())),
        }
    }

    /// Serialize the registry to a TOML string.
    pub fn to_toml_string(&self) -> Result<String> {
        #[derive(Serialize)]
        struct TomlFile<'a> {
            invariant: &'a [Invariant],
        }
        toml::to_string_pretty(&TomlFile {
            invariant: &self.invariants,
        })
        .map_err(|e| anyhow!("serialize invariants TOML: {e}"))
    }

    /// Persist the registry to a `.milo/invariants.toml`-style file.
    ///
    /// Atomic: the content is written to a uniquely-named temp file
    /// in the same directory, `fsync`ed, and `rename`d into place.
    /// The parent directory is `fsync`ed after the rename so the
    /// rename survives a crash. The temp file is opened with
    /// `create_new(true)` (`O_CREAT | O_EXCL` semantics), so a
    /// collision at the temp path is a hard error rather than a
    /// silent truncation. A symlink at the destination path is
    /// refused explicitly.
    ///
    /// Concurrency: two `save_toml` calls targeting the same path
    /// cannot interleave their bytes.
    pub async fn save_toml(&self, path: &Path) -> Result<()> {
        let s = self.to_toml_string()?;
        write_atomic(path, s.as_bytes()).await
    }
}

impl Default for InvariantRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// VIOLATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Violation {
    /// The id of the invariant that was violated.
    pub id: String,
    pub severity: Severity,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

impl Violation {
    pub fn new(id: impl Into<String>, severity: Severity, reason: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            severity,
            reason: truncate_string(reason.into(), MAX_REASON_BYTES),
            file: None,
            line: None,
        }
    }

    pub fn with_file(mut self, f: impl Into<String>) -> Self {
        self.file = Some(truncate_string(f.into(), MAX_PATH_BYTES));
        self
    }

    pub fn with_line(mut self, n: u32) -> Self {
        self.line = Some(n);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() {
            return Err(anyhow!("violation id is empty"));
        }
        if self.id.len() > MAX_ID_BYTES {
            return Err(anyhow!("violation id exceeds {MAX_ID_BYTES} bytes"));
        }
        if self.reason.is_empty() {
            return Err(anyhow!("violation reason is empty"));
        }
        if self.reason.len() > MAX_REASON_BYTES {
            return Err(anyhow!("violation reason exceeds {MAX_REASON_BYTES} bytes"));
        }
        if let Some(f) = &self.file {
            if f.len() > MAX_PATH_BYTES {
                return Err(anyhow!("violation file exceeds {MAX_PATH_BYTES} bytes"));
            }
        }
        Ok(())
    }

    /// Render the violation.
    ///
    /// **Every `truncate` call walks down to a char boundary first.**
    /// `String::truncate` panics on a non-boundary index; a direct
    /// call on a multi-byte UTF-8 string whose byte length is just
    /// over the limit would abort the process inside the report
    /// renderer.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str(&format!("[{}] {}", self.id, self.reason));
        if let Some(f) = &self.file {
            out.push_str(&format!(" ({f}"));
            if let Some(l) = self.line {
                out.push_str(&format!(":{l}"));
            }
            out.push(')');
        }
        let limit = MAX_REASON_BYTES.saturating_add(64);
        if out.len() > limit {
            let cut = char_boundary_floor(&out, limit);
            out.truncate(cut);
        }
        out
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantReport {
    pub schema: u32,
    /// The number of invariants that were checked.
    pub checked: usize,
    /// Every violation, sorted deterministically.
    pub violations: Vec<Violation>,
    /// Non-blocking warnings emitted during the check.
    pub warnings: Vec<String>,
    /// Whether the walk was truncated.
    pub truncated: bool,
    /// The number of files scanned.
    pub files_scanned: usize,
    /// The number of files skipped (binary, oversized).
    pub files_skipped: usize,
    /// Wall-clock duration of the check.
    pub duration_ms: u64,
    /// Timestamp.
    pub checked_at_unix: i64,
}

impl InvariantReport {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            checked: 0,
            violations: Vec::new(),
            warnings: Vec::new(),
            truncated: false,
            files_scanned: 0,
            files_skipped: 0,
            duration_ms: 0,
            checked_at_unix: now_unix(),
        }
    }

    /// Whether the report is clean: no violation at Warning or
    /// higher severity.
    pub fn is_clean(&self) -> bool {
        !self.violations.iter().any(|v| v.severity.blocks())
    }

    /// Whether any violation exists, regardless of severity.
    pub fn has_violations(&self) -> bool {
        !self.violations.is_empty()
    }

    /// Whether any error-level violation exists.
    pub fn has_errors(&self) -> bool {
        self.violations
            .iter()
            .any(|v| v.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|v| v.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|v| v.severity == Severity::Warning)
            .count()
    }

    pub fn info_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|v| v.severity == Severity::Info)
            .count()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "invariant report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.violations.len() > MAX_VIOLATIONS {
            return Err(anyhow!(
                "report has {} violations, cap is {MAX_VIOLATIONS}",
                self.violations.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        for v in &self.violations {
            v.validate()?;
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "invariants: {} checked, {} violation(s) ({} error, {} warning, {} info) in {}ms\n",
            self.checked,
            self.violations.len(),
            self.error_count(),
            self.warning_count(),
            self.info_count(),
            self.duration_ms,
        )) {
            return out;
        }
        if self.truncated {
            let _ = push("  (walk truncated)\n".to_string());
        }
        if self.files_skipped > 0 {
            let _ = push(format!(
                "  {} file(s) skipped (binary or oversized)\n",
                self.files_skipped
            ));
        }
        for v in self.violations.iter().take(64) {
            if !push(format!("  {}\n", v.render())) {
                return out;
            }
        }
        if self.violations.len() > 64 {
            let _ = push(format!("  …[{} more]\n", self.violations.len() - 64));
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }
}

impl Default for InvariantReport {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// WALK CONFIG
// ============================================================================

#[derive(Debug, Clone)]
struct WalkConfig {
    max_files: usize,
    max_depth: usize,
    skip_dirs: Vec<String>,
    scope: Vec<String>,
    exclude: Vec<String>,
}

impl WalkConfig {
    fn from_invariants(invariants: &[Invariant]) -> Self {
        // Union of all scopes and excludes across invariants.
        let mut scope: Vec<String> = Vec::new();
        let mut exclude: Vec<String> = Vec::new();
        for inv in invariants {
            for s in &inv.scope {
                if !scope.contains(s) {
                    scope.push(s.clone());
                }
            }
            for e in &inv.exclude {
                if !exclude.contains(e) {
                    exclude.push(e.clone());
                }
            }
        }
        Self {
            max_files: MAX_FILES_SCANNED,
            max_depth: MAX_WALK_DEPTH,
            skip_dirs: SKIP_DIRS.iter().map(ToString::to_string).collect(),
            scope,
            exclude,
        }
    }
}

// ============================================================================
// MAIN ENTRY
// ============================================================================

/// Check every invariant in the registry against the workspace rooted
/// at `root`.
///
/// The function never mutates the workspace. It never follows
/// symlinks. It reads at most `MAX_FILE_SIZE_READ` bytes per file for
/// content checks. It is deterministic.
pub async fn check_all(reg: &InvariantRegistry, root: &Path) -> Result<InvariantReport> {
    let started = Instant::now();
    let mut report = InvariantReport::new();

    // 1. Validate the registry. Fail closed.
    if let Err(e) = reg.validate() {
        let msg = truncate_string(format!("{e:#}"), MAX_WARNING_BYTES);
        report.warnings.push(msg.clone());
        // Fail closed must be visible to `is_clean()`, which only
        // inspects violations: a warning-only report reads as clean,
        // so the consumer (agent rollback) would let the UNVERIFIED
        // writes stand. A blocking Error violation makes the
        // unchecked state unclean — as the comment above promises.
        report
            .violations
            .push(Violation::new("registry-invalid", Severity::Error, msg));
        report.checked = 0;
        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        return Ok(report);
    }

    if reg.is_empty() {
        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        return Ok(report);
    }

    report.checked = reg.len();

    // 2. Validate the workspace root.
    let canon_root = match root.canonicalize() {
        Ok(r) => r,
        Err(e) => {
            report.warnings.push(truncate_string(
                format!("workspace root invalid: {e}"),
                MAX_WARNING_BYTES,
            ));
            // Fail closed: nothing was checked; a warning-only report
            // would read as clean (see the registry branch above).
            report.violations.push(Violation::new(
                "workspace-root-invalid",
                Severity::Error,
                format!("workspace root invalid: {e}"),
            ));
            report.duration_ms = u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX);
            return Ok(report);
        }
    };
    if !canon_root.is_dir() {
        report.warnings.push(format!(
            "workspace root {} is not a directory",
            root.display()
        ));
        // Fail closed: nothing was checked (see above).
        report.violations.push(Violation::new(
            "workspace-root-invalid",
            Severity::Error,
            format!("workspace root {} is not a directory", root.display()),
        ));
        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        return Ok(report);
    }

    let mut violations: Vec<Violation> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // 3. Pre-walk invariants: FileExists, FileAbsent.
    for inv in reg.invariants() {
        match inv.kind {
            InvariantKind::FileExists => {
                for p in &inv.paths {
                    let full = match safe_join(&canon_root, p) {
                        Ok(f) => f,
                        Err(e) => {
                            warnings.push(truncate_string(
                                format!("invariant '{}': {e}", inv.id),
                                MAX_WARNING_BYTES,
                            ));
                            continue;
                        }
                    };
                    if !full.exists() && violations.len() < MAX_VIOLATIONS {
                        violations.push(
                            Violation::new(
                                &inv.id,
                                inv.severity,
                                format!("required path '{p}' does not exist"),
                            )
                            .with_file(p.clone()),
                        );
                    }
                }
            }
            InvariantKind::FileAbsent => {
                for p in &inv.paths {
                    let full = match safe_join(&canon_root, p) {
                        Ok(f) => f,
                        Err(e) => {
                            warnings.push(truncate_string(
                                format!("invariant '{}': {e}", inv.id),
                                MAX_WARNING_BYTES,
                            ));
                            continue;
                        }
                    };
                    if full.exists() && violations.len() < MAX_VIOLATIONS {
                        violations.push(
                            Violation::new(
                                &inv.id,
                                inv.severity,
                                format!("forbidden path '{p}' exists"),
                            )
                            .with_file(p.clone()),
                        );
                    }
                }
            }
            InvariantKind::FilePatternExists
            | InvariantKind::FilePatternAbsent
            | InvariantKind::MaxFileSize
            | InvariantKind::MaxDirectoryDepth
            | InvariantKind::ContentForbidden
            | InvariantKind::ContentRequired
            | InvariantKind::HeaderRequired
            | InvariantKind::ExtensionAllowlist
            | InvariantKind::ExtensionDenylist => {}
        }
    }

    // 4. Walk the workspace once.
    let walk_cfg = WalkConfig::from_invariants(reg.invariants());
    let walk_result = walk_workspace(&canon_root, &walk_cfg).await;
    let (files, files_skipped, walk_truncated, walk_warnings) = match walk_result {
        Ok(r) => r,
        Err(e) => {
            warnings.push(truncate_string(
                format!("workspace walk failed: {e:#}"),
                MAX_WARNING_BYTES,
            ));
            (Vec::new(), 0, false, Vec::new())
        }
    };
    for w in walk_warnings {
        if warnings.len() < MAX_WARNINGS {
            warnings.push(w);
        }
    }
    report.files_scanned = files.len();
    report.files_skipped = files_skipped;
    report.truncated = walk_truncated;

    // 5. Per-file invariants.
    for (rel, size) in &files {
        if violations.len() >= MAX_VIOLATIONS {
            break;
        }
        let needs_content = reg
            .invariants()
            .iter()
            .any(|inv| inv.kind.needs_content() && inv.path_matches(rel));
        let content = if needs_content {
            // Skip binary and oversized files.
            let ext = extension_of(rel);
            if is_binary_ext(ext) {
                report.files_skipped = report.files_skipped.saturating_add(1);
                None
            } else if *size > MAX_FILE_SIZE_READ {
                report.files_skipped = report.files_skipped.saturating_add(1);
                None
            } else {
                let Ok(full) = safe_join(&canon_root, rel) else {
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                };
                match read_file_bounded(&full, MAX_FILE_SIZE_READ).await {
                    Ok(bytes) => {
                        // NUL-byte probe.
                        if bytes.iter().take(8192).any(|&b| b == 0) {
                            report.files_skipped = report.files_skipped.saturating_add(1);
                            None
                        } else {
                            match String::from_utf8(bytes) {
                                Ok(s) => Some(s),
                                Err(_) => {
                                    report.files_skipped = report.files_skipped.saturating_add(1);
                                    None
                                }
                            }
                        }
                    }
                    Err(_) => {
                        report.files_skipped = report.files_skipped.saturating_add(1);
                        None
                    }
                }
            }
        } else {
            None
        };

        for inv in reg.invariants() {
            if violations.len() >= MAX_VIOLATIONS {
                break;
            }
            // Scope / exclude.
            if !inv.scope_permits(rel) || inv.exclude_forbids(rel) {
                continue;
            }
            match inv.kind {
                InvariantKind::FileExists | InvariantKind::FileAbsent => {
                    // Handled pre-walk.
                }
                InvariantKind::FilePatternExists => {
                    // Handled post-walk.
                }
                InvariantKind::FilePatternAbsent => {
                    if inv.path_matches(rel) && violations.len() < MAX_VIOLATIONS {
                        violations.push(
                            Violation::new(
                                &inv.id,
                                inv.severity,
                                format!("file '{rel}' matches forbidden pattern"),
                            )
                            .with_file(rel.clone()),
                        );
                    }
                }
                InvariantKind::MaxFileSize => {
                    if inv.path_matches(rel) {
                        if let Some(limit) = inv.max_bytes {
                            if *size > limit && violations.len() < MAX_VIOLATIONS {
                                violations.push(
                                    Violation::new(
                                        &inv.id,
                                        inv.severity,
                                        format!(
                                            "file '{rel}' is {size} bytes, exceeds limit {limit}"
                                        ),
                                    )
                                    .with_file(rel.clone()),
                                );
                            }
                        }
                    }
                }
                InvariantKind::MaxDirectoryDepth => {
                    // Handled post-walk.
                }
                InvariantKind::ContentForbidden => {
                    if !inv.path_matches(rel) {
                        continue;
                    }
                    if let (Some(content), Some(pat)) = (&content, &inv.pattern) {
                        for (i, line) in content.lines().enumerate() {
                            if violations.len() >= MAX_VIOLATIONS {
                                break;
                            }
                            if line.contains(pat) {
                                violations.push(
                                    Violation::new(
                                        &inv.id,
                                        inv.severity,
                                        format!(
                                            "line contains forbidden pattern '{}'",
                                            truncate_string(pat.clone(), 64)
                                        ),
                                    )
                                    .with_file(rel.clone())
                                    .with_line(u32::try_from(i + 1).unwrap_or(u32::MAX)),
                                );
                            }
                        }
                    }
                }
                InvariantKind::ContentRequired => {
                    if !inv.path_matches(rel) {
                        continue;
                    }
                    if let (Some(content), Some(pat)) = (&content, &inv.pattern) {
                        if !content.contains(pat) && violations.len() < MAX_VIOLATIONS {
                            violations.push(
                                Violation::new(
                                    &inv.id,
                                    inv.severity,
                                    format!(
                                        "file does not contain required pattern '{}'",
                                        truncate_string(pat.clone(), 64)
                                    ),
                                )
                                .with_file(rel.clone()),
                            );
                        }
                    }
                }
                InvariantKind::HeaderRequired => {
                    if !inv.path_matches(rel) {
                        continue;
                    }
                    if let (Some(content), Some(pat)) = (&content, &inv.pattern) {
                        let trimmed = content.trim_start();
                        if !trimmed.starts_with(pat) && violations.len() < MAX_VIOLATIONS {
                            violations.push(
                                Violation::new(
                                    &inv.id,
                                    inv.severity,
                                    format!(
                                        "file does not start with required header '{}'",
                                        truncate_string(pat.clone(), 64)
                                    ),
                                )
                                .with_file(rel.clone()),
                            );
                        }
                    }
                }
                InvariantKind::ExtensionAllowlist => {
                    if !inv.path_matches(rel) {
                        continue;
                    }
                    let ext = extension_of(rel);
                    if !ext.is_empty()
                        && !inv.extensions.iter().any(|e| e == ext)
                        && violations.len() < MAX_VIOLATIONS
                    {
                        violations.push(
                            Violation::new(
                                &inv.id,
                                inv.severity,
                                format!("extension '{ext}' is not in the allowlist"),
                            )
                            .with_file(rel.clone()),
                        );
                    }
                }
                InvariantKind::ExtensionDenylist => {
                    if !inv.path_matches(rel) {
                        continue;
                    }
                    let ext = extension_of(rel);
                    // Case-insensitive DENY: Windows aliases file
                    // identity by case (NTFS default) — "evil.EXE" IS
                    // "evil.exe" there, so a case-sensitive compare
                    // would miss the alias: the same file-identity rule
                    // `extension_of` already folds trailing dots/spaces
                    // for. The allowlist above stays case-sensitive on
                    // purpose: a case mismatch there yields a violation
                    // (fail-closed noise, accepted per the fold's
                    // doctrine) and ".RS" is genuinely not ".rs" on
                    // Unix.
                    if !ext.is_empty()
                        && inv.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
                        && violations.len() < MAX_VIOLATIONS
                    {
                        violations.push(
                            Violation::new(
                                &inv.id,
                                inv.severity,
                                format!("extension '{ext}' is forbidden"),
                            )
                            .with_file(rel.clone()),
                        );
                    }
                }
            }
        }
    }

    // 6. Post-walk invariants: FilePatternExists, MaxDirectoryDepth.
    for inv in reg.invariants() {
        if violations.len() >= MAX_VIOLATIONS {
            break;
        }
        match inv.kind {
            InvariantKind::FilePatternExists => {
                if let Some(g) = &inv.path_glob {
                    let any = files.iter().any(|(rel, _)| glob_match(g, rel));
                    if !any && violations.len() < MAX_VIOLATIONS {
                        violations.push(Violation::new(
                            &inv.id,
                            inv.severity,
                            format!("no file matches required pattern '{g}'"),
                        ));
                    }
                }
            }
            InvariantKind::MaxDirectoryDepth => {
                if let Some(limit) = inv.max_depth {
                    let mut max_seen = 0usize;
                    for (rel, _) in &files {
                        let depth = rel.split('/').filter(|s| !s.is_empty()).count();
                        if depth > max_seen {
                            max_seen = depth;
                        }
                    }
                    if max_seen > limit && violations.len() < MAX_VIOLATIONS {
                        violations.push(Violation::new(
                            &inv.id,
                            inv.severity,
                            format!("workspace depth {max_seen} exceeds limit {limit}"),
                        ));
                    }
                }
            }
            InvariantKind::FileExists
            | InvariantKind::FileAbsent
            | InvariantKind::FilePatternAbsent
            | InvariantKind::MaxFileSize
            | InvariantKind::ContentForbidden
            | InvariantKind::ContentRequired
            | InvariantKind::HeaderRequired
            | InvariantKind::ExtensionAllowlist
            | InvariantKind::ExtensionDenylist => {}
        }
    }

    // 7. Deterministic ordering.
    violations.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    violations.truncate(MAX_VIOLATIONS);

    report.violations = violations;
    report.warnings = warnings;
    report.duration_ms =
        u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

    if let Err(e) = report.validate() {
        debug!("invariant report failed validation: {e:#}");
        report.violations.truncate(MAX_VIOLATIONS);
        report.warnings.truncate(MAX_WARNINGS);
    }

    Ok(report)
}

// ============================================================================
// WALKER
// ============================================================================

/// Walk the workspace, returning `(files, files_skipped, truncated,
/// warnings)`. Files are `(relative_path, size_bytes)`. Relative
/// paths always use forward slashes.
async fn walk_workspace(
    root: &Path,
    cfg: &WalkConfig,
) -> Result<(Vec<(String, u64)>, usize, bool, Vec<String>)> {
    let root_owned = root.to_path_buf();
    let cfg_owned = cfg.clone();

    let joined = tokio::task::spawn_blocking(move || -> WalkOutcome {
        walk_workspace_sync(&root_owned, &cfg_owned)
    })
    .await
    .map_err(|e| anyhow!("walk join: {e}"))?;

    Ok((
        joined.files,
        joined.files_skipped,
        joined.truncated,
        joined.warnings,
    ))
}

struct WalkOutcome {
    files: Vec<(String, u64)>,
    files_skipped: usize,
    truncated: bool,
    warnings: Vec<String>,
}

fn walk_workspace_sync(root: &Path, cfg: &WalkConfig) -> WalkOutcome {
    use std::collections::BTreeSet;

    let mut files: Vec<(String, u64)> = Vec::new();
    let mut files_skipped = 0usize;
    let mut truncated = false;
    let mut warnings: Vec<String> = Vec::new();

    // (absolute dir, depth, relative dir)
    let mut stack: Vec<(PathBuf, usize, String)> = Vec::new();

    // Push initial scope.
    if cfg.scope.is_empty() {
        stack.push((root.to_path_buf(), 0, String::new()));
    } else {
        for s in &cfg.scope {
            let full = match safe_join(root, s) {
                Ok(f) => f,
                Err(e) => {
                    warnings.push(truncate_string(
                        format!("scope '{s}': {e}"),
                        MAX_WARNING_BYTES,
                    ));
                    continue;
                }
            };
            if full.is_dir() {
                stack.push((full, 1, s.clone()));
            } else {
                warnings.push(truncate_string(
                    format!("scope '{s}' is not a directory"),
                    MAX_WARNING_BYTES,
                ));
            }
        }
    }

    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    while let Some((dir, depth, rel_dir)) = stack.pop() {
        if truncated {
            break;
        }
        if depth > cfg.max_depth {
            continue;
        }
        if !visited_dirs.insert(dir.clone()) {
            continue;
        }

        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };

        for entry in rd.flatten() {
            if files.len() >= cfg.max_files {
                truncated = true;
                break;
            }

            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };

            let Ok(ft) = entry.file_type() else { continue };

            // Never follow symlinks.
            if ft.is_symlink() {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }

            if ft.is_dir() {
                if cfg.skip_dirs.iter().any(|d| d == &name) {
                    continue;
                }
                if cfg
                    .exclude
                    .iter()
                    .any(|e| rel == *e || rel.starts_with(&format!("{e}/")))
                {
                    continue;
                }
                stack.push((path, depth.saturating_add(1), rel));
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            files.push((rel, size));
        }
    }

    // Sort by relative path for determinism.
    files.sort_by(|a, b| a.0.cmp(&b.0));
    WalkOutcome {
        files,
        files_skipped,
        truncated,
        warnings,
    }
}

// ============================================================================
// FILE READ
// ============================================================================

async fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let metadata = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("metadata {}", path.display()))?;
    if metadata.len() > max_bytes {
        return Err(anyhow!(
            "file {} exceeds {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("read {}", path.display()))?;
    Ok(bytes)
}

// ============================================================================
// ATOMIC WRITE
// ============================================================================
//
// `temp_path` and `fsync_dir` used to live here. Both were reachable only
// from this module's own `write_atomic`, which now delegates to
// `checkpoint::write_atomic`, so they were removed rather than left as
// dead code.

/// Write `content` to `path` atomically — delegates to the canonical one.
///
/// This body was rule-for-rule identical to
/// `checkpoint::write_atomic`: a normalised comparison showed zero lines
/// unique to either side. Identical copies are still two policies, because
/// the next edit lands in one of them — which is exactly what happened in
/// this family: the temp-name collision was found and fixed in `edit.rs`
/// while `tools.rs` kept the bug.
///
/// The local `temp_path` and `fsync_dir` helpers went with it. They had no
/// other reader (`temp_path` was referenced only from this body and from
/// its own test), so keeping them would have been `dead_code` under
/// `-D warnings`. The randomised-temp-path property they pinned is
/// asserted for the canonical helper by `checkpoint::temp_path_is_randomized`,
/// so no coverage is lost.
///
/// UNVERIFIED — no test run.
async fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
    crate::checkpoint::write_atomic(path, content).await
}

// ============================================================================
// GLOB MATCHER
// ============================================================================

/// Match a glob pattern against a forward-slash path.
///
/// Semantics:
///   * `*` matches zero or more characters except `/`,
///   * `?` matches exactly one character except `/`,
///   * `**` as a full segment matches zero or more full path segments,
///   * any other character matches itself.
///
/// Bounded by `MAX_GLOB_STEPS` to prevent exponential blowup.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let t_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut budget = MAX_GLOB_STEPS;
    match_segments(&p_segs, 0, &t_segs, 0, &mut budget)
}

fn match_segments(p: &[&str], pi: usize, t: &[&str], ti: usize, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);

    if pi == p.len() {
        return ti == t.len();
    }
    if p[pi] == "**" {
        for k in ti..=t.len() {
            if match_segments(p, pi + 1, t, k, budget) {
                return true;
            }
        }
        return false;
    }
    if ti == t.len() {
        return false;
    }
    if !match_segment(p[pi], t[ti], budget) {
        return false;
    }
    match_segments(p, pi + 1, t, ti + 1, budget)
}

fn match_segment(pattern: &str, text: &str, budget: &mut u32) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    match_chars(&p, 0, &t, 0, budget)
}

fn match_chars(p: &[char], pi: usize, t: &[char], ti: usize, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);

    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if match_chars(p, pi + 1, t, k, budget) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            match_chars(p, pi + 1, t, ti + 1, budget)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            match_chars(p, pi + 1, t, ti + 1, budget)
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Relative-path validation — delegates to the canonical rule set.
///
/// **Single canonical boundary (P0 §2.2).** This was a second, hand-kept
/// copy of the ladder. A rule-by-rule comparison against
/// `plan::validate_rel_path` showed the two are the same ladder with one
/// difference: `plan` additionally refuses a bare newline or carriage
/// return (`path.contains('\n') || path.contains('\r')`), which this copy
/// did not. Everything else — length cap, NUL, absolute, UNC,
/// extended-length, drive letter, `..`, tilde-on-any-component,
/// reserved device names — is present in both, and both cap at 4096
/// bytes (`MAX_PATH_BYTES` here, `MAX_STEP_DETAIL_BYTES` there, same
/// value).
///
/// So `plan` is strictly stronger, not merely different, and delegating
/// can only ever refuse more: a newline in a path is a log-injection and
/// downstream-tool-confusion vector, which is the same reason
/// `tools::safe_join` refuses control characters.
///
/// `task_graph::validate_rel_path` was already a forwarder to
/// `plan::validate_rel_path`; this makes the module agree with it
/// instead of carrying the third opinion. Net effect on every call site:
/// **strictly more refusals**, never fewer.
fn validate_rel_path(path: &str) -> Result<(), &'static str> {
    crate::plan::validate_rel_path(path)
}

/// Resolve `rel` under `root`, refusing anything that escapes.
///
/// **Single canonical boundary (P0 §2.2, one-pass V5).** This used to
/// be a third hand-rolled copy of the containment loop, next to
/// `tools::safe_join` and `checkpoint::safe_join`. Two lexical copies of
/// a security boundary is one too many: they drift, and the weaker one
/// is the one that gets audited as if it were the real thing.
///
/// It now delegates to `crate::tools::safe_join`, which is the boundary
/// the desktop IPC commands and 47 other call sites already use. The
/// invariants-specific lexical rules run FIRST, because they are
/// strictly broader than the canonical set in one place:
///
///   * `validate_rel_path` refuses a tilde on **any** component
///     (`~/x`, `a/~/b`, `~backup`). The canonical helper only refuses a
///     *leading* `~`. Narrowing that would be a regression here, so it
///     stays in front of the delegation rather than being widened into
///     the shared helper — widening the shared helper would change the
///     behaviour of every other caller, which is not this change's job.
///   * `validate_rel_path` (which now forwards to
///     `plan::validate_rel_path`) owns the length cap, the NUL check, the
///     newline refusal and the reserved-device-name check. The canonical
///     helper covers the last three as well; keeping the call means a
///     divergence shows up as a refusal, never as a silent accept.
///
/// Net effect on this path: **strictly more refusals**, never fewer.
/// `tools::safe_join` additionally rejects control characters anywhere
/// in the path and dot-only components of two or more characters
/// (`...`, `....`), neither of which this copy rejected. Containment is
/// still verified twice — once by the canonical helper, once by its
/// defense-in-depth `starts_with(root)` check.
fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel).map_err(|e| anyhow!("{e}"))?;
    crate::tools::safe_join(root, rel)
}

fn extension_of(path: &str) -> &str {
    // Windows strips trailing dots and spaces during path
    // normalization, so a request for "evil.exe." names the same file
    // as "evil.exe". Fold them away before taking the final segment,
    // or the denylist misses the alias (the same rule
    // `tools::safe_join` enforces at join time). On Unix the folded
    // name is a distinct, inert file; a false deny hit is fail-closed
    // and acceptable.
    let path = path.trim_end_matches(&['.', ' '][..]);
    match path.rsplit('.').next() {
        Some(ext) if !ext.contains('/') && ext != path => ext,
        _ => "",
    }
}

fn is_binary_ext(ext: &str) -> bool {
    let lower = ext.to_ascii_lowercase();
    BINARY_EXT.iter().any(|e| *e == lower)
}

fn normalize_extension(e: &str) -> String {
    let trimmed = e.trim().trim_start_matches('.').to_ascii_lowercase();
    trimmed
}

fn is_valid_extension(e: &str) -> bool {
    !e.is_empty() && e.len() <= 32 && e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let cut = char_boundary_floor(&s, max);
    s.truncate(cut);
    s
}

/// Return the largest index `i <= target` such that `s.is_char_boundary(i)`.
///
/// `String::truncate` panics on a non-boundary index; every direct
/// truncation in this module must go through this helper first.
fn char_boundary_floor(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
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

    // ------------------------------------------------------------------
    // Severity
    // ------------------------------------------------------------------

    #[test]
    fn severity_labels() {
        assert_eq!(Severity::Info.label(), "info");
        assert_eq!(Severity::Warning.label(), "warning");
        assert_eq!(Severity::Error.label(), "error");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Error > Severity::Warning);
        assert!(Severity::Warning > Severity::Info);
    }

    #[test]
    fn severity_parse() {
        assert_eq!(Severity::parse("ERROR"), Severity::Error);
        assert_eq!(Severity::parse("warning"), Severity::Warning);
        assert_eq!(Severity::parse("info"), Severity::Info);
        assert_eq!(Severity::parse("garbage"), Severity::Warning);
    }

    #[test]
    fn severity_blocks() {
        assert!(Severity::Warning.blocks());
        assert!(Severity::Error.blocks());
        assert!(!Severity::Info.blocks());
    }

    #[test]
    fn severity_default_is_warning() {
        assert_eq!(Severity::default(), Severity::Warning);
    }

    // ------------------------------------------------------------------
    // InvariantKind
    // ------------------------------------------------------------------

    #[test]
    fn kind_labels() {
        assert_eq!(InvariantKind::ContentForbidden.label(), "content_forbidden");
        assert_eq!(InvariantKind::FileExists.label(), "file_exists");
        assert_eq!(
            InvariantKind::MaxDirectoryDepth.label(),
            "max_directory_depth"
        );
    }

    #[test]
    fn kind_parse_roundtrip() {
        for k in [
            InvariantKind::FileExists,
            InvariantKind::FileAbsent,
            InvariantKind::FilePatternExists,
            InvariantKind::FilePatternAbsent,
            InvariantKind::MaxFileSize,
            InvariantKind::MaxDirectoryDepth,
            InvariantKind::ContentForbidden,
            InvariantKind::ContentRequired,
            InvariantKind::HeaderRequired,
            InvariantKind::ExtensionAllowlist,
            InvariantKind::ExtensionDenylist,
        ] {
            assert_eq!(InvariantKind::parse(k.label()), k);
        }
    }

    #[test]
    fn kind_needs_walk() {
        assert!(!InvariantKind::FileExists.needs_walk());
        assert!(!InvariantKind::FileAbsent.needs_walk());
        assert!(InvariantKind::ContentForbidden.needs_walk());
        assert!(InvariantKind::MaxDirectoryDepth.needs_walk());
    }

    #[test]
    fn kind_needs_content() {
        assert!(InvariantKind::ContentForbidden.needs_content());
        assert!(InvariantKind::ContentRequired.needs_content());
        assert!(InvariantKind::HeaderRequired.needs_content());
        assert!(!InvariantKind::FilePatternAbsent.needs_content());
        assert!(!InvariantKind::MaxFileSize.needs_content());
    }

    // ------------------------------------------------------------------
    // Glob matching
    // ------------------------------------------------------------------

    #[test]
    fn glob_star_matches_single_segment() {
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/sub/a.rs"));
    }

    #[test]
    fn glob_double_star_matches_any_depth() {
        assert!(glob_match("src/**/*.rs", "src/a.rs"));
        assert!(glob_match("src/**/*.rs", "src/sub/a.rs"));
        assert!(glob_match("src/**/*.rs", "src/a/b/c/a.rs"));
    }

    #[test]
    fn glob_double_star_alone_matches_everything() {
        assert!(glob_match("**", "a"));
        assert!(glob_match("**", "a/b"));
        assert!(glob_match("**", "a/b/c"));
    }

    #[test]
    fn glob_double_star_at_start_matches_any_prefix() {
        assert!(glob_match("**/*.rs", "a.rs"));
        assert!(glob_match("**/*.rs", "a/b.rs"));
        assert!(glob_match("**/*.rs", "a/b/c.rs"));
    }

    #[test]
    fn glob_question_matches_one() {
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
    }

    #[test]
    fn glob_exact_match() {
        assert!(glob_match("src/a.rs", "src/a.rs"));
        assert!(!glob_match("src/a.rs", "src/b.rs"));
    }

    #[test]
    fn glob_bounded() {
        let pattern = "**/**/**/**/**/**/**/**/**/**";
        let path = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t";
        let _ = glob_match(pattern, path);
    }

    // ------------------------------------------------------------------
    // Invariant validation
    // ------------------------------------------------------------------

    #[test]
    fn invariant_new_and_validate() {
        let inv = Invariant::new(
            "no-todo",
            InvariantKind::ContentForbidden,
            "No TODO markers",
        )
        .with_path_glob("src/**/*.rs")
        .with_pattern("TODO");
        assert!(inv.validate().is_ok());
    }

    #[test]
    fn invariant_rejects_empty_id() {
        let inv = Invariant::new("", InvariantKind::FileExists, "x");
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_missing_pattern_for_content() {
        let inv =
            Invariant::new("x", InvariantKind::ContentForbidden, "x").with_path_glob("src/**");
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_missing_max_bytes() {
        let inv = Invariant::new("x", InvariantKind::MaxFileSize, "x").with_path_glob("**");
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_absolute_glob() {
        let inv =
            Invariant::new("x", InvariantKind::FilePatternAbsent, "x").with_path_glob("/etc/**");
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_traversal_in_glob() {
        let inv = Invariant::new("x", InvariantKind::FilePatternAbsent, "x")
            .with_path_glob("src/../../etc/**");
        assert!(inv.validate().is_err());
    }

    /// **The backslash-traversal regression test.**
    ///
    /// A `..` introduced via a backslash separator must be caught by
    /// the same normalization `validate_rel_path` uses.
    #[test]
    fn invariant_rejects_backslash_traversal_in_glob() {
        let inv = Invariant::new("x", InvariantKind::FilePatternAbsent, "x")
            .with_path_glob("src\\..\\..\\etc\\**");
        assert!(
            inv.validate().is_err(),
            "a backslash-introduced traversal must be refused"
        );
    }

    /// **The misleading-comment regression test.**
    ///
    /// `with_extension("file/txt")` accepts the string at builder
    /// time; `validate` is what refuses it.
    #[test]
    fn invariant_with_extension_accepts_and_validate_refuses() {
        let inv = Invariant::new("x", InvariantKind::ExtensionAllowlist, "x")
            .with_path_glob("**")
            .with_extension("rs")
            .with_extension("file/txt"); // invalid
                                         // The builder added the invalid extension (it is non-empty
                                         // and non-duplicate); `validate` is what refuses it.
        assert!(
            inv.extensions.iter().any(|e| e == "file/txt"),
            "the builder accepts any non-empty string"
        );
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_drive_letter_path() {
        let inv = Invariant::new("x", InvariantKind::FileExists, "x").with_path("C:\\Windows");
        assert!(inv.validate().is_err());
    }

    #[test]
    fn invariant_rejects_reserved_windows_name() {
        let inv = Invariant::new("x", InvariantKind::FileExists, "x").with_path("src/CON");
        assert!(inv.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Registry
    // ------------------------------------------------------------------

    #[test]
    fn registry_add_and_validate() {
        let mut reg = InvariantRegistry::new();
        reg.add(Invariant::new("a", InvariantKind::FileExists, "x").with_path("README.md"))
            .unwrap();
        assert_eq!(reg.len(), 1);
        assert!(reg.validate().is_ok());
    }

    #[test]
    fn registry_rejects_duplicates() {
        let mut reg = InvariantRegistry::new();
        reg.add(Invariant::new("a", InvariantKind::FileExists, "x").with_path("README.md"))
            .unwrap();
        let r = reg.add(Invariant::new("a", InvariantKind::FileExists, "y").with_path("LICENSE"));
        assert!(r.is_err());
    }

    #[test]
    fn registry_respects_capacity() {
        let mut reg = InvariantRegistry::with_capacity(2);
        reg.add(Invariant::new("a", InvariantKind::FileExists, "x").with_path("a"))
            .unwrap();
        reg.add(Invariant::new("b", InvariantKind::FileExists, "x").with_path("b"))
            .unwrap();
        let r = reg.add(Invariant::new("c", InvariantKind::FileExists, "x").with_path("c"));
        assert!(r.is_err());
    }

    #[test]
    fn registry_upsert_replaces() {
        let mut reg = InvariantRegistry::new();
        reg.upsert(Invariant::new("a", InvariantKind::FileExists, "x").with_path("a"))
            .unwrap();
        reg.upsert(Invariant::new("a", InvariantKind::FileExists, "y").with_path("b"))
            .unwrap();
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.get("a").unwrap().description, "y");
    }

    #[test]
    fn registry_builder_chain() {
        let reg = InvariantRegistry::new()
            .with(Invariant::new("a", InvariantKind::FileExists, "x").with_path("a"))
            .with(Invariant::new("b", InvariantKind::FileExists, "y").with_path("b"));
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn registry_remove() {
        let mut reg = InvariantRegistry::new();
        reg.add(Invariant::new("a", InvariantKind::FileExists, "x").with_path("a"))
            .unwrap();
        assert!(reg.remove("a").is_some());
        assert!(reg.is_empty());
    }

    // ------------------------------------------------------------------
    // TOML
    // ------------------------------------------------------------------

    #[test]
    fn load_toml_simple() {
        let s = r#"
            [[invariant]]
            id = "readme-exists"
            kind = "file_exists"
            description = "README.md must exist"
            severity = "error"
            paths = ["README.md"]

            [[invariant]]
            id = "no-todo"
            kind = "content_forbidden"
            description = "No TODO markers in source"
            severity = "warning"
            path_glob = "src/**/*.rs"
            pattern = "TODO"
        "#;
        let reg = InvariantRegistry::load_from_toml_str(s).unwrap();
        assert_eq!(reg.len(), 2);
        assert!(reg.get("readme-exists").is_some());
        assert!(reg.get("no-todo").is_some());
    }

    #[test]
    fn toml_round_trip() {
        let reg = InvariantRegistry::new()
            .with(
                Invariant::new("a", InvariantKind::FileExists, "x")
                    .with_path("README.md")
                    .with_severity(Severity::Error),
            )
            .with(
                Invariant::new("b", InvariantKind::ContentForbidden, "y")
                    .with_path_glob("src/**")
                    .with_pattern("TODO")
                    .with_severity(Severity::Warning),
            );
        let s = reg.to_toml_string().unwrap();
        let reg2 = InvariantRegistry::load_from_toml_str(&s).unwrap();
        assert_eq!(reg2.len(), 2);
        assert_eq!(reg2.get("a").unwrap().severity, Severity::Error);
    }

    /// **The file-size-cap regression test.**
    ///
    /// `load_from_toml_file` must refuse a file that exceeds
    /// `MAX_REGISTRY_FILE_BYTES` before reading it.
    #[test]
    fn load_from_toml_file_rejects_oversized() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invariants.toml");
        // Create a file that is larger than the cap. We use a
        // sparse file via `set_len` so we do not actually write
        // 16 MiB to disk.
        {
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(MAX_REGISTRY_FILE_BYTES + 1).unwrap();
        }
        let r = InvariantRegistry::load_from_toml_file(&path);
        assert!(r.is_err(), "an oversized registry must be refused");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("exceeds") && msg.contains("bytes"),
            "error should name the size bound: {msg}"
        );
    }

    #[tokio::test]
    async fn load_from_toml_file_async_rejects_oversized() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invariants.toml");
        {
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(MAX_REGISTRY_FILE_BYTES + 1).unwrap();
        }
        let r = InvariantRegistry::load_from_toml_file_async(&path).await;
        assert!(r.is_err(), "an oversized registry must be refused");
    }

    // ------------------------------------------------------------------
    // save_toml — atomic write regression suite
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn save_toml_round_trips() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invariants.toml");
        let reg = InvariantRegistry::new().with(
            Invariant::new("a", InvariantKind::FileExists, "x")
                .with_path("README.md")
                .with_severity(Severity::Error),
        );
        reg.save_toml(&path).await.unwrap();
        let loaded = InvariantRegistry::load_from_toml_file(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get("a").unwrap().severity, Severity::Error);
    }

    #[tokio::test]
    async fn save_toml_leaves_no_tmp_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invariants.toml");
        let reg = InvariantRegistry::new()
            .with(Invariant::new("a", InvariantKind::FileExists, "x").with_path("README.md"));
        reg.save_toml(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1, "only the destination file should remain");
    }

    #[tokio::test]
    async fn concurrent_save_toml_do_not_interleave() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invariants.toml");

        let reg_a = InvariantRegistry::new()
            .with(Invariant::new("alpha", InvariantKind::FileExists, "A").with_path("a.txt"));
        let reg_b = InvariantRegistry::new()
            .with(Invariant::new("bravo", InvariantKind::FileExists, "B").with_path("b.txt"));

        let p1 = path.clone();
        let p2 = path.clone();
        let h1 = tokio::spawn(async move { reg_a.save_toml(&p1).await });
        let h2 = tokio::spawn(async move { reg_b.save_toml(&p2).await });
        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();

        let bytes = tokio::fs::read(&path).await.unwrap();
        let s = String::from_utf8(bytes).expect("destination must be valid UTF-8");
        let loaded = InvariantRegistry::load_from_toml_str(&s)
            .expect("destination must parse as valid TOML");
        assert_eq!(loaded.len(), 1);
        let id = loaded.invariants()[0].id.as_str();
        assert!(
            id == "alpha" || id == "bravo",
            "destination must contain exactly one payload, got id={id}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_toml_refuses_symlink_target() {
        let dir = tempdir().unwrap();
        let real_dir = tempdir().unwrap();
        let real = real_dir.path().join("real.toml");
        std::fs::write(&real, "original").unwrap();
        let link = dir.path().join("invariants.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let reg = InvariantRegistry::new()
            .with(Invariant::new("a", InvariantKind::FileExists, "x").with_path("README.md"));
        let r = reg.save_toml(&link).await;
        assert!(r.is_err(), "save_toml must refuse a symlinked target");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "original");
    }

    // ------------------------------------------------------------------
    // check_all: FileExists / FileAbsent
    // ------------------------------------------------------------------
    //
    // (`temp_path_is_randomized` was removed with this module's private
    // `temp_path` helper. The identical property is asserted for the
    // canonical helper by `checkpoint::temp_path_is_randomized`.)

    #[tokio::test]
    async fn check_file_exists_passes() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "hi").unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("readme", InvariantKind::FileExists, "x").with_path("README.md"));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
        assert_eq!(r.checked, 1);
    }

    #[tokio::test]
    async fn check_file_exists_fails() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("readme", InvariantKind::FileExists, "x").with_path("README.md"));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert_eq!(r.violations.len(), 1);
        assert_eq!(r.violations[0].id, "readme");
    }

    #[tokio::test]
    async fn check_file_absent_passes() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("no-secret", InvariantKind::FileAbsent, "x").with_path(".env"));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn check_file_absent_fails() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "secret").unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("no-secret", InvariantKind::FileAbsent, "x").with_path(".env"));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert_eq!(r.violations.len(), 1);
    }

    // ------------------------------------------------------------------
    // check_all: ContentForbidden
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn content_forbidden_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/a.rs"),
            "fn main() {\n    // TODO: fix this\n}\n",
        )
        .unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("no-todo", InvariantKind::ContentForbidden, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("TODO"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert_eq!(r.violations.len(), 1);
        assert_eq!(r.violations[0].line, Some(2));
    }

    #[tokio::test]
    async fn content_forbidden_passes_clean() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "fn main() {}\n").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("no-todo", InvariantKind::ContentForbidden, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("TODO"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    // ------------------------------------------------------------------
    // check_all: ContentRequired
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn content_required_detects_missing() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "fn main() {}\n").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("copyright", InvariantKind::ContentRequired, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("Copyright"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert_eq!(r.violations.len(), 1);
    }

    #[tokio::test]
    async fn content_required_passes_when_present() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/a.rs"),
            "// Copyright (c) Milo\nfn main() {}\n",
        )
        .unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("copyright", InvariantKind::ContentRequired, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("Copyright"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    // ------------------------------------------------------------------
    // check_all: HeaderRequired
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn header_required_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "fn main() {}\n").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("hdr", InvariantKind::HeaderRequired, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("// Copyright"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    #[tokio::test]
    async fn header_required_passes_with_leading_whitespace() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/a.rs"),
            "\n\n// Copyright (c) Milo\nfn main() {}\n",
        )
        .unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("hdr", InvariantKind::HeaderRequired, "x")
                .with_path_glob("src/**/*.rs")
                .with_pattern("// Copyright"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    // ------------------------------------------------------------------
    // check_all: FilePatternExists / Absent
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn file_pattern_exists_passes() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("has-rs", InvariantKind::FilePatternExists, "x")
                .with_path_glob("src/**/*.rs"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn file_pattern_exists_fails() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("has-rs", InvariantKind::FilePatternExists, "x")
                .with_path_glob("src/**/*.rs"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    #[tokio::test]
    async fn file_pattern_absent_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.tmp"), "x").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("no-tmp", InvariantKind::FilePatternAbsent, "x")
                .with_path_glob("**/*.tmp"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert_eq!(r.violations.len(), 1);
    }

    // ------------------------------------------------------------------
    // check_all: MaxFileSize
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn max_file_size_passes() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "small").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("size", InvariantKind::MaxFileSize, "x")
                .with_path_glob("src/**")
                .with_max_bytes(1024),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn max_file_size_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "x".repeat(2048)).unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("size", InvariantKind::MaxFileSize, "x")
                .with_path_glob("src/**")
                .with_max_bytes(1024),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    // ------------------------------------------------------------------
    // check_all: MaxDirectoryDepth
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn max_directory_depth_passes() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
        std::fs::write(dir.path().join("a/b/c/file.txt"), "x").unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("depth", InvariantKind::MaxDirectoryDepth, "x").with_max_depth(8));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn max_directory_depth_detects() {
        let dir = tempdir().unwrap();
        let mut p = dir.path().to_path_buf();
        for i in 0..12 {
            p = p.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("file.txt"), "x").unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("depth", InvariantKind::MaxDirectoryDepth, "x").with_max_depth(5));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    // ------------------------------------------------------------------
    // check_all: ExtensionAllowlist / Denylist
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn extension_allowlist_passes() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "x").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("only-rs", InvariantKind::ExtensionAllowlist, "x")
                .with_path_glob("src/**")
                .with_extension("rs"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn extension_allowlist_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.py"), "x").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("only-rs", InvariantKind::ExtensionAllowlist, "x")
                .with_path_glob("src/**")
                .with_extension("rs"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    #[tokio::test]
    async fn extension_denylist_detects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.tmp"), "x").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("no-tmp", InvariantKind::ExtensionDenylist, "x")
                .with_path_glob("src/**")
                .with_extension("tmp"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    // ------------------------------------------------------------------
    // Skip directories
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn walker_skips_git_and_target() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::create_dir_all(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join(".git/a.tmp"), "x").unwrap();
        std::fs::write(dir.path().join("target/b.tmp"), "x").unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/c.tmp"), "x").unwrap();

        let reg = InvariantRegistry::new().with(
            Invariant::new("no-tmp", InvariantKind::FilePatternAbsent, "x")
                .with_path_glob("**/*.tmp"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert_eq!(r.violations.len(), 1);
        assert!(r.violations[0].file.as_deref().unwrap().contains("src/"));
    }

    // ------------------------------------------------------------------
    // Excluded paths
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn invariant_exclude_works() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("generated")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "TODO").unwrap();
        std::fs::write(dir.path().join("generated/b.rs"), "TODO").unwrap();

        let reg = InvariantRegistry::new().with(
            Invariant::new("no-todo", InvariantKind::ContentForbidden, "x")
                .with_path_glob("**/*.rs")
                .with_pattern("TODO")
                .with_exclude("generated"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert_eq!(r.violations.len(), 1);
    }

    // ------------------------------------------------------------------
    // Empty registry
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn empty_registry_is_clean() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new();
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
        assert_eq!(r.checked, 0);
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn check_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.rs"), "TODO").unwrap();
        std::fs::write(dir.path().join("src/b.rs"), "TODO").unwrap();

        let reg = InvariantRegistry::new().with(
            Invariant::new("no-todo", InvariantKind::ContentForbidden, "x")
                .with_path_glob("src/**")
                .with_pattern("TODO"),
        );
        let r1 = check_all(&reg, dir.path()).await.unwrap();
        let r2 = check_all(&reg, dir.path()).await.unwrap();
        assert_eq!(r1.violations.len(), r2.violations.len());
        for (a, b) in r1.violations.iter().zip(r2.violations.iter()) {
            assert_eq!(a.file, b.file);
            assert_eq!(a.line, b.line);
        }
    }

    // ------------------------------------------------------------------
    // Validation rejection
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn invalid_registry_returns_warning() {
        let dir = tempdir().unwrap();
        let mut reg = InvariantRegistry::new();
        reg.invariants
            .push(Invariant::new("a", InvariantKind::FileExists, "x").with_path("a"));
        reg.invariants
            .push(Invariant::new("a", InvariantKind::FileExists, "y").with_path("b"));
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.warnings.is_empty());
        // Fail closed: an invalid registry means NOTHING was checked,
        // so the report must not read as clean — the consumer
        // (agent.rs) rolls back unverified writes on `!is_clean()`.
        assert!(!r.is_clean());
    }

    #[tokio::test]
    async fn missing_workspace_root_is_unclean() {
        // Fail closed for the root checks too: when the workspace root
        // cannot even be canonicalized, nothing was verified and the
        // report must not read as clean.
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new()
            .with(Invariant::new("x", InvariantKind::FileExists, "x").with_path("a"));
        let r = check_all(&reg, &dir.path().join("missing-root"))
            .await
            .unwrap();
        assert!(!r.warnings.is_empty());
        assert!(!r.is_clean());
    }

    // ------------------------------------------------------------------
    // Severity handling
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn info_severity_does_not_block() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("info-check", InvariantKind::FileExists, "x")
                .with_path("missing")
                .with_severity(Severity::Info),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(r.is_clean());
        assert!(r.has_violations());
    }

    #[tokio::test]
    async fn warning_severity_blocks() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("warn-check", InvariantKind::FileExists, "x")
                .with_path("missing")
                .with_severity(Severity::Warning),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
    }

    #[tokio::test]
    async fn error_severity_blocks() {
        let dir = tempdir().unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("err-check", InvariantKind::FileExists, "x")
                .with_path("missing")
                .with_severity(Severity::Error),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(!r.is_clean());
        assert!(r.has_errors());
        assert_eq!(r.error_count(), 1);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn invariant_serde_round_trip() {
        let inv = Invariant::new("a", InvariantKind::ContentForbidden, "x")
            .with_path_glob("src/**")
            .with_pattern("TODO")
            .with_severity(Severity::Error);
        let j = serde_json::to_string(&inv).unwrap();
        let back: Invariant = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, inv.id);
        assert_eq!(back.severity, inv.severity);
        assert_eq!(back.pattern, inv.pattern);
    }

    #[test]
    fn invariant_denies_unknown_fields() {
        let j = r#"{"id":"a","kind":"content_forbidden","description":"x","path_glob":"src/**","pattern":"TODO","surprise":true}"#;
        assert!(serde_json::from_str::<Invariant>(j).is_err());
    }

    #[test]
    fn violation_serde_round_trip() {
        let v = Violation::new("a", Severity::Error, "reason")
            .with_file("src/a.rs")
            .with_line(42);
        let j = serde_json::to_string(&v).unwrap();
        let back: Violation = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, v.id);
        assert_eq!(back.line, v.line);
    }

    #[test]
    fn report_serde_round_trip() {
        let mut r = InvariantReport::new();
        r.checked = 5;
        r.violations
            .push(Violation::new("a", Severity::Warning, "reason").with_file("src/a.rs"));
        let j = serde_json::to_string(&r).unwrap();
        let back: InvariantReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.checked, r.checked);
        assert_eq!(back.violations.len(), 1);
    }

    // ------------------------------------------------------------------
    // Report helpers
    // ------------------------------------------------------------------

    #[test]
    fn report_is_clean_on_empty() {
        let r = InvariantReport::new();
        assert!(r.is_clean());
        assert!(!r.has_violations());
    }

    #[test]
    fn report_render_contains_counts() {
        let mut r = InvariantReport::new();
        r.checked = 3;
        r.violations
            .push(Violation::new("a", Severity::Error, "reason"));
        let s = r.render();
        assert!(s.contains("invariants"));
        assert!(s.contains("1 violation"));
    }

    // ------------------------------------------------------------------
    // Violation::render — the UTF-8 panic regression suite
    // ------------------------------------------------------------------

    /// **The UTF-8 boundary regression test.**
    ///
    /// A violation whose id or reason ends with a multi-byte
    /// character must render without panicking, even when the total
    /// byte length is just over the truncation target.
    #[test]
    fn violation_render_does_not_panic_on_utf8_boundary() {
        // Build a reason that is exactly one byte over the
        // truncation limit, with a multi-byte char at the boundary.
        let limit = MAX_REASON_BYTES + 64;
        let mut reason = "a".repeat(limit - 1);
        // Append a 2-byte character whose first byte lands at
        // `limit - 1` and second byte at `limit`.
        reason.push('é');
        // Pad to push the byte length over the limit.
        reason.push_str(&"b".repeat(20));
        let v = Violation::new("id", Severity::Warning, reason);
        // The render must not panic.
        let s = v.render();
        assert!(!s.is_empty());
        // And the output must be valid UTF-8 by construction (it is
        // a String).
        assert!(s.is_char_boundary(0));
    }

    #[test]
    fn violation_render_handles_long_unicode_id() {
        let big_id = "ä".repeat(200);
        let v = Violation::new(big_id, Severity::Warning, "reason");
        let s = v.render();
        assert!(!s.is_empty());
    }

    // ------------------------------------------------------------------
    // char_boundary_floor
    // ------------------------------------------------------------------

    /// **The `char_boundary_floor` regression test.**
    ///
    /// Every returned index is a valid char boundary.
    #[test]
    fn char_boundary_floor_is_safe() {
        let s = "aé日🎉";
        for target in 0..=s.len() + 5 {
            let i = char_boundary_floor(s, target);
            assert!(
                s.is_char_boundary(i),
                "target {target} produced non-boundary {i} in {s:?}"
            );
            assert!(i <= s.len());
        }
    }

    #[test]
    fn char_boundary_floor_past_end_returns_len() {
        let s = "abc";
        assert_eq!(char_boundary_floor(s, 100), s.len());
    }

    #[test]
    fn char_boundary_floor_on_boundary_returns_target() {
        let s = "abc";
        assert_eq!(char_boundary_floor(s, 2), 2);
    }

    #[test]
    fn char_boundary_floor_inside_multibyte_returns_floor() {
        let s = "aé"; // bytes: 'a'=1, 'é'=2
                      // Byte 2 is inside the 'é' sequence.
        let i = char_boundary_floor(s, 2);
        assert_eq!(i, 1);
        assert!(s.is_char_boundary(i));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn extension_of_works() {
        assert_eq!(extension_of("src/a.rs"), "rs");
        assert_eq!(extension_of("a.tar.gz"), "gz");
        assert_eq!(extension_of("noext"), "");
        // Windows strips trailing dots and spaces in path
        // normalization: "evil.exe." names the same file as
        // "evil.exe". The extension must reflect that alias or the
        // denylist misses it.
        assert_eq!(extension_of("src/evil.exe."), "exe");
        assert_eq!(extension_of("src/evil.exe "), "exe");
        assert_eq!(extension_of("src/evil.exe. "), "exe");
        assert_eq!(extension_of("src/dots..."), "");
        assert_eq!(extension_of("src/x. . ."), "");
    }

    #[test]
    fn is_binary_ext_works() {
        assert!(is_binary_ext("png"));
        assert!(is_binary_ext("lock"));
        assert!(!is_binary_ext("rs"));
    }

    #[test]
    fn normalize_extension_strips_leading_dot() {
        assert_eq!(normalize_extension(".rs"), "rs");
        assert_eq!(normalize_extension("rs"), "rs");
        assert_eq!(normalize_extension("RS"), "rs");
    }

    #[tokio::test]
    async fn extension_denylist_matches_case_insensitively() {
        // Windows aliases file identity by case (NTFS default):
        // "evil.EXE" IS "evil.exe" there. A case-sensitive denylist
        // compare would miss the alias and let the executable past the
        // policy — the same file-identity rule `extension_of` already
        // folds trailing dots/spaces for.
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("evil.EXE"), "MZ").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("no-exe", InvariantKind::ExtensionDenylist, "x")
                .with_path_glob("**")
                .with_extension("exe"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(
            !r.is_clean(),
            "a case-variant extension must still be denied: {}",
            r.render()
        );
    }

    #[tokio::test]
    async fn extension_allowlist_case_mismatch_is_fail_closed() {
        // The allowlist deliberately stays case-sensitive: a case
        // mismatch must yield a violation (fail-closed noise), never a
        // pass — and ".RS" is genuinely not ".rs" on Unix.
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("MAIN.RS"), "fn main() {}").unwrap();
        let reg = InvariantRegistry::new().with(
            Invariant::new("rs-only", InvariantKind::ExtensionAllowlist, "x")
                .with_path_glob("**")
                .with_extension("rs"),
        );
        let r = check_all(&reg, dir.path()).await.unwrap();
        assert!(
            !r.is_clean(),
            "case-mismatched allowlist entry must not pass: {}",
            r.render()
        );
    }

    #[test]
    fn validate_rel_path_blocks_traversal() {
        assert!(validate_rel_path("../etc").is_err());
        assert!(validate_rel_path("a/../b").is_err());
        assert!(validate_rel_path("a/b").is_ok());
    }

    // ------------------------------------------------------------------
    // safe_join — delegation to the canonical boundary (P0 §2.2)
    // ------------------------------------------------------------------
    //
    // These pin the *net effect* of delegating. Every case here is a
    // refusal; the point of the suite is that none of them can silently
    // become an acceptance if one of the two rule sets changes.

    /// The invariants-only rule: a tilde on ANY component, not just a
    /// leading one. This is the reason `validate_rel_path` still runs
    /// in front of the delegation.
    #[test]
    fn safe_join_refuses_a_tilde_on_any_component() {
        let root = std::env::temp_dir();
        assert!(safe_join(&root, "~/x").is_err());
        assert!(safe_join(&root, "a/~/b").is_err());
        assert!(safe_join(&root, "~backup/x").is_err());
    }

    /// Inherited from the canonical helper: this path used to ACCEPT a
    /// control character in the middle of a component. That was the
    /// weaker-copy drift the delegation exists to remove.
    #[test]
    fn safe_join_refuses_control_characters() {
        let root = std::env::temp_dir();
        assert!(safe_join(&root, "a\nb").is_err());
        assert!(safe_join(&root, "a\tb").is_err());
        assert!(safe_join(&root, "a\u{1b}b").is_err());
    }

    /// Inherited from the canonical helper: dot-only components longer
    /// than `..` are the classic naive-normalizer evasion shape.
    #[test]
    fn safe_join_refuses_dot_only_components() {
        let root = std::env::temp_dir();
        assert!(safe_join(&root, "...").is_err());
        assert!(safe_join(&root, "a/....//b").is_err());
    }

    /// The refusals this path already had must survive the delegation.
    /// A regression here would be a silent accept, which is the failure
    /// mode a security boundary must never have.
    #[test]
    fn safe_join_still_refuses_the_original_escapes() {
        let root = std::env::temp_dir();
        assert!(safe_join(&root, "../etc/passwd").is_err());
        assert!(safe_join(&root, "/etc/passwd").is_err());
        assert!(safe_join(&root, "\\\\server\\share").is_err());
        assert!(safe_join(&root, "C:\\Windows").is_err());
        assert!(safe_join(&root, "").is_err());
        assert!(safe_join(&root, "a/\0b").is_err());
        assert!(safe_join(&root, "CON").is_err());
    }

    /// And the positive case: an ordinary relative path still resolves
    /// under the root. A delegation that refuses everything would pass
    /// every refusal test above and still be a defect.
    #[test]
    fn safe_join_still_resolves_a_plain_relative_path() {
        let root = std::env::temp_dir();
        let joined = safe_join(&root, "crates/core/src/lib.rs").expect("plain path");
        assert!(joined.starts_with(&root));
        let s = joined.to_string_lossy().replace('\\', "/");
        assert!(s.ends_with("crates/core/src/lib.rs"));
    }

    /// `a/./b` normalizes to `a/b`; the canonical helper skips both the
    /// empty and the `.` component. Pinned so the delegation does not
    /// start rejecting a shape the old copy accepted.
    #[test]
    fn safe_join_still_normalizes_dot_components() {
        let root = std::env::temp_dir();
        let joined = safe_join(&root, "a/./b").expect("dot component");
        let s = joined.to_string_lossy().replace('\\', "/");
        assert!(s.ends_with("a/b"), "got {s}");
    }
}
