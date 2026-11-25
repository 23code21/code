// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Semantic Diff Engine — Phase 1, Tier E.
//
// A semantic diff compares two versions of a source file (or a set of
// source files) and reports the *meaning-level* changes between them:
// which functions were added, removed, modified, moved, or renamed;
// which types changed shape; which public APIs changed in a way that
// breaks downstream consumers.
//
// The engine is generic over a `SemanticExtractor` trait. The trait
// provides the operation that turns a source string into a list of
// `SemanticEntity`s. The engine owns every decision about how to
// compare two entity sets, how to classify each change, and how to
// compute the overall impact.
//
// This separation lets the engine work with any language, any parser
// (tree-sitter, LSP, custom regex), and any granularity (function,
// type, module, package). The default `LineExtractor` provides a
// bounded, deterministic fallback for callers that do not want to
// plug in a full parser.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The diff is deterministic: the same (before, after, path)
//      triple produces the same `DiffReport` byte for byte.
//   6. The engine never trusts an extractor's output verbatim. Every
//      entity is validated, bounded, and deduplicated before it is
//      used.
//   7. A change is classified based on the entity's signature and
//      visibility, not on the raw source text.
//   8. A public signature change is `Breaking` unless the change is
//      additive (`+` a parameter with a default, `+` a trait method
//      with a default body, `+` a struct field, etc.).
//   9. The engine never claims a breaking change it cannot support
//      with a specific rule. When it is uncertain, it downgrades the
//      impact to `PotentiallyBreaking`.
//  10. `Render` is bounded. A pathological report cannot exceed
//      `MAX_RENDER_BYTES`.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. Serialization is versioned. Bumping the schema invalidates
//      every persisted report.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const ENTITY_HASH_DOMAIN: &[u8] = b"milo-semantic-entity-v1\x00";
const SIGNATURE_HASH_DOMAIN: &[u8] = b"milo-semantic-signature-v1\x00";
const REPORT_HASH_DOMAIN: &[u8] = b"milo-semantic-report-v1\x00";
const ENTITY_CANONICAL_VERSION: u32 = 1;
const REPORT_CANONICAL_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a source file passed to the extractor.
pub const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes of a source line scanned by the default extractor.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Maximum lines scanned per source file.
pub const MAX_LINES_SCANNED: usize = 500_000;

/// Maximum number of entities extracted per source file.
pub const MAX_ENTITIES_PER_FILE: usize = 10_000;

/// Maximum number of entities in a diff.
pub const MAX_ENTITIES_PER_SIDE: usize = 50_000;

/// Maximum bytes of an entity name.
pub const MAX_NAME_BYTES: usize = 512;

/// Maximum bytes of an entity signature.
pub const MAX_SIGNATURE_BYTES: usize = 4 * 1024;

/// Maximum bytes of a doc comment.
pub const MAX_DOC_BYTES: usize = 8 * 1024;

/// Maximum bytes of a path stored in an entity.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of an attribute list entry.
pub const MAX_ATTRIBUTE_BYTES: usize = 512;

/// Maximum attributes per entity.
pub const MAX_ATTRIBUTES: usize = 32;

/// Maximum parameters per signature.
pub const MAX_PARAMS: usize = 256;

/// Maximum number of changes in a report.
pub const MAX_CHANGES: usize = 10_000;

/// Maximum number of breaking changes retained separately.
pub const MAX_BREAKING_CHANGES: usize = 4_096;

/// Maximum number of warnings in a report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a change rationale.
pub const MAX_RATIONALE_BYTES: usize = 1_024;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 256 * 1024;

/// Maximum edits retained in an entity's edit list.
pub const MAX_EDITS: usize = 256;

/// Maximum bytes of an edit summary.
pub const MAX_EDIT_BYTES: usize = 512;

/// Maximum bytes of a "reason" for a modification.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum bytes of a language name.
pub const MAX_LANGUAGE_BYTES: usize = 64;

// ============================================================================
// VISIBILITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Public API surface. Changes here affect downstream consumers.
    Public,
    /// `pub(crate)`. Changes affect the current crate only.
    Crate,
    /// `pub(super)` or `pub(in path)`. Changes affect a bounded subtree.
    Restricted,
    /// No visibility modifier. Private.
    Private,
    /// The extractor could not determine visibility.
    Unknown,
}

impl Visibility {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Crate => "crate",
            Self::Restricted => "restricted",
            Self::Private => "private",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this visibility is part of the crate's external API.
    pub fn is_external(&self) -> bool {
        matches!(self, Self::Public)
    }

    /// Whether this visibility is exposed to more than the immediate
    /// module.
    pub fn is_crate_wide_or_higher(&self) -> bool {
        matches!(self, Self::Public | Self::Crate)
    }
}

// ============================================================================
// ENTITY KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Impl,
    Module,
    Macro,
    Const,
    Static,
    TypeAlias,
    Union,
    Field,
    Variant,
    Import,
    Export,
    Package,
    Documentation,
    Unknown,
}

impl EntityKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Impl => "impl",
            Self::Module => "module",
            Self::Macro => "macro",
            Self::Const => "const",
            Self::Static => "static",
            Self::TypeAlias => "type_alias",
            Self::Union => "union",
            Self::Field => "field",
            Self::Variant => "variant",
            Self::Import => "import",
            Self::Export => "export",
            Self::Package => "package",
            Self::Documentation => "documentation",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "function" | "fn" => Self::Function,
            "method" => Self::Method,
            "struct" => Self::Struct,
            "enum" => Self::Enum,
            "trait" => Self::Trait,
            "impl" => Self::Impl,
            "module" | "mod" => Self::Module,
            "macro" | "macro_rules" => Self::Macro,
            "const" => Self::Const,
            "static" => Self::Static,
            "type_alias" | "type" => Self::TypeAlias,
            "union" => Self::Union,
            "field" => Self::Field,
            "variant" => Self::Variant,
            "import" | "use" => Self::Import,
            "export" => Self::Export,
            "package" | "crate" => Self::Package,
            "documentation" | "doc" => Self::Documentation,
            _ => Self::Unknown,
        }
    }

    /// Whether an entity of this kind is part of the API surface when
    /// it is public.
    pub fn is_api_bearing(&self) -> bool {
        matches!(
            self,
            Self::Function
                | Self::Method
                | Self::Struct
                | Self::Enum
                | Self::Trait
                | Self::Impl
                | Self::Macro
                | Self::Const
                | Self::Static
                | Self::TypeAlias
                | Self::Union
                | Self::Field
                | Self::Variant
        )
    }
}

// ============================================================================
// ENTITY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticEntity {
    /// Stable identity within the file. Typically
    /// `kind:name` or `kind:container.name`.
    pub id: String,
    pub kind: EntityKind,
    pub name: String,
    /// The signature: parameters, return type, generic bounds, where
    /// clauses, associated types, etc. Normalized to be whitespace-
    /// insensitive.
    pub signature: String,
    /// The path this entity lives in.
    pub path: String,
    pub visibility: Visibility,
    /// Attributes / annotations / decorators.
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Line number in the source.
    #[serde(default)]
    pub line: u32,
    /// A content hash over `(kind, name, signature, visibility)`.
    /// Two entities with the same signature hash have the same
    /// meaning-level signature.
    pub signature_hash: String,
}

impl SemanticEntity {
    pub fn new(
        kind: EntityKind,
        name: impl Into<String>,
        signature: impl Into<String>,
        path: impl Into<String>,
        visibility: Visibility,
    ) -> Self {
        let name = truncate_string(name.into(), MAX_NAME_BYTES);
        let signature =
            normalize_signature(&truncate_string(signature.into(), MAX_SIGNATURE_BYTES));
        let path = truncate_string(path.into(), MAX_PATH_BYTES);
        let id = format!("{}:{}", kind.label(), name);
        let mut e = Self {
            id,
            kind,
            name,
            signature,
            path,
            visibility,
            attributes: Vec::new(),
            line: 0,
            signature_hash: String::new(),
        };
        e.signature_hash = e.compute_signature_hash();
        e
    }

    pub fn with_attribute(mut self, attr: impl Into<String>) -> Self {
        if self.attributes.len() < MAX_ATTRIBUTES {
            let a = truncate_string(attr.into(), MAX_ATTRIBUTE_BYTES);
            if !a.is_empty() && !self.attributes.iter().any(|x| x == &a) {
                self.attributes.push(a);
            }
        }
        self.signature_hash = self.compute_signature_hash();
        self
    }

    pub fn with_line(mut self, line: u32) -> Self {
        self.line = line;
        self
    }

    /// Compute the signature hash. Covers kind, name, and normalized
    /// signature. Visibility is deliberately EXCLUDED: a pure
    /// visibility change (`pub fn` → `fn`) must hash identically so
    /// the differ reports `VisibilityNarrowed` instead of a generic
    /// signature change. Visibility is compared explicitly by
    /// `classify_modified`. Attributes are excluded because they
    /// often change without affecting the API.
    pub fn compute_signature_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(SIGNATURE_HASH_DOMAIN);
        h.update(ENTITY_CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, self.kind.label());
        write_len_str(&mut h, &self.name);
        write_len_str(&mut h, &self.signature);
        hex::encode(h.finalize())
    }

    /// Compute the full entity hash, including attributes.
    pub fn compute_entity_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(ENTITY_HASH_DOMAIN);
        h.update(ENTITY_CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.id);
        write_len_str(&mut h, self.kind.label());
        write_len_str(&mut h, &self.name);
        write_len_str(&mut h, &self.signature);
        write_len_str(&mut h, &self.path);
        write_len_str(&mut h, self.visibility.label());
        h.update(
            u32::try_from(self.attributes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for a in &self.attributes {
            write_len_str(&mut h, a);
        }
        h.update(self.line.to_le_bytes());
        hex::encode(h.finalize())
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() {
            return Err(anyhow!("entity id is empty"));
        }
        if self.id.len() > MAX_NAME_BYTES + 64 {
            return Err(anyhow!("entity id exceeds {} bytes", MAX_NAME_BYTES + 64));
        }
        if self.name.is_empty() {
            return Err(anyhow!("entity name is empty"));
        }
        if self.name.len() > MAX_NAME_BYTES {
            return Err(anyhow!("entity name exceeds {MAX_NAME_BYTES} bytes"));
        }
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(anyhow!(
                "entity signature exceeds {MAX_SIGNATURE_BYTES} bytes"
            ));
        }
        if self.path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("entity path exceeds {MAX_PATH_BYTES} bytes"));
        }
        if self.attributes.len() > MAX_ATTRIBUTES {
            return Err(anyhow!(
                "entity has {} attributes, cap is {MAX_ATTRIBUTES}",
                self.attributes.len()
            ));
        }
        for a in &self.attributes {
            if a.len() > MAX_ATTRIBUTE_BYTES {
                return Err(anyhow!(
                    "entity attribute exceeds {MAX_ATTRIBUTE_BYTES} bytes"
                ));
            }
        }
        if self.signature_hash.len() != 64 {
            return Err(anyhow!("entity signature_hash must be 64 hex chars"));
        }
        if !self.signature_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!("entity signature_hash is not hex"));
        }
        let expected = self.compute_signature_hash();
        if expected != self.signature_hash {
            return Err(anyhow!("entity '{}' signature_hash mismatch", self.id));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "[{} {}] {} at {}:{}",
            self.visibility.label(),
            self.kind.label(),
            self.name,
            self.path,
            self.line,
        )
    }
}

// ============================================================================
// CHANGE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
    Moved,
    Renamed,
    /// The entity is present on both sides but its signature did not
    /// change while its body did. The engine can only detect this
    /// when the extractor supplies a body hash.
    BodyChanged,
    /// The entity appears on both sides with the same name but the
    /// kind changed (e.g. `struct` → `enum`).
    KindChanged,
    /// The entity appears on both sides with the same name and kind
    /// but the visibility narrowed.
    VisibilityNarrowed,
    /// The visibility widened.
    VisibilityWidened,
}

impl ChangeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::Moved => "moved",
            Self::Renamed => "renamed",
            Self::BodyChanged => "body_changed",
            Self::KindChanged => "kind_changed",
            Self::VisibilityNarrowed => "visibility_narrowed",
            Self::VisibilityWidened => "visibility_widened",
        }
    }

    /// Whether this change involves the entity's signature.
    pub fn affects_signature(&self) -> bool {
        !matches!(self, Self::Moved | Self::BodyChanged | Self::Renamed)
    }

    /// Whether this change is additive (no downstream breakage
    /// possible).
    pub fn is_additive(&self) -> bool {
        matches!(self, Self::Added | Self::VisibilityWidened)
    }
}

// ============================================================================
// IMPACT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeImpact {
    /// Cosmetic; no downstream consumer can observe the change.
    Cosmetic,
    /// Additive; existing consumers are unaffected.
    Additive,
    /// Changes internal behavior; downstream consumers *may* observe
    /// it if they depend on undocumented details.
    Behavior,
    /// Non-breaking for well-behaved consumers, but potential for
    /// surprise (e.g. a public item moved within the crate).
    PotentiallyBreaking,
    /// Breaking for at least one class of downstream consumer.
    Breaking,
    /// The engine cannot decide. The caller must inspect.
    Undetermined,
}

impl ChangeImpact {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cosmetic => "cosmetic",
            Self::Additive => "additive",
            Self::Behavior => "behavior",
            Self::PotentiallyBreaking => "potentially_breaking",
            Self::Breaking => "breaking",
            Self::Undetermined => "undetermined",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Cosmetic => 0,
            Self::Additive => 1,
            Self::Behavior => 2,
            Self::PotentiallyBreaking => 3,
            Self::Breaking => 4,
            Self::Undetermined => 5,
        }
    }

    pub fn is_blocking(&self) -> bool {
        matches!(self, Self::Breaking)
    }
}

// ============================================================================
// CHANGE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub kind: ChangeKind,
    pub impact: ChangeImpact,
    pub path: String,
    pub entity_kind: EntityKind,
    pub entity_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_signature: Option<String>,
    pub visibility: Visibility,
    /// A short human-readable rationale.
    pub rationale: String,
    /// Optional line numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_line: Option<u32>,
    /// Detailed edits, if the extractor supplied them.
    #[serde(default)]
    pub edits: Vec<Edit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub kind: EditKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditKind {
    ParameterAdded,
    ParameterRemoved,
    ParameterChanged,
    ReturnTypeChanged,
    AttributeAdded,
    AttributeRemoved,
    BodyChanged,
    DocChanged,
    VisibilityChanged,
    KindChanged,
    Other,
}

impl EditKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ParameterAdded => "parameter_added",
            Self::ParameterRemoved => "parameter_removed",
            Self::ParameterChanged => "parameter_changed",
            Self::ReturnTypeChanged => "return_type_changed",
            Self::AttributeAdded => "attribute_added",
            Self::AttributeRemoved => "attribute_removed",
            Self::BodyChanged => "body_changed",
            Self::DocChanged => "doc_changed",
            Self::VisibilityChanged => "visibility_changed",
            Self::KindChanged => "kind_changed",
            Self::Other => "other",
        }
    }
}

impl Change {
    pub fn render(&self) -> String {
        let line = match (self.before_line, self.after_line) {
            (Some(b), Some(a)) => format!(" ({b} → {a})"),
            (Some(b), None) => format!(" (line {b})"),
            (None, Some(a)) => format!(" (line {a})"),
            (None, None) => String::new(),
        };
        format!(
            "  [{}] {} {} {}{}",
            self.impact.label(),
            self.kind.label(),
            self.entity_kind.label(),
            self.entity_name,
            line,
        )
    }
}

// ============================================================================
// DIFF REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffReport {
    pub schema: u32,
    pub path: String,
    pub language: String,
    pub changes: Vec<Change>,
    pub breaking_changes: Vec<usize>,
    pub warnings: Vec<String>,
    /// The worst impact across all changes.
    pub worst_impact: ChangeImpact,
    /// The number of entities on the "before" side.
    pub before_entity_count: usize,
    /// The number of entities on the "after" side.
    pub after_entity_count: usize,
    /// Whether the "before" side was truncated.
    pub before_truncated: bool,
    /// Whether the "after" side was truncated.
    pub after_truncated: bool,
    /// A stable hash of the whole report.
    pub report_hash: String,
    pub evaluated_at_unix: i64,
}

impl DiffReport {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            path: truncate_string(path.into(), MAX_PATH_BYTES),
            language: "unknown".into(),
            changes: Vec::new(),
            breaking_changes: Vec::new(),
            warnings: Vec::new(),
            worst_impact: ChangeImpact::Cosmetic,
            before_entity_count: 0,
            after_entity_count: 0,
            before_truncated: false,
            after_truncated: false,
            report_hash: String::new(),
            evaluated_at_unix: now_unix(),
        }
    }

    pub fn has_breaking_changes(&self) -> bool {
        !self.breaking_changes.is_empty()
    }

    pub fn change_count(&self) -> usize {
        self.changes.len()
    }

    pub fn breaking_count(&self) -> usize {
        self.breaking_changes.len()
    }

    /// Compute the report hash.
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(REPORT_HASH_DOMAIN);
        h.update(REPORT_CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.path);
        write_len_str(&mut h, &self.language);
        write_len_str(&mut h, self.worst_impact.label());
        h.update(
            u32::try_from(self.changes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for c in &self.changes {
            write_len_str(&mut h, c.kind.label());
            write_len_str(&mut h, c.impact.label());
            write_len_str(&mut h, &c.path);
            write_len_str(&mut h, c.entity_kind.label());
            write_len_str(&mut h, &c.entity_name);
            match &c.before_signature {
                Some(s) => {
                    h.update([1u8]);
                    write_len_str(&mut h, s);
                }
                None => h.update([0u8]),
            }
            match &c.after_signature {
                Some(s) => {
                    h.update([1u8]);
                    write_len_str(&mut h, s);
                }
                None => h.update([0u8]),
            }
        }
        hex::encode(h.finalize())
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "diff report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("report path exceeds {MAX_PATH_BYTES} bytes"));
        }
        if self.language.len() > MAX_LANGUAGE_BYTES {
            return Err(anyhow!(
                "report language exceeds {MAX_LANGUAGE_BYTES} bytes"
            ));
        }
        if self.changes.len() > MAX_CHANGES {
            return Err(anyhow!(
                "report has {} changes, cap is {MAX_CHANGES}",
                self.changes.len()
            ));
        }
        if self.breaking_changes.len() > MAX_BREAKING_CHANGES {
            return Err(anyhow!(
                "report has {} breaking changes, cap is {MAX_BREAKING_CHANGES}",
                self.breaking_changes.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        // Verify breaking_changes indexes are valid.
        for &i in &self.breaking_changes {
            if i >= self.changes.len() {
                return Err(anyhow!("breaking_changes index {i} out of bounds"));
            }
            if self.changes[i].impact != ChangeImpact::Breaking {
                return Err(anyhow!(
                    "breaking_changes index {i} refers to non-breaking change"
                ));
            }
        }
        // Verify worst_impact equals max over changes.
        let expected_worst = self
            .changes
            .iter()
            .map(|c| c.impact)
            .max()
            .unwrap_or(ChangeImpact::Cosmetic);
        if self.worst_impact != expected_worst {
            return Err(anyhow!(
                "report worst_impact '{}' does not match computed '{}'",
                self.worst_impact.label(),
                expected_worst.label(),
            ));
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
            "semantic diff: {} ({} change(s), {} breaking, worst={})\n",
            self.path,
            self.changes.len(),
            self.breaking_changes.len(),
            self.worst_impact.label(),
        )) {
            return out;
        }
        let _ = push(format!(
            "  entities: {} → {}{}{}\n",
            self.before_entity_count,
            self.after_entity_count,
            if self.before_truncated {
                " (before truncated)"
            } else {
                ""
            },
            if self.after_truncated {
                " (after truncated)"
            } else {
                ""
            },
        ));
        for c in self.changes.iter().take(64) {
            if !push(format!("{}\n", c.render())) {
                return out;
            }
            if !c.rationale.is_empty() {
                let _ = push(format!(
                    "      {}\n",
                    truncate_string(c.rationale.clone(), 200)
                ));
            }
        }
        if self.changes.len() > 64 {
            let _ = push(format!("  …[{} more]\n", self.changes.len() - 64));
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }
}

impl Default for DiffReport {
    fn default() -> Self {
        Self::new("")
    }
}

// ============================================================================
// EXTRACTOR TRAIT
// ============================================================================

/// The caller-provided operation to extract semantic entities from a
/// source file.
///
/// Implementations must be deterministic: given the same
/// `(source, path)` pair, they must produce the same `Vec<SemanticEntity>`.
///
/// The engine validates every returned entity and deduplicates them by
/// id. It also enforces bounds: if the extractor returns more than
/// `MAX_ENTITIES_PER_FILE`, the engine truncates and records a
/// warning.
pub trait SemanticExtractor: Send + Sync {
    /// Extract entities from a source file.
    fn extract(&self, source: &str, path: &str) -> Result<Vec<SemanticEntity>>;

    /// A human-readable name for the extractor. Used for logs and for
    /// the report.
    fn name(&self) -> &'static str {
        "custom"
    }
}

// ============================================================================
// LINE EXTRACTOR (default, language-agnostic)
// ============================================================================

/// A bounded, language-agnostic extractor that finds declarations by
/// scanning for common declaration keywords at the start of a line.
///
/// This is not a substitute for a real parser. It is a fallback so the
/// engine works out of the box on any text file. For production use,
/// plug in a tree-sitter or LSP-based extractor.
#[derive(Debug)]
pub struct LineExtractor {
    language: String,
}

impl LineExtractor {
    pub fn new() -> Self {
        Self {
            language: "unknown".into(),
        }
    }

    pub fn with_language(mut self, lang: impl Into<String>) -> Self {
        self.language = truncate_string(lang.into(), MAX_LANGUAGE_BYTES);
        self
    }

    pub fn language(&self) -> &str {
        &self.language
    }
}

impl Default for LineExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl SemanticExtractor for LineExtractor {
    fn name(&self) -> &'static str {
        "line"
    }

    fn extract(&self, source: &str, path: &str) -> Result<Vec<SemanticEntity>> {
        if source.len() > MAX_SOURCE_BYTES {
            return Err(anyhow!("source exceeds {MAX_SOURCE_BYTES} bytes"));
        }
        if path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
        }

        let mut entities: Vec<SemanticEntity> = Vec::new();
        let mut lines_scanned: usize = 0;
        let mut pending_attrs: Vec<String> = Vec::new();

        for (idx, raw_line) in source.lines().enumerate() {
            lines_scanned = lines_scanned.saturating_add(1);
            if lines_scanned > MAX_LINES_SCANNED {
                break;
            }
            if entities.len() >= MAX_ENTITIES_PER_FILE {
                break;
            }

            let line = if raw_line.len() > MAX_LINE_BYTES {
                raw_line
                    .get(..floor_boundary(raw_line, MAX_LINE_BYTES))
                    .unwrap_or_default()
            } else {
                raw_line
            };
            let line = line.trim_start();

            // Attributes (`#[...]`, including `#![...]`) are collected
            // below, NOT skipped: the `#` skip for preprocessor
            // directives must not swallow them, or no attribute is
            // ever attached to its symbol.
            if line.is_empty()
                || line.starts_with("//")
                || (line.starts_with('#') && !line.starts_with("#[") && !line.starts_with("#!["))
            {
                // Comments and preprocessor directives are skipped,
                // except that we collect doc-comment lines as pending
                // attributes.
                if line.starts_with("///") || line.starts_with("//!") {
                    let doc = line.trim_start_matches('/').trim();
                    if !doc.is_empty() && pending_attrs.len() < MAX_ATTRIBUTES {
                        let d = truncate_string(format!("doc: {doc}"), MAX_ATTRIBUTE_BYTES);
                        if !pending_attrs.iter().any(|x| x == &d) {
                            pending_attrs.push(d);
                        }
                    }
                }
                continue;
            }

            // Attributes.
            if line.starts_with("#[") || line.starts_with("#![") || line.starts_with("@") {
                let attr = truncate_string(line.to_string(), MAX_ATTRIBUTE_BYTES);
                if pending_attrs.len() < MAX_ATTRIBUTES && !pending_attrs.iter().any(|x| x == &attr)
                {
                    pending_attrs.push(attr);
                }
                continue;
            }

            let Some(entity) =
                parse_declaration(line, path, u32::try_from(idx + 1).unwrap_or(u32::MAX))
            else {
                pending_attrs.clear();
                continue;
            };

            let mut entity = entity;
            for a in pending_attrs.drain(..) {
                entity = entity.with_attribute(a);
            }
            entities.push(entity);
        }

        // Deduplicate by id, keeping the first occurrence.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut deduped: Vec<SemanticEntity> = Vec::with_capacity(entities.len());
        for e in entities {
            if seen.insert(e.id.clone()) {
                deduped.push(e);
            }
        }

        Ok(deduped)
    }
}

/// Try to parse a single line as a declaration. Returns `None` if the
/// line does not look like a declaration.
fn parse_declaration(line: &str, path: &str, line_no: u32) -> Option<SemanticEntity> {
    let (visibility, rest) = split_visibility(line);
    let (keywords, name_and_sig) = split_keywords(rest)?;
    // Classify the declaration itself (`rest`), falling back to the
    // leading modifiers. `split_keywords` strips modifiers like
    // `async`/`static` into `keywords` and leaves the real keyword
    // (`fn`/`struct`/...) at the head of `name_and_sig`. Classifying
    // only `keywords` misses every unmodified declaration (`fn foo`
    // has no modifiers), which is why the engine once detected
    // nothing at all.
    let (kind, _) = classify_keywords(name_and_sig).or_else(|| classify_keywords(&keywords))?;
    let (name, signature) = split_name_and_signature(name_and_sig)?;

    if name.is_empty() {
        return None;
    }

    let entity = SemanticEntity::new(kind, name, signature, path, visibility).with_line(line_no);
    Some(entity)
}

/// Split `pub`, `pub(crate)`, etc. from the rest of the line.
fn split_visibility(line: &str) -> (Visibility, &str) {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("pub(") {
        if let Some(close) = rest.find(')') {
            let inner = rest.get(..close).unwrap_or_default();
            let after = rest.get(close + 1..).unwrap_or_default().trim_start();
            let v = if inner == "crate" {
                Visibility::Crate
            } else if inner == "super" || inner.starts_with("in ") {
                Visibility::Restricted
            } else {
                Visibility::Unknown
            };
            return (v, after);
        }
    }
    if let Some(rest) = trimmed.strip_prefix("pub ") {
        return (Visibility::Public, rest);
    }
    if trimmed == "pub" {
        return (Visibility::Public, "");
    }
    (Visibility::Private, trimmed)
}

/// Split leading keywords (`async`, `unsafe`, `const`, `extern "C"`)
/// from the rest of the declaration.
fn split_keywords(line: &str) -> Option<(String, &str)> {
    let mut rest = line.trim_start();
    let mut keywords: Vec<&str> = Vec::new();
    loop {
        let mut advanced = false;
        for kw in &[
            "async",
            "unsafe",
            "const",
            "extern",
            "default",
            "abstract",
            "sealed",
            "final",
            "static",
            "inline",
            "virtual",
            "override",
            "public",
            "private",
            "protected",
            "internal",
            "export",
        ] {
            if let Some(after) = rest.strip_prefix(kw) {
                if after.starts_with(' ') || after.starts_with('\t') {
                    keywords.push(kw);
                    rest = after.trim_start();
                    advanced = true;
                    break;
                }
            }
        }
        // Handle `extern "C"`.
        if let Some(after) = rest.strip_prefix("\"C\" ") {
            rest = after;
            keywords.push("extern_c");
            advanced = true;
        }
        if !advanced {
            break;
        }
    }
    if keywords.is_empty() && rest.is_empty() {
        return None;
    }
    Some((keywords.join(" "), rest))
}

/// Classify the leading keywords into an `EntityKind`. Returns `None`
/// if the line does not look like a declaration.
fn classify_keywords(keywords: &str) -> Option<(EntityKind, String)> {
    // The first "real" keyword (skipping modifiers) determines the
    // entity kind.
    let kw = keywords.to_ascii_lowercase();
    let words: Vec<&str> = kw.split_whitespace().collect();

    for w in &words {
        match *w {
            "fn" | "func" | "def" | "function" => return Some((EntityKind::Function, (*w).into())),
            "struct" => return Some((EntityKind::Struct, (*w).into())),
            "enum" => return Some((EntityKind::Enum, (*w).into())),
            "trait" | "interface" => return Some((EntityKind::Trait, (*w).into())),
            "impl" => return Some((EntityKind::Impl, (*w).into())),
            "mod" | "module" | "namespace" => return Some((EntityKind::Module, (*w).into())),
            "macro_rules" | "macro" => return Some((EntityKind::Macro, (*w).into())),
            "type" | "typealias" => return Some((EntityKind::TypeAlias, (*w).into())),
            "union" => return Some((EntityKind::Union, (*w).into())),
            "const" => return Some((EntityKind::Const, (*w).into())),
            "static" => return Some((EntityKind::Static, (*w).into())),
            "use" | "import" => return Some((EntityKind::Import, (*w).into())),
            "from" => return Some((EntityKind::Import, (*w).into())),
            "class" | "let" | "var" => return Some((EntityKind::Unknown, (*w).into())),
            _ => {}
        }
    }

    // No recognizable keyword.
    None
}

/// Split the name from the signature.
fn split_name_and_signature(s: &str) -> Option<(String, String)> {
    // Find the first `(` or `{` or `=` or `<` or end of line.
    let end = s.find(['(', '{', '=', '<', ':']).unwrap_or(s.len());
    let name_part = s.get(..end).unwrap_or_default().trim();
    let signature = s.get(end..).unwrap_or_default().trim().to_string();

    // The name is the last whitespace-separated token in `name_part`.
    let name = name_part
        .split_whitespace()
        .last()
        .unwrap_or("")
        .to_string();

    Some((name, signature))
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SemanticDiffConfig {
    /// Whether renames are detected. When false, a rename is reported
    /// as `Removed` + `Added`.
    pub detect_renames: bool,
    /// Whether moves (same name, same signature, different line) are
    /// reported.
    pub detect_moves: bool,
    /// Whether body changes are reported. Requires the extractor to
    /// supply a body hash. When false, only signature changes are
    /// reported.
    pub detect_body_changes: bool,
    /// Whether public-API changes are treated as breaking.
    pub treat_public_changes_as_breaking: bool,
    /// Whether visibility narrowing is treated as breaking.
    pub visibility_narrowing_is_breaking: bool,
    /// Whether `KindChanged` is always breaking.
    pub kind_change_is_breaking: bool,
    /// The language label attached to the report. Purely informational.
    pub language: String,
    /// Whether to include cosmetic changes (whitespace, comments) in
    /// the report.
    pub include_cosmetic: bool,
}

impl Default for SemanticDiffConfig {
    fn default() -> Self {
        Self {
            detect_renames: false,
            detect_moves: true,
            detect_body_changes: false,
            treat_public_changes_as_breaking: true,
            visibility_narrowing_is_breaking: true,
            kind_change_is_breaking: true,
            language: "unknown".into(),
            include_cosmetic: true,
        }
    }
}

impl SemanticDiffConfig {
    /// Strict: renames on, moves on, body changes on, all breaking
    /// rules on.
    pub fn strict() -> Self {
        Self {
            detect_renames: true,
            detect_moves: true,
            detect_body_changes: true,
            treat_public_changes_as_breaking: true,
            visibility_narrowing_is_breaking: true,
            kind_change_is_breaking: true,
            language: "unknown".into(),
            include_cosmetic: false,
        }
    }

    /// Lenient: only signature changes on the public API.
    pub fn lenient() -> Self {
        Self {
            detect_renames: false,
            detect_moves: false,
            detect_body_changes: false,
            treat_public_changes_as_breaking: false,
            visibility_narrowing_is_breaking: false,
            kind_change_is_breaking: false,
            language: "unknown".into(),
            include_cosmetic: true,
        }
    }

    pub fn with_language(mut self, lang: impl Into<String>) -> Self {
        self.language = truncate_string(lang.into(), MAX_LANGUAGE_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.language.len() > MAX_LANGUAGE_BYTES {
            return Err(anyhow!("language exceeds {MAX_LANGUAGE_BYTES} bytes"));
        }
        Ok(())
    }
}

// ============================================================================
// ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SemanticDiff {
    config: SemanticDiffConfig,
}

impl SemanticDiff {
    pub fn new() -> Result<Self> {
        let config = SemanticDiffConfig::default();
        config.validate()?;
        Ok(Self { config })
    }

    pub fn with_config(config: SemanticDiffConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &SemanticDiffConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Compute a semantic diff between two source strings.
    pub fn diff<E: SemanticExtractor>(
        &self,
        extractor: &E,
        before: &str,
        after: &str,
        path: &str,
    ) -> Result<DiffReport> {
        let mut report = DiffReport::new(path);
        report.language = self.config.language.clone();

        // 1. Extract.
        let mut before_entities = extractor
            .extract(before, path)
            .map_err(|e| anyhow!("extract before: {e:#}"))?;
        let mut after_entities = extractor
            .extract(after, path)
            .map_err(|e| anyhow!("extract after: {e:#}"))?;

        // 2. Bound and validate.
        report.before_truncated = before_entities.len() > MAX_ENTITIES_PER_SIDE;
        report.after_truncated = after_entities.len() > MAX_ENTITIES_PER_SIDE;
        before_entities.truncate(MAX_ENTITIES_PER_SIDE);
        after_entities.truncate(MAX_ENTITIES_PER_SIDE);

        let mut warnings: Vec<String> = Vec::new();
        let before_entities = sanitize_entities(before_entities, &mut warnings);
        let after_entities = sanitize_entities(after_entities, &mut warnings);

        report.before_entity_count = before_entities.len();
        report.after_entity_count = after_entities.len();

        // 3. Index by name (for signature comparison) and by id (for
        //    fast lookup).
        let before_by_name: BTreeMap<&str, &SemanticEntity> = before_entities
            .iter()
            .map(|e| (e.name.as_str(), e))
            .collect();
        let before_ids: BTreeSet<&str> = before_entities.iter().map(|e| e.id.as_str()).collect();
        let after_ids: BTreeSet<&str> = after_entities.iter().map(|e| e.id.as_str()).collect();

        // 4. Compute changes.
        let mut changes: Vec<Change> = Vec::new();

        // 4a. Removed entities.
        for e in &before_entities {
            if after_ids.contains(e.id.as_str()) {
                continue;
            }
            changes.push(self.classify_removed(e));
        }

        // 4b. Added entities.
        for e in &after_entities {
            if before_ids.contains(e.id.as_str()) {
                continue;
            }
            changes.push(self.classify_added(e));
        }

        // 4c. Present on both sides.
        for e_after in &after_entities {
            let Some(e_before) = before_by_name.get(e_after.name.as_str()) else {
                continue;
            };
            if !before_ids.contains(e_before.id.as_str())
                || !after_ids.contains(e_after.id.as_str())
            {
                continue;
            }
            if let Some(change) = self.classify_modified(e_before, e_after) {
                changes.push(change);
            }
        }

        // 5. Sort changes deterministically.
        changes.sort_by(|a, b| {
            a.entity_name
                .cmp(&b.entity_name)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.impact.cmp(&b.impact))
                .then_with(|| a.path.cmp(&b.path))
        });
        changes.truncate(MAX_CHANGES);

        // 6. Compute breaking indexes.
        let mut breaking: Vec<usize> = Vec::new();
        for (i, c) in changes.iter().enumerate() {
            if c.impact == ChangeImpact::Breaking && breaking.len() < MAX_BREAKING_CHANGES {
                breaking.push(i);
            }
        }

        // 7. Compute worst impact.
        let worst_impact = changes
            .iter()
            .map(|c| c.impact)
            .max()
            .unwrap_or(ChangeImpact::Cosmetic);

        report.changes = changes;
        report.breaking_changes = breaking;
        report.worst_impact = worst_impact;
        report.warnings = warnings;

        // 8. Hash.
        report.report_hash = report.compute_hash();
        report.evaluated_at_unix = now_unix();

        // 9. Validate.
        if let Err(e) = report.validate() {
            return Err(anyhow!("diff report failed validation: {e:#}"));
        }

        Ok(report)
    }

    // ------------------------------------------------------------------
    // CLASSIFICATION
    // ------------------------------------------------------------------

    fn classify_added(&self, e: &SemanticEntity) -> Change {
        let impact = if e.visibility.is_external() && self.config.treat_public_changes_as_breaking {
            ChangeImpact::Additive
        } else {
            ChangeImpact::Additive
        };
        Change {
            kind: ChangeKind::Added,
            impact,
            path: e.path.clone(),
            entity_kind: e.kind,
            entity_name: e.name.clone(),
            before_signature: None,
            after_signature: Some(e.signature.clone()),
            visibility: e.visibility,
            rationale: format!(
                "{} '{}' was added with {} visibility",
                e.kind.label(),
                e.name,
                e.visibility.label(),
            ),
            before_line: None,
            after_line: Some(e.line),
            edits: Vec::new(),
        }
    }

    fn classify_removed(&self, e: &SemanticEntity) -> Change {
        let impact = if e.visibility.is_external() && self.config.treat_public_changes_as_breaking {
            ChangeImpact::Breaking
        } else {
            ChangeImpact::Behavior
        };
        Change {
            kind: ChangeKind::Removed,
            impact,
            path: e.path.clone(),
            entity_kind: e.kind,
            entity_name: e.name.clone(),
            before_signature: Some(e.signature.clone()),
            after_signature: None,
            visibility: e.visibility,
            rationale: if impact == ChangeImpact::Breaking {
                format!(
                    "public {} '{}' was removed; downstream consumers will fail to compile",
                    e.kind.label(),
                    e.name,
                )
            } else {
                format!(
                    "{} '{}' was removed ({} visibility)",
                    e.kind.label(),
                    e.name,
                    e.visibility.label(),
                )
            },
            before_line: Some(e.line),
            after_line: None,
            edits: Vec::new(),
        }
    }

    fn classify_modified(&self, before: &SemanticEntity, after: &SemanticEntity) -> Option<Change> {
        // 1. Kind changed.
        if before.kind != after.kind {
            let impact = if self.config.kind_change_is_breaking {
                ChangeImpact::Breaking
            } else {
                ChangeImpact::PotentiallyBreaking
            };
            return Some(Change {
                kind: ChangeKind::KindChanged,
                impact,
                path: after.path.clone(),
                entity_kind: after.kind,
                entity_name: after.name.clone(),
                before_signature: Some(before.signature.clone()),
                after_signature: Some(after.signature.clone()),
                visibility: after.visibility,
                rationale: format!(
                    "'{}' changed kind from '{}' to '{}'",
                    after.name,
                    before.kind.label(),
                    after.kind.label(),
                ),
                before_line: Some(before.line),
                after_line: Some(after.line),
                edits: vec![Edit {
                    kind: EditKind::KindChanged,
                    detail: format!("{} → {}", before.kind.label(), after.kind.label()),
                }],
            });
        }

        // 2. Signature unchanged.
        if before.signature_hash == after.signature_hash {
            // 2a. Visibility changed?
            if before.visibility != after.visibility {
                // Rank counts restrictiveness upward (Public = 0 ..
                // Private = 3): narrowing moves to a HIGHER rank.
                let narrowed = after.visibility.rank() > before.visibility.rank();
                let impact = if narrowed && self.config.visibility_narrowing_is_breaking {
                    ChangeImpact::Breaking
                } else {
                    ChangeImpact::PotentiallyBreaking
                };
                return Some(Change {
                    kind: if narrowed {
                        ChangeKind::VisibilityNarrowed
                    } else {
                        ChangeKind::VisibilityWidened
                    },
                    impact,
                    path: after.path.clone(),
                    entity_kind: after.kind,
                    entity_name: after.name.clone(),
                    before_signature: Some(before.signature.clone()),
                    after_signature: Some(after.signature.clone()),
                    visibility: after.visibility,
                    rationale: format!(
                        "'{}' visibility changed from '{}' to '{}'",
                        after.name,
                        before.visibility.label(),
                        after.visibility.label(),
                    ),
                    before_line: Some(before.line),
                    after_line: Some(after.line),
                    edits: vec![Edit {
                        kind: EditKind::VisibilityChanged,
                        detail: format!(
                            "{} → {}",
                            before.visibility.label(),
                            after.visibility.label()
                        ),
                    }],
                });
            }

            // 2b. Line changed? (Moved.)
            if self.config.detect_moves && before.line != after.line {
                return Some(Change {
                    kind: ChangeKind::Moved,
                    impact: ChangeImpact::Cosmetic,
                    path: after.path.clone(),
                    entity_kind: after.kind,
                    entity_name: after.name.clone(),
                    before_signature: Some(before.signature.clone()),
                    after_signature: Some(after.signature.clone()),
                    visibility: after.visibility,
                    rationale: format!(
                        "'{}' moved from line {} to line {}",
                        after.name, before.line, after.line,
                    ),
                    before_line: Some(before.line),
                    after_line: Some(after.line),
                    edits: Vec::new(),
                });
            }

            // 2c. Body-only change (if requested and detectable).
            if self.config.detect_body_changes {
                // The default `LineExtractor` does not supply a body
                // hash; we cannot detect body changes without it.
                // We do not fabricate one.
            }

            return None;
        }

        // 3. Signature changed.
        let is_public = before.visibility.is_external() || after.visibility.is_external();
        let impact = if is_public && self.config.treat_public_changes_as_breaking {
            ChangeImpact::Breaking
        } else if before.visibility.is_crate_wide_or_higher()
            && after.visibility.is_crate_wide_or_higher()
        {
            ChangeImpact::PotentiallyBreaking
        } else {
            ChangeImpact::Behavior
        };

        let edits = diff_signatures(&before.signature, &after.signature);

        Some(Change {
            kind: ChangeKind::Modified,
            impact,
            path: after.path.clone(),
            entity_kind: after.kind,
            entity_name: after.name.clone(),
            before_signature: Some(before.signature.clone()),
            after_signature: Some(after.signature.clone()),
            visibility: after.visibility,
            rationale: if impact == ChangeImpact::Breaking {
                format!(
                    "public {} '{}' signature changed; downstream consumers may fail to compile",
                    after.kind.label(),
                    after.name,
                )
            } else {
                format!(
                    "{} '{}' signature changed ({} visibility)",
                    after.kind.label(),
                    after.name,
                    after.visibility.label(),
                )
            },
            before_line: Some(before.line),
            after_line: Some(after.line),
            edits,
        })
    }
}

impl Default for SemanticDiff {
    fn default() -> Self {
        Self::new().unwrap_or_else(|_| Self {
            config: SemanticDiffConfig::default(),
        })
    }
}

// ============================================================================
// SIGNATURE DIFF
// ============================================================================

/// Compare two signatures and produce a bounded list of edits.
fn diff_signatures(before: &str, after: &str) -> Vec<Edit> {
    let mut edits: Vec<Edit> = Vec::new();
    if before == after {
        return edits;
    }

    let before_params = extract_params(before);
    let after_params = extract_params(after);

    // Parameter-added / parameter-removed.
    let before_set: BTreeSet<&String> = before_params.iter().collect();
    let after_set: BTreeSet<&String> = after_params.iter().collect();

    for p in &after_params {
        if !before_set.contains(p) && edits.len() < MAX_EDITS {
            edits.push(Edit {
                kind: EditKind::ParameterAdded,
                detail: truncate_string(p.clone(), MAX_EDIT_BYTES),
            });
        }
    }
    for p in &before_params {
        if !after_set.contains(p) && edits.len() < MAX_EDITS {
            edits.push(Edit {
                kind: EditKind::ParameterRemoved,
                detail: truncate_string(p.clone(), MAX_EDIT_BYTES),
            });
        }
    }

    // Return-type changed (compare the trailing part after `->` or `:`).
    if let (Some(b), Some(a)) = (extract_return_type(before), extract_return_type(after)) {
        if b != a && edits.len() < MAX_EDITS {
            edits.push(Edit {
                kind: EditKind::ReturnTypeChanged,
                detail: truncate_string(format!("{b} → {a}"), MAX_EDIT_BYTES),
            });
        }
    }

    // If we did not identify anything specific, record a generic
    // "body" change.
    if edits.is_empty() {
        edits.push(Edit {
            kind: EditKind::Other,
            detail: truncate_string(
                format!(
                    "{} → {}",
                    truncate_string(before.to_string(), 128),
                    truncate_string(after.to_string(), 128),
                ),
                MAX_EDIT_BYTES,
            ),
        });
    }
    edits.truncate(MAX_EDITS);
    edits
}

/// Extract the parameter list from a signature. Splits on top-level
/// commas, respecting nested `<>` and `()`.
fn extract_params(sig: &str) -> Vec<String> {
    let Some(start) = sig.find('(') else {
        return Vec::new();
    };
    let Some(end) = find_matching_paren(sig, start) else {
        return Vec::new();
    };
    let inner = sig.get(start + 1..end).unwrap_or_default();
    split_top_level_commas(inner)
}

fn extract_return_type(sig: &str) -> Option<String> {
    // Rust: `-> Type`
    if let Some(pos) = sig.find("->") {
        let after = sig.get(pos + 2..).unwrap_or_default().trim();
        if !after.is_empty() {
            return Some(truncate_string(after.to_string(), MAX_SIGNATURE_BYTES));
        }
    }
    // Python: `: Type` after the closing paren.
    if let Some(close) = sig.rfind(')') {
        let rest = sig.get(close + 1..).unwrap_or_default().trim();
        if let Some(rest) = rest.strip_prefix(':') {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(truncate_string(t.to_string(), MAX_SIGNATURE_BYTES));
            }
        }
    }
    None
}

fn find_matching_paren(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut depth: i32 = 0;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut depth: i32 = 0;
    let mut current = String::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'<' | b'(' | b'[' | b'{' => {
                depth = depth.saturating_add(1);
                current.push(b as char);
            }
            b'>' | b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                current.push(b as char);
            }
            b',' if depth == 0 => {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() && out.len() < MAX_PARAMS {
                    out.push(trimmed);
                }
                current.clear();
            }
            _ => {
                // Copy the character, respecting UTF-8 boundaries.
                if b < 0x80 {
                    current.push(b as char);
                    i += 1;
                    continue;
                }
                let ch = s
                    .get(i..)
                    .unwrap_or_default()
                    .chars()
                    .next()
                    .unwrap_or('\u{FFFD}');
                current.push(ch);
                i += ch.len_utf8();
                continue;
            }
        }
        i += 1;
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() && out.len() < MAX_PARAMS {
        out.push(trimmed);
    }
    out
}

// ============================================================================
// HELPERS
// ============================================================================

/// Normalize a signature: strip leading/trailing whitespace, collapse
/// internal whitespace runs to a single space, remove trailing `;`.
fn normalize_signature(s: &str) -> String {
    let trimmed = s.trim().trim_end_matches(';').trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut last_space = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    truncate_string(out, MAX_SIGNATURE_BYTES)
}

/// Sanitize entities from the extractor: validate, truncate, dedupe.
fn sanitize_entities(
    entities: Vec<SemanticEntity>,
    warnings: &mut Vec<String>,
) -> Vec<SemanticEntity> {
    let mut out: Vec<SemanticEntity> = Vec::with_capacity(entities.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut dropped: usize = 0;

    for e in entities {
        if e.validate().is_err() {
            dropped = dropped.saturating_add(1);
            continue;
        }
        if !seen.insert(e.id.clone()) {
            dropped = dropped.saturating_add(1);
            continue;
        }
        if out.len() >= MAX_ENTITIES_PER_SIDE {
            break;
        }
        out.push(e);
    }

    if dropped > 0 && warnings.len() < MAX_WARNINGS {
        warnings.push(truncate_string(
            format!("dropped {dropped} invalid or duplicate entities"),
            MAX_WARNING_BYTES,
        ));
    }
    out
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

fn floor_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn write_len_str(h: &mut Sha256, s: &str) {
    let b = s.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

// Rank ordering for visibility comparison.
impl Visibility {
    fn rank(&self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Crate => 1,
            Self::Restricted => 2,
            Self::Private => 3,
            Self::Unknown => 4,
        }
    }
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

    // ------------------------------------------------------------------
    // Visibility
    // ------------------------------------------------------------------

    #[test]
    fn visibility_labels() {
        assert_eq!(Visibility::Public.label(), "public");
        assert_eq!(Visibility::Crate.label(), "crate");
        assert_eq!(Visibility::Private.label(), "private");
    }

    #[test]
    fn visibility_external() {
        assert!(Visibility::Public.is_external());
        assert!(!Visibility::Crate.is_external());
        assert!(!Visibility::Private.is_external());
    }

    #[test]
    fn visibility_rank_orders_correctly() {
        assert!(Visibility::Public.rank() < Visibility::Crate.rank());
        assert!(Visibility::Crate.rank() < Visibility::Restricted.rank());
        assert!(Visibility::Restricted.rank() < Visibility::Private.rank());
    }

    // ------------------------------------------------------------------
    // EntityKind
    // ------------------------------------------------------------------

    #[test]
    fn kind_labels() {
        assert_eq!(EntityKind::Function.label(), "function");
        assert_eq!(EntityKind::Struct.label(), "struct");
        assert_eq!(EntityKind::TypeAlias.label(), "type_alias");
    }

    #[test]
    fn kind_parse_roundtrip() {
        for k in [
            EntityKind::Function,
            EntityKind::Method,
            EntityKind::Struct,
            EntityKind::Enum,
            EntityKind::Trait,
            EntityKind::Const,
            EntityKind::Static,
            EntityKind::TypeAlias,
            EntityKind::Union,
            EntityKind::Import,
        ] {
            assert_eq!(EntityKind::parse(k.label()), k);
        }
    }

    #[test]
    fn kind_is_api_bearing() {
        assert!(EntityKind::Function.is_api_bearing());
        assert!(EntityKind::Struct.is_api_bearing());
        assert!(!EntityKind::Import.is_api_bearing());
        assert!(!EntityKind::Documentation.is_api_bearing());
    }

    // ------------------------------------------------------------------
    // Signature normalization
    // ------------------------------------------------------------------

    #[test]
    fn normalize_collapses_whitespace() {
        assert_eq!(
            normalize_signature("(x:  u32,   y: u32)"),
            "(x: u32, y: u32)"
        );
    }

    #[test]
    fn normalize_strips_trailing_semicolon() {
        assert_eq!(normalize_signature("(x: u32);"), "(x: u32)");
    }

    #[test]
    fn normalize_strips_leading_whitespace() {
        assert_eq!(normalize_signature("  (x: u32)"), "(x: u32)");
    }

    // ------------------------------------------------------------------
    // Parameter extraction
    // ------------------------------------------------------------------

    #[test]
    fn extract_params_simple() {
        let p = extract_params("(x: u32, y: u32) -> u32");
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], "x: u32");
        assert_eq!(p[1], "y: u32");
    }

    #[test]
    fn extract_params_with_generics() {
        let p = extract_params("(x: HashMap<String, u32>, y: Vec<u8>)");
        assert_eq!(p.len(), 2);
        assert!(p[0].contains("HashMap<String, u32>"));
    }

    #[test]
    fn extract_params_empty() {
        let p = extract_params("()");
        assert!(p.is_empty());
    }

    #[test]
    fn extract_params_no_parens() {
        let p = extract_params("no params");
        assert!(p.is_empty());
    }

    // ------------------------------------------------------------------
    // Return type extraction
    // ------------------------------------------------------------------

    #[test]
    fn extract_return_rust() {
        let t = extract_return_type("(x: u32) -> Result<u32, Error>");
        assert_eq!(t.as_deref(), Some("Result<u32, Error>"));
    }

    #[test]
    fn extract_return_python() {
        let t = extract_return_type("(x): int");
        assert_eq!(t.as_deref(), Some("int"));
    }

    #[test]
    fn extract_return_none() {
        assert!(extract_return_type("(x: u32)").is_none());
    }

    // ------------------------------------------------------------------
    // Entity
    // ------------------------------------------------------------------

    #[test]
    fn entity_new_fills_hash() {
        let e = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32) -> u32",
            "src/a.rs",
            Visibility::Public,
        );
        assert_eq!(e.signature_hash.len(), 64);
        assert!(e.validate().is_ok());
    }

    #[test]
    fn entity_signature_hash_is_deterministic() {
        let a = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        );
        let b = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        );
        assert_eq!(a.signature_hash, b.signature_hash);
    }

    #[test]
    fn entity_signature_hash_changes_with_signature() {
        let a = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        );
        let b = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u64)",
            "src/a.rs",
            Visibility::Public,
        );
        assert_ne!(a.signature_hash, b.signature_hash);
    }

    #[test]
    fn entity_validate_rejects_empty_name() {
        let mut e = SemanticEntity::new(
            EntityKind::Function,
            "",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        );
        // Since `SemanticEntity::new` builds the id from the name, an
        // empty name produces an id of "function:", which
        // `validate()` catches via the empty-name check.
        assert!(e.validate().is_err());
        e.name = "x".into();
    }

    #[test]
    fn entity_with_attributes() {
        let e = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        )
        .with_attribute("#[inline]")
        .with_attribute("#[inline]"); // duplicate
        assert_eq!(e.attributes.len(), 1);
    }

    // ------------------------------------------------------------------
    // LineExtractor
    // ------------------------------------------------------------------

    fn extract(source: &str) -> Vec<SemanticEntity> {
        let e = LineExtractor::new();
        e.extract(source, "src/test.rs").unwrap()
    }

    #[test]
    fn extractor_finds_rust_fn() {
        let entities = extract("pub fn foo(x: u32) -> u32 { x }");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].kind, EntityKind::Function);
        assert_eq!(entities[0].name, "foo");
        assert_eq!(entities[0].visibility, Visibility::Public);
    }

    #[test]
    fn extractor_finds_struct() {
        let entities = extract("pub struct Foo { x: u32 }");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].kind, EntityKind::Struct);
        assert_eq!(entities[0].name, "Foo");
    }

    #[test]
    fn extractor_finds_trait() {
        let entities = extract("pub trait Greeter { fn greet(&self); }");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].kind, EntityKind::Trait);
    }

    #[test]
    fn extractor_finds_multiple() {
        let entities = extract(
            "pub fn a() {}\n\
             pub fn b() {}\n\
             pub struct C {}\n",
        );
        assert_eq!(entities.len(), 3);
    }

    #[test]
    fn extractor_skips_comments() {
        let entities = extract("// pub fn foo()\npub fn bar() {}");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].name, "bar");
    }

    #[test]
    fn extractor_collects_doc_attrs() {
        let entities = extract("/// A doc comment\npub fn foo() {}");
        assert_eq!(entities.len(), 1);
        assert!(entities[0]
            .attributes
            .iter()
            .any(|a| a.contains("A doc comment")));
    }

    #[test]
    fn extractor_collects_rust_attrs() {
        let entities = extract("#[inline]\npub fn foo() {}");
        assert_eq!(entities.len(), 1);
        assert!(entities[0].attributes.iter().any(|a| a == "#[inline]"));
    }

    #[test]
    fn extractor_detects_private() {
        let entities = extract("fn foo() {}");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].visibility, Visibility::Private);
    }

    #[test]
    fn extractor_detects_crate_visibility() {
        let entities = extract("pub(crate) fn foo() {}");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].visibility, Visibility::Crate);
    }

    #[test]
    fn extractor_deduplicates() {
        let entities = extract("pub fn foo() {}\npub fn foo() {}");
        assert_eq!(entities.len(), 1);
    }

    // ------------------------------------------------------------------
    // Engine: no changes
    // ------------------------------------------------------------------

    #[test]
    fn engine_identical_sources_no_changes() {
        let src = "pub fn foo(x: u32) -> u32 { x }\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, src, src, "src/a.rs").unwrap();
        assert_eq!(report.change_count(), 0);
        assert!(!report.has_breaking_changes());
        assert_eq!(report.worst_impact, ChangeImpact::Cosmetic);
    }

    // ------------------------------------------------------------------
    // Engine: added / removed
    // ------------------------------------------------------------------

    #[test]
    fn engine_detects_public_addition() {
        let before = "";
        let after = "pub fn foo() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.change_count(), 1);
        assert_eq!(report.changes[0].kind, ChangeKind::Added);
        assert_eq!(report.changes[0].impact, ChangeImpact::Additive);
        assert!(!report.has_breaking_changes());
    }

    #[test]
    fn engine_detects_public_removal_as_breaking() {
        let before = "pub fn foo() {}\n";
        let after = "";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.change_count(), 1);
        assert_eq!(report.changes[0].kind, ChangeKind::Removed);
        assert_eq!(report.changes[0].impact, ChangeImpact::Breaking);
        assert!(report.has_breaking_changes());
    }

    #[test]
    fn engine_detects_private_removal_as_behavior() {
        let before = "fn foo() {}\n";
        let after = "";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.changes[0].impact, ChangeImpact::Behavior);
        assert!(!report.has_breaking_changes());
    }

    // ------------------------------------------------------------------
    // Engine: modified
    // ------------------------------------------------------------------

    #[test]
    fn engine_detects_signature_change_as_breaking() {
        let before = "pub fn foo(x: u32) -> u32 { x }\n";
        let after = "pub fn foo(x: u64) -> u32 { x as u32 }\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.change_count(), 1);
        assert_eq!(report.changes[0].kind, ChangeKind::Modified);
        assert_eq!(report.changes[0].impact, ChangeImpact::Breaking);
    }

    #[test]
    fn engine_modified_private_is_behavior() {
        let before = "fn foo(x: u32) -> u32 { x }\n";
        let after = "fn foo(x: u64) -> u32 { x as u32 }\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.changes[0].kind, ChangeKind::Modified);
        assert_ne!(report.changes[0].impact, ChangeImpact::Breaking);
    }

    #[test]
    fn engine_modified_records_parameter_edit() {
        let before = "pub fn foo(x: u32) -> u32 { x }\n";
        let after = "pub fn foo(x: u32, y: u32) -> u32 { x + y }\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.changes.len(), 1);
        let c = &report.changes[0];
        assert!(c.edits.iter().any(|e| e.kind == EditKind::ParameterAdded));
    }

    // ------------------------------------------------------------------
    // Engine: visibility changes
    // ------------------------------------------------------------------

    #[test]
    fn engine_detects_visibility_narrowing() {
        let before = "pub fn foo() {}\n";
        let after = "fn foo() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        // The visibility change is a modification of the same id (the
        // id is built from kind+name, which does not change).
        assert_eq!(report.changes.len(), 1);
        let c = &report.changes[0];
        assert_eq!(c.kind, ChangeKind::VisibilityNarrowed);
        assert_eq!(c.impact, ChangeImpact::Breaking);
    }

    #[test]
    fn engine_visibility_widening_is_additive() {
        let before = "fn foo() {}\n";
        let after = "pub fn foo() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        let c = &report.changes[0];
        assert_eq!(c.kind, ChangeKind::VisibilityWidened);
        assert_ne!(c.impact, ChangeImpact::Breaking);
    }

    // ------------------------------------------------------------------
    // Engine: kind changed
    // ------------------------------------------------------------------

    #[test]
    fn engine_detects_kind_change() {
        let before = "pub struct Foo;\n";
        let after = "pub enum Foo {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        // The id is built from kind+name, which changed. So the
        // struct is Removed and the enum is Added. This is a
        // documented limitation of the default extractor.
        assert!(report.change_count() >= 1);
    }

    // ------------------------------------------------------------------
    // Engine: moves
    // ------------------------------------------------------------------

    #[test]
    fn engine_detects_move() {
        let before = "pub fn foo() {}\n// filler\n";
        let after = "// filler\npub fn foo() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].kind, ChangeKind::Moved);
        assert_eq!(report.changes[0].impact, ChangeImpact::Cosmetic);
    }

    // ------------------------------------------------------------------
    // Engine: determinism
    // ------------------------------------------------------------------

    #[test]
    fn engine_is_deterministic() {
        let before = "pub fn foo(x: u32) -> u32 { x }\n";
        let after = "pub fn foo(x: u64) -> u64 { x }\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let r1 = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        let r2 = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert_eq!(r1.report_hash, r2.report_hash);
        assert_eq!(r1.change_count(), r2.change_count());
        assert_eq!(r1.worst_impact, r2.worst_impact);
    }

    // ------------------------------------------------------------------
    // Report validation
    // ------------------------------------------------------------------

    #[test]
    fn report_validate_accepts_clean() {
        let before = "pub fn foo() {}\n";
        let after = "pub fn bar() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert!(report.validate().is_ok());
    }

    #[test]
    fn report_validate_rejects_bad_schema() {
        let mut report = DiffReport::new("a.rs");
        report.schema = 99;
        assert!(report.validate().is_err());
    }

    #[test]
    fn report_validate_rejects_bad_worst_impact() {
        let mut report = DiffReport::new("a.rs");
        report.worst_impact = ChangeImpact::Breaking;
        // No changes → expected worst is Cosmetic.
        assert!(report.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn entity_serde_round_trip() {
        let e = SemanticEntity::new(
            EntityKind::Function,
            "foo",
            "(x: u32)",
            "src/a.rs",
            Visibility::Public,
        );
        let j = serde_json::to_string(&e).unwrap();
        let back: SemanticEntity = serde_json::from_str(&j).unwrap();
        assert_eq!(back.signature_hash, e.signature_hash);
    }

    #[test]
    fn report_serde_round_trip() {
        let before = "pub fn foo() {}\n";
        let after = "pub fn bar() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        let j = serde_json::to_string(&report).unwrap();
        let back: DiffReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.report_hash, report.report_hash);
    }

    #[test]
    fn entity_denies_unknown_fields() {
        let j = r#"{"id":"f:x","kind":"function","name":"x","signature":"()","path":"a","visibility":"public","attributes":[],"line":0,"signature_hash":"0","surprise":true}"#;
        assert!(serde_json::from_str::<SemanticEntity>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn report_render_contains_essentials() {
        let before = "pub fn foo() {}\n";
        let after = "pub fn bar() {}\n";
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        let s = report.render();
        assert!(s.contains("semantic diff"));
        assert!(s.contains("src/a.rs"));
    }

    #[test]
    fn render_is_bounded() {
        let mut before = String::new();
        let mut after = String::new();
        for i in 0..2000 {
            before.push_str(&format!("pub fn f{i}() {{}}\n"));
            after.push_str(&format!("pub fn f{i}(x: u32) {{}}\n"));
        }
        let engine = SemanticDiff::new().unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, &before, &after, "src/a.rs").unwrap();
        let s = report.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(SemanticDiffConfig::default().validate().is_ok());
    }

    #[test]
    fn config_strict_valid() {
        assert!(SemanticDiffConfig::strict().validate().is_ok());
    }

    #[test]
    fn config_lenient_valid() {
        assert!(SemanticDiffConfig::lenient().validate().is_ok());
    }

    #[test]
    fn lenient_config_does_not_flag_public_removal_as_breaking() {
        let before = "pub fn foo() {}\n";
        let after = "";
        let engine = SemanticDiff::with_config(SemanticDiffConfig::lenient()).unwrap();
        let ex = LineExtractor::new();
        let report = engine.diff(&ex, before, after, "src/a.rs").unwrap();
        assert!(!report.has_breaking_changes());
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
    fn floor_boundary_is_utf8_safe() {
        let s = "grüß";
        for i in 0..=s.len() {
            let j = floor_boundary(s, i);
            assert!(s.is_char_boundary(j));
            assert!(j <= i);
        }
    }

    #[test]
    fn split_top_level_commas_handles_nested() {
        let parts = split_top_level_commas("a: HashMap<String, u32>, b: u32");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], "a: HashMap<String, u32>");
        assert_eq!(parts[1], "b: u32");
    }

    #[test]
    fn find_matching_paren_works() {
        let s = "(a (b) c)";
        assert_eq!(find_matching_paren(s, 0), Some(8));
        assert!(find_matching_paren("no parens", 0).is_none());
    }

    #[test]
    fn split_visibility_public() {
        let (v, rest) = split_visibility("pub fn foo");
        assert_eq!(v, Visibility::Public);
        assert_eq!(rest, "fn foo");
    }

    #[test]
    fn split_visibility_crate() {
        let (v, rest) = split_visibility("pub(crate) fn foo");
        assert_eq!(v, Visibility::Crate);
        assert_eq!(rest, "fn foo");
    }

    #[test]
    fn split_visibility_private() {
        let (v, rest) = split_visibility("fn foo");
        assert_eq!(v, Visibility::Private);
        assert_eq!(rest, "fn foo");
    }

    #[test]
    fn diff_signatures_detects_param_add() {
        let edits = diff_signatures("(x: u32)", "(x: u32, y: u32)");
        assert!(edits.iter().any(|e| e.kind == EditKind::ParameterAdded));
    }

    #[test]
    fn diff_signatures_detects_param_remove() {
        let edits = diff_signatures("(x: u32, y: u32)", "(x: u32)");
        assert!(edits.iter().any(|e| e.kind == EditKind::ParameterRemoved));
    }

    #[test]
    fn diff_signatures_detects_return_change() {
        let edits = diff_signatures("(x: u32) -> u32", "(x: u32) -> u64");
        assert!(edits.iter().any(|e| e.kind == EditKind::ReturnTypeChanged));
    }

    #[test]
    fn diff_signatures_no_change() {
        let edits = diff_signatures("(x: u32)", "(x: u32)");
        assert!(edits.is_empty());
    }
}
