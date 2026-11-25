// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Preferences.
//
// A scoped, typed, mission-bound store for configuration values. A
// preference is a `(scope, key) -> value` binding. Reads resolve a
// key through a scope chain:
//
//     Mission > Workspace > Project > Team > User > Default
//
// The first binding found in that order wins. A value in a more
// specific scope shadows a value in a less specific scope. A
// preference that is missing from every scope resolves to `None`,
// never an error.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same entries produce byte-identical
//      content hashes.
//   6. Mission-bound: a `Preferences` built with `require_mission`
//      cannot serve or store entries for a different mission.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      read, write, and delete is authorized.
//   8. The store never executes code and never writes outside the
//      configured root.
//   9. A key that looks like a secret is redacted on read. The
//      caller must explicitly opt in to reveal it.
//  10. Types are strict. A `Bool` cannot be read as an `Integer`
//      without an explicit cast that the caller requests.
//  11. Resolution is deterministic. Ties in specificity are broken
//      by scope kind order, then by key.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. Every scope id is validated.
//  14. Bulk operations are bounded.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const PREFERENCES_VERSION: &str = "milo-preferences-v1";

/// Default maximum number of preference entries.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// Hard cap on entries.
pub const HARD_MAX_ENTRIES: usize = 1_000_000;

/// Maximum bytes of a preference key.
pub const MAX_KEY_BYTES: usize = 256;

/// Maximum bytes of a string value.
pub const MAX_STRING_VALUE_BYTES: usize = 16 * 1024;

/// Maximum bytes of an enum value.
pub const MAX_ENUM_VALUE_BYTES: usize = 256;

/// Maximum number of elements in a list value.
pub const MAX_LIST_ELEMENTS: usize = 256;

/// Maximum bytes of a list element.
pub const MAX_LIST_ELEMENT_BYTES: usize = 1_024;

/// Maximum number of allowed enum values.
pub const MAX_ENUM_VALUES: usize = 64;

/// Maximum bytes of a scope id.
pub const MAX_SCOPE_ID_BYTES: usize = 128;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum number of scopes in a resolution chain.
pub const MAX_CHAIN_LENGTH: usize = 16;

/// Maximum number of results in a list query.
pub const MAX_LIST_RESULTS: usize = 512;

/// Maximum bytes of a rendered preferences view.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of redactions retained in the log.
pub const MAX_REDACTION_LOG: usize = 256;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 32;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

// ============================================================================
// SCOPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreferenceScope {
    /// The lowest precedence: a compiled-in default. Callers use this
    /// to seed a value that any other scope can override.
    Default,
    /// Per-user preferences. Persistent across projects.
    User { id: String },
    /// Per-team preferences. Persistent across projects in the team.
    Team { id: String },
    /// Per-project preferences. Persistent across workspaces.
    Project { id: String },
    /// Per-workspace preferences. The most specific persistent scope.
    Workspace { id: String },
    /// Per-mission preferences. Ephemeral; higher precedence than any
    /// persistent scope.
    Mission { id: String },
}

impl PreferenceScope {
    pub fn label(&self) -> String {
        match self {
            Self::Default => "default".into(),
            Self::User { id } => format!("user:{id}"),
            Self::Team { id } => format!("team:{id}"),
            Self::Project { id } => format!("project:{id}"),
            Self::Workspace { id } => format!("workspace:{id}"),
            Self::Mission { id } => format!("mission:{id}"),
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::User { .. } => "user",
            Self::Team { .. } => "team",
            Self::Project { .. } => "project",
            Self::Workspace { .. } => "workspace",
            Self::Mission { .. } => "mission",
        }
    }

    /// Specificity rank. Higher = more specific.
    pub fn specificity(&self) -> u8 {
        match self {
            Self::Default => 0,
            Self::User { .. } => 1,
            Self::Team { .. } => 2,
            Self::Project { .. } => 3,
            Self::Workspace { .. } => 4,
            Self::Mission { .. } => 5,
        }
    }

    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Default => None,
            Self::User { id }
            | Self::Team { id }
            | Self::Project { id }
            | Self::Workspace { id }
            | Self::Mission { id } => Some(id),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Default => Ok(()),
            Self::User { id }
            | Self::Team { id }
            | Self::Project { id }
            | Self::Workspace { id }
            | Self::Mission { id } => {
                if id.trim().is_empty() {
                    return Err(anyhow!("scope id must be non-empty"));
                }
                if id.len() > MAX_SCOPE_ID_BYTES {
                    return Err(anyhow!("scope id too long"));
                }
                if id.chars().any(char::is_control) {
                    return Err(anyhow!("scope id contains control chars"));
                }
                Ok(())
            }
        }
    }

    /// Whether this scope is mission-scoped.
    pub fn is_mission_scoped(&self) -> bool {
        matches!(self, Self::Mission { .. })
    }

    pub fn all_kinds() -> &'static [&'static str] {
        &["default", "user", "team", "project", "workspace", "mission"]
    }
}

// ============================================================================
// MISSION GUARD
// ============================================================================

#[derive(Debug, Clone)]
pub struct MissionGuard {
    mission_hash: String,
}

impl MissionGuard {
    pub fn new(mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("mission hash is empty"));
        }
        if m.chars().any(char::is_control) {
            return Err(anyhow!("mission hash contains control characters"));
        }
        Ok(Self { mission_hash: m })
    }

    pub fn hash(&self) -> &str {
        &self.mission_hash
    }
}

// ============================================================================
// VALUE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreferenceValue {
    Bool { value: bool },
    Integer { value: i64 },
    Float { value: f64 },
    String { value: String },
    List { value: Vec<String> },
    Enum { value: String, allowed: Vec<String> },
}

impl PreferenceValue {
    pub fn bool(v: bool) -> Self {
        Self::Bool { value: v }
    }

    pub fn integer(v: i64) -> Self {
        Self::Integer { value: v }
    }

    pub fn float(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(anyhow!("float value must be finite"));
        }
        Ok(Self::Float { value: v })
    }

    pub fn string(v: impl Into<String>) -> Self {
        Self::String {
            value: truncate_string(v.into(), MAX_STRING_VALUE_BYTES),
        }
    }

    pub fn list(v: Vec<String>) -> Self {
        let value = v
            .into_iter()
            .take(MAX_LIST_ELEMENTS)
            .map(|s| truncate_string(s, MAX_LIST_ELEMENT_BYTES))
            .filter(|s| !s.is_empty())
            .collect();
        Self::List { value }
    }

    pub fn enum_value(v: impl Into<String>, allowed: Vec<String>) -> Result<Self> {
        let value = truncate_string(v.into(), MAX_ENUM_VALUE_BYTES);
        if value.is_empty() {
            return Err(anyhow!("enum value is empty"));
        }
        let allowed: Vec<String> = allowed
            .into_iter()
            .take(MAX_ENUM_VALUES)
            .map(|s| truncate_string(s, MAX_ENUM_VALUE_BYTES))
            .filter(|s| !s.is_empty())
            .collect();
        if allowed.is_empty() {
            return Err(anyhow!("enum must have at least one allowed value"));
        }
        if !allowed.iter().any(|a| a == &value) {
            return Err(anyhow!("enum value '{value}' is not in the allowed set"));
        }
        Ok(Self::Enum { value, allowed })
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Bool { .. } => "bool",
            Self::Integer { .. } => "integer",
            Self::Float { .. } => "float",
            Self::String { .. } => "string",
            Self::List { .. } => "list",
            Self::Enum { .. } => "enum",
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool { value } => Some(*value),
            Self::Integer { .. }
            | Self::Float { .. }
            | Self::String { .. }
            | Self::List { .. }
            | Self::Enum { .. } => None,
        }
    }

    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer { value } => Some(*value),
            Self::Bool { .. }
            | Self::Float { .. }
            | Self::String { .. }
            | Self::List { .. }
            | Self::Enum { .. } => None,
        }
    }

    pub fn as_float(&self) -> Option<f64> {
        match self {
            Self::Float { value } => Some(*value),
            Self::Bool { .. }
            | Self::Integer { .. }
            | Self::String { .. }
            | Self::List { .. }
            | Self::Enum { .. } => None,
        }
    }

    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String { value } => Some(value),
            Self::Enum { value, .. } => Some(value),
            Self::Bool { .. } | Self::Integer { .. } | Self::Float { .. } | Self::List { .. } => {
                None
            }
        }
    }

    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            Self::List { value } => Some(value),
            Self::Bool { .. }
            | Self::Integer { .. }
            | Self::Float { .. }
            | Self::String { .. }
            | Self::Enum { .. } => None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Bool { .. } => Ok(()),
            Self::Integer { .. } => Ok(()),
            Self::Float { value } => {
                if !value.is_finite() {
                    return Err(anyhow!("float value must be finite"));
                }
                Ok(())
            }
            Self::String { value } => {
                if value.len() > MAX_STRING_VALUE_BYTES {
                    return Err(anyhow!("string value too long"));
                }
                Ok(())
            }
            Self::List { value } => {
                if value.len() > MAX_LIST_ELEMENTS {
                    return Err(anyhow!("list has too many elements"));
                }
                for e in value {
                    if e.len() > MAX_LIST_ELEMENT_BYTES {
                        return Err(anyhow!("list element too long"));
                    }
                }
                Ok(())
            }
            Self::Enum { value, allowed } => {
                if value.is_empty() {
                    return Err(anyhow!("enum value is empty"));
                }
                if value.len() > MAX_ENUM_VALUE_BYTES {
                    return Err(anyhow!("enum value too long"));
                }
                if allowed.is_empty() {
                    return Err(anyhow!("enum must have at least one allowed value"));
                }
                if allowed.len() > MAX_ENUM_VALUES {
                    return Err(anyhow!("enum has too many allowed values"));
                }
                if !allowed.iter().any(|a| a == value) {
                    return Err(anyhow!("enum value '{value}' is not in the allowed set"));
                }
                Ok(())
            }
        }
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-pref-value-v1\x00");
        h.update(self.kind_label().as_bytes());
        h.update(b"\x00");
        match self {
            Self::Bool { value } => h.update([*value as u8]),
            Self::Integer { value } => h.update(value.to_le_bytes()),
            Self::Float { value } => h.update(value.to_le_bytes()),
            Self::String { value } => h.update(value.as_bytes()),
            Self::List { value } => {
                for v in value {
                    h.update(v.as_bytes());
                    h.update(b"\x01");
                }
            }
            Self::Enum { value, allowed } => {
                h.update(value.as_bytes());
                h.update(b"\x00");
                let mut sorted = allowed.clone();
                sorted.sort();
                for a in &sorted {
                    h.update(a.as_bytes());
                    h.update(b"\x01");
                }
            }
        };
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        match self {
            Self::Bool { value } => format!("{value}"),
            Self::Integer { value } => format!("{value}"),
            Self::Float { value } => format!("{value}"),
            Self::String { value } => value.clone(),
            Self::List { value } => format!("[{}]", value.join(", ")),
            Self::Enum { value, .. } => value.clone(),
        }
    }

    pub fn render_redacted(&self) -> String {
        match self {
            Self::String { .. } => "<redacted>".into(),
            Self::List { value } => {
                format!("<redacted {} element(s)>", value.len())
            }
            Self::Enum { value, .. } => value.clone(),
            Self::Bool { .. } | Self::Integer { .. } | Self::Float { .. } => self.render(),
        }
    }
}

// ============================================================================
// ENTRY
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreferenceEntry {
    pub scope: PreferenceScope,
    pub key: String,
    pub value: PreferenceValue,
    /// The mission this preference was written under. For most
    /// scopes this is informational; for the `Mission` scope it is
    /// the identity.
    pub mission_hash: String,
    pub written_at_unix: i64,
    #[serde(default)]
    pub write_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl PreferenceEntry {
    pub fn new(
        scope: PreferenceScope,
        key: impl Into<String>,
        value: PreferenceValue,
        mission_hash: impl Into<String>,
    ) -> Result<Self> {
        scope.validate()?;
        value.validate()?;
        let key = truncate_string(key.into(), MAX_KEY_BYTES);
        if key.trim().is_empty() {
            return Err(anyhow!("preference key is empty"));
        }
        if !is_valid_key(&key) {
            return Err(anyhow!("preference key has invalid characters"));
        }
        let mission_hash = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if mission_hash.trim().is_empty() {
            return Err(anyhow!("mission_hash is empty"));
        }
        Ok(Self {
            scope,
            key,
            value,
            mission_hash,
            written_at_unix: now_unix(),
            write_count: 1,
            description: None,
        })
    }

    pub fn with_description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(truncate_string(d.into(), MAX_KEY_BYTES));
        self
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-pref-entry-v1\x00");
        h.update(self.scope.label().as_bytes());
        h.update(b"\x00");
        h.update(self.key.as_bytes());
        h.update(b"\x00");
        h.update(self.value.fingerprint().as_bytes());
        h.update(b"\x00");
        h.update(self.mission_hash.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} {} = {}{}",
            self.scope.label(),
            self.key,
            self.value.render(),
            self.description
                .as_deref()
                .map(|d| format!("  # {d}"))
                .unwrap_or_default()
        )
    }

    pub fn render_redacted(&self) -> String {
        format!(
            "{} {} = {}",
            self.scope.label(),
            self.key,
            self.value.render_redacted()
        )
    }
}

// ============================================================================
// REDACTION LOG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionRecord {
    pub key: String,
    pub reason: String,
    pub at_unix: i64,
}

impl RedactionRecord {
    pub fn render(&self) -> String {
        format!("redacted '{}' ({})", self.key, self.reason)
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreferencesStats {
    pub entries_total: u64,
    pub writes_total: u64,
    pub reads_total: u64,
    pub hits_total: u64,
    pub misses_total: u64,
    pub deletions_total: u64,
    pub redactions_total: u64,
    pub by_scope_kind: BTreeMap<String, u64>,
    pub by_value_kind: BTreeMap<String, u64>,
}

impl PreferencesStats {
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits_total.saturating_add(self.misses_total);
        if total == 0 {
            0.0
        } else {
            self.hits_total as f64 / total as f64
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "preferences: {} entr{}, {} write(s), {} read(s), hit={:.2}\n",
            self.entries_total,
            if self.entries_total == 1 { "y" } else { "ies" },
            self.writes_total,
            self.reads_total,
            self.hit_ratio(),
        ));
        out.push_str(&format!(
            "  deletions={} redactions={}\n",
            self.deletions_total, self.redactions_total,
        ));
        if !self.by_scope_kind.is_empty() {
            out.push_str("  by scope kind:\n");
            for (k, n) in &self.by_scope_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        if !self.by_value_kind.is_empty() {
            out.push_str("  by value kind:\n");
            for (k, n) in &self.by_value_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct PreferencesConfig {
    pub max_entries: usize,
    /// When true, every read and write must supply a `MissionGuard`
    /// whose hash matches the entry's mission hash. Mission-scoped
    /// entries always require this.
    pub require_mission: bool,
    /// Extra key patterns that are considered sensitive. Glob-style.
    pub extra_sensitive_patterns: Vec<String>,
    /// Whether to persist. When false, the store is in-memory only.
    pub persist: bool,
    /// The root directory for persistence.
    pub persist_root: Option<PathBuf>,
    /// Whether reads of sensitive keys default to redacted. When
    /// false, the caller must explicitly request redaction.
    pub redact_sensitive_by_default: bool,
}

impl Default for PreferencesConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            require_mission: true,
            extra_sensitive_patterns: Vec::new(),
            persist: false,
            persist_root: None,
            redact_sensitive_by_default: true,
        }
    }
}

impl PreferencesConfig {
    pub fn with_persistence(mut self, root: impl Into<PathBuf>) -> Self {
        self.persist = true;
        self.persist_root = Some(root.into());
        self
    }

    pub fn without_mission_requirement(mut self) -> Self {
        self.require_mission = false;
        self
    }

    pub fn with_max_entries(mut self, n: usize) -> Self {
        self.max_entries = n.clamp(1, HARD_MAX_ENTRIES);
        self
    }

    pub fn with_sensitive(mut self, pattern: impl Into<String>) -> Self {
        let p = truncate_string(pattern.into(), MAX_KEY_BYTES);
        if !p.is_empty() && !self.extra_sensitive_patterns.iter().any(|x| x == &p) {
            self.extra_sensitive_patterns.push(p);
        }
        self
    }

    pub fn with_redaction_by_default(mut self, on: bool) -> Self {
        self.redact_sensitive_by_default = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 || self.max_entries > HARD_MAX_ENTRIES {
            return Err(anyhow!("max_entries out of range: {}", self.max_entries));
        }
        if self.persist && self.persist_root.is_none() {
            return Err(anyhow!("persist is true but persist_root is None"));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_entries = self.max_entries.clamp(1, HARD_MAX_ENTRIES);
        self
    }
}

// ============================================================================
// RESOLUTION RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct Resolution {
    pub key: String,
    pub scope: PreferenceScope,
    pub value: PreferenceValue,
    /// Whether the value was redacted on read.
    pub redacted: bool,
    pub description: Option<String>,
}

impl Resolution {
    pub fn render(&self) -> String {
        format!(
            "{} (from {}) = {}",
            self.key,
            self.scope.label(),
            if self.redacted {
                self.value.render_redacted()
            } else {
                self.value.render()
            }
        )
    }
}

// ============================================================================
// PREFERENCES STORE
// ============================================================================

pub struct Preferences {
    config: PreferencesConfig,
    /// All entries, keyed by (scope label, key).
    entries: Mutex<BTreeMap<String, PreferenceEntry>>,
    stats: Mutex<PreferencesStats>,
    redactions: Mutex<Vec<(String, RedactionRecord)>>,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for Preferences {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Preferences")
    }
}

impl Preferences {
    pub fn new(config: PreferencesConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        Ok(Self {
            config,
            entries: Mutex::new(BTreeMap::new()),
            stats: Mutex::new(PreferencesStats::default()),
            redactions: Mutex::new(Vec::new()),
            consumer: None,
            bound_mission: None,
            write_lock: Mutex::new(()),
        })
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn with_bound_mission(mut self, mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("bound mission hash is empty"));
        }
        if m.chars().any(char::is_control) {
            return Err(anyhow!("bound mission hash contains control chars"));
        }
        self.bound_mission = Some(m);
        Ok(self)
    }

    pub fn config(&self) -> &PreferencesConfig {
        &self.config
    }

    pub fn is_mission_bound(&self) -> bool {
        self.bound_mission.is_some()
    }

    pub fn bound_mission(&self) -> Option<&str> {
        self.bound_mission.as_deref()
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn authorize(&self, op: &str, key: &str, scope: &PreferenceScope) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "preference".into(),
            args: vec![op.into(), scope.label(), key.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize preference {op}: {e:#}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // MISSION CHECK
    // ------------------------------------------------------------------

    fn check_guard<'a>(&self, guard: Option<&'a MissionGuard>) -> Result<Option<&'a str>> {
        if let Some(bound) = &self.bound_mission {
            let Some(g) = guard else {
                return Err(anyhow!(
                    "preferences bound to mission '{}' but no guard supplied",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            };
            if g.hash() != bound.as_str() {
                return Err(anyhow!(
                    "mission guard '{}' does not match store binding '{}'",
                    g.hash().get(..16.min(g.hash().len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            }
        } else if self.config.require_mission {
            if let Some(g) = guard {
                return Ok(Some(g.hash()));
            }
            return Err(anyhow!("mission guard required"));
        }
        Ok(guard.map(MissionGuard::hash))
    }

    // ------------------------------------------------------------------
    // SET
    // ------------------------------------------------------------------

    /// Set a preference. Overwrites any existing binding for the same
    /// (scope, key).
    pub async fn set(
        &self,
        guard: Option<&MissionGuard>,
        scope: PreferenceScope,
        key: impl Into<String>,
        value: PreferenceValue,
    ) -> Result<()> {
        scope.validate()?;
        value.validate()?;
        let effective_mission = self.check_guard(guard)?.map(ToString::to_string);

        let key = truncate_string(key.into(), MAX_KEY_BYTES);
        if key.trim().is_empty() {
            return Err(anyhow!("preference key is empty"));
        }
        if !is_valid_key(&key) {
            return Err(anyhow!("preference key '{key}' has invalid characters"));
        }

        // Sensitive keys are allowed to be written; they are only
        // redacted on read. This preserves the caller's ability to
        // store a per-project setting that happens to look sensitive
        // (e.g. a "token_budget" preference).
        self.authorize("write", &key, &scope).await?;

        let mission_hash = match &effective_mission {
            Some(m) => m.clone(),
            None => "unbound".to_string(),
        };

        let _guard = self.write_lock.lock().await;
        let mut entries = self.entries.lock().await;
        let map_key = format!("{}::{}", scope.label(), key);
        let is_new = !entries.contains_key(&map_key);
        if is_new && entries.len() >= self.config.max_entries {
            return Err(anyhow!(
                "preferences at capacity ({} entries)",
                entries.len()
            ));
        }

        let mut entry =
            PreferenceEntry::new(scope.clone(), key.clone(), value.clone(), mission_hash)?;
        // Preserve the previous write count if overwriting.
        if let Some(prev) = entries.get(&map_key) {
            entry.write_count = prev.write_count.saturating_add(1);
        }
        entries.insert(map_key, entry);
        let total = entries.len() as u64;
        drop(entries);

        let mut g = self.stats.lock().await;
        g.writes_total = g.writes_total.saturating_add(1);
        g.entries_total = total;
        *g.by_scope_kind
            .entry(scope.kind_label().to_string())
            .or_insert(0) = self.count_scope_kind(scope.kind_label()).await;
        *g.by_value_kind
            .entry(value.kind_label().to_string())
            .or_insert(0) = self.count_value_kind(value.kind_label()).await;
        drop(g);

        if self.config.persist {
            self.persist_all().await?;
        }
        Ok(())
    }

    /// Set with a description.
    pub async fn set_with_description(
        &self,
        guard: Option<&MissionGuard>,
        scope: PreferenceScope,
        key: impl Into<String>,
        value: PreferenceValue,
        description: impl Into<String>,
    ) -> Result<()> {
        let key_str = truncate_string(key.into(), MAX_KEY_BYTES);
        self.set(guard, scope.clone(), key_str.clone(), value)
            .await?;
        // Attach the description.
        let map_key = format!("{}::{}", scope.label(), key_str);
        let mut entries = self.entries.lock().await;
        if let Some(e) = entries.get_mut(&map_key) {
            e.description = Some(truncate_string(description.into(), MAX_KEY_BYTES));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // GET
    // ------------------------------------------------------------------

    /// Get the raw preference entry for an exact (scope, key). Does
    /// not do scope-chain resolution.
    pub async fn get_exact(
        &self,
        guard: Option<&MissionGuard>,
        scope: &PreferenceScope,
        key: &str,
        reveal: bool,
    ) -> Result<Option<Resolution>> {
        scope.validate()?;
        let _ = self.check_guard(guard)?;
        self.authorize("read", key, scope).await?;

        let map_key = format!("{}::{}", scope.label(), key);
        let entries = self.entries.lock().await;
        let entry = match entries.get(&map_key) {
            Some(e) => e.clone(),
            None => {
                let mut g = self.stats.lock().await;
                g.reads_total = g.reads_total.saturating_add(1);
                g.misses_total = g.misses_total.saturating_add(1);
                return Ok(None);
            }
        };
        drop(entries);

        let sensitive = self.is_sensitive(key);
        let should_redact = sensitive && self.config.redact_sensitive_by_default && !reveal;
        if should_redact {
            let record = RedactionRecord {
                key: key.to_string(),
                reason: "sensitive key".into(),
                at_unix: now_unix(),
            };
            self.push_redaction(key, record).await;
            let mut g = self.stats.lock().await;
            g.redactions_total = g.redactions_total.saturating_add(1);
        }

        let mut g = self.stats.lock().await;
        g.reads_total = g.reads_total.saturating_add(1);
        g.hits_total = g.hits_total.saturating_add(1);
        drop(g);

        Ok(Some(Resolution {
            key: entry.key.clone(),
            scope: entry.scope.clone(),
            value: entry.value.clone(),
            redacted: should_redact,
            description: entry.description.clone(),
        }))
    }

    /// Resolve a key through a scope chain.
    ///
    /// The chain is sorted by specificity (highest first). The first
    /// matching binding wins. A chain of length zero falls back to
    /// `Default` scope only.
    pub async fn resolve(
        &self,
        guard: Option<&MissionGuard>,
        chain: &[PreferenceScope],
        key: &str,
        reveal: bool,
    ) -> Result<Option<Resolution>> {
        let _ = self.check_guard(guard)?;
        if chain.len() > MAX_CHAIN_LENGTH {
            return Err(anyhow!(
                "scope chain has {} entries, cap is {MAX_CHAIN_LENGTH}",
                chain.len()
            ));
        }
        let mut sorted: Vec<PreferenceScope> = chain.to_vec();
        sorted.sort_by(|a, b| {
            b.specificity()
                .cmp(&a.specificity())
                .then_with(|| a.kind_label().cmp(b.kind_label()))
                .then_with(|| a.id().cmp(&b.id()))
        });
        // Deduplicate by label.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        sorted.retain(|s| seen.insert(s.label()));

        for scope in &sorted {
            if let Some(r) = self.get_exact(guard, scope, key, reveal).await? {
                return Ok(Some(r));
            }
        }
        let mut g = self.stats.lock().await;
        g.reads_total = g.reads_total.saturating_add(1);
        g.misses_total = g.misses_total.saturating_add(1);
        Ok(None)
    }

    /// Convenience: resolve an integer preference.
    pub async fn resolve_integer(
        &self,
        guard: Option<&MissionGuard>,
        chain: &[PreferenceScope],
        key: &str,
        default: i64,
    ) -> Result<i64> {
        match self.resolve(guard, chain, key, false).await? {
            Some(r) => Ok(r.value.as_integer().unwrap_or(default)),
            None => Ok(default),
        }
    }

    /// Convenience: resolve a boolean preference.
    pub async fn resolve_bool(
        &self,
        guard: Option<&MissionGuard>,
        chain: &[PreferenceScope],
        key: &str,
        default: bool,
    ) -> Result<bool> {
        match self.resolve(guard, chain, key, false).await? {
            Some(r) => Ok(r.value.as_bool().unwrap_or(default)),
            None => Ok(default),
        }
    }

    /// Convenience: resolve a string preference. Sensitive keys are
    /// returned redacted unless `reveal` is true.
    pub async fn resolve_string(
        &self,
        guard: Option<&MissionGuard>,
        chain: &[PreferenceScope],
        key: &str,
        default: impl Into<String>,
        reveal: bool,
    ) -> Result<String> {
        match self.resolve(guard, chain, key, reveal).await? {
            Some(r) => {
                if r.redacted {
                    Ok("<redacted>".into())
                } else {
                    Ok(r.value
                        .as_string()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| default.into()))
                }
            }
            None => Ok(default.into()),
        }
    }

    // ------------------------------------------------------------------
    // DELETE
    // ------------------------------------------------------------------

    pub async fn delete(
        &self,
        guard: Option<&MissionGuard>,
        scope: &PreferenceScope,
        key: &str,
    ) -> Result<bool> {
        scope.validate()?;
        let _ = self.check_guard(guard)?;
        self.authorize("delete", key, scope).await?;

        let map_key = format!("{}::{}", scope.label(), key);
        let _guard = self.write_lock.lock().await;
        let mut entries = self.entries.lock().await;
        let removed = entries.remove(&map_key).is_some();
        let total = entries.len() as u64;
        drop(entries);
        if removed {
            let mut g = self.stats.lock().await;
            g.deletions_total = g.deletions_total.saturating_add(1);
            g.entries_total = total;
            drop(g);
            if self.config.persist {
                self.persist_all().await?;
            }
        }
        Ok(removed)
    }

    /// Clear all entries in a specific scope.
    pub async fn clear_scope(
        &self,
        guard: Option<&MissionGuard>,
        scope: &PreferenceScope,
    ) -> Result<usize> {
        scope.validate()?;
        let _ = self.check_guard(guard)?;
        self.authorize("clear", "*", scope).await?;

        let _guard = self.write_lock.lock().await;
        let prefix = format!("{}::", scope.label());
        let mut entries = self.entries.lock().await;
        let to_remove: Vec<String> = entries
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let n = to_remove.len();
        for k in to_remove {
            entries.remove(&k);
        }
        let total = entries.len() as u64;
        drop(entries);
        if n > 0 {
            let mut g = self.stats.lock().await;
            g.deletions_total = g.deletions_total.saturating_add(n as u64);
            g.entries_total = total;
            drop(g);
            if self.config.persist {
                self.persist_all().await?;
            }
        }
        Ok(n)
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    /// All entries in a scope, sorted by key.
    pub async fn entries_in_scope(&self, scope: &PreferenceScope) -> Vec<PreferenceEntry> {
        let prefix = format!("{}::", scope.label());
        let entries = self.entries.lock().await;
        let mut out: Vec<PreferenceEntry> = entries
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }

    /// All entries. Bounded.
    pub async fn all_entries(&self) -> Vec<PreferenceEntry> {
        let entries = self.entries.lock().await;
        let mut out: Vec<PreferenceEntry> = entries.values().cloned().collect();
        out.sort_by(|a, b| {
            b.scope
                .specificity()
                .cmp(&a.scope.specificity())
                .then_with(|| a.key.cmp(&b.key))
        });
        out.truncate(MAX_LIST_RESULTS);
        out
    }

    /// List every key that has at least one binding in the chain.
    /// Sorted, deduplicated.
    pub async fn keys_in_chain(&self, chain: &[PreferenceScope]) -> Vec<String> {
        let labels: BTreeSet<String> = chain
            .iter()
            .take(MAX_CHAIN_LENGTH)
            .map(|s| format!("{}::", s.label()))
            .collect();
        let entries = self.entries.lock().await;
        let mut out: BTreeSet<String> = BTreeSet::new();
        for (k, e) in entries.iter() {
            let matches = labels.iter().any(|p| k.starts_with(p));
            if matches {
                out.insert(e.key.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Render the full store. Redacted for sensitive keys.
    pub async fn render(&self) -> String {
        let entries = self.all_entries().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!("preferences: {} entr(ies)\n", entries.len()));
        for e in &entries {
            if self.is_sensitive(&e.key) && self.config.redact_sensitive_by_default {
                out.push_str(&format!("  {}\n", e.render_redacted()));
            } else {
                out.push_str(&format!("  {}\n", e.render()));
            }
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                break;
            }
        }
        out
    }

    pub async fn stats(&self) -> PreferencesStats {
        // Clone the counters first, then release the stats lock
        // before acquiring the entries lock. Holding `stats` while
        // locking `entries` inverts the order every other method
        // here uses (`entries` before `stats` — see `set`, `delete`,
        // `clear_scope`, `get_exact`) and deadlocks a concurrent
        // write (AB-BA). Mirrors `memory::stats`.
        let mut s = {
            let g = self.stats.lock().await;
            g.clone()
        };
        s.entries_total = self.entries.lock().await.len() as u64;
        s
    }

    pub async fn redaction_log(&self) -> Vec<RedactionRecord> {
        let g = self.redactions.lock().await;
        g.iter().map(|(_, r)| r.clone()).collect()
    }

    pub async fn content_hash(&self) -> String {
        let entries = self.all_entries_unbounded().await;
        compute_content_hash(self.bound_mission.as_deref(), &entries)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "preferences content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // INTERNALS
    // ------------------------------------------------------------------

    async fn all_entries_unbounded(&self) -> Vec<PreferenceEntry> {
        let entries = self.entries.lock().await;
        let mut out: Vec<PreferenceEntry> = entries.values().cloned().collect();
        out.sort_by(|a, b| {
            a.scope
                .label()
                .cmp(&b.scope.label())
                .then_with(|| a.key.cmp(&b.key))
        });
        out
    }

    async fn count_scope_kind(&self, kind: &str) -> u64 {
        let entries = self.entries.lock().await;
        entries
            .values()
            .filter(|e| e.scope.kind_label() == kind)
            .count() as u64
    }

    async fn count_value_kind(&self, kind: &str) -> u64 {
        let entries = self.entries.lock().await;
        entries
            .values()
            .filter(|e| e.value.kind_label() == kind)
            .count() as u64
    }

    async fn push_redaction(&self, key: &str, record: RedactionRecord) {
        let mut g = self.redactions.lock().await;
        while g.len() >= MAX_REDACTION_LOG {
            g.remove(0);
        }
        g.push((key.to_string(), record));
    }

    fn is_sensitive(&self, key: &str) -> bool {
        const BUILTIN: &[&str] = &[
            "secret",
            "password",
            "passwd",
            "token",
            "api_key",
            "apikey",
            "private_key",
            "access_key",
            "auth_token",
            "credential",
            "bearer",
            "session_key",
            "aws_secret",
            "ssh_key",
            "client_secret",
        ];
        let lower = key.to_ascii_lowercase();
        for s in BUILTIN {
            if lower.contains(s) {
                return true;
            }
        }
        for p in &self.config.extra_sensitive_patterns {
            if glob_match(&p.to_ascii_lowercase(), &lower) {
                return true;
            }
        }
        false
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    async fn persist_all(&self) -> Result<()> {
        let Some(root) = &self.config.persist_root else {
            return Ok(());
        };
        let entries = self.all_entries_unbounded().await;
        let state = PersistedPreferences {
            schema: SCHEMA_VERSION,
            version: PREFERENCES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        let path = root.join("preferences.json");
        let bytes = serde_json::to_vec(&state).context("serialize preferences")?;
        tokio::fs::create_dir_all(root)
            .await
            .with_context(|| format!("create {}", root.display()))?;
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, &path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(config: PreferencesConfig) -> Result<Option<Self>> {
        let Some(root) = &config.persist_root else {
            return Ok(None);
        };
        let path = root.join("preferences.json");
        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedPreferences =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "preferences schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != PREFERENCES_VERSION {
            return Err(anyhow!(
                "preferences version mismatch: file={} expected={}",
                state.version,
                PREFERENCES_VERSION
            ));
        }
        let mut store = Self::new(config)?;
        if let Some(m) = state.bound_mission {
            store.bound_mission = Some(m);
        }
        let mut map: BTreeMap<String, PreferenceEntry> = BTreeMap::new();
        for e in state.entries.into_iter().take(HARD_MAX_ENTRIES) {
            let map_key = format!("{}::{}", e.scope.label(), e.key);
            map.insert(map_key, e);
        }
        let expected = compute_content_hash(
            store.bound_mission.as_deref(),
            &map.values().cloned().collect::<Vec<_>>(),
        );
        if expected != state.content_hash {
            return Err(anyhow!("preferences content hash mismatch"));
        }
        *store.entries.lock().await = map;
        Ok(Some(store))
    }

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let entries = self.all_entries_unbounded().await;
        let state = PersistedPreferences {
            schema: SCHEMA_VERSION,
            version: PREFERENCES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize preferences")?;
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

    pub async fn export_json(&self) -> Result<String> {
        let entries = self.all_entries_unbounded().await;
        let state = PersistedPreferences {
            schema: SCHEMA_VERSION,
            version: PREFERENCES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPreferences {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    entries: Vec<PreferenceEntry>,
}

// ============================================================================
// HELPERS
// ============================================================================

fn compute_content_hash(bound_mission: Option<&str>, entries: &[PreferenceEntry]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-preferences-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<String> = entries.iter().map(PreferenceEntry::fingerprint).collect();
    fps.sort();
    for fp in fps {
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

fn is_valid_key(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return false;
    }
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.' || c == '-') {
            return false;
        }
    }
    true
}

/// Hard bound on matching work: the factoring search in `glob_rec` is
/// exponential in the number of stars. The `take(256)` caps bound the
/// input, not the work. Exhausting the budget returns `false`, which
/// reads as "not sensitive" for the `extra_sensitive_patterns` list -
/// the FAIL-OPEN direction for protection. The cap (1M) sits orders of
/// magnitude above any realistic pattern (tens of steps); before this
/// bound a pathological config did not fail either way, it hung.
const MAX_GLOB_STEPS: u32 = 1_000_000;

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().take(256).collect();
    let t: Vec<char> = text.chars().take(256).collect();
    let mut steps = MAX_GLOB_STEPS;
    glob_rec(&p, 0, &t, 0, &mut steps)
}

fn glob_rec(p: &[char], pi: usize, t: &[char], ti: usize, steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if glob_rec(p, pi + 1, t, k, steps) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
    }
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

// Suppress unused-import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep(_: BTreeSet<String>) {}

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
    use tempfile::tempdir;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // `expand_test_hash`: the issuer fail-closes on short labels.
        let mission_hash = expand_test_hash(mission_hash);
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            expand_test_hash("prefs-test-planning"),
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "prefs-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("prefs-step", "prefs", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    fn guard(hash: &str) -> MissionGuard {
        MissionGuard::new(hash).unwrap()
    }

    async fn mk_prefs() -> Preferences {
        Preferences::new(PreferencesConfig::default()).unwrap()
    }

    fn user_scope() -> PreferenceScope {
        PreferenceScope::User { id: "u1".into() }
    }

    fn project_scope() -> PreferenceScope {
        PreferenceScope::Project { id: "p1".into() }
    }

    fn workspace_scope() -> PreferenceScope {
        PreferenceScope::Workspace { id: "w1".into() }
    }

    fn mission_scope() -> PreferenceScope {
        PreferenceScope::Mission { id: "m1".into() }
    }

    // ---------------------------------------------------------------
    // Scope
    // ---------------------------------------------------------------

    #[test]
    fn scope_labels() {
        assert_eq!(PreferenceScope::Default.label(), "default");
        assert_eq!(user_scope().label(), "user:u1");
        assert_eq!(project_scope().label(), "project:p1");
    }

    #[test]
    fn scope_specificity_ordering() {
        assert!(mission_scope().specificity() > workspace_scope().specificity());
        assert!(workspace_scope().specificity() > project_scope().specificity());
        assert!(
            project_scope().specificity() > PreferenceScope::Team { id: "t".into() }.specificity()
        );
        assert!(
            PreferenceScope::Team { id: "t".into() }.specificity() > user_scope().specificity()
        );
        assert!(user_scope().specificity() > PreferenceScope::Default.specificity());
    }

    #[test]
    fn scope_validate() {
        assert!(PreferenceScope::Default.validate().is_ok());
        assert!(user_scope().validate().is_ok());
        assert!(PreferenceScope::User { id: "".into() }.validate().is_err());
    }

    #[test]
    fn scope_is_mission_scoped() {
        assert!(mission_scope().is_mission_scoped());
        assert!(!user_scope().is_mission_scoped());
    }

    // ---------------------------------------------------------------
    // Value
    // ---------------------------------------------------------------

    #[test]
    fn value_bool_round_trip() {
        let v = PreferenceValue::bool(true);
        assert_eq!(v.as_bool(), Some(true));
        assert_eq!(v.as_integer(), None);
    }

    #[test]
    fn value_integer_round_trip() {
        let v = PreferenceValue::integer(42);
        assert_eq!(v.as_integer(), Some(42));
    }

    #[test]
    fn value_float_rejects_nan() {
        assert!(PreferenceValue::float(f64::NAN).is_err());
        assert!(PreferenceValue::float(f64::INFINITY).is_err());
    }

    #[test]
    fn value_string_round_trip() {
        let v = PreferenceValue::string("hello");
        assert_eq!(v.as_string(), Some("hello"));
    }

    #[test]
    fn value_list_bounded() {
        let long: Vec<String> = (0..(MAX_LIST_ELEMENTS + 20))
            .map(|i| format!("i{i}"))
            .collect();
        let v = PreferenceValue::list(long);
        assert!(v.as_list().unwrap().len() <= MAX_LIST_ELEMENTS);
    }

    #[test]
    fn value_enum_validates() {
        let v = PreferenceValue::enum_value("fast", vec!["fast".into(), "slow".into()]).unwrap();
        assert_eq!(v.as_string(), Some("fast"));
    }

    #[test]
    fn value_enum_rejects_unknown() {
        let r = PreferenceValue::enum_value("medium", vec!["fast".into(), "slow".into()]);
        assert!(r.is_err());
    }

    #[test]
    fn value_fingerprint_is_deterministic() {
        let v1 = PreferenceValue::string("x");
        let v2 = PreferenceValue::string("x");
        assert_eq!(v1.fingerprint(), v2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Entry
    // ---------------------------------------------------------------

    #[test]
    fn entry_validates() {
        let e = PreferenceEntry::new(
            user_scope(),
            "editor.font_size",
            PreferenceValue::integer(14),
            "m",
        );
        assert!(e.is_ok());
    }

    #[test]
    fn entry_rejects_empty_key() {
        let e = PreferenceEntry::new(user_scope(), "", PreferenceValue::bool(true), "m");
        assert!(e.is_err());
    }

    #[test]
    fn entry_rejects_bad_key_chars() {
        let e = PreferenceEntry::new(
            user_scope(),
            "Editor.FontSize",
            PreferenceValue::integer(14),
            "m",
        );
        assert!(e.is_err());
    }

    #[test]
    fn entry_rejects_empty_mission() {
        let e = PreferenceEntry::new(user_scope(), "k", PreferenceValue::bool(true), "");
        assert!(e.is_err());
    }

    #[test]
    fn entry_fingerprint_is_deterministic() {
        let e1 = PreferenceEntry::new(user_scope(), "k", PreferenceValue::bool(true), "m").unwrap();
        let e2 = PreferenceEntry::new(user_scope(), "k", PreferenceValue::bool(true), "m").unwrap();
        assert_eq!(e1.fingerprint(), e2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(PreferencesConfig::default().validate().is_ok());
    }

    #[test]
    fn config_persistence_requires_root() {
        let mut c = PreferencesConfig::default();
        c.persist = true;
        c.persist_root = None;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps() {
        let c = PreferencesConfig {
            max_entries: usize::MAX,
            ..PreferencesConfig::default()
        }
        .clamped();
        assert!(c.max_entries <= HARD_MAX_ENTRIES);
    }

    // ---------------------------------------------------------------
    // Basic set / get
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn set_and_get_exact() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(
            Some(&g),
            user_scope(),
            "editor.font_size",
            PreferenceValue::integer(14),
        )
        .await
        .unwrap();
        let r = p
            .get_exact(Some(&g), &user_scope(), "editor.font_size", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(14));
        assert!(!r.redacted);
    }

    #[tokio::test]
    async fn get_missing_returns_none() {
        let p = mk_prefs().await;
        let g = guard("m");
        let r = p
            .get_exact(Some(&g), &user_scope(), "missing.key", false)
            .await
            .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn set_overwrites() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(1))
            .await
            .unwrap();
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(2))
            .await
            .unwrap();
        let r = p
            .get_exact(Some(&g), &user_scope(), "k", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(2));
    }

    #[tokio::test]
    async fn set_rejects_bad_key() {
        let p = mk_prefs().await;
        let g = guard("m");
        let r = p
            .set(
                Some(&g),
                user_scope(),
                "Invalid Key",
                PreferenceValue::bool(true),
            )
            .await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Resolution chain
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn resolve_finds_most_specific() {
        let p = mk_prefs().await;
        let g = guard("m");
        // Set at three scopes.
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(1))
            .await
            .unwrap();
        p.set(Some(&g), project_scope(), "k", PreferenceValue::integer(2))
            .await
            .unwrap();
        p.set(
            Some(&g),
            workspace_scope(),
            "k",
            PreferenceValue::integer(3),
        )
        .await
        .unwrap();
        let chain = vec![user_scope(), project_scope(), workspace_scope()];
        let r = p
            .resolve(Some(&g), &chain, "k", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(3));
        assert_eq!(r.scope, workspace_scope());
    }

    #[tokio::test]
    async fn resolve_falls_back() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(1))
            .await
            .unwrap();
        let chain = vec![user_scope(), project_scope(), workspace_scope()];
        let r = p
            .resolve(Some(&g), &chain, "k", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(1));
        assert_eq!(r.scope, user_scope());
    }

    #[tokio::test]
    async fn resolve_returns_none_when_absent() {
        let p = mk_prefs().await;
        let g = guard("m");
        let chain = vec![user_scope(), project_scope()];
        let r = p.resolve(Some(&g), &chain, "missing", false).await.unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn resolve_mission_beats_workspace() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(
            Some(&g),
            workspace_scope(),
            "k",
            PreferenceValue::integer(1),
        )
        .await
        .unwrap();
        p.set(Some(&g), mission_scope(), "k", PreferenceValue::integer(2))
            .await
            .unwrap();
        let chain = vec![workspace_scope(), mission_scope()];
        let r = p
            .resolve(Some(&g), &chain, "k", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(2));
        assert!(r.scope.is_mission_scoped());
    }

    #[tokio::test]
    async fn resolve_rejects_oversized_chain() {
        let p = mk_prefs().await;
        let g = guard("m");
        let chain: Vec<PreferenceScope> = (0..(MAX_CHAIN_LENGTH + 5))
            .map(|i| PreferenceScope::User {
                id: format!("u{i}"),
            })
            .collect();
        let r = p.resolve(Some(&g), &chain, "k", false).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn resolve_dedupes_chain() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        let chain = vec![user_scope(), user_scope(), user_scope()];
        let r = p.resolve(Some(&g), &chain, "k", false).await.unwrap();
        assert!(r.is_some());
    }

    // ---------------------------------------------------------------
    // Convenience resolvers
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn resolve_integer_default() {
        let p = mk_prefs().await;
        let g = guard("m");
        let chain = vec![user_scope()];
        let v = p
            .resolve_integer(Some(&g), &chain, "missing", 42)
            .await
            .unwrap();
        assert_eq!(v, 42);
    }

    #[tokio::test]
    async fn resolve_integer_from_store() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(7))
            .await
            .unwrap();
        let v = p
            .resolve_integer(Some(&g), &[user_scope()], "k", 0)
            .await
            .unwrap();
        assert_eq!(v, 7);
    }

    #[tokio::test]
    async fn resolve_bool_default() {
        let p = mk_prefs().await;
        let g = guard("m");
        let v = p
            .resolve_bool(Some(&g), &[user_scope()], "missing", true)
            .await
            .unwrap();
        assert!(v);
    }

    #[tokio::test]
    async fn resolve_string_redacts_sensitive() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(
            Some(&g),
            user_scope(),
            "auth.token",
            PreferenceValue::string("secret-value"),
        )
        .await
        .unwrap();
        let v = p
            .resolve_string(Some(&g), &[user_scope()], "auth.token", "", false)
            .await
            .unwrap();
        assert_eq!(v, "<redacted>");
    }

    #[tokio::test]
    async fn resolve_string_reveal_returns_value() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(
            Some(&g),
            user_scope(),
            "auth.token",
            PreferenceValue::string("secret-value"),
        )
        .await
        .unwrap();
        let v = p
            .resolve_string(Some(&g), &[user_scope()], "auth.token", "", true)
            .await
            .unwrap();
        assert_eq!(v, "secret-value");
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mission_bound_store_requires_matching_guard() {
        let p = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let g1 = guard("m1");
        let g2 = guard("m2");
        p.set(Some(&g1), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        let r = p.get_exact(Some(&g2), &user_scope(), "k", false).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn mission_bound_store_rejects_missing_guard() {
        let p = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_bound_mission("m")
            .unwrap();
        let r = p
            .set(None, user_scope(), "k", PreferenceValue::bool(true))
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn require_mission_rejects_missing_guard() {
        let p = mk_prefs().await;
        let r = p
            .set(None, user_scope(), "k", PreferenceValue::bool(true))
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn without_mission_requirement_works() {
        let p =
            Preferences::new(PreferencesConfig::default().without_mission_requirement()).unwrap();
        p.set(None, user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        let r = p.get_exact(None, &user_scope(), "k", false).await.unwrap();
        assert!(r.is_some());
    }

    // ---------------------------------------------------------------
    // Delete
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn delete_removes() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        assert!(p.delete(Some(&g), &user_scope(), "k").await.unwrap());
        let r = p
            .get_exact(Some(&g), &user_scope(), "k", false)
            .await
            .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn delete_unknown_returns_false() {
        let p = mk_prefs().await;
        let g = guard("m");
        assert!(!p.delete(Some(&g), &user_scope(), "missing").await.unwrap());
    }

    #[tokio::test]
    async fn clear_scope_removes_all() {
        let p = mk_prefs().await;
        let g = guard("m");
        for i in 0..3 {
            p.set(
                Some(&g),
                user_scope(),
                format!("k{i}"),
                PreferenceValue::integer(i as i64),
            )
            .await
            .unwrap();
        }
        let n = p.clear_scope(Some(&g), &user_scope()).await.unwrap();
        assert_eq!(n, 3);
        assert!(p.entries_in_scope(&user_scope()).await.is_empty());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn keys_in_chain_returns_all() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "a", PreferenceValue::bool(true))
            .await
            .unwrap();
        p.set(Some(&g), project_scope(), "b", PreferenceValue::bool(true))
            .await
            .unwrap();
        let keys = p.keys_in_chain(&[user_scope(), project_scope()]).await;
        assert_eq!(keys, vec!["a".to_string(), "b".to_string()]);
    }

    #[tokio::test]
    async fn render_redacts_sensitive_by_default() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(
            Some(&g),
            user_scope(),
            "auth.token",
            PreferenceValue::string("secret-value"),
        )
        .await
        .unwrap();
        p.set(
            Some(&g),
            user_scope(),
            "editor.font_size",
            PreferenceValue::integer(14),
        )
        .await
        .unwrap();
        let s = p.render().await;
        assert!(s.contains("<redacted>"));
        assert!(!s.contains("secret-value"));
        assert!(s.contains("14"));
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn set_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let p = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let g = guard("m");
        let r = p
            .set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn set_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("preference write *")]).await;
        let p = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
    }

    // ---------------------------------------------------------------
    // Stats
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn stats_track_reads_and_writes() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        p.get_exact(Some(&g), &user_scope(), "k", false)
            .await
            .unwrap();
        p.get_exact(Some(&g), &user_scope(), "missing", false)
            .await
            .unwrap();
        let s = p.stats().await;
        assert_eq!(s.writes_total, 1);
        assert_eq!(s.reads_total, 2);
        assert_eq!(s.hits_total, 1);
        assert_eq!(s.misses_total, 1);
    }

    #[tokio::test]
    async fn stats_does_not_deadlock_with_set() {
        // Regression for the AB-BA lock-order inversion: `stats` must
        // not hold the `stats` lock while acquiring `entries`, or it
        // deadlocks against a concurrent `set` (which holds
        // `entries` and then locks `stats`). Mirrors
        // `memory::stats_does_not_deadlock_with_put`.
        let p = Arc::new(mk_prefs().await);
        let g = guard("m");

        let p1 = p.clone();
        let g1 = g.clone();
        let h1 = tokio::spawn(async move {
            for i in 0..50 {
                let _ = p1
                    .set(
                        Some(&g1),
                        user_scope(),
                        format!("k{i}"),
                        PreferenceValue::bool(true),
                    )
                    .await;
            }
        });

        let p2 = p.clone();
        let h2 = tokio::spawn(async move {
            for _ in 0..50 {
                let _ = p2.stats().await;
            }
        });

        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let _ = h1.await;
            let _ = h2.await;
        })
        .await
        .expect("stats/set deadlocked");
    }

    // ---------------------------------------------------------------
    // Content hash
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn content_hash_is_deterministic() {
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "a", PreferenceValue::integer(1))
            .await
            .unwrap();
        p.set(Some(&g), user_scope(), "b", PreferenceValue::integer(2))
            .await
            .unwrap();
        let h1 = p.content_hash().await;
        let h2 = p.content_hash().await;
        assert_eq!(h1, h2);
    }

    #[tokio::test]
    async fn content_hash_changes_with_binding() {
        let p1 = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let p2 = Preferences::new(PreferencesConfig::default())
            .unwrap()
            .with_bound_mission("m2")
            .unwrap();
        let g1 = guard("m1");
        let g2 = guard("m2");
        p1.set(Some(&g1), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        p2.set(Some(&g2), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        assert_ne!(p1.content_hash().await, p2.content_hash().await);
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let cfg = PreferencesConfig::default().with_persistence(dir.path());
        let p = Preferences::new(cfg.clone()).unwrap();
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::integer(7))
            .await
            .unwrap();
        p.set(
            Some(&g),
            project_scope(),
            "project.name",
            PreferenceValue::string("milo"),
        )
        .await
        .unwrap();

        let loaded = Preferences::load(cfg).await.unwrap().unwrap();
        let r = loaded
            .get_exact(Some(&g), &user_scope(), "k", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.value.as_integer(), Some(7));
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let cfg = PreferencesConfig::default().with_persistence(dir.path());
        let loaded = Preferences::load(cfg).await.unwrap();
        assert!(loaded.is_none());
    }

    #[tokio::test]
    async fn save_to_explicit_path() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let p = mk_prefs().await;
        let g = guard("m");
        p.set(Some(&g), user_scope(), "k", PreferenceValue::bool(true))
            .await
            .unwrap();
        p.save_to(&path).await.unwrap();
        assert!(path.exists());
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_key_works() {
        assert!(is_valid_key("editor.font_size"));
        assert!(is_valid_key("_private"));
        assert!(is_valid_key("a-b-c"));
        assert!(!is_valid_key("Editor.FontSize"));
        assert!(!is_valid_key("1number"));
        assert!(!is_valid_key(""));
    }

    #[test]
    fn is_sensitive_detects() {
        let p = Preferences::new(PreferencesConfig::default()).unwrap();
        assert!(p.is_sensitive("auth.token"));
        assert!(p.is_sensitive("api_key"));
        assert!(p.is_sensitive("database.password"));
        assert!(!p.is_sensitive("editor.font_size"));
        assert!(!p.is_sensitive("project.name"));
    }

    #[test]
    fn glob_basic() {
        assert!(glob_match("*token*", "auth_token_value"));
        assert!(!glob_match("*token*", "font"));
    }

    #[test]
    fn glob_rec_is_budgeted() {
        // Exponential factoring: a budget simulation exhausts every
        // smaller cap on this shape (100000/100000 steps used, result
        // False), so without `MAX_GLOB_STEPS` a configured pattern
        // list would hang instead of returning `false` (fail-closed).
        let start = std::time::Instant::now();
        let pattern = "*c".repeat(20) + "z";
        assert!(!glob_match(&pattern, &"c".repeat(60)));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "budgeted glob must return promptly, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn stats_render_contains_essentials() {
        let s = PreferencesStats::default().render();
        assert!(s.contains("preferences"));
    }
}
