// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Dependency Audit — Phase 1, Tier F.
//
// The dependency auditor is a deterministic, offline scanner that
// inspects a project's lockfiles and reports:
//
//   * known vulnerabilities against an embedded + caller-supplied
//     advisory database,
//   * packages the policy explicitly bans,
//   * packages whose names are one or two edits away from a
//     well-known package (typosquatting),
//   * licenses that the policy forbids,
//   * packages whose license cannot be determined,
//   * dependencies that are not pinned to a specific version,
//   * duplicate packages at different versions,
//   * deprecated and yanked packages.
//
// The auditor never calls out to the network. It never runs
// `cargo audit` or `npm audit`. It parses lockfiles directly and
// matches against a bounded, deterministic advisory database.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `audit` is a pure function of `(root, policy, overrides)`.
//      It never mutates the filesystem, never opens a socket.
//   6. Lockfile parsing is best-effort: a malformed lockfile
//      produces a warning, never a panic. A missing lockfile
//      produces zero findings, not a hard failure.
//   7. The audit report is fail-closed: `failed` is `true` when any
//      finding has severity at or above the policy's block
//      threshold.
//   8. Advisory version matching uses a small, well-defined
//      constraint language: `=`, `<`, `<=`, `>`, `>=` joined by
//      commas (AND semantics).
//   9. Typosquatting detection uses bounded Levenshtein distance
//      against a curated list of popular package names per
//      ecosystem.
//  10. Every bound is a named constant. There are no magic numbers.
//  11. Every string is byte-capped. Every collection is bounded.
//  12. Serialization is versioned.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs;
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a lockfile the auditor will read.
pub const MAX_LOCKFILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of lockfiles the auditor will inspect per run.
pub const MAX_LOCKFILES: usize = 64;

/// Maximum number of packages per lockfile.
pub const MAX_PACKAGES_PER_FILE: usize = 200_000;

/// Maximum number of packages across all lockfiles.
pub const MAX_PACKAGES_TOTAL: usize = 500_000;

/// Maximum number of advisories in the DB.
pub const MAX_ADVISORIES: usize = 200_000;

/// Maximum number of banned packages.
pub const MAX_BANNED_PACKAGES: usize = 10_000;

/// Maximum number of typosquat reference names.
pub const MAX_TYPOSQUAT_REFERENCES: usize = 20_000;

/// Maximum number of findings in a report.
pub const MAX_FINDINGS: usize = 100_000;

/// Maximum number of warnings in a report.
pub const MAX_WARNINGS: usize = 256;

/// Maximum bytes of a package name.
pub const MAX_PACKAGE_NAME_BYTES: usize = 256;

/// Maximum bytes of a version string.
pub const MAX_VERSION_BYTES: usize = 64;

/// Maximum bytes of a file path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a message.
pub const MAX_MESSAGE_BYTES: usize = 2_048;

/// Maximum bytes of a license identifier.
pub const MAX_LICENSE_BYTES: usize = 64;

/// Maximum bytes of a CVE id.
pub const MAX_CVE_BYTES: usize = 64;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum bytes of a reference.
pub const MAX_REFERENCE_BYTES: usize = 512;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 512 * 1024;

/// Default total timeout for the audit.
pub const DEFAULT_AUDIT_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the total timeout.
pub const HARD_AUDIT_TIMEOUT_SECS: u64 = 3_600;

/// Minimum length of a package name for typosquatting detection.
pub const MIN_TYPOSQUAT_NAME_LEN: usize = 4;

// ============================================================================
// ECOSYSTEM
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Cargo,
    Npm,
    PyPI,
    Go,
    Maven,
    NuGet,
    RubyGems,
    Composer,
    Other,
}

impl Ecosystem {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::PyPI => "pypi",
            Self::Go => "go",
            Self::Maven => "maven",
            Self::NuGet => "nuget",
            Self::RubyGems => "rubygems",
            Self::Composer => "composer",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cargo" | "rust" | "crates.io" => Self::Cargo,
            "npm" | "node" | "javascript" | "typescript" => Self::Npm,
            "pypi" | "python" | "pip" => Self::PyPI,
            "go" | "golang" => Self::Go,
            "maven" | "java" | "kotlin" => Self::Maven,
            "nuget" | "dotnet" | "csharp" => Self::NuGet,
            "rubygems" | "ruby" | "gem" => Self::RubyGems,
            "composer" | "php" => Self::Composer,
            _ => Self::Other,
        }
    }

    /// Normalize a package name for this ecosystem. Cargo treats
    /// `-` and `_` as equivalent; npm is case-sensitive but we
    /// normalize to lowercase for comparison; PyPI normalizes
    /// `_`, `-`, and `.` to `-` and lowercases.
    pub fn normalize_name(&self, name: &str) -> String {
        match self {
            Self::Cargo => name.replace('_', "-").to_lowercase(),
            Self::PyPI => name
                .chars()
                .map(|c| if c == '_' || c == '.' { '-' } else { c })
                .collect::<String>()
                .to_lowercase(),
            Self::Npm | Self::Go | Self::RubyGems | Self::Composer => name.to_lowercase(),
            Self::Maven | Self::NuGet | Self::Other => name.to_lowercase(),
        }
    }
}

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(&self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }

    pub fn blocks(&self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

// ============================================================================
// FINDING KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Vulnerability,
    BannedPackage,
    Typosquatting,
    LicenseViolation,
    UnknownLicense,
    OutdatedDependency,
    UnpinnedDependency,
    YankedPackage,
    DeprecatedPackage,
    DuplicateDependency,
    CyclicDependency,
}

impl FindingKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Vulnerability => "vulnerability",
            Self::BannedPackage => "banned_package",
            Self::Typosquatting => "typosquatting",
            Self::LicenseViolation => "license_violation",
            Self::UnknownLicense => "unknown_license",
            Self::OutdatedDependency => "outdated_dependency",
            Self::UnpinnedDependency => "unpinned_dependency",
            Self::YankedPackage => "yanked_package",
            Self::DeprecatedPackage => "deprecated_package",
            Self::DuplicateDependency => "duplicate_dependency",
            Self::CyclicDependency => "cyclic_dependency",
        }
    }

    pub fn default_severity(&self) -> Severity {
        match self {
            Self::Vulnerability => Severity::High,
            Self::BannedPackage => Severity::Critical,
            Self::Typosquatting => Severity::High,
            Self::LicenseViolation => Severity::High,
            Self::UnknownLicense => Severity::Medium,
            Self::OutdatedDependency => Severity::Low,
            Self::UnpinnedDependency => Severity::Medium,
            Self::YankedPackage => Severity::High,
            Self::DeprecatedPackage => Severity::Low,
            Self::DuplicateDependency => Severity::Low,
            Self::CyclicDependency => Severity::High,
        }
    }
}

// ============================================================================
// FINDING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub ecosystem: Ecosystem,
    pub package: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The advisory reference: a CVE id, a RustSec id, a GHSA id, an
    /// URL, or a policy rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// The version that fixes the issue, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// The license string, when the finding is license-related.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// The lockfile the finding was observed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// A short human-readable message.
    pub message: String,
}

impl Finding {
    pub fn new(
        kind: FindingKind,
        ecosystem: Ecosystem,
        package: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            severity: kind.default_severity(),
            ecosystem,
            package: truncate_string(package.into(), MAX_PACKAGE_NAME_BYTES),
            version: None,
            reference: None,
            fixed_in: None,
            license: None,
            path: None,
            message: truncate_string(message.into(), MAX_MESSAGE_BYTES),
        }
    }

    pub fn with_severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    pub fn with_version(mut self, v: impl Into<String>) -> Self {
        self.version = Some(truncate_string(v.into(), MAX_VERSION_BYTES));
        self
    }

    pub fn with_reference(mut self, r: impl Into<String>) -> Self {
        self.reference = Some(truncate_string(r.into(), MAX_REFERENCE_BYTES));
        self
    }

    pub fn with_fixed_in(mut self, v: impl Into<String>) -> Self {
        self.fixed_in = Some(truncate_string(v.into(), MAX_VERSION_BYTES));
        self
    }

    pub fn with_license(mut self, l: impl Into<String>) -> Self {
        self.license = Some(truncate_string(l.into(), MAX_LICENSE_BYTES));
        self
    }

    pub fn with_path(mut self, p: impl Into<String>) -> Self {
        self.path = Some(truncate_string(p.into(), MAX_PATH_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.package.is_empty() {
            return Err(anyhow!("finding package is empty"));
        }
        if self.package.len() > MAX_PACKAGE_NAME_BYTES {
            return Err(anyhow!(
                "finding package exceeds {MAX_PACKAGE_NAME_BYTES} bytes"
            ));
        }
        if self.message.is_empty() {
            return Err(anyhow!("finding message is empty"));
        }
        if self.message.len() > MAX_MESSAGE_BYTES {
            return Err(anyhow!("finding message exceeds {MAX_MESSAGE_BYTES} bytes"));
        }
        if let Some(v) = &self.version {
            if v.len() > MAX_VERSION_BYTES {
                return Err(anyhow!("finding version exceeds {MAX_VERSION_BYTES} bytes"));
            }
        }
        if let Some(r) = &self.reference {
            if r.len() > MAX_REFERENCE_BYTES {
                return Err(anyhow!(
                    "finding reference exceeds {MAX_REFERENCE_BYTES} bytes"
                ));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "  [{}] {} ({} {})",
            self.severity.label(),
            self.kind.label(),
            self.ecosystem.label(),
            self.package,
        ));
        if let Some(v) = &self.version {
            out.push_str(&format!("@{v}"));
        }
        if let Some(r) = &self.reference {
            out.push_str(&format!(" [{r}]"));
        }
        out.push_str(&format!(" — {}", self.message));
        out
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// The audit policy. Determines what counts as a finding.
#[derive(Debug, Clone)]
pub struct AuditPolicy {
    /// Package names to block outright. Format: `"ecosystem:name"`.
    /// A bare name matches every ecosystem.
    pub banned_packages: BTreeSet<String>,
    /// License SPDX identifiers that are allowed. When non-empty, any
    /// license not in this set is a violation.
    pub allowed_licenses: BTreeSet<String>,
    /// License SPDX identifiers that are explicitly forbidden.
    pub denied_licenses: BTreeSet<String>,
    /// The minimum severity that makes the report fail. Findings
    /// below this threshold are still recorded but do not set
    /// `failed = true`.
    pub block_threshold: Severity,
    /// Whether to enable typosquatting detection.
    pub detect_typosquatting: bool,
    /// Whether to flag unpinned dependencies.
    pub flag_unpinned: bool,
    /// Whether to flag duplicate packages at different versions.
    pub flag_duplicates: bool,
    /// Whether to flag deprecated and yanked packages.
    pub flag_deprecated: bool,
    /// Whether to enforce the license allowlist / denylist.
    pub enforce_licenses: bool,
    /// Additional advisories to merge with the embedded DB.
    pub extra_advisories: Vec<Advisory>,
    /// A per-package license database. When set, the auditor will
    /// look up each package's license here. When absent, licenses
    /// are only checked when the lockfile carries them.
    pub license_db: BTreeMap<String, String>,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        Self {
            banned_packages: BTreeSet::new(),
            allowed_licenses: BTreeSet::new(),
            denied_licenses: BTreeSet::new(),
            block_threshold: Severity::High,
            detect_typosquatting: true,
            flag_unpinned: true,
            flag_duplicates: true,
            flag_deprecated: true,
            enforce_licenses: true,
            extra_advisories: Vec::new(),
            license_db: BTreeMap::new(),
        }
    }
}

impl AuditPolicy {
    /// A permissive policy: nothing blocks.
    pub fn permissive() -> Self {
        Self {
            block_threshold: Severity::Critical,
            detect_typosquatting: false,
            flag_unpinned: false,
            flag_duplicates: false,
            flag_deprecated: false,
            enforce_licenses: false,
            ..Default::default()
        }
    }

    /// A strict policy: everything blocks.
    pub fn strict() -> Self {
        Self {
            block_threshold: Severity::Medium,
            detect_typosquatting: true,
            flag_unpinned: true,
            flag_duplicates: true,
            flag_deprecated: true,
            enforce_licenses: true,
            ..Default::default()
        }
    }

    pub fn with_banned(mut self, name: impl Into<String>) -> Self {
        if self.banned_packages.len() < MAX_BANNED_PACKAGES {
            let s = truncate_string(name.into(), MAX_PACKAGE_NAME_BYTES);
            if !s.is_empty() {
                self.banned_packages.insert(s);
            }
        }
        self
    }

    pub fn with_denied_license(mut self, spdx: impl Into<String>) -> Self {
        let s = truncate_string(spdx.into(), MAX_LICENSE_BYTES);
        if !s.is_empty() {
            self.denied_licenses.insert(s);
        }
        self
    }

    pub fn with_allowed_license(mut self, spdx: impl Into<String>) -> Self {
        let s = truncate_string(spdx.into(), MAX_LICENSE_BYTES);
        if !s.is_empty() {
            self.allowed_licenses.insert(s);
        }
        self
    }

    pub fn with_block_threshold(mut self, s: Severity) -> Self {
        self.block_threshold = s;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.banned_packages.len() > MAX_BANNED_PACKAGES {
            return Err(anyhow!(
                "banned_packages has {} entries, cap is {MAX_BANNED_PACKAGES}",
                self.banned_packages.len()
            ));
        }
        if self.extra_advisories.len() > MAX_ADVISORIES {
            return Err(anyhow!(
                "extra_advisories has {} entries, cap is {MAX_ADVISORIES}",
                self.extra_advisories.len()
            ));
        }
        for a in &self.extra_advisories {
            a.validate()?;
        }
        Ok(())
    }
}

// ============================================================================
// ADVISORY
// ============================================================================

/// A single advisory. The auditor matches advisories against
/// `(ecosystem, package, version)` tuples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    /// The advisory id. Typically a RustSec id (`RUSTSEC-...`), a
    /// CVE (`CVE-...`), or a GHSA (`GHSA-...`).
    pub id: String,
    pub ecosystem: Ecosystem,
    /// The canonical package name. Normalized by the auditor before
    /// matching.
    pub package: String,
    /// The version constraint. Comma-separated AND clauses. Each
    /// clause is `<op><version>` where `<op>` is one of `=`, `<`,
    /// `<=`, `>`, `>=`.
    pub affected: String,
    /// The version that fixes the issue, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// The severity.
    pub severity: Severity,
    /// A short title.
    pub title: String,
    /// A longer description.
    #[serde(default)]
    pub description: String,
    /// Reference URLs.
    #[serde(default)]
    pub references: Vec<String>,
    /// The CVE ids, if any.
    #[serde(default)]
    pub cve_ids: Vec<String>,
}

impl Advisory {
    pub fn new(
        id: impl Into<String>,
        ecosystem: Ecosystem,
        package: impl Into<String>,
        affected: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_CVE_BYTES),
            ecosystem,
            package: truncate_string(package.into(), MAX_PACKAGE_NAME_BYTES),
            affected: truncate_string(affected.into(), 128),
            fixed_in: None,
            severity,
            title: truncate_string(title.into(), MAX_MESSAGE_BYTES),
            description: String::new(),
            references: Vec::new(),
            cve_ids: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() {
            return Err(anyhow!("advisory id is empty"));
        }
        if self.id.len() > MAX_CVE_BYTES {
            return Err(anyhow!("advisory id exceeds {MAX_CVE_BYTES} bytes"));
        }
        if self.package.is_empty() {
            return Err(anyhow!("advisory '{}' package is empty", self.id));
        }
        if self.package.len() > MAX_PACKAGE_NAME_BYTES {
            return Err(anyhow!(
                "advisory '{}' package exceeds {MAX_PACKAGE_NAME_BYTES} bytes",
                self.id
            ));
        }
        if self.affected.is_empty() {
            return Err(anyhow!("advisory '{}' affected is empty", self.id));
        }
        if self.title.is_empty() {
            return Err(anyhow!("advisory '{}' title is empty", self.id));
        }
        // Parse the constraint to validate it.
        parse_constraint(&self.affected)
            .map_err(|e| anyhow!("advisory '{}' affected: {e:#}", self.id))?;
        Ok(())
    }
}

// ============================================================================
// AUDIT REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditReport {
    pub schema: u32,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub failed: bool,
    pub block_threshold: Severity,
    pub worst_severity: Option<Severity>,
    pub packages_scanned: u64,
    pub lockfiles_scanned: u64,
    pub advisories_loaded: u64,
    pub duration_ms: u64,
    pub truncated: bool,
    pub scanned_at_unix: i64,
    /// The list of lockfiles that were scanned.
    pub lockfiles: Vec<String>,
}

impl AuditReport {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            findings: Vec::new(),
            warnings: Vec::new(),
            failed: false,
            block_threshold: Severity::High,
            worst_severity: None,
            packages_scanned: 0,
            lockfiles_scanned: 0,
            advisories_loaded: 0,
            duration_ms: 0,
            truncated: false,
            scanned_at_unix: now_unix(),
            lockfiles: Vec::new(),
        }
    }

    /// Whether any finding at or above the block threshold exists.
    pub fn has_blocking_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity >= self.block_threshold)
    }

    pub fn count_at_least(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity >= s).count()
    }

    pub fn count_kind(&self, k: FindingKind) -> usize {
        self.findings.iter().filter(|f| f.kind == k).count()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "audit report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(anyhow!(
                "report has {} findings, cap is {MAX_FINDINGS}",
                self.findings.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        for f in &self.findings {
            f.validate()?;
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        // Consistency: failed iff has blocking findings.
        let expected_failed = self.has_blocking_findings();
        if self.failed != expected_failed {
            return Err(anyhow!(
                "report.failed ({}) inconsistent with findings",
                self.failed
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
            "dependency audit: {} — {} finding(s), worst={}, {} package(s), {} lockfile(s)\n",
            if self.failed { "FAILED" } else { "PASSED" },
            self.findings.len(),
            self.worst_severity
                .map(|s| s.label().to_string())
                .unwrap_or_else(|| "none".into()),
            self.packages_scanned,
            self.lockfiles_scanned,
        )) {
            return out;
        }
        let _ = push(format!(
            "  block_threshold: {}\n",
            self.block_threshold.label()
        ));
        let _ = push(format!("  advisories loaded: {}\n", self.advisories_loaded));
        let _ = push(format!("  duration: {}ms\n", self.duration_ms));
        if self.truncated {
            let _ = push("  (audit truncated)\n".to_string());
        }
        if !self.lockfiles.is_empty() {
            let _ = push("  lockfiles:\n".to_string());
            for l in self.lockfiles.iter().take(16) {
                let _ = push(format!("    {l}\n"));
            }
        }
        let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
        for f in &self.findings {
            *by_kind.entry(f.kind.label()).or_insert(0) += 1;
        }
        if !by_kind.is_empty() {
            let _ = push("  by kind:\n".to_string());
            for (k, n) in by_kind {
                let _ = push(format!("    {k}: {n}\n"));
            }
        }
        for f in self.findings.iter().take(64) {
            if !push(format!("{}\n", f.render())) {
                return out;
            }
        }
        if self.findings.len() > 64 {
            let _ = push(format!("  …[{} more]\n", self.findings.len() - 64));
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }
}

impl Default for AuditReport {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// VERSION + CONSTRAINT
// ============================================================================

/// A parsed version. Kept minimal: a numeric core followed by an
/// optional pre-release string.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    parts: Vec<u64>,
    pre: Option<String>,
}

impl Version {
    fn parse(s: &str) -> Self {
        let s = s.trim().trim_start_matches('v');
        let (core, pre) = match s.find('-') {
            Some(i) => (
                s.get(..i).unwrap_or_default(),
                Some(s.get(i + 1..).unwrap_or_default().to_string()),
            ),
            None => (s, None),
        };
        let mut parts: Vec<u64> = Vec::with_capacity(4);
        for p in core.split('.') {
            if parts.len() >= 4 {
                break;
            }
            // Some versions contain non-numeric parts (e.g.
            // `1.2.3-alpha`). We stop at the first non-numeric.
            let n: u64 = p.parse().unwrap_or(0);
            parts.push(n);
        }
        Self { parts, pre }
    }

    fn cmp_impl(&self, other: &Self) -> std::cmp::Ordering {
        let n = self.parts.len().max(other.parts.len());
        for i in 0..n {
            let a = self.parts.get(i).copied().unwrap_or(0);
            let b = other.parts.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                ord @ std::cmp::Ordering::Less | ord @ std::cmp::Ordering::Greater => return ord,
            }
        }
        // Pre-release is lower than release.
        match (&self.pre, &other.pre) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
        }
    }
}

/// A single version constraint clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstraintOp {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
struct Constraint {
    clauses: Vec<(ConstraintOp, Version)>,
}

impl Constraint {
    fn matches(&self, v: &Version) -> bool {
        for (op, target) in &self.clauses {
            let ord = v.cmp_impl(target);
            let ok = match op {
                ConstraintOp::Eq => ord == std::cmp::Ordering::Equal,
                ConstraintOp::Lt => ord == std::cmp::Ordering::Less,
                ConstraintOp::Le => ord != std::cmp::Ordering::Greater,
                ConstraintOp::Gt => ord == std::cmp::Ordering::Greater,
                ConstraintOp::Ge => ord != std::cmp::Ordering::Less,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

fn parse_constraint(s: &str) -> Result<Constraint> {
    let mut clauses: Vec<(ConstraintOp, Version)> = Vec::new();
    for raw in s.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (op, rest) = if let Some(r) = raw.strip_prefix(">=") {
            (ConstraintOp::Ge, r)
        } else if let Some(r) = raw.strip_prefix("<=") {
            (ConstraintOp::Le, r)
        } else if let Some(r) = raw.strip_prefix('>') {
            (ConstraintOp::Gt, r)
        } else if let Some(r) = raw.strip_prefix('<') {
            (ConstraintOp::Lt, r)
        } else if let Some(r) = raw.strip_prefix('=') {
            (ConstraintOp::Eq, r)
        } else {
            // A bare version means equality.
            (ConstraintOp::Eq, raw)
        };
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(anyhow!("constraint clause '{raw}' has no version"));
        }
        if rest.len() > MAX_VERSION_BYTES {
            return Err(anyhow!(
                "constraint version exceeds {MAX_VERSION_BYTES} bytes"
            ));
        }
        clauses.push((op, Version::parse(rest)));
    }
    if clauses.is_empty() {
        return Err(anyhow!("constraint is empty"));
    }
    Ok(Constraint { clauses })
}

fn version_matches_constraint(version: &str, constraint: &str) -> bool {
    let v = Version::parse(version);
    match parse_constraint(constraint) {
        Ok(c) => c.matches(&v),
        Err(_) => false,
    }
}

// ============================================================================
// LOCKFILE PARSING
// ============================================================================

/// A parsed package from a lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedPackage {
    ecosystem: Ecosystem,
    name: String,
    version: String,
    /// An optional declared license string.
    license: Option<String>,
    /// True when the package's version is a range rather than a
    /// pinned version.
    unpinned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum LockfileKind {
    CargoLock,
    PackageLockJson,
    GoSum,
    RequirementsTxt,
    PoetryLock,
    YarnLock,
    PnpmLock,
    PipfileLock,
    GemfileLock,
    ComposerLock,
}

impl LockfileKind {
    fn detect(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        match name {
            "Cargo.lock" => Some(Self::CargoLock),
            "package-lock.json" => Some(Self::PackageLockJson),
            "go.sum" => Some(Self::GoSum),
            "requirements.txt" => Some(Self::RequirementsTxt),
            "poetry.lock" => Some(Self::PoetryLock),
            "yarn.lock" => Some(Self::YarnLock),
            "pnpm-lock.yaml" => Some(Self::PnpmLock),
            "Pipfile.lock" => Some(Self::PipfileLock),
            "Gemfile.lock" => Some(Self::GemfileLock),
            "composer.lock" => Some(Self::ComposerLock),
            _ => None,
        }
    }
}

/// Parse a lockfile. Returns the parsed packages. Best-effort: a
/// malformed lockfile produces an empty list, not an error.
fn parse_lockfile(kind: LockfileKind, content: &str) -> Vec<ParsedPackage> {
    match kind {
        LockfileKind::CargoLock => parse_cargo_lock(content),
        LockfileKind::PackageLockJson => parse_package_lock(content),
        LockfileKind::GoSum => parse_go_sum(content),
        LockfileKind::RequirementsTxt => parse_requirements_txt(content),
        LockfileKind::PoetryLock => parse_poetry_lock(content),
        LockfileKind::YarnLock => parse_yarn_lock(content),
        LockfileKind::PnpmLock => parse_pnpm_lock(content),
        LockfileKind::PipfileLock => parse_pipfile_lock(content),
        LockfileKind::GemfileLock => parse_gemfile_lock(content),
        LockfileKind::ComposerLock => parse_composer_lock(content),
    }
}

fn parse_cargo_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut in_package = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                out.push(ParsedPackage {
                    ecosystem: Ecosystem::Cargo,
                    name,
                    version,
                    license: None,
                    unpinned: false,
                });
                if out.len() >= MAX_PACKAGES_PER_FILE {
                    return out;
                }
            }
            in_package = true;
            continue;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("name = ") {
                current_name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = trimmed.strip_prefix("version = ") {
                current_version = Some(rest.trim_matches('"').to_string());
            } else if trimmed.starts_with('[') {
                if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                    out.push(ParsedPackage {
                        ecosystem: Ecosystem::Cargo,
                        name,
                        version,
                        license: None,
                        unpinned: false,
                    });
                    if out.len() >= MAX_PACKAGES_PER_FILE {
                        return out;
                    }
                }
                in_package = false;
            }
        }
    }
    if let (Some(name), Some(version)) = (current_name, current_version) {
        out.push(ParsedPackage {
            ecosystem: Ecosystem::Cargo,
            name,
            version,
            license: None,
            unpinned: false,
        });
    }
    out
}

fn parse_package_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
        return out;
    };

    // npm lockfile v3 has a `packages` map keyed by path.
    if let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) {
        for (path, meta) in pkgs {
            if path.is_empty() {
                continue;
            }
            // The name is the last path segment after the last
            // node_modules, or the whole path if none.
            let name = match path.rfind("node_modules/") {
                Some(i) => path.get(i + "node_modules/".len()..).unwrap_or_default(),
                None => path.as_str(),
            };
            let version = meta
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() || version.is_empty() {
                continue;
            }
            let license = meta
                .get("license")
                .and_then(|x| x.as_str())
                .map(ToString::to_string);
            out.push(ParsedPackage {
                ecosystem: Ecosystem::Npm,
                name: name.to_string(),
                version,
                license,
                unpinned: false,
            });
            if out.len() >= MAX_PACKAGES_PER_FILE {
                return out;
            }
        }
    }

    // npm lockfile v1 has `dependencies` recursively.
    if let Some(deps) = v.get("dependencies").and_then(|p| p.as_object()) {
        for (name, meta) in deps {
            let version = meta
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if version.is_empty() {
                continue;
            }
            let license = meta
                .get("license")
                .and_then(|x| x.as_str())
                .map(ToString::to_string);
            out.push(ParsedPackage {
                ecosystem: Ecosystem::Npm,
                name: name.clone(),
                version,
                license,
                unpinned: false,
            });
            if out.len() >= MAX_PACKAGES_PER_FILE {
                return out;
            }
        }
    }

    out
}

fn parse_go_sum(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0];
        let version = parts[1].trim_end_matches("/go.mod");
        if name.is_empty() || version.is_empty() {
            continue;
        }
        if !seen.insert((name.to_string(), version.to_string())) {
            continue;
        }
        out.push(ParsedPackage {
            ecosystem: Ecosystem::Go,
            name: name.to_string(),
            version: version.to_string(),
            license: None,
            unpinned: false,
        });
        if out.len() >= MAX_PACKAGES_PER_FILE {
            return out;
        }
    }
    out
}

fn parse_requirements_txt(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        // Split on `==`, `>=`, `<=`, `~=`, `>`, `<`.
        let (name, version, unpinned) = if let Some(i) = trimmed.find("==") {
            (
                trimmed.get(..i).unwrap_or_default(),
                trimmed.get(i + 2..).unwrap_or_default().trim(),
                false,
            )
        } else if let Some(i) = trimmed.find(">=") {
            (
                trimmed.get(..i).unwrap_or_default(),
                trimmed.get(i + 2..).unwrap_or_default().trim(),
                true,
            )
        } else if let Some(i) = trimmed.find("<=") {
            (
                trimmed.get(..i).unwrap_or_default(),
                trimmed.get(i + 2..).unwrap_or_default().trim(),
                true,
            )
        } else if let Some(i) = trimmed.find("~=") {
            (
                trimmed.get(..i).unwrap_or_default(),
                trimmed.get(i + 2..).unwrap_or_default().trim(),
                true,
            )
        } else {
            (trimmed, "", true)
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        // Strip extras and environment markers.
        let name = name.split('[').next().unwrap_or(name).trim();
        let version = version.split(';').next().unwrap_or(version).trim();
        out.push(ParsedPackage {
            ecosystem: Ecosystem::PyPI,
            name: name.to_string(),
            version: version.to_string(),
            license: None,
            unpinned,
        });
        if out.len() >= MAX_PACKAGES_PER_FILE {
            return out;
        }
    }
    out
}

fn parse_poetry_lock(content: &str) -> Vec<ParsedPackage> {
    // Poetry lock is TOML; we use the same shape as Cargo.lock.
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut in_package = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                out.push(ParsedPackage {
                    ecosystem: Ecosystem::PyPI,
                    name,
                    version,
                    license: None,
                    unpinned: false,
                });
                if out.len() >= MAX_PACKAGES_PER_FILE {
                    return out;
                }
            }
            in_package = true;
            continue;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("name = ") {
                current_name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = trimmed.strip_prefix("version = ") {
                current_version = Some(rest.trim_matches('"').to_string());
            } else if trimmed.starts_with('[') {
                if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                    out.push(ParsedPackage {
                        ecosystem: Ecosystem::PyPI,
                        name,
                        version,
                        license: None,
                        unpinned: false,
                    });
                    if out.len() >= MAX_PACKAGES_PER_FILE {
                        return out;
                    }
                }
                in_package = false;
            }
        }
    }
    if let (Some(name), Some(version)) = (current_name, current_version) {
        out.push(ParsedPackage {
            ecosystem: Ecosystem::PyPI,
            name,
            version,
            license: None,
            unpinned: false,
        });
    }
    out
}

fn parse_yarn_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut current_names: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            // Header line: `"name@range", "name@range":` or
            // `name@range:`.
            current_names.clear();
            for header in trimmed.trim_end_matches(':').split(',') {
                let h = header.trim().trim_matches('"');
                if let Some(i) = h.rfind('@') {
                    if i > 0 {
                        current_names.push(h.get(..i).unwrap_or_default().to_string());
                    }
                } else {
                    current_names.push(h.to_string());
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("version ") {
            let v = rest.trim_matches('"').to_string();
            for name in &current_names {
                out.push(ParsedPackage {
                    ecosystem: Ecosystem::Npm,
                    name: name.clone(),
                    version: v.clone(),
                    license: None,
                    unpinned: false,
                });
                if out.len() >= MAX_PACKAGES_PER_FILE {
                    return out;
                }
            }
            current_names.clear();
        }
    }
    out
}

fn parse_pnpm_lock(content: &str) -> Vec<ParsedPackage> {
    // pnpm-lock.yaml uses YAML anchors; we do a minimal parse that
    // recognizes `/name/version:` and `name: version` patterns.
    let mut out: Vec<ParsedPackage> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('/') && !trimmed.starts_with("  /") {
            continue;
        }
        // Look for `/package/version:` patterns.
        let s = trimmed.trim_start_matches('/');
        if let Some(colon) = s.find(':') {
            let left = s.get(..colon).unwrap_or_default();
            // Left is `name/version`.
            if let Some(slash) = left.rfind('/') {
                let name = left.get(..slash).unwrap_or_default();
                let version = left.get(slash + 1..).unwrap_or_default();
                if name.is_empty() || version.is_empty() {
                    continue;
                }
                out.push(ParsedPackage {
                    ecosystem: Ecosystem::Npm,
                    name: name.to_string(),
                    version: version.to_string(),
                    license: None,
                    unpinned: false,
                });
                if out.len() >= MAX_PACKAGES_PER_FILE {
                    return out;
                }
            }
        }
    }
    out
}

fn parse_pipfile_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
        return out;
    };
    // Shape: { "default": { name: { version: "==1.2.3" } }, "develop": { ... } }
    for section in ["default", "develop"] {
        let Some(sec) = v.get(section).and_then(|x| x.as_object()) else {
            continue;
        };
        for (name, meta) in sec {
            let version = meta
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim_start_matches('=')
                .to_string();
            if version.is_empty() {
                continue;
            }
            out.push(ParsedPackage {
                ecosystem: Ecosystem::PyPI,
                name: name.clone(),
                version,
                license: None,
                unpinned: false,
            });
            if out.len() >= MAX_PACKAGES_PER_FILE {
                return out;
            }
        }
    }
    out
}

fn parse_gemfile_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        // Look for `    name (1.2.3)` lines.
        if !line.starts_with(' ') || !trimmed.contains('(') {
            continue;
        }
        let Some(open) = trimmed.find('(') else {
            continue;
        };
        let Some(close) = trimmed.get(open..).unwrap_or_default().find(')') else {
            continue;
        };
        let name = trimmed.get(..open).unwrap_or_default().trim();
        let version = trimmed
            .get(open + 1..open + close)
            .unwrap_or_default()
            .trim();
        if name.is_empty() || version.is_empty() {
            continue;
        }
        out.push(ParsedPackage {
            ecosystem: Ecosystem::RubyGems,
            name: name.to_string(),
            version: version.to_string(),
            license: None,
            unpinned: false,
        });
        if out.len() >= MAX_PACKAGES_PER_FILE {
            return out;
        }
    }
    out
}

fn parse_composer_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
        return out;
    };
    for section in ["packages", "packages-dev"] {
        let Some(arr) = v.get(section).and_then(|x| x.as_array()) else {
            continue;
        };
        for pkg in arr {
            let name = pkg.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let version = pkg.get("version").and_then(|x| x.as_str()).unwrap_or("");
            if name.is_empty() || version.is_empty() {
                continue;
            }
            let license = pkg
                .get("license")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
                .and_then(|x| x.as_str())
                .map(ToString::to_string);
            out.push(ParsedPackage {
                ecosystem: Ecosystem::Composer,
                name: name.to_string(),
                version: version.to_string(),
                license,
                unpinned: false,
            });
            if out.len() >= MAX_PACKAGES_PER_FILE {
                return out;
            }
        }
    }
    out
}

// ============================================================================
// EMBEDDED ADVISORY DATABASE
// ============================================================================

/// The embedded advisory database. Real production systems should
/// load a much larger DB from disk; this is a curated, bounded set
/// for the default case.
fn embedded_advisories() -> Vec<Advisory> {
    vec![
        // A small set of well-known historical advisories. Each is a
        // demonstration of the range syntax.
        Advisory::new(
            "RUSTSEC-2022-0001",
            Ecosystem::Cargo,
            "regex",
            "<1.5.5",
            Severity::High,
            "regex: unbounded recursion in `repetition` handling",
        )
        .with_fixed("1.5.5"),
        Advisory::new(
            "RUSTSEC-2020-0016",
            Ecosystem::Cargo,
            "smallvec",
            "<1.6.1",
            Severity::High,
            "smallvec: buffer overflow in insert_many",
        )
        .with_fixed("1.6.1"),
        Advisory::new(
            "RUSTSEC-2019-0036",
            Ecosystem::Cargo,
            "libsecp256k1",
            "<0.3.5",
            Severity::High,
            "libsecp256k1: signature forgery",
        )
        .with_fixed("0.3.5"),
        Advisory::new(
            "GHSA-35jh-r3h4-6jhm",
            Ecosystem::Npm,
            "lodash",
            "<4.17.21",
            Severity::Critical,
            "lodash: command injection via template",
        )
        .with_fixed("4.17.21"),
        Advisory::new(
            "CVE-2020-8203",
            Ecosystem::Npm,
            "lodash",
            "<4.17.19",
            Severity::High,
            "lodash: prototype pollution in zipObjectDeep",
        )
        .with_fixed("4.17.19"),
        Advisory::new(
            "GHSA-93q8-gq69-wqmw",
            Ecosystem::Npm,
            "minimist",
            "<1.2.6",
            Severity::Critical,
            "minimist: prototype pollution",
        )
        .with_fixed("1.2.6"),
        Advisory::new(
            "GHSA-vh95-rmgr-6w4m",
            Ecosystem::Npm,
            "minimist",
            "<0.2.4",
            Severity::Critical,
            "minimist: prototype pollution",
        )
        .with_fixed("0.2.4"),
        Advisory::new(
            "GHSA-5rrq-pxf6-6jx5",
            Ecosystem::Npm,
            "node-fetch",
            "<2.6.7",
            Severity::High,
            "node-fetch: exposure of sensitive information",
        )
        .with_fixed("2.6.7"),
        Advisory::new(
            "CVE-2021-23337",
            Ecosystem::Npm,
            "lodash",
            "<4.17.21",
            Severity::High,
            "lodash: command injection in template",
        )
        .with_fixed("4.17.21"),
        Advisory::new(
            "CVE-2019-10744",
            Ecosystem::Npm,
            "lodash",
            "<4.17.12",
            Severity::Critical,
            "lodash: prototype pollution in defaultsDeep",
        )
        .with_fixed("4.17.12"),
        Advisory::new(
            "GHSA-8fr3-ghp5-w778",
            Ecosystem::PyPI,
            "requests",
            "<2.32.0",
            Severity::High,
            "requests: potential leak via header injection",
        )
        .with_fixed("2.32.0"),
        Advisory::new(
            "CVE-2023-32681",
            Ecosystem::PyPI,
            "requests",
            "<2.31.0",
            Severity::Medium,
            "requests: unintended leak of Proxy-Authorization",
        )
        .with_fixed("2.31.0"),
        Advisory::new(
            "CVE-2018-18074",
            Ecosystem::PyPI,
            "requests",
            "<2.20.0",
            Severity::High,
            "requests: credentials leak on cross-host redirect",
        )
        .with_fixed("2.20.0"),
        Advisory::new(
            "CVE-2021-33503",
            Ecosystem::PyPI,
            "urllib3",
            "<1.26.5",
            Severity::High,
            "urllib3: ReDoS in authority component",
        )
        .with_fixed("1.26.5"),
        Advisory::new(
            "CVE-2023-43804",
            Ecosystem::PyPI,
            "urllib3",
            "<2.0.6",
            Severity::Medium,
            "urllib3: cookie leak on cross-origin redirect",
        )
        .with_fixed("2.0.6"),
        Advisory::new(
            "GO-2023-1571",
            Ecosystem::Go,
            "golang.org/x/net",
            "<0.7.0",
            Severity::High,
            "golang.org/x/net: denial of service in HTTP/2",
        )
        .with_fixed("0.7.0"),
        Advisory::new(
            "GO-2023-1987",
            Ecosystem::Go,
            "golang.org/x/crypto",
            "<0.17.0",
            Severity::Critical,
            "golang.org/x/crypto: SSH handshake panic",
        )
        .with_fixed("0.17.0"),
        Advisory::new(
            "CVE-2021-44228",
            Ecosystem::Maven,
            "org.apache.logging.log4j:log4j-core",
            "<2.15.0",
            Severity::Critical,
            "log4j-core: JNDI RCE (Log4Shell)",
        )
        .with_fixed("2.15.0"),
    ]
}

impl Advisory {
    fn with_fixed(mut self, v: impl Into<String>) -> Self {
        self.fixed_in = Some(truncate_string(v.into(), MAX_VERSION_BYTES));
        self
    }
}

// ============================================================================
// EMBEDDED TYPOSQUAT REFERENCE NAMES
// ============================================================================

fn typosquat_references() -> &'static [(&'static str, Ecosystem)] {
    // A curated, bounded list of the most-targeted package names per
    // ecosystem. Typosquatting detection compares a package's name
    // against these references with a bounded Levenshtein distance.
    &[
        ("lodash", Ecosystem::Npm),
        ("express", Ecosystem::Npm),
        ("react", Ecosystem::Npm),
        ("axios", Ecosystem::Npm),
        ("moment", Ecosystem::Npm),
        ("request", Ecosystem::Npm),
        ("chalk", Ecosystem::Npm),
        ("debug", Ecosystem::Npm),
        ("commander", Ecosystem::Npm),
        ("typescript", Ecosystem::Npm),
        ("webpack", Ecosystem::Npm),
        ("babel", Ecosystem::Npm),
        ("eslint", Ecosystem::Npm),
        ("jest", Ecosystem::Npm),
        ("prettier", Ecosystem::Npm),
        ("next", Ecosystem::Npm),
        ("vue", Ecosystem::Npm),
        ("angular", Ecosystem::Npm),
        ("jquery", Ecosystem::Npm),
        ("underscore", Ecosystem::Npm),
        ("django", Ecosystem::PyPI),
        ("flask", Ecosystem::PyPI),
        ("requests", Ecosystem::PyPI),
        ("numpy", Ecosystem::PyPI),
        ("pandas", Ecosystem::PyPI),
        ("scipy", Ecosystem::PyPI),
        ("tensorflow", Ecosystem::PyPI),
        ("torch", Ecosystem::PyPI),
        ("boto3", Ecosystem::PyPI),
        ("pytest", Ecosystem::PyPI),
        ("setuptools", Ecosystem::PyPI),
        ("urllib3", Ecosystem::PyPI),
        ("cryptography", Ecosystem::PyPI),
        ("paramiko", Ecosystem::PyPI),
        ("loguru", Ecosystem::PyPI),
        ("serde", Ecosystem::Cargo),
        ("tokio", Ecosystem::Cargo),
        ("regex", Ecosystem::Cargo),
        ("clap", Ecosystem::Cargo),
        ("rand", Ecosystem::Cargo),
        ("anyhow", Ecosystem::Cargo),
        ("thiserror", Ecosystem::Cargo),
        ("hyper", Ecosystem::Cargo),
        ("reqwest", Ecosystem::Cargo),
        ("rayon", Ecosystem::Cargo),
        ("openssl", Ecosystem::Cargo),
        ("serde_json", Ecosystem::Cargo),
        ("std", Ecosystem::Go),
        ("net", Ecosystem::Go),
        ("golang.org/x/net", Ecosystem::Go),
        ("golang.org/x/crypto", Ecosystem::Go),
        ("github.com/gin-gonic/gin", Ecosystem::Go),
        ("github.com/gorilla/mux", Ecosystem::Go),
        ("log4j-core", Ecosystem::Maven),
        ("spring-core", Ecosystem::Maven),
        ("commons-io", Ecosystem::Maven),
    ]
}

// ============================================================================
// AUDIT FUNCTION
// ============================================================================

/// Audit a project's lockfiles.
///
/// * `root` — the workspace root.
/// * `policy` — the audit policy.
/// * `manifest_override` — when set, audit only this lockfile instead
///   of auto-discovering. Useful for callers that already know the
///   lockfile path.
/// * `timeout` — the total timeout. Defaults to
///   `DEFAULT_AUDIT_TIMEOUT_SECS`.
pub async fn audit(
    root: &Path,
    policy: &AuditPolicy,
    manifest_override: Option<&Path>,
    timeout: Option<Duration>,
) -> Result<AuditReport> {
    let started = Instant::now();
    let timeout = timeout.unwrap_or_else(|| Duration::from_secs(DEFAULT_AUDIT_TIMEOUT_SECS));
    let timeout = timeout.min(Duration::from_secs(HARD_AUDIT_TIMEOUT_SECS));

    policy.validate()?;

    let mut report = AuditReport::new();
    report.block_threshold = policy.block_threshold;

    // Load advisories.
    let mut advisories = embedded_advisories();
    advisories.extend(policy.extra_advisories.iter().cloned());
    advisories.truncate(MAX_ADVISORIES);
    report.advisories_loaded = advisories.len() as u64;

    // Discover lockfiles.
    let lockfiles: Vec<PathBuf> = match manifest_override {
        Some(p) => vec![p.to_path_buf()],
        None => discover_lockfiles(root, &mut report).await,
    };

    if lockfiles.is_empty() {
        report.warnings.push(truncate_string(
            "no lockfiles discovered under the workspace root".into(),
            MAX_WARNING_BYTES,
        ));
    }

    // Canonicalize root for path-safety checks.
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());

    // Parse and audit each lockfile.
    let mut total_packages: u64 = 0;
    let mut seen_packages: BTreeMap<(Ecosystem, String, String), usize> = BTreeMap::new();

    'lockfile_loop: for path in lockfiles.iter().take(MAX_LOCKFILES) {
        if started.elapsed() >= timeout {
            report.truncated = true;
            report.warnings.push(truncate_string(
                "audit timeout reached".into(),
                MAX_WARNING_BYTES,
            ));
            break;
        }

        let Some((kind, content, rel)) = read_lockfile(
            &canon_root,
            path,
            manifest_override.is_some(),
            &mut report.warnings,
        )
        .await
        else {
            continue;
        };

        report
            .lockfiles
            .push(truncate_string(rel.clone(), MAX_PATH_BYTES));
        report.lockfiles_scanned = report.lockfiles_scanned.saturating_add(1);

        let packages = parse_lockfile(kind, &content);
        debug!("audit: parsed {} package(s) from {}", packages.len(), rel);

        for pkg in packages {
            if report.findings.len() >= MAX_FINDINGS {
                report.truncated = true;
                break 'lockfile_loop;
            }
            total_packages = total_packages.saturating_add(1);
            if usize::try_from(total_packages).unwrap_or(usize::MAX) > MAX_PACKAGES_TOTAL {
                report.truncated = true;
                break 'lockfile_loop;
            }

            let normalized = pkg.ecosystem.normalize_name(&pkg.name);

            // Track duplicates.
            let key = (pkg.ecosystem, normalized.clone(), pkg.version.clone());
            *seen_packages.entry(key).or_insert(0) += 1;

            // Audit each package.
            audit_package(&pkg, &normalized, &rel, &advisories, policy, &mut report);
        }
    }

    report.packages_scanned = total_packages;

    // Duplicate detection.
    if policy.flag_duplicates {
        let mut by_name: BTreeMap<(Ecosystem, String), BTreeSet<String>> = BTreeMap::new();
        for (eco, name, version) in seen_packages.keys() {
            by_name
                .entry((*eco, name.clone()))
                .or_default()
                .insert(version.clone());
        }
        for ((eco, name), versions) in by_name {
            if versions.len() < 2 {
                continue;
            }
            if report.findings.len() >= MAX_FINDINGS {
                break;
            }
            let mut f = Finding::new(
                FindingKind::DuplicateDependency,
                eco,
                name.clone(),
                format!(
                    "package '{}' appears at {} distinct versions: {}",
                    name,
                    versions.len(),
                    versions.iter().cloned().collect::<Vec<_>>().join(", "),
                ),
            );
            f = f.with_severity(FindingKind::DuplicateDependency.default_severity());
            if f.validate().is_ok() {
                report.findings.push(f);
            }
        }
    }

    // Compute worst severity and failure.
    report.worst_severity = report.findings.iter().map(|f| f.severity).max();
    report.failed = report
        .findings
        .iter()
        .any(|f| f.severity >= report.block_threshold);
    report.duration_ms =
        u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
    report.scanned_at_unix = now_unix();

    // Bound before returning.
    report.findings.truncate(MAX_FINDINGS);
    report.warnings.truncate(MAX_WARNINGS);

    // Final validation. On failure, fail closed.
    if let Err(e) = report.validate() {
        report.failed = true;
        report.warnings.push(truncate_string(
            format!("report validation failed: {e:#}"),
            MAX_WARNING_BYTES,
        ));
    }

    Ok(report)
}

// ============================================================================
// SBOM EXPORT (CycloneDX)
// ============================================================================
//
// Release-gate §9.5 ("Provenance + SBOM vorhanden") needs a software bill
// of materials the auditor can produce offline from the same lockfiles it
// already parses. This section is that export: deterministic, bounded,
// network-free, reusing `discover_lockfiles` + `parse_lockfile`.
//
// Honesty rules (binding):
//   1. Licenses appear ONLY when a lockfile parser actually extracted
//      one (`ParsedPackage.license`). Cargo.lock carries no licenses,
//      so cargo components ship WITHOUT a license entry — never with
//      a guessed one. An SBOM with missing licenses is honest; an SBOM
//      with invented licenses is forgery.
//   2. The serial number is a SHA-256 over the sorted component set
//      (deterministic across machines), not a random UUID.
//   3. The CycloneDX `metadata.timestamp` is a real RFC 3339 rendering
//      of the generation time, with a fixed fallback — never a
//      placeholder string.

/// CycloneDX spec version emitted by `SbomReport::to_cyclonedx_json`.
pub const SBOM_SPEC_VERSION: &str = "1.5";

/// Schema version of `SbomReport` itself.
pub const SBOM_SCHEMA_VERSION: u32 = 1;

/// Tool identifier recorded in the CycloneDX metadata.
pub const SBOM_TOOL_NAME: &str = "milo-dependency-audit";

/// Maximum bytes of a purl string.
pub const MAX_PURL_BYTES: usize = 1_024;

/// A single SBOM component: one pinned `(ecosystem, name, version)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomComponent {
    /// Stable reference: the purl when one exists, else
    /// `<ecosystem-label>:<name>@<version>`.
    pub bom_ref: String,
    /// Package URL (`pkg:<type>/<name>@<version>`), absent for
    /// ecosystems without a purl type mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    pub name: String,
    pub version: String,
    pub ecosystem: Ecosystem,
    /// Declared license, ONLY when extracted from the lockfile.
    /// `None` means "unknown", never "unlicensed".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

/// A software bill of materials over a workspace's lockfiles.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomReport {
    pub schema: u32,
    pub spec_version: String,
    pub serial_number: String,
    pub generated_at_unix: i64,
    pub tool: String,
    pub components: Vec<SbomComponent>,
    pub lockfiles_scanned: u64,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

impl SbomReport {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SBOM_SCHEMA_VERSION {
            return Err(anyhow!("sbom schema mismatch: {}", self.schema));
        }
        if self.spec_version != SBOM_SPEC_VERSION {
            return Err(anyhow!("sbom spec mismatch: {}", self.spec_version));
        }
        if self.serial_number.is_empty() {
            return Err(anyhow!("sbom serial number is empty"));
        }
        if self.components.len() > MAX_PACKAGES_TOTAL {
            return Err(anyhow!(
                "sbom has {} components, cap is {MAX_PACKAGES_TOTAL}",
                self.components.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "sbom has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        Ok(())
    }

    /// Render one line per component for humans; machine consumers
    /// use `to_cyclonedx_json`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "sbom {}: {} component(s) from {} lockfile(s)\n",
            self.serial_number,
            self.components.len(),
            self.lockfiles_scanned
        ));
        for c in self.components.iter().take(50) {
            out.push_str(&format!(
                "  {:<10} {}@{}{}\n",
                c.ecosystem.label(),
                c.name,
                c.version,
                c.license
                    .as_deref()
                    .map(|l| format!(" ({l})"))
                    .unwrap_or_default()
            ));
        }
        if self.components.len() > 50 {
            out.push_str(&format!("  … ({} more)\n", self.components.len() - 50));
        }
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    /// Serialize as CycloneDX JSON. The output parses with
    /// `serde_json::Value` (proven by test) and carries no invented
    /// fields: no hashes (lockfiles carry none), no licenses unless
    /// extracted, no author/supplier (unknown).
    pub fn to_cyclonedx_json(&self) -> Result<String> {
        use serde_json::{json, Value};
        let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(self.generated_at_unix, 0)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
        let components: Vec<Value> = self
            .components
            .iter()
            .map(|c| {
                let mut obj = serde_json::Map::new();
                obj.insert("bom-ref".to_string(), Value::String(c.bom_ref.clone()));
                obj.insert("type".to_string(), Value::String("library".to_string()));
                obj.insert("name".to_string(), Value::String(c.name.clone()));
                obj.insert("version".to_string(), Value::String(c.version.clone()));
                if let Some(p) = &c.purl {
                    obj.insert("purl".to_string(), Value::String(p.clone()));
                }
                if let Some(l) = &c.license {
                    obj.insert("licenses".to_string(), json!([{ "license": { "id": l } }]));
                }
                obj.insert(
                    "properties".to_string(),
                    json!([{ "name": "milo:ecosystem", "value": c.ecosystem.label() }]),
                );
                Value::Object(obj)
            })
            .collect();
        let doc = json!({
            "bomFormat": "CycloneDX",
            "specVersion": SBOM_SPEC_VERSION,
            "serialNumber": self.serial_number,
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": [{ "name": self.tool }],
            },
            "components": components,
        });
        serde_json::to_string_pretty(&doc).map_err(|e| anyhow!("serialize sbom: {e}"))
    }
}

/// Package-URL type per ecosystem, or `None` when the purl spec has
/// no type for it (`Other`, and lockfile-only ecosystems we do not
/// map rather than guess).
fn purl_type(eco: Ecosystem) -> Option<&'static str> {
    match eco {
        Ecosystem::Cargo => Some("cargo"),
        Ecosystem::Npm => Some("npm"),
        Ecosystem::PyPI => Some("pypi"),
        Ecosystem::Go => Some("golang"),
        Ecosystem::Maven => Some("maven"),
        Ecosystem::NuGet => Some("nuget"),
        Ecosystem::RubyGems => Some("gem"),
        Ecosystem::Composer => Some("composer"),
        Ecosystem::Other => None,
    }
}

/// Percent-encode a purl name/version segment. Keeps unreserved +
/// `/` (module paths) + `@` out of band (handled by the caller);
/// encodes everything else as `%XX` (uppercase hex, purl canonical).
fn purl_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || b == b'.'
            || b == b'-'
            || b == b'_'
            || b == b'~'
            || b == b'/'
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build the purl for a normalized `(ecosystem, name, version)`.
/// Returns `None` for unmapped ecosystems.
fn purl_for(eco: Ecosystem, name: &str, version: &str) -> Option<String> {
    let t = purl_type(eco)?;
    let purl = format!(
        "pkg:{}/{name}@{version}",
        t,
        name = purl_encode(name),
        version = purl_encode(version)
    );
    if purl.len() > MAX_PURL_BYTES {
        return None;
    }
    Some(purl)
}

/// Deterministic serial over the sorted component set.
fn sbom_serial(components: &[(Ecosystem, String, String)]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"milo-sbom-v1\x00");
    for (eco, name, version) in components {
        h.update(eco.label().as_bytes());
        h.update(b"\x00");
        h.update(name.as_bytes());
        h.update(b"\x00");
        h.update(version.as_bytes());
        h.update(b"\x00");
    }
    format!("urn:milo:sbom:{}", hex::encode(h.finalize()))
}

/// Export an SBOM for every lockfile under `root` (or a single
/// override path). Offline, deterministic, bounded. Reuses the
/// auditor's discovery, read caps, and parsers — the SBOM and the
/// audit can never disagree about which packages exist.
pub async fn export_sbom(root: &Path, manifest_override: Option<&Path>) -> Result<SbomReport> {
    let mut warnings: Vec<String> = Vec::new();
    let mut scratch = AuditReport::new();
    let lockfiles: Vec<PathBuf> = match manifest_override {
        Some(p) => vec![p.to_path_buf()],
        None => discover_lockfiles(root, &mut scratch).await,
    };
    warnings.extend(scratch.warnings.iter().cloned());

    if lockfiles.is_empty() {
        warnings.push(truncate_string(
            "no lockfiles discovered under the workspace root".into(),
            MAX_WARNING_BYTES,
        ));
    }

    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let is_override = manifest_override.is_some();

    // (ecosystem, normalized-name, version) -> (display-name, license).
    let mut seen: BTreeMap<(Ecosystem, String, String), (String, Option<String>)> = BTreeMap::new();
    let mut lockfiles_scanned: u64 = 0;
    let mut truncated = false;

    'lockfile_loop: for path in lockfiles.iter().take(MAX_LOCKFILES) {
        let Some((kind, content, _rel)) =
            read_lockfile(&canon_root, path, is_override, &mut warnings).await
        else {
            continue;
        };
        lockfiles_scanned = lockfiles_scanned.saturating_add(1);
        for pkg in parse_lockfile(kind, &content) {
            if seen.len() >= MAX_PACKAGES_TOTAL {
                truncated = true;
                warnings.push(truncate_string(
                    format!("sbom truncated at {MAX_PACKAGES_TOTAL} components"),
                    MAX_WARNING_BYTES,
                ));
                break 'lockfile_loop;
            }
            let normalized = pkg.ecosystem.normalize_name(&pkg.name);
            let name = truncate_string(pkg.name.clone(), MAX_PACKAGE_NAME_BYTES);
            let version = truncate_string(pkg.version.clone(), MAX_VERSION_BYTES);
            let license = pkg
                .license
                .map(|l| truncate_string(l, MAX_LICENSE_BYTES))
                .filter(|l| !l.trim().is_empty());
            seen.entry((pkg.ecosystem, normalized, version))
                .or_insert((name, license));
        }
    }

    let mut components: Vec<SbomComponent> = Vec::with_capacity(seen.len());
    for ((eco, normalized, version), (name, license)) in &seen {
        let purl = purl_for(*eco, normalized, version);
        let bom_ref = purl.clone().unwrap_or_else(|| {
            truncate_string(
                format!("{}:{normalized}@{version}", eco.label()),
                MAX_PURL_BYTES,
            )
        });
        components.push(SbomComponent {
            bom_ref,
            purl,
            name: name.clone(),
            version: version.clone(),
            ecosystem: *eco,
            license: license.clone(),
        });
    }

    let serial_keys: Vec<(Ecosystem, String, String)> = seen.keys().cloned().collect();
    let mut report = SbomReport {
        schema: SBOM_SCHEMA_VERSION,
        spec_version: SBOM_SPEC_VERSION.to_string(),
        serial_number: sbom_serial(&serial_keys),
        generated_at_unix: now_unix(),
        tool: format!("{SBOM_TOOL_NAME} {SBOM_SPEC_VERSION}"),
        components,
        lockfiles_scanned,
        warnings,
        truncated,
    };
    report.warnings.truncate(MAX_WARNINGS);
    report.validate()?;
    Ok(report)
}

/// Read one lockfile with the auditor's safety caps. Returns
/// `(kind, content, workspace-relative path)`; on any refusal pushes
/// a warning and returns `None`. Shared by `audit()` and
/// `export_sbom()` so both agree on what was read.
async fn read_lockfile(
    canon_root: &Path,
    path: &Path,
    is_override: bool,
    warnings: &mut Vec<String>,
) -> Option<(LockfileKind, String, String)> {
    // Safety: refuse to read files outside the workspace root.
    let canon = match path.canonicalize() {
        Ok(c) => c,
        Err(e) => {
            warnings.push(truncate_string(
                format!("canonicalize {}: {e}", path.display()),
                MAX_WARNING_BYTES,
            ));
            return None;
        }
    };
    if !canon.starts_with(canon_root) && !is_override {
        warnings.push(truncate_string(
            format!("refusing to read outside workspace: {}", path.display()),
            MAX_WARNING_BYTES,
        ));
        return None;
    }
    let meta = match fs::metadata(&canon).await {
        Ok(m) => m,
        Err(e) => {
            warnings.push(truncate_string(
                format!("metadata {}: {e}", path.display()),
                MAX_WARNING_BYTES,
            ));
            return None;
        }
    };
    if !meta.is_file() {
        return None;
    }
    if meta.len() > MAX_LOCKFILE_BYTES {
        warnings.push(truncate_string(
            format!(
                "lockfile {} exceeds {} bytes",
                path.display(),
                MAX_LOCKFILE_BYTES
            ),
            MAX_WARNING_BYTES,
        ));
        return None;
    }
    let kind = LockfileKind::detect(&canon)?;
    let content = match fs::read_to_string(&canon).await {
        Ok(c) => c,
        Err(e) => {
            warnings.push(truncate_string(
                format!("read {}: {e}", path.display()),
                MAX_WARNING_BYTES,
            ));
            return None;
        }
    };
    let rel = canon
        .strip_prefix(canon_root)
        .unwrap_or(&canon)
        .to_string_lossy()
        .to_string();
    Some((kind, content, rel))
}

/// Audit a single parsed package.
fn audit_package(
    pkg: &ParsedPackage,
    normalized: &str,
    rel_path: &str,
    advisories: &[Advisory],
    policy: &AuditPolicy,
    report: &mut AuditReport,
) {
    // 1. Banned packages.
    if (policy.banned_packages.contains(normalized)
        || policy
            .banned_packages
            .contains(&format!("{}:{}", pkg.ecosystem.label(), normalized)))
        && report.findings.len() < MAX_FINDINGS
    {
        let f = Finding::new(
            FindingKind::BannedPackage,
            pkg.ecosystem,
            pkg.name.clone(),
            format!("package '{}' is explicitly banned by policy", pkg.name),
        )
        .with_version(pkg.version.clone())
        .with_path(rel_path.to_string());
        if f.validate().is_ok() {
            report.findings.push(f);
        }
    }

    // 2. Advisories.
    for adv in advisories {
        if report.findings.len() >= MAX_FINDINGS {
            return;
        }
        if adv.ecosystem != pkg.ecosystem {
            continue;
        }
        let adv_name = pkg.ecosystem.normalize_name(&adv.package);
        if adv_name != normalized {
            continue;
        }
        if pkg.version.is_empty() {
            continue;
        }
        if !version_matches_constraint(&pkg.version, &adv.affected) {
            continue;
        }
        let mut f = Finding::new(
            FindingKind::Vulnerability,
            pkg.ecosystem,
            pkg.name.clone(),
            adv.title.clone(),
        )
        .with_severity(adv.severity)
        .with_version(pkg.version.clone())
        .with_reference(adv.id.clone())
        .with_path(rel_path.to_string());
        if let Some(fx) = &adv.fixed_in {
            f = f.with_fixed_in(fx.clone());
        }
        if f.validate().is_ok() {
            report.findings.push(f);
        }
    }

    // 3. Typosquatting.
    if policy.detect_typosquatting && normalized.len() >= MIN_TYPOSQUAT_NAME_LEN {
        for (reference, eco) in typosquat_references() {
            if *eco != pkg.ecosystem {
                continue;
            }
            if normalized == *reference {
                continue;
            }
            let dist = bounded_levenshtein(normalized, reference, 2);
            if dist == 1 || dist == 2 {
                if report.findings.len() >= MAX_FINDINGS {
                    return;
                }
                let f = Finding::new(
                    FindingKind::Typosquatting,
                    pkg.ecosystem,
                    pkg.name.clone(),
                    format!(
                        "package '{}' is {} edit(s) from well-known package '{}'",
                        pkg.name, dist, reference,
                    ),
                )
                .with_version(pkg.version.clone())
                .with_reference(reference.to_string())
                .with_path(rel_path.to_string());
                if f.validate().is_ok() {
                    report.findings.push(f);
                }
                // One typosquat match is enough.
                break;
            }
        }
    }

    // 4. Unpinned dependencies.
    if policy.flag_unpinned && pkg.unpinned && report.findings.len() < MAX_FINDINGS {
        let f = Finding::new(
            FindingKind::UnpinnedDependency,
            pkg.ecosystem,
            pkg.name.clone(),
            format!(
                "package '{}' is declared with an unpinned version",
                pkg.name
            ),
        )
        .with_version(pkg.version.clone())
        .with_path(rel_path.to_string());
        if f.validate().is_ok() {
            report.findings.push(f);
        }
    }

    // 5. License checking.
    if policy.enforce_licenses {
        // Prefer the license from the policy's DB, then from the
        // lockfile.
        let license = policy
            .license_db
            .get(&format!("{}:{}", pkg.ecosystem.label(), normalized))
            .cloned()
            .or_else(|| policy.license_db.get(normalized).cloned())
            .or_else(|| pkg.license.clone());

        match license {
            Some(l) => {
                // Denied license?
                if policy.denied_licenses.contains(&l) {
                    if report.findings.len() < MAX_FINDINGS {
                        let f = Finding::new(
                            FindingKind::LicenseViolation,
                            pkg.ecosystem,
                            pkg.name.clone(),
                            format!(
                                "package '{}' is licensed under '{}', which is denied",
                                pkg.name, l
                            ),
                        )
                        .with_version(pkg.version.clone())
                        .with_license(l.clone())
                        .with_path(rel_path.to_string());
                        if f.validate().is_ok() {
                            report.findings.push(f);
                        }
                    }
                } else if !policy.allowed_licenses.is_empty()
                    && !policy.allowed_licenses.contains(&l)
                    && report.findings.len() < MAX_FINDINGS
                {
                    let f = Finding::new(
                        FindingKind::LicenseViolation,
                        pkg.ecosystem,
                        pkg.name.clone(),
                        format!(
                            "package '{}' is licensed under '{}', which is not in the allowlist",
                            pkg.name, l,
                        ),
                    )
                    .with_version(pkg.version.clone())
                    .with_license(l.clone())
                    .with_path(rel_path.to_string());
                    if f.validate().is_ok() {
                        report.findings.push(f);
                    }
                }
            }
            None => {
                // Only emit `UnknownLicense` when the policy requires
                // a license DB (i.e. when `allowed_licenses` is
                // non-empty or `denied_licenses` is non-empty).
                if (!policy.allowed_licenses.is_empty() || !policy.denied_licenses.is_empty())
                    && report.findings.len() < MAX_FINDINGS
                {
                    let f = Finding::new(
                        FindingKind::UnknownLicense,
                        pkg.ecosystem,
                        pkg.name.clone(),
                        format!("package '{}' has no determinable license", pkg.name),
                    )
                    .with_version(pkg.version.clone())
                    .with_path(rel_path.to_string());
                    if f.validate().is_ok() {
                        report.findings.push(f);
                    }
                }
            }
        }
    }
}

// ============================================================================
// DISCOVERY
// ============================================================================

async fn discover_lockfiles(root: &Path, report: &mut AuditReport) -> Vec<PathBuf> {
    const MAX_DEPTH: usize = 8;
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
    ];
    let mut out: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    // A directory that is visited twice would be walked twice, and the
    // lockfiles in it would be reported twice.
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            continue;
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(mut rd) = fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let Ok(ft) = entry.file_type().await else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if SKIP_DIRS.iter().any(|d| *d == name) {
                    continue;
                }
                stack.push((entry.path(), depth.saturating_add(1)));
            } else if ft.is_file() {
                let path = entry.path();
                if LockfileKind::detect(&path).is_some() {
                    out.push(path);
                    if out.len() >= MAX_LOCKFILES {
                        report.warnings.push(truncate_string(
                            format!("lockfile discovery truncated at {MAX_LOCKFILES}"),
                            MAX_WARNING_BYTES,
                        ));
                        return out;
                    }
                }
            }
        }
    }
    out.sort();
    out
}

// ============================================================================
// LEVENSHTEIN (bounded)
// ============================================================================

/// Compute the Levenshtein distance between `a` and `b`, capped at
/// `max_distance`. Returns `max_distance + 1` when the distance
/// exceeds the cap.
fn bounded_levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let n = a.len();
    let m = b.len();
    if n.abs_diff(m) > max_distance {
        return max_distance + 1;
    }
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    // We do not need the full matrix; two rows suffice.
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr: Vec<usize> = vec![0; m + 1];
    for i in 1..=n {
        curr[0] = i;
        let mut row_min = i;
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if curr[j] < row_min {
                row_min = curr[j];
            }
        }
        if row_min > max_distance {
            return max_distance + 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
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
    // Version parsing
    // ------------------------------------------------------------------

    #[test]
    fn version_parse_simple() {
        let v = Version::parse("1.2.3");
        assert_eq!(v.parts, vec![1, 2, 3]);
        assert!(v.pre.is_none());
    }

    #[test]
    fn version_parse_with_v_prefix() {
        let v = Version::parse("v1.2.3");
        assert_eq!(v.parts, vec![1, 2, 3]);
    }

    #[test]
    fn version_parse_with_prerelease() {
        let v = Version::parse("1.2.3-alpha.1");
        assert_eq!(v.parts, vec![1, 2, 3]);
        assert_eq!(v.pre.as_deref(), Some("alpha.1"));
    }

    #[test]
    fn version_cmp_simple() {
        let a = Version::parse("1.2.3");
        let b = Version::parse("1.2.4");
        assert!(a.cmp_impl(&b) == std::cmp::Ordering::Less);
    }

    #[test]
    fn version_cmp_prerelease_lower() {
        let a = Version::parse("1.2.3-alpha");
        let b = Version::parse("1.2.3");
        assert!(a.cmp_impl(&b) == std::cmp::Ordering::Less);
    }

    // ------------------------------------------------------------------
    // Constraints
    // ------------------------------------------------------------------

    #[test]
    fn constraint_eq() {
        assert!(version_matches_constraint("1.2.3", "=1.2.3"));
        assert!(!version_matches_constraint("1.2.4", "=1.2.3"));
    }

    #[test]
    fn constraint_lt() {
        assert!(version_matches_constraint("1.0.0", "<1.2.3"));
        assert!(!version_matches_constraint("1.2.3", "<1.2.3"));
    }

    #[test]
    fn constraint_ge() {
        assert!(version_matches_constraint("1.2.3", ">=1.2.3"));
        assert!(version_matches_constraint("2.0.0", ">=1.2.3"));
        assert!(!version_matches_constraint("1.0.0", ">=1.2.3"));
    }

    #[test]
    fn constraint_range() {
        assert!(version_matches_constraint("1.2.3", ">=1.0.0, <2.0.0"));
        assert!(!version_matches_constraint("2.0.0", ">=1.0.0, <2.0.0"));
    }

    #[test]
    fn constraint_invalid_returns_false() {
        assert!(!version_matches_constraint("1.0.0", ""));
        assert!(!version_matches_constraint("1.0.0", "garbage"));
    }

    // ------------------------------------------------------------------
    // Ecosystem
    // ------------------------------------------------------------------

    #[test]
    fn ecosystem_labels() {
        assert_eq!(Ecosystem::Cargo.label(), "cargo");
        assert_eq!(Ecosystem::Npm.label(), "npm");
        assert_eq!(Ecosystem::PyPI.label(), "pypi");
        assert_eq!(Ecosystem::Go.label(), "go");
    }

    #[test]
    fn ecosystem_normalize_cargo() {
        assert_eq!(Ecosystem::Cargo.normalize_name("My_Package"), "my-package");
    }

    #[test]
    fn ecosystem_normalize_pypi() {
        assert_eq!(
            Ecosystem::PyPI.normalize_name("My.Package_Name"),
            "my-package-name"
        );
    }

    // ------------------------------------------------------------------
    // Levenshtein
    // ------------------------------------------------------------------

    #[test]
    fn lev_identical() {
        assert_eq!(bounded_levenshtein("lodash", "lodash", 2), 0);
    }

    #[test]
    fn lev_one_edit() {
        assert_eq!(bounded_levenshtein("lodaash", "lodash", 2), 1);
    }

    #[test]
    fn lev_two_edits() {
        assert_eq!(bounded_levenshtein("lodaashh", "lodash", 2), 2);
    }

    #[test]
    fn lev_exceeds_cap() {
        assert!(bounded_levenshtein("abcdef", "xyz123", 2) > 2);
    }

    #[test]
    fn lev_length_diff_exceeds_cap() {
        assert!(bounded_levenshtein("a", "abcdefgh", 2) > 2);
    }

    // ------------------------------------------------------------------
    // Lockfile parsing
    // ------------------------------------------------------------------

    #[test]
    fn parse_cargo_lock_simple() {
        let content = r#"
[[package]]
name = "serde"
version = "1.0.100"

[[package]]
name = "tokio"
version = "1.0.0"
"#;
        let pkgs = parse_cargo_lock(content);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "serde");
        assert_eq!(pkgs[0].version, "1.0.100");
        assert_eq!(pkgs[0].ecosystem, Ecosystem::Cargo);
    }

    #[test]
    fn parse_package_lock_json_v3() {
        let content = r#"{
            "packages": {
                "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
                "node_modules/lodash/node_modules/other": {"version": "1.0.0"}
            }
        }"#;
        let pkgs = parse_package_lock(content);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.iter().any(|p| p.name == "lodash"));
        assert!(pkgs.iter().any(|p| p.name == "other"));
    }

    #[test]
    fn test_parse_go_sum() {
        let content = "golang.org/x/net v0.1.0 h1:abc\ngolang.org/x/net v0.1.0/go.mod h1:def\n";
        let pkgs = parse_go_sum(content);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "golang.org/x/net");
        assert_eq!(pkgs[0].version, "v0.1.0");
    }

    #[test]
    fn test_parse_requirements_txt() {
        let content = "requests==2.25.0\nflask>=1.0\n# comment\n-dash-package\n";
        let pkgs = parse_requirements_txt(content);
        assert_eq!(pkgs.len(), 2);
        assert!(!pkgs[0].unpinned);
        assert!(pkgs[1].unpinned);
    }

    #[test]
    fn test_parse_gemfile_lock() {
        let content =
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n    rack (2.2.0)\n";
        let pkgs = parse_gemfile_lock(content);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "rails" && p.version == "7.0.0"));
    }

    // ------------------------------------------------------------------
    // Advisory
    // ------------------------------------------------------------------

    #[test]
    fn advisory_validate_ok() {
        let a = Advisory::new(
            "CVE-2021-0001",
            Ecosystem::Cargo,
            "foo",
            "<1.0.0",
            Severity::High,
            "test",
        );
        assert!(a.validate().is_ok());
    }

    #[test]
    fn advisory_validate_rejects_empty() {
        let mut a = Advisory::new(
            "",
            Ecosystem::Cargo,
            "foo",
            "<1.0.0",
            Severity::High,
            "test",
        );
        assert!(a.validate().is_err());
        a.id = "X".into();
        assert!(a.validate().is_ok());
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn policy_default_valid() {
        assert!(AuditPolicy::default().validate().is_ok());
    }

    #[test]
    fn policy_strict_valid() {
        assert!(AuditPolicy::strict().validate().is_ok());
    }

    #[test]
    fn policy_permissive_valid() {
        assert!(AuditPolicy::permissive().validate().is_ok());
    }

    #[test]
    fn policy_builder() {
        let p = AuditPolicy::default()
            .with_banned("evil-package")
            .with_denied_license("GPL-3.0")
            .with_block_threshold(Severity::Critical);
        assert!(p.banned_packages.contains("evil-package"));
        assert!(p.denied_licenses.contains("GPL-3.0"));
        assert_eq!(p.block_threshold, Severity::Critical);
    }

    // ------------------------------------------------------------------
    // Audit: happy path
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn empty_workspace_passes() {
        let dir = tempdir().unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(!report.failed);
        assert!(report.findings.is_empty());
    }

    #[tokio::test]
    async fn cargo_lock_with_clean_deps_passes() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "safe-package"
version = "1.0.0"
"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        // No known advisories for `safe-package`.
        assert!(!report.failed);
    }

    // ------------------------------------------------------------------
    // Audit: vulnerability detection
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_known_vulnerability() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "regex"
version = "1.5.0"
"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Vulnerability));
        assert!(report.failed);
    }

    #[tokio::test]
    async fn does_not_flag_clean_version() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "regex"
version = "1.5.5"
"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Vulnerability));
    }

    // ------------------------------------------------------------------
    // Audit: banned package
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_banned_package() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "evil"
version = "1.0.0"
"#,
        )
        .unwrap();
        let policy = AuditPolicy::default().with_banned("evil");
        let report = audit(dir.path(), &policy, None, None).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::BannedPackage));
        assert!(report.failed);
    }

    // ------------------------------------------------------------------
    // Audit: typosquatting
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_typosquatting() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {"node_modules/lodahs": {"version": "1.0.0"}}}"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Typosquatting));
    }

    #[tokio::test]
    async fn does_not_flag_exact_match() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {"node_modules/lodash": {"version": "4.17.21"}}}"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Typosquatting));
    }

    // ------------------------------------------------------------------
    // Audit: unpinned
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_unpinned_requirement() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "flask>=1.0\n").unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::UnpinnedDependency));
    }

    // ------------------------------------------------------------------
    // Audit: license
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_denied_license() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {"node_modules/foo": {"version": "1.0.0", "license": "GPL-3.0"}}}"#,
        )
        .unwrap();
        let policy = AuditPolicy::default().with_denied_license("GPL-3.0");
        let report = audit(dir.path(), &policy, None, None).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::LicenseViolation));
    }

    #[tokio::test]
    async fn detects_license_not_in_allowlist() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {"node_modules/foo": {"version": "1.0.0", "license": "MIT"}}}"#,
        )
        .unwrap();
        let policy = AuditPolicy::default().with_allowed_license("Apache-2.0");
        let report = audit(dir.path(), &policy, None, None).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::LicenseViolation));
    }

    // ------------------------------------------------------------------
    // Audit: duplicate
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn detects_duplicate_dependency() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {
                "node_modules/foo": {"version": "1.0.0"},
                "node_modules/a/node_modules/foo": {"version": "2.0.0"}
            }}"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::DuplicateDependency));
    }

    // ------------------------------------------------------------------
    // Manifest override
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn manifest_override_reads_single_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("Cargo.lock");
        std::fs::write(
            &path,
            r#"
[[package]]
name = "regex"
version = "1.5.0"
"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), Some(&path), None)
            .await
            .unwrap();
        assert!(report.failed);
        assert_eq!(report.lockfiles_scanned, 1);
    }

    // ------------------------------------------------------------------
    // Report
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn report_validate_ok() {
        let dir = tempdir().unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert!(report.validate().is_ok());
    }

    #[tokio::test]
    async fn report_render() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "regex"
version = "1.5.0"
"#,
        )
        .unwrap();
        let report = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        let s = report.render();
        assert!(s.contains("dependency audit"));
        assert!(s.contains("FAILED"));
    }

    // ------------------------------------------------------------------
    // Policy: advisory merge
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn extra_advisories_are_merged() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "custom-pkg"
version = "1.0.0"
"#,
        )
        .unwrap();
        let policy = AuditPolicy {
            extra_advisories: vec![Advisory::new(
                "CUSTOM-1",
                Ecosystem::Cargo,
                "custom-pkg",
                "<2.0.0",
                Severity::High,
                "custom-pkg: test advisory",
            )],
            ..Default::default()
        };
        let report = audit(dir.path(), &policy, None, None).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|f| f.reference.as_deref() == Some("CUSTOM-1")));
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn audit_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "regex"
version = "1.5.0"

[[package]]
name = "lodash"
version = "4.17.20"
"#,
        )
        .unwrap();
        let r1 = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        let r2 = audit(dir.path(), &AuditPolicy::default(), None, None)
            .await
            .unwrap();
        assert_eq!(r1.findings.len(), r2.findings.len());
        assert_eq!(r1.failed, r2.failed);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn report_serde_round_trip() {
        let mut r = AuditReport::new();
        r.findings.push(
            Finding::new(FindingKind::Vulnerability, Ecosystem::Cargo, "foo", "msg")
                .with_version("1.0.0"),
        );
        r.worst_severity = Some(Severity::High);
        r.failed = true;
        let j = serde_json::to_string(&r).unwrap();
        let back: AuditReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.findings.len(), 1);
        assert!(back.failed);
    }

    #[test]
    fn finding_serde_round_trip() {
        let f = Finding::new(
            FindingKind::Vulnerability,
            Ecosystem::Cargo,
            "foo",
            "test message",
        );
        let j = serde_json::to_string(&f).unwrap();
        let back: Finding = serde_json::from_str(&j).unwrap();
        assert_eq!(back.kind, f.kind);
    }

    #[test]
    fn advisory_serde_round_trip() {
        let a = Advisory::new(
            "CVE-1",
            Ecosystem::Cargo,
            "foo",
            "<1.0.0",
            Severity::High,
            "test",
        );
        let j = serde_json::to_string(&a).unwrap();
        let back: Advisory = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, a.id);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn severity_blocks() {
        assert!(Severity::High.blocks());
        assert!(Severity::Critical.blocks());
        assert!(!Severity::Medium.blocks());
        assert!(!Severity::Low.blocks());
    }

    #[test]
    fn finding_kind_labels() {
        assert_eq!(FindingKind::Vulnerability.label(), "vulnerability");
        assert_eq!(FindingKind::BannedPackage.label(), "banned_package");
    }

    // ------------------------------------------------------------------
    // SBOM export
    // ------------------------------------------------------------------

    fn tiny_cargo_lock() -> &'static str {
        "[[package]]\nname = \"serde\"\nversion = \"1.0.228\"\n\
         [[package]]\nname = \"tokio\"\nversion = \"1.47.1\"\n"
    }

    #[tokio::test]
    async fn sbom_lists_lockfile_packages_with_purls() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), tiny_cargo_lock()).unwrap();
        let r = export_sbom(dir.path(), None).await.unwrap();
        r.validate().unwrap();
        assert_eq!(r.lockfiles_scanned, 1);
        assert_eq!(r.components.len(), 2);
        let serde = r.components.iter().find(|c| c.name == "serde").unwrap();
        assert_eq!(serde.version, "1.0.228");
        assert_eq!(serde.purl.as_deref(), Some("pkg:cargo/serde@1.0.228"));
        // No licenses invented: Cargo.lock carries none.
        assert!(r.components.iter().all(|c| c.license.is_none()));
    }

    #[tokio::test]
    async fn sbom_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), tiny_cargo_lock()).unwrap();
        let a = export_sbom(dir.path(), None).await.unwrap();
        let b = export_sbom(dir.path(), None).await.unwrap();
        assert_eq!(a.serial_number, b.serial_number);
        assert_eq!(a.components, b.components);
        assert!(a.serial_number.starts_with("urn:milo:sbom:"));
    }

    #[tokio::test]
    async fn sbom_dedupes_repeat_packages() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), tiny_cargo_lock()).unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("Cargo.lock"), tiny_cargo_lock()).unwrap();
        let r = export_sbom(dir.path(), None).await.unwrap();
        assert_eq!(r.lockfiles_scanned, 2);
        assert_eq!(r.components.len(), 2);
    }

    #[tokio::test]
    async fn sbom_empty_dir_warns_without_failing() {
        let dir = tempdir().unwrap();
        let r = export_sbom(dir.path(), None).await.unwrap();
        r.validate().unwrap();
        assert!(r.components.is_empty());
        assert!(!r.warnings.is_empty());
    }

    #[tokio::test]
    async fn sbom_malformed_lockfile_is_best_effort() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), "not [[[ valid").unwrap();
        let r = export_sbom(dir.path(), None).await.unwrap();
        r.validate().unwrap();
        assert_eq!(r.lockfiles_scanned, 1);
        assert!(r.components.is_empty());
    }

    #[test]
    fn sbom_purl_shapes() {
        assert_eq!(
            purl_for(Ecosystem::Npm, "left-pad", "1.3.0").as_deref(),
            Some("pkg:npm/left-pad@1.3.0")
        );
        assert_eq!(
            purl_for(Ecosystem::Go, "github.com/foo/bar", "v1.2.3").as_deref(),
            Some("pkg:golang/github.com/foo/bar@v1.2.3")
        );
        assert!(purl_for(Ecosystem::Other, "x", "1").is_none());
        // Special chars are encoded, never raw.
        let p = purl_for(Ecosystem::Cargo, "a b", "1+2").unwrap();
        assert!(!p.contains(' '));
        assert!(!p.contains('+'));
    }

    #[tokio::test]
    async fn sbom_cyclonedx_json_parses_with_expected_shape() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), tiny_cargo_lock()).unwrap();
        let r = export_sbom(dir.path(), None).await.unwrap();
        let j = r.to_cyclonedx_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], SBOM_SPEC_VERSION);
        assert_eq!(v["serialNumber"], r.serial_number);
        let comps = v["components"].as_array().unwrap();
        assert_eq!(comps.len(), 2);
        assert!(comps.iter().all(|c| c["type"] == "library"));
        assert!(comps.iter().all(|c| c.get("licenses").is_none()));
    }

    #[tokio::test]
    async fn sbom_of_own_workspace_finds_cargo_lock() {
        // The workspace root of this checkout ships a real Cargo.lock.
        // Skip when absent (e.g. source packaging without the lockfile).
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf())
            .unwrap();
        if !root.join("Cargo.lock").exists() {
            return;
        }
        let r = export_sbom(&root, None).await.unwrap();
        r.validate().unwrap();
        assert!(r.lockfiles_scanned >= 1);
        assert!(!r.components.is_empty());
        // Our own dependency tree contains serde (workspace dep).
        assert!(r.components.iter().any(|c| c.name == "serde"));
        let j = r.to_cyclonedx_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(
            v["components"].as_array().unwrap().len(),
            r.components.len()
        );
    }
}
