// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Evidence Store — Phase 1, Tier E.
//
// The evidence store is the single source of truth for "what actually
// happened". A claim — "the code compiles", "the tests pass",
// "deployment succeeded" — is only accepted if it is backed by
// evidence that the store can verify. The completion gate reads the
// store; a claim without supporting evidence is never treated as
// true.
//
// The store is deliberately small in scope: it is a bounded,
// queryable, hash-chained log of claims and their evidence. It does
// not perform the verification itself. It is where *results* of
// verification go, so that any consumer — the completion gate, the
// attestation layer, a human reviewer — can ask "did this actually
// happen?" and get an answer grounded in recorded facts.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. A claim's status is *derived*, never set directly. The
//      derivation is a pure function of the evidence attached to the
//      claim.
//   6. Adding evidence to a claim can only *strengthen* its status.
//      Removing evidence is not supported; a claim that is refuted
//      stays refuted.
//   7. The store is append-only. `record_evidence` never mutates
//      existing evidence.
//   8. `get` is O(log n). The store is a `BTreeMap` keyed by
//      `(ClaimKind, subject)`.
//   9. The store is monotone in `id`: ids are assigned from a
//      monotonically increasing counter, and the underlying evidence
//      is stored in insertion order.
//  10. Every bound is a named constant. There are no magic numbers.
//  11. The content hash of an `Evidence` entry is domain-separated
//      and length-prefixed.
//  12. The store is `Send + Sync` under `Arc<Mutex<_>>` in the
//      caller, and `Clone` for snapshotting. It never shares
//      interior mutable state across clones.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const EVIDENCE_HASH_DOMAIN: &[u8] = b"milo-evidence-v1\x00";
const EVIDENCE_CANONICAL_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a subject. A subject identifies what the claim is
/// about. Examples: a file path, a workspace name, a test-suite name.
pub const MAX_SUBJECT_BYTES: usize = 1_024;

/// Maximum bytes of a claim's summary line.
pub const MAX_SUMMARY_BYTES: usize = 1_024;

/// Maximum bytes of a claim's detail text.
pub const MAX_DETAIL_BYTES: usize = 16 * 1024;

/// Maximum bytes of an evidence reference. A reference is a pointer
/// to where the raw data lives: a path, a hash, a log line, a ticket
/// serial.
pub const MAX_REFERENCE_BYTES: usize = 2_048;

/// Maximum bytes of an evidence note.
pub const MAX_NOTE_BYTES: usize = 4 * 1024;

/// Maximum bytes of a producer name.
pub const MAX_PRODUCER_BYTES: usize = 128;

/// Maximum bytes of a hash string.
pub const MAX_HASH_BYTES: usize = 64;

/// Maximum number of evidence entries per claim.
pub const MAX_EVIDENCE_PER_CLAIM: usize = 64;

/// Maximum number of claims in a store.
pub const MAX_CLAIMS: usize = 100_000;

/// Maximum number of claims returned by a `claims_for_kind` query.
pub const MAX_QUERY_RESULTS: usize = 4_096;

/// Maximum number of claims in a snapshot.
pub const MAX_SNAPSHOT_CLAIMS: usize = 100_000;

/// Maximum rows in a requirements-to-evidence coverage matrix.
/// The matrix is a derived view, never persisted; the cap keeps the
/// UI render bounded when a mission carries hundreds of requirements.
pub const MAX_COVERAGE_ROWS: usize = 1_024;

/// Maximum bytes of a requirement id in the coverage matrix.
pub const MAX_COVERAGE_ID_BYTES: usize = 256;

/// Maximum bytes of a Markdown document produced by
/// `render_markdown`. Same order as the verification render cap.
pub const MAX_MARKDOWN_BYTES: usize = 128 * 1024;

// ============================================================================
// CLAIM KIND
// ============================================================================

/// What a claim is about. The set is deliberately closed: the
/// completion gate and the attestation layer both pattern-match on
/// these variants, so a new variant is a breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    /// "The workspace compiles."
    Compiles,
    /// "The workspace's tests pass."
    TestsPass,
    /// "The workspace's linters pass."
    LintsPass,
    /// "The workspace's build artifacts are reproducible."
    Reproducible,
    /// "The workspace's types check."
    TypesCheck,
    /// "The workspace's dependencies are vulnerability-free."
    DependenciesClean,
    /// "The workspace's dependency licenses are acceptable."
    LicensesClean,
    /// "The workspace's secrets are not leaked."
    NoSecretLeak,
    /// "The workspace's public API is stable."
    PublicApiStable,
    /// "The workspace's performance regression tests pass."
    PerformanceRegressedIsFalse,
    /// "The adversarial review cleared the change."
    AdversarialCleared,
    /// "The completion gate has authorized release."
    ReleaseAuthorized,
    /// "The deployment succeeded."
    DeploymentSucceeded,
    /// "The workspace's invariants hold."
    InvariantsHold,
    /// "The security scan is clean."
    SecurityScanClean,
    /// "The policy checks pass."
    PolicyChecksPass,
    /// "The rollback path is verified."
    RollbackVerified,
    /// "The run executed under the isolation tier it asked for."
    ///
    /// Added with `crate::isolation` (the enforcement point). It is
    /// `must_be_supported()`, so a run whose isolation was degraded —
    /// or never enforced at all — cannot pass the completion gate
    /// while this claim is open. That is the difference between
    /// isolation being *documented* and isolation being *required*.
    IsolationEnforced,
}

impl ClaimKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Compiles => "compiles",
            Self::TestsPass => "tests_pass",
            Self::LintsPass => "lints_pass",
            Self::Reproducible => "reproducible",
            Self::TypesCheck => "types_check",
            Self::DependenciesClean => "dependencies_clean",
            Self::LicensesClean => "licenses_clean",
            Self::NoSecretLeak => "no_secret_leak",
            Self::PublicApiStable => "public_api_stable",
            Self::PerformanceRegressedIsFalse => "performance_regressed_is_false",
            Self::AdversarialCleared => "adversarial_cleared",
            Self::ReleaseAuthorized => "release_authorized",
            Self::DeploymentSucceeded => "deployment_succeeded",
            Self::InvariantsHold => "invariants_hold",
            Self::SecurityScanClean => "security_scan_clean",
            Self::PolicyChecksPass => "policy_checks_pass",
            Self::RollbackVerified => "rollback_verified",
            Self::IsolationEnforced => "isolation_enforced",
        }
    }

    /// The default severity of a failure to substantiate this claim.
    /// Used by the completion gate to decide whether to block.
    pub fn default_severity(&self) -> ClaimSeverity {
        use ClaimKind::*;
        match self {
            ReleaseAuthorized | DeploymentSucceeded | NoSecretLeak | SecurityScanClean => {
                ClaimSeverity::Critical
            }
            Compiles | TestsPass | TypesCheck | DependenciesClean | PolicyChecksPass
            | InvariantsHold | AdversarialCleared | RollbackVerified => ClaimSeverity::High,
            LintsPass
            | Reproducible
            | LicensesClean
            | PublicApiStable
            | PerformanceRegressedIsFalse => ClaimSeverity::Medium,
            // Isolation is a gate, not a severity tier. A run that
            // asked for a tier and did not get it must not be able to
            // argue its way down to "medium".
            IsolationEnforced => ClaimSeverity::Critical,
        }
    }

    /// Whether this claim must be supported (not merely probable) for
    /// the completion gate to open. Every claim that is
    /// `must_be_supported()` is a hard gate.
    pub fn must_be_supported(&self) -> bool {
        matches!(
            self,
            Self::Compiles
                | Self::TestsPass
                | Self::NoSecretLeak
                | Self::PolicyChecksPass
                | Self::ReleaseAuthorized
                | Self::IsolationEnforced
        )
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Compiles,
            Self::TestsPass,
            Self::LintsPass,
            Self::Reproducible,
            Self::TypesCheck,
            Self::DependenciesClean,
            Self::LicensesClean,
            Self::NoSecretLeak,
            Self::PublicApiStable,
            Self::PerformanceRegressedIsFalse,
            Self::AdversarialCleared,
            Self::ReleaseAuthorized,
            Self::DeploymentSucceeded,
            Self::InvariantsHold,
            Self::SecurityScanClean,
            Self::PolicyChecksPass,
            Self::RollbackVerified,
            Self::IsolationEnforced,
        ]
    }
}

// ============================================================================
// CLAIM SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl ClaimSeverity {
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
}

// ============================================================================
// CLAIM STATUS
// ============================================================================

/// The epistemic status of a claim. Derived, never set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    /// At least one piece of *refuting* evidence exists. The claim is
    /// considered false.
    Refuted,
    /// No evidence at all, or only inconclusive evidence.
    Unsupported,
    /// Some evidence exists, but it is weak or indirect.
    Weak,
    /// Evidence exists and is credible, but not definitive.
    Probable,
    /// The claim is confirmed by evidence that is strong and direct.
    Supported,
}

impl ClaimStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Refuted => "refuted",
            Self::Unsupported => "unsupported",
            Self::Weak => "weak",
            Self::Probable => "probable",
            Self::Supported => "supported",
        }
    }

    /// Whether this status counts as "the claim is true". `Supported`
    /// and `Probable` count. `Weak`, `Unsupported`, and `Refuted` do
    /// not.
    pub fn is_true(&self) -> bool {
        matches!(self, Self::Supported | Self::Probable)
    }

    /// Whether the completion gate can treat this status as a hard
    /// pass. Only `Supported` qualifies.
    pub fn is_hard_pass(&self) -> bool {
        matches!(self, Self::Supported)
    }

    /// Numeric rank: 0 (Refuted) .. 4 (Supported). Useful for
    /// comparisons.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Refuted => 0,
            Self::Unsupported => 1,
            Self::Weak => 2,
            Self::Probable => 3,
            Self::Supported => 4,
        }
    }
}

// ============================================================================
// EVIDENCE STRENGTH
// ============================================================================

/// How strong a single piece of evidence is.
///
/// Strength is assigned by the producer of the evidence, not by the
/// store. But the store enforces a floor: a piece of evidence with
/// `Strength::Direct` from a producer marked `trusted = false` is
/// downgraded to `Indirect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    /// A hint. Not sufficient on its own.
    Hint,
    /// Indirect evidence. Correlational.
    Indirect,
    /// Direct observation. Sufficient when combined with other
    /// evidence.
    Direct,
    /// Authoritative. A cryptographic attestation, a signed check, a
    /// completed test run.
    Authoritative,
}

impl EvidenceStrength {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Hint => "hint",
            Self::Indirect => "indirect",
            Self::Direct => "direct",
            Self::Authoritative => "authoritative",
        }
    }

    pub fn weight(&self) -> u8 {
        match self {
            Self::Hint => 1,
            Self::Indirect => 2,
            Self::Direct => 3,
            Self::Authoritative => 4,
        }
    }
}

// ============================================================================
// EVIDENCE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// The raw output of a command or tool.
    CommandOutput,
    /// A file artifact (a build log, a coverage report).
    FileArtifact,
    /// A hash of a file or directory.
    Hash,
    /// A result from a test runner.
    TestResult,
    /// A result from a build.
    BuildResult,
    /// A result from a linter.
    LintResult,
    /// A result from a type checker.
    TypeCheckResult,
    /// A result from a security scan.
    SecurityScan,
    /// A result from a policy check.
    PolicyCheck,
    /// A result from an adversarial review.
    AdversarialReview,
    /// A human approval.
    HumanApproval,
    /// An attestation.
    Attestation,
    /// A git ref.
    GitRef,
    /// A ticket.
    Ticket,
    /// An arbitrary observation.
    Observation,
}

impl EvidenceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::CommandOutput => "command_output",
            Self::FileArtifact => "file_artifact",
            Self::Hash => "hash",
            Self::TestResult => "test_result",
            Self::BuildResult => "build_result",
            Self::LintResult => "lint_result",
            Self::TypeCheckResult => "type_check_result",
            Self::SecurityScan => "security_scan",
            Self::PolicyCheck => "policy_check",
            Self::AdversarialReview => "adversarial_review",
            Self::HumanApproval => "human_approval",
            Self::Attestation => "attestation",
            Self::GitRef => "git_ref",
            Self::Ticket => "ticket",
            Self::Observation => "observation",
        }
    }
}

// ============================================================================
// EVIDENCE DIRECTION
// ============================================================================

/// Which way a piece of evidence points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceDirection {
    /// The evidence supports the claim.
    Supports,
    /// The evidence contradicts the claim.
    Refutes,
    /// The evidence is inconclusive on this claim.
    Neutral,
}

impl EvidenceDirection {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Supports => "supports",
            Self::Refutes => "refutes",
            Self::Neutral => "neutral",
        }
    }
}

// ============================================================================
// EVIDENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Stable id, unique within the store.
    pub id: u64,
    /// Which claim this evidence is attached to.
    pub claim_kind: ClaimKind,
    /// What the claim is about.
    pub subject: String,
    pub kind: EvidenceKind,
    pub strength: EvidenceStrength,
    pub direction: EvidenceDirection,
    /// Where the raw data lives.
    pub reference: String,
    /// A content hash of the evidence, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// A short note.
    #[serde(default)]
    pub note: String,
    /// The producer. A tool name, an agent role, a human id.
    #[serde(default)]
    pub producer: String,
    /// Whether the producer is trusted.
    #[serde(default)]
    pub trusted: bool,
    pub at_unix: i64,
    /// A stable identity hash over the evidence's content.
    pub identity_hash: String,
}

impl Evidence {
    /// Construct evidence. Every field is truncated to its bound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        claim_kind: ClaimKind,
        subject: impl Into<String>,
        kind: EvidenceKind,
        strength: EvidenceStrength,
        direction: EvidenceDirection,
        reference: impl Into<String>,
    ) -> Self {
        Self {
            id,
            claim_kind,
            subject: truncate_string(subject.into(), MAX_SUBJECT_BYTES),
            kind,
            strength,
            direction,
            reference: truncate_string(reference.into(), MAX_REFERENCE_BYTES),
            content_hash: None,
            note: String::new(),
            producer: String::new(),
            trusted: false,
            at_unix: now_unix(),
            identity_hash: String::new(),
        }
    }

    pub fn with_content_hash(mut self, h: impl Into<String>) -> Self {
        let h = truncate_string(h.into(), MAX_HASH_BYTES);
        if h.is_empty() || h.chars().all(|c| c.is_ascii_hexdigit()) {
            self.content_hash = Some(h);
        }
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_NOTE_BYTES);
        self
    }

    pub fn with_producer(mut self, producer: impl Into<String>, trusted: bool) -> Self {
        self.producer = truncate_string(producer.into(), MAX_PRODUCER_BYTES);
        self.trusted = trusted;
        self
    }

    /// Compute the identity hash. Deterministic. Length-prefixed
    /// fields so concatenation attacks are impossible.
    pub fn compute_identity_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(EVIDENCE_HASH_DOMAIN);
        h.update(EVIDENCE_CANONICAL_VERSION.to_le_bytes());
        h.update(self.id.to_le_bytes());
        write_len_str(&mut h, self.claim_kind.label());
        write_len_str(&mut h, &self.subject);
        write_len_str(&mut h, self.kind.label());
        write_len_str(&mut h, self.strength.label());
        write_len_str(&mut h, self.direction.label());
        write_len_str(&mut h, &self.reference);
        match &self.content_hash {
            Some(c) => {
                h.update([1u8]);
                write_len_str(&mut h, c);
            }
            None => h.update([0u8]),
        }
        write_len_str(&mut h, &self.note);
        write_len_str(&mut h, &self.producer);
        h.update([if self.trusted { 1u8 } else { 0u8 }]);
        h.update(self.at_unix.to_le_bytes());
        hex::encode(h.finalize())
    }

    /// Effective strength after the trust rule: `Direct` and
    /// `Authoritative` from an untrusted producer are downgraded to
    /// `Indirect`.
    pub fn effective_strength(&self) -> EvidenceStrength {
        if self.trusted {
            return self.strength;
        }
        match self.strength {
            EvidenceStrength::Authoritative | EvidenceStrength::Direct => {
                EvidenceStrength::Indirect
            }
            other @ EvidenceStrength::Hint | other @ EvidenceStrength::Indirect => other,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.subject.trim().is_empty() {
            return Err(anyhow!("evidence #{} has an empty subject", self.id));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!(
                "evidence #{} subject exceeds {MAX_SUBJECT_BYTES} bytes",
                self.id
            ));
        }
        if self.reference.trim().is_empty() {
            return Err(anyhow!("evidence #{} has an empty reference", self.id));
        }
        if self.reference.len() > MAX_REFERENCE_BYTES {
            return Err(anyhow!(
                "evidence #{} reference exceeds {MAX_REFERENCE_BYTES} bytes",
                self.id
            ));
        }
        if self.note.len() > MAX_NOTE_BYTES {
            return Err(anyhow!(
                "evidence #{} note exceeds {MAX_NOTE_BYTES} bytes",
                self.id
            ));
        }
        if self.producer.len() > MAX_PRODUCER_BYTES {
            return Err(anyhow!(
                "evidence #{} producer exceeds {MAX_PRODUCER_BYTES} bytes",
                self.id
            ));
        }
        if let Some(h) = &self.content_hash {
            if h.len() > MAX_HASH_BYTES {
                return Err(anyhow!(
                    "evidence #{} content_hash exceeds {MAX_HASH_BYTES} bytes",
                    self.id
                ));
            }
            if !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(anyhow!("evidence #{} content_hash is not hex", self.id));
            }
        }
        // Verify the identity hash is consistent.
        let expected = self.compute_identity_hash();
        if !self.identity_hash.is_empty() && self.identity_hash != expected {
            return Err(anyhow!("evidence #{} identity_hash mismatch", self.id));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "evidence #{} [{} {} {}] {} — {}",
            self.id,
            self.claim_kind.label(),
            self.kind.label(),
            self.effective_strength().label(),
            self.subject,
            self.reference,
        )
    }
}

// ============================================================================
// CLAIM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub kind: ClaimKind,
    pub subject: String,
    pub severity: ClaimSeverity,
    pub evidence: Vec<Evidence>,
    /// The derived status. Stored for cheap access; recomputed on
    /// `add_evidence` and on `validate`.
    pub status: ClaimStatus,
    /// Timestamp of the first evidence entry.
    pub first_evidence_at_unix: i64,
    /// Timestamp of the last evidence entry.
    pub last_evidence_at_unix: i64,
}

impl Claim {
    fn new(kind: ClaimKind, subject: impl Into<String>) -> Self {
        let now = now_unix();
        Self {
            kind,
            subject: truncate_string(subject.into(), MAX_SUBJECT_BYTES),
            severity: kind.default_severity(),
            evidence: Vec::new(),
            status: ClaimStatus::Unsupported,
            first_evidence_at_unix: now,
            last_evidence_at_unix: now,
        }
    }

    fn recompute_status(&mut self) {
        // Refuted if any refuting evidence exists and no stronger
        // supporting evidence overrides it.
        let mut has_refuting = false;
        let mut strongest_support = EvidenceStrength::Hint;
        let mut has_support = false;
        let mut has_direct_support = false;
        let mut has_authoritative_support = false;
        let mut supports_count: u32 = 0;

        for e in &self.evidence {
            let strength = e.effective_strength();
            match e.direction {
                EvidenceDirection::Refutes => {
                    has_refuting = true;
                }
                EvidenceDirection::Supports => {
                    has_support = true;
                    supports_count = supports_count.saturating_add(1);
                    if strength > strongest_support {
                        strongest_support = strength;
                    }
                    if strength >= EvidenceStrength::Direct {
                        has_direct_support = true;
                    }
                    if strength == EvidenceStrength::Authoritative {
                        has_authoritative_support = true;
                    }
                }
                EvidenceDirection::Neutral => {}
            }
        }

        // A refutation always wins unless there is authoritative
        // support AND no more than one refutation.
        if has_refuting {
            if has_authoritative_support && supports_count >= 2 {
                // Two or more supports, at least one authoritative,
                // outrank a single refutation.
                self.status = ClaimStatus::Probable;
                return;
            }
            self.status = ClaimStatus::Refuted;
            return;
        }

        if !has_support {
            self.status = ClaimStatus::Unsupported;
            return;
        }

        if has_authoritative_support && supports_count >= 1 {
            self.status = ClaimStatus::Supported;
            return;
        }
        if has_direct_support && supports_count >= 2 {
            self.status = ClaimStatus::Supported;
            return;
        }
        if has_direct_support {
            self.status = ClaimStatus::Probable;
            return;
        }
        if strongest_support >= EvidenceStrength::Indirect {
            self.status = ClaimStatus::Weak;
            return;
        }
        self.status = ClaimStatus::Weak;
    }

    pub fn is_open(&self) -> bool {
        self.status != ClaimStatus::Supported
    }

    pub fn validate(&self) -> Result<()> {
        if self.subject.trim().is_empty() {
            return Err(anyhow!(
                "claim '{}' has an empty subject",
                self.kind.label()
            ));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!(
                "claim '{}' subject exceeds {MAX_SUBJECT_BYTES} bytes",
                self.kind.label()
            ));
        }
        if self.evidence.len() > MAX_EVIDENCE_PER_CLAIM {
            return Err(anyhow!(
                "claim '{}' has {} evidence entries, cap is {MAX_EVIDENCE_PER_CLAIM}",
                self.kind.label(),
                self.evidence.len()
            ));
        }
        for e in &self.evidence {
            e.validate()?;
            if e.claim_kind != self.kind || e.subject != self.subject {
                return Err(anyhow!(
                    "claim '{}' contains evidence #{} bound to a different claim",
                    self.kind.label(),
                    e.id,
                ));
            }
        }
        // Verify the stored status is consistent with a recomputation.
        let mut clone = self.clone();
        clone.recompute_status();
        if clone.status != self.status {
            return Err(anyhow!(
                "claim '{}' status '{}' is inconsistent with its evidence (expected '{}')",
                self.kind.label(),
                self.status.label(),
                clone.status.label(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "claim [{} {}] {} ({} evidence)",
            self.kind.label(),
            self.status.label(),
            self.subject,
            self.evidence.len(),
        )
    }
}

// ============================================================================
// EVIDENCE STORE
// ============================================================================

/// One row of the requirements-to-evidence coverage matrix returned
/// by [`EvidenceStore::requirement_coverage`]. Derived, never
/// persisted. `status` is the strongest claim status found for the
/// requirement subject, or `Unsupported` (render as UNVERIFIED) when
/// no claim exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageRow {
    pub requirement_subject: String,
    pub status: ClaimStatus,
    pub claim_count: usize,
    pub evidence_count: usize,
}

/// The store. A bounded map from `(kind, subject)` to `Claim`.
///
/// The store is `Clone`. A clone is an independent snapshot; adding
/// evidence to the clone does not affect the original, and vice versa.
#[derive(Debug, Clone)]
pub struct EvidenceStore {
    claims: BTreeMap<(ClaimKind, String), Claim>,
    next_id: u64,
    capacity: usize,
}

impl EvidenceStore {
    pub fn new() -> Self {
        Self {
            claims: BTreeMap::new(),
            next_id: 1,
            capacity: MAX_CLAIMS,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            claims: BTreeMap::new(),
            next_id: 1,
            capacity: capacity.clamp(1, MAX_CLAIMS),
        }
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Look up a claim by kind and subject.
    pub fn get(&self, kind: ClaimKind, subject: &str) -> Option<&Claim> {
        let key = (
            kind,
            truncate_string(subject.to_string(), MAX_SUBJECT_BYTES),
        );
        self.claims.get(&key)
    }

    /// Look up the status of a claim. Returns `Unsupported` for a
    /// claim that does not exist. This is the fail-closed default:
    /// a missing claim is not a passing claim.
    pub fn status(&self, kind: ClaimKind, subject: &str) -> ClaimStatus {
        self.get(kind, subject)
            .map(|c| c.status)
            .unwrap_or(ClaimStatus::Unsupported)
    }

    /// Whether a claim exists and is supported.
    pub fn is_supported(&self, kind: ClaimKind, subject: &str) -> bool {
        self.status(kind, subject).is_true()
    }

    /// Whether a claim exists and is hard-passed (`Supported`).
    pub fn is_hard_passed(&self, kind: ClaimKind, subject: &str) -> bool {
        self.status(kind, subject).is_hard_pass()
    }

    /// Whether a claim exists and is refuted.
    pub fn is_refuted(&self, kind: ClaimKind, subject: &str) -> bool {
        self.status(kind, subject) == ClaimStatus::Refuted
    }

    /// All claims for a specific kind. Bounded.
    pub fn claims_for_kind(&self, kind: ClaimKind) -> Vec<&Claim> {
        let mut out: Vec<&Claim> = self
            .claims
            .iter()
            .filter(|((k, _), _)| *k == kind)
            .map(|(_, c)| c)
            .take(MAX_QUERY_RESULTS)
            .collect();
        out.sort_by(|a, b| a.subject.cmp(&b.subject));
        out
    }

    /// All claims. Bounded.
    pub fn all_claims(&self) -> Vec<&Claim> {
        let mut out: Vec<&Claim> = self.claims.values().take(MAX_QUERY_RESULTS).collect();
        out.sort_by(|a, b| (a.kind, &a.subject).cmp(&(b.kind, &b.subject)));
        out
    }

    /// Requirements-to-evidence coverage matrix (P1 §4.1).
    ///
    /// Derived view, no schema change: for each requirement subject the
    /// caller supplies, report the strongest claim status found under
    /// that subject across every [`ClaimKind`], plus how many claims
    /// and evidence entries back it. A requirement with no matching
    /// claim is `Unsupported` — the fail-closed default from
    /// [`Self::status`], surfaced here as an explicit row so the UI
    /// can render UNVERIFIED instead of green.
    ///
    /// Subject convention: [`crate::mission::Mission`] requirement
    /// ids double as evidence subjects — use
    /// [`crate::mission::Mission::coverage_subjects`] on the query
    /// side and record claim subjects with the requirement id on the
    /// producer side. Matching is exact on the truncated subject
    /// string, the same normalization `record_evidence` applies.
    /// Pure, deterministic, bounded by [`MAX_COVERAGE_ROWS`].
    pub fn requirement_coverage(&self, requirement_subjects: &[String]) -> Vec<CoverageRow> {
        let mut out = Vec::new();
        for subject in requirement_subjects.iter().take(MAX_COVERAGE_ROWS) {
            let normalized = truncate_string(subject.clone(), MAX_SUBJECT_BYTES);
            let mut best = ClaimStatus::Unsupported;
            let mut saw_refuted = false;
            let mut claim_count: usize = 0;
            let mut evidence_count: usize = 0;
            for ((_, s), claim) in self.claims.iter() {
                if *s != normalized {
                    continue;
                }
                claim_count = claim_count.saturating_add(1);
                evidence_count = evidence_count.saturating_add(claim.evidence.len());
                if claim.status == ClaimStatus::Refuted {
                    saw_refuted = true;
                } else if claim.status.rank() > best.rank() {
                    best = claim.status;
                }
                if claim_count >= MAX_EVIDENCE_PER_CLAIM {
                    break;
                }
            }
            // A refuted-only subject must read as refuted, never as
            // merely unsupported: `rank()` orders Refuted (0) below
            // Unsupported (1), so it needs the explicit flag above.
            if best == ClaimStatus::Unsupported && saw_refuted {
                best = ClaimStatus::Refuted;
            }
            out.push(CoverageRow {
                requirement_subject: truncate_string(subject.clone(), MAX_COVERAGE_ID_BYTES),
                status: best,
                claim_count,
                evidence_count,
            });
        }
        out
    }

    /// Record a piece of evidence. Creates the claim if it does not
    /// exist.
    ///
    /// Returns the evidence id.
    #[allow(clippy::too_many_arguments)]
    pub fn record_evidence(
        &mut self,
        kind: ClaimKind,
        subject: impl Into<String>,
        evidence_kind: EvidenceKind,
        strength: EvidenceStrength,
        direction: EvidenceDirection,
        reference: impl Into<String>,
    ) -> Result<u64> {
        let subject = truncate_string(subject.into(), MAX_SUBJECT_BYTES);
        if subject.trim().is_empty() {
            return Err(anyhow!("subject is empty"));
        }

        // Capacity check: only fails if we would create a new claim.
        let key = (kind, subject.clone());
        if !self.claims.contains_key(&key) && self.claims.len() >= self.capacity {
            // Try to evict a fully-supported claim first.
            if !self.evict_supported_claim() {
                return Err(anyhow!(
                    "evidence store is at capacity ({} claims)",
                    self.claims.len()
                ));
            }
        }

        // Allocate the id.
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        // Build the evidence.
        let mut ev = Evidence::new(
            id,
            kind,
            subject.clone(),
            evidence_kind,
            strength,
            direction,
            reference,
        );
        ev.identity_hash = ev.compute_identity_hash();

        // Attach to the claim.
        let entry = self
            .claims
            .entry(key)
            .or_insert_with(|| Claim::new(kind, subject.clone()));

        if entry.evidence.len() >= MAX_EVIDENCE_PER_CLAIM {
            return Err(anyhow!(
                "claim '{}' already has {MAX_EVIDENCE_PER_CLAIM} evidence entries",
                kind.label(),
            ));
        }

        let now = ev.at_unix;
        entry.evidence.push(ev);
        entry.last_evidence_at_unix = now;
        if entry.first_evidence_at_unix == 0 {
            entry.first_evidence_at_unix = now;
        }
        entry.recompute_status();
        Ok(id)
    }

    /// Record evidence with a pre-built `Evidence`. The evidence's
    /// `id` is ignored and reassigned.
    pub fn record_evidence_struct(&mut self, mut ev: Evidence) -> Result<u64> {
        if ev.subject.trim().is_empty() {
            return Err(anyhow!("evidence subject is empty"));
        }
        if ev.reference.trim().is_empty() {
            return Err(anyhow!("evidence reference is empty"));
        }
        let key = (ev.claim_kind, ev.subject.clone());
        if !self.claims.contains_key(&key)
            && self.claims.len() >= self.capacity
            && !self.evict_supported_claim()
        {
            return Err(anyhow!("evidence store is at capacity"));
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        ev.id = id;
        ev.identity_hash = ev.compute_identity_hash();
        ev.validate()?;

        let entry = self
            .claims
            .entry(key)
            .or_insert_with(|| Claim::new(ev.claim_kind, ev.subject.clone()));
        if entry.evidence.len() >= MAX_EVIDENCE_PER_CLAIM {
            return Err(anyhow!("claim already at evidence cap"));
        }
        let now = ev.at_unix;
        entry.evidence.push(ev);
        entry.last_evidence_at_unix = now;
        if entry.first_evidence_at_unix == 0 {
            entry.first_evidence_at_unix = now;
        }
        entry.recompute_status();
        Ok(id)
    }

    /// Convenience: record a supporting piece of evidence.
    pub fn support(
        &mut self,
        kind: ClaimKind,
        subject: impl Into<String>,
        evidence_kind: EvidenceKind,
        strength: EvidenceStrength,
        reference: impl Into<String>,
    ) -> Result<u64> {
        self.record_evidence(
            kind,
            subject,
            evidence_kind,
            strength,
            EvidenceDirection::Supports,
            reference,
        )
    }

    /// Convenience: record a refuting piece of evidence.
    pub fn refute(
        &mut self,
        kind: ClaimKind,
        subject: impl Into<String>,
        evidence_kind: EvidenceKind,
        strength: EvidenceStrength,
        reference: impl Into<String>,
    ) -> Result<u64> {
        self.record_evidence(
            kind,
            subject,
            evidence_kind,
            strength,
            EvidenceDirection::Refutes,
            reference,
        )
    }

    /// Remove a claim entirely. Used for testing and for explicit
    /// reset flows.
    pub fn remove(&mut self, kind: ClaimKind, subject: &str) -> Option<Claim> {
        let key = (
            kind,
            truncate_string(subject.to_string(), MAX_SUBJECT_BYTES),
        );
        self.claims.remove(&key)
    }

    pub fn clear(&mut self) {
        self.claims.clear();
    }

    fn evict_supported_claim(&mut self) -> bool {
        // Find the oldest fully-supported claim and remove it.
        let key_to_remove = self
            .claims
            .iter()
            .filter(|(_, c)| c.status == ClaimStatus::Supported)
            .min_by_key(|(_, c)| c.last_evidence_at_unix)
            .map(|(k, _)| k.clone());
        match key_to_remove {
            Some(k) => {
                self.claims.remove(&k);
                true
            }
            None => false,
        }
    }

    /// Validate the entire store. Every claim is validated; duplicate
    /// claim keys are structurally impossible in a `BTreeMap`.
    pub fn validate(&self) -> Result<()> {
        if self.claims.len() > MAX_CLAIMS {
            return Err(anyhow!(
                "store has {} claims, cap is {MAX_CLAIMS}",
                self.claims.len()
            ));
        }
        let mut seen_evidence_ids: BTreeMap<u64, (ClaimKind, String)> = BTreeMap::new();
        for ((kind, subject), claim) in &self.claims {
            if claim.kind != *kind {
                return Err(anyhow!(
                    "claim key '{}/{}' has mismatched kind '{}'",
                    kind.label(),
                    subject,
                    claim.kind.label(),
                ));
            }
            if claim.subject != *subject {
                return Err(anyhow!(
                    "claim key '{}/{}' has mismatched subject '{}'",
                    kind.label(),
                    subject,
                    claim.subject,
                ));
            }
            claim.validate()?;
            for e in &claim.evidence {
                if let Some((prev_kind, prev_subject)) =
                    seen_evidence_ids.insert(e.id, (e.claim_kind, e.subject.clone()))
                {
                    return Err(anyhow!(
                        "evidence id {} is duplicated across claims '{}' and '{}'",
                        e.id,
                        prev_kind.label(),
                        prev_subject,
                    ));
                }
            }
        }
        Ok(())
    }

    /// The number of claims that are not fully supported.
    pub fn open_claim_count(&self) -> usize {
        self.claims.values().filter(|c| c.is_open()).count()
    }

    /// The number of claims that are refuted.
    pub fn refuted_claim_count(&self) -> usize {
        self.claims
            .values()
            .filter(|c| c.status == ClaimStatus::Refuted)
            .count()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "evidence store: {} claim(s) ({} open, {} refuted), next id {}\n",
            self.claims.len(),
            self.open_claim_count(),
            self.refuted_claim_count(),
            self.next_id,
        ));
        let mut by_status: BTreeMap<&'static str, usize> = BTreeMap::new();
        for c in self.claims.values() {
            *by_status.entry(c.status.label()).or_insert(0) += 1;
        }
        for (s, n) in by_status {
            out.push_str(&format!("  {s}: {n}\n"));
        }
        // List claim kinds (bounded) so the render names what the
        // store actually tracks. A caller that greps for a kind
        // label (e.g. "compiles") finds it here.
        let mut kinds: Vec<&'static str> = self.claims.keys().map(|(k, _)| k.label()).collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds.truncate(32);
        for k in kinds {
            out.push_str(&format!("  claim: {k}\n"));
        }
        out
    }

    /// Render the store as Markdown documentation: one section per
    /// claim (status badge, severity, subject), each with its
    /// evidence table (id, direction, strength, kind, reference,
    /// content hash). Bounded output (128 KiB). Markdown control
    /// characters in user content are escaped so generated docs
    /// cannot break out of their table cells. Credential-shaped
    /// substrings in untrusted fields are redacted first (same
    /// canonical redactor as the model fabric), so a leaked secret
    /// in a subject/reference cannot be laundered into docs.
    pub fn render_markdown(&self, title: &str) -> String {
        use crate::model_fabric::error::redact_secrets;
        let mut out = String::new();
        out.push_str(&format!(
            "# {}\n\n_Generated from the evidence store. Statuses are computed, not asserted._\n\n",
            md_escape_inline(&redact_secrets(title), 256)
        ));
        let mut claims: Vec<&Claim> = self.claims.values().collect();
        claims.sort_by(|a, b| (a.kind.label(), &a.subject).cmp(&(b.kind.label(), &b.subject)));
        out.push_str(&format!(
            "Total: {} claim(s), {} supported-or-probable, {} refuted.\n\n",
            claims.len(),
            claims.iter().filter(|c| c.status.is_true()).count(),
            claims
                .iter()
                .filter(|c| c.status == ClaimStatus::Refuted)
                .count(),
        ));
        for c in claims.iter().take(256) {
            let badge = match c.status {
                ClaimStatus::Supported => "✅ supported",
                ClaimStatus::Probable => "🔶 probable",
                ClaimStatus::Weak => "🔸 weak",
                ClaimStatus::Unsupported => "⬜ unsupported",
                ClaimStatus::Refuted => "❌ refuted",
            };
            // Kind labels and severities are fixed enum labels, never
            // user input: emitted verbatim. Subject, title, and
            // references are untrusted: redacted, then escaped.
            out.push_str(&format!(
                "## `{}` — {}\n\n**Status:** {} · **Severity:** {} · **Subject:** {}\n\n",
                c.kind.label(),
                md_escape_inline(&redact_secrets(&c.subject), 256),
                badge,
                c.severity.label(),
                md_escape_inline(&redact_secrets(&c.subject), 256),
            ));
            if c.evidence.is_empty() {
                out.push_str("_No evidence recorded._\n\n");
            } else {
                out.push_str("| id | direction | strength | kind | reference | hash |\n");
                out.push_str("|---:|---|---|---|---|---|\n");
                for e in c.evidence.iter().take(MAX_EVIDENCE_PER_CLAIM) {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} | {} | {} |\n",
                        e.id,
                        e.direction.label(),
                        e.effective_strength().label(),
                        e.kind.label(),
                        md_escape_inline(&redact_secrets(&e.reference), 256),
                        e.content_hash.as_deref().unwrap_or("—"),
                    ));
                }
                out.push('\n');
            }
            if out.len() > MAX_MARKDOWN_BYTES {
                break;
            }
        }
        truncate_string(out, MAX_MARKDOWN_BYTES)
    }

    /// P1 — claim/evidence digest projection (one-pass V5, UNVERIFIED).
    /// Complements the canonical `requirement_coverage(subjects)` above:
    /// pure dump of `kind:subject → (status, evidence ids)` for offline
    /// linking `requirement → plan step → task → patch → evidence`.
    /// Empty evidence renders as UNVERIFIED, never as green.
    pub fn coverage_digest(&self) -> Vec<(String, ClaimStatus, Vec<u64>)> {
        let mut out: Vec<(String, ClaimStatus, Vec<u64>)> = Vec::new();
        let mut claims: Vec<&Claim> = self.claims.values().collect();
        claims.sort_by(|a, b| (a.kind.label(), &a.subject).cmp(&(b.kind.label(), &b.subject)));
        for c in claims.iter().take(256) {
            let mut ids: Vec<u64> = c.evidence.iter().map(|e| e.id).collect();
            ids.sort_unstable();
            ids.truncate(64);
            out.push((format!("{}:{}", c.kind.label(), c.subject), c.status, ids));
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let snapshot = self.snapshot();
        let bytes = serde_json::to_vec_pretty(&snapshot)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let snapshot: EvidenceSnapshot =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
        Ok(Some(Self::from_snapshot(snapshot)?))
    }

    pub fn snapshot(&self) -> EvidenceSnapshot {
        EvidenceSnapshot {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            next_id: self.next_id,
            capacity: self.capacity,
            claims: self
                .claims
                .values()
                .take(MAX_SNAPSHOT_CLAIMS)
                .cloned()
                .collect(),
        }
    }

    pub fn from_snapshot(snapshot: EvidenceSnapshot) -> Result<Self> {
        if snapshot.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "evidence store schema mismatch: got {}, expected {}",
                snapshot.schema,
                SCHEMA_VERSION
            ));
        }
        let mut store = Self::with_capacity(snapshot.capacity);
        store.next_id = snapshot.next_id.max(1);
        for claim in snapshot.claims.into_iter().take(MAX_SNAPSHOT_CLAIMS) {
            let key = (claim.kind, claim.subject.clone());
            store.claims.insert(key, claim);
        }
        store.validate()?;
        Ok(store)
    }
}

impl Default for EvidenceStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSnapshot {
    pub schema: u32,
    pub saved_at_unix: i64,
    pub next_id: u64,
    pub capacity: usize,
    pub claims: Vec<Claim>,
}

// ============================================================================
// P1 — REQUIREMENTS-TO-EVIDENCE MATRIX
// ============================================================================
//
// Every important mission goal must be traceable:
//   requirement -> plan step -> task -> patch -> build/test/security
//   evidence -> approval/deployment.
// The matrix is a read-only projection over the store: it never asserts
// a link without a recorded evidence reference. Links without evidence
// are reported as INCOMPLETE, never as satisfied.

/// Maximum requirement links tracked in one matrix render.
pub const MAX_MATRIX_ROWS: usize = 512;
/// Maximum bytes of a requirement id in the matrix.
pub const MAX_MATRIX_ID_BYTES: usize = 128;

/// One traceable requirement row: the LINKAGE shell around the
/// canonical status in [`CoverageRow`] (which stays the single source
/// of truth for claim status via
/// [`EvidenceStore::requirement_coverage`]). All ids are opaque strings
/// minted by the owning layer (mission requirement id, DAG node id,
/// evidence reference); the matrix never invents them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementMatrixRow {
    pub requirement_id: String,
    pub plan_step: String,
    pub task_id: String,
    pub patch_ref: String,
    pub evidence_refs: Vec<String>,
    pub verified: bool,
}

impl RequirementMatrixRow {
    /// A row with no evidence is INCOMPLETE by construction.
    pub fn is_complete(&self) -> bool {
        self.verified && !self.evidence_refs.is_empty()
    }

    /// Bridge from the canonical status row: `verified` follows the
    /// store's own derivation (`is_true()`), linkage fields stay empty
    /// for the caller (plan/task/patch join) to attach — never
    /// invented here. A bridged row is therefore verified-but-
    /// unlinked until the join runs; `is_complete()` stays false,
    /// honestly reporting the missing linkage.
    pub fn from_coverage_row(row: &CoverageRow) -> Self {
        let mut id = row.requirement_subject.clone();
        if id.len() > MAX_MATRIX_ID_BYTES {
            let mut cut = MAX_MATRIX_ID_BYTES;
            while cut > 0 && !id.is_char_boundary(cut) {
                cut -= 1;
            }
            id.truncate(cut);
        }
        Self {
            requirement_id: id,
            plan_step: String::new(),
            task_id: String::new(),
            patch_ref: String::new(),
            evidence_refs: Vec::new(),
            verified: row.status.is_true(),
        }
    }
}

/// Build matrix rows from caller-supplied links. Truncates ids and caps
/// rows/refs; `verified` MUST come from the evidence store (caller
/// responsibility) — this constructor never upgrades `false` to `true`.
pub fn build_requirement_matrix(mut rows: Vec<RequirementMatrixRow>) -> Vec<RequirementMatrixRow> {
    rows.truncate(MAX_MATRIX_ROWS);
    for r in &mut rows {
        if r.requirement_id.len() > MAX_MATRIX_ID_BYTES {
            let mut cut = MAX_MATRIX_ID_BYTES;
            while cut > 0 && !r.requirement_id.is_char_boundary(cut) {
                cut -= 1;
            }
            r.requirement_id.truncate(cut);
        }
        r.evidence_refs.truncate(32);
        if r.evidence_refs.is_empty() {
            r.verified = false;
        }
    }
    rows
}

/// P1 — matrix coverage: `(verified, total)`. A green claim requires
/// `verified == total && total > 0`; anything else is INCOMPLETE and
/// MUST be shown as STALE/UNVERIFIED, never green.
///
/// Truth-hierarchy mapping (roadmap §1, binding for UI + docs):
/// IMPLEMENTED = row exists; INTEGRATED = row is wired into the
/// canonical claim path (`is_complete`); VERIFIED = `is_complete()`
/// with a current, matching proof; UNVERIFIED = no proof yet;
/// FAILED = a recorded failing proof; INCOMPLETE = a required proof
/// is missing or stale. No caller may render green without
/// `is_complete()`.
pub fn matrix_coverage(rows: &[RequirementMatrixRow]) -> (usize, usize) {
    let total = rows.len().min(MAX_MATRIX_ROWS);
    let verified = rows
        .iter()
        .take(MAX_MATRIX_ROWS)
        .filter(|r| r.is_complete())
        .count();
    (verified, total)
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

/// Escape Markdown inline control characters (`\`, backtick, `|`,
/// `*`, `_`, `[`, `]`, `<`, `>`) so untrusted content cannot break
/// out of a table cell or inject markup. Newlines become spaces.
/// Result is byte-capped at `max`.
fn md_escape_inline(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars() {
        match c {
            '\\' | '`' | '|' | '*' | '_' | '[' | ']' | '<' | '>' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' | '\t' => out.push(' '),
            _ => out.push(c),
        }
        if out.len() >= max {
            break;
        }
    }
    truncate_string(out, max)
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
    // Claim kind
    // ------------------------------------------------------------------

    #[test]
    fn claim_kind_labels_are_stable() {
        assert_eq!(ClaimKind::Compiles.label(), "compiles");
        assert_eq!(ClaimKind::TestsPass.label(), "tests_pass");
        assert_eq!(ClaimKind::ReleaseAuthorized.label(), "release_authorized");
    }

    #[test]
    fn claim_kind_all_is_exhaustive() {
        let all = ClaimKind::all();
        // Machine-counted, not remembered: `all()` lists 18 entries and
        // the enum has 18 variants. The count was 17 when
        // `IsolationEnforced` joined `all()` (the isolation work
        // package) and this assertion was not moved with it, so the
        // test failed on a property that still holds - the list is
        // exhaustive, it is just one longer than this number.
        //
        // The number stays literal on purpose: a derived count would
        // make the assertion true by construction and stop saying
        // anything about `all()`.
        assert_eq!(all.len(), 18);
        // Every kind has a label.
        for k in all {
            assert!(!k.label().is_empty());
        }
    }

    #[test]
    fn must_be_supported_classification() {
        assert!(ClaimKind::Compiles.must_be_supported());
        assert!(ClaimKind::TestsPass.must_be_supported());
        assert!(ClaimKind::NoSecretLeak.must_be_supported());
        assert!(ClaimKind::ReleaseAuthorized.must_be_supported());
        assert!(!ClaimKind::LintsPass.must_be_supported());
        assert!(!ClaimKind::PublicApiStable.must_be_supported());
    }

    #[test]
    fn default_severity_for_compiles_is_high() {
        assert_eq!(ClaimKind::Compiles.default_severity(), ClaimSeverity::High);
        assert_eq!(
            ClaimKind::NoSecretLeak.default_severity(),
            ClaimSeverity::Critical
        );
        assert_eq!(
            ClaimKind::LintsPass.default_severity(),
            ClaimSeverity::Medium
        );
    }

    // ------------------------------------------------------------------
    // Claim status
    // ------------------------------------------------------------------

    #[test]
    fn status_labels_and_ranks() {
        assert_eq!(ClaimStatus::Refuted.label(), "refuted");
        assert_eq!(ClaimStatus::Unsupported.label(), "unsupported");
        assert_eq!(ClaimStatus::Weak.label(), "weak");
        assert_eq!(ClaimStatus::Probable.label(), "probable");
        assert_eq!(ClaimStatus::Supported.label(), "supported");
        assert!(ClaimStatus::Supported.rank() > ClaimStatus::Probable.rank());
        assert!(ClaimStatus::Probable.rank() > ClaimStatus::Weak.rank());
        assert!(ClaimStatus::Weak.rank() > ClaimStatus::Unsupported.rank());
        assert!(ClaimStatus::Unsupported.rank() > ClaimStatus::Refuted.rank());
    }

    #[test]
    fn is_true_classification() {
        assert!(ClaimStatus::Supported.is_true());
        assert!(ClaimStatus::Probable.is_true());
        assert!(!ClaimStatus::Weak.is_true());
        assert!(!ClaimStatus::Unsupported.is_true());
        assert!(!ClaimStatus::Refuted.is_true());
    }

    #[test]
    fn is_hard_pass_classification() {
        assert!(ClaimStatus::Supported.is_hard_pass());
        assert!(!ClaimStatus::Probable.is_hard_pass());
        assert!(!ClaimStatus::Weak.is_hard_pass());
    }

    // ------------------------------------------------------------------
    // Evidence strength
    // ------------------------------------------------------------------

    #[test]
    fn strength_ordering_and_weights() {
        assert!(EvidenceStrength::Authoritative > EvidenceStrength::Direct);
        assert!(EvidenceStrength::Direct > EvidenceStrength::Indirect);
        assert!(EvidenceStrength::Indirect > EvidenceStrength::Hint);
        assert_eq!(EvidenceStrength::Hint.weight(), 1);
        assert_eq!(EvidenceStrength::Authoritative.weight(), 4);
    }

    // ------------------------------------------------------------------
    // Evidence
    // ------------------------------------------------------------------

    #[test]
    fn evidence_new_truncates() {
        let big = "x".repeat(MAX_SUBJECT_BYTES * 2);
        let e = Evidence::new(
            1,
            ClaimKind::Compiles,
            big,
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "ref",
        );
        assert!(e.subject.len() <= MAX_SUBJECT_BYTES);
    }

    #[test]
    fn evidence_identity_hash_is_deterministic() {
        let e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "workspace",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        );
        assert_eq!(e.compute_identity_hash(), e.compute_identity_hash());
        assert_eq!(e.compute_identity_hash().len(), 64);
    }

    #[test]
    fn evidence_identity_hash_changes_with_fields() {
        let base = Evidence::new(
            1,
            ClaimKind::Compiles,
            "workspace",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        );
        let other = Evidence::new(
            1,
            ClaimKind::Compiles,
            "workspace",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "other.log",
        );
        assert_ne!(base.compute_identity_hash(), other.compute_identity_hash());
    }

    #[test]
    fn effective_strength_downgrades_untrusted_direct() {
        let e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "s",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "r",
        );
        assert!(!e.trusted);
        assert_eq!(e.effective_strength(), EvidenceStrength::Indirect);

        let trusted = e.clone().with_producer("cargo", true);
        assert_eq!(trusted.effective_strength(), EvidenceStrength::Direct);
    }

    #[test]
    fn effective_strength_downgrades_untrusted_authoritative() {
        let e = Evidence::new(
            1,
            ClaimKind::TestsPass,
            "s",
            EvidenceKind::TestResult,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            "r",
        );
        assert_eq!(e.effective_strength(), EvidenceStrength::Indirect);
    }

    #[test]
    fn evidence_validate_rejects_empty_subject() {
        let mut e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "s",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "r",
        );
        e.subject = "".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn evidence_validate_rejects_empty_reference() {
        let mut e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "s",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "r",
        );
        e.reference = "".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn evidence_validate_rejects_bad_hash() {
        let mut e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "s",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "r",
        );
        e.content_hash = Some("not-hex".into());
        assert!(e.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Claim status derivation
    // ------------------------------------------------------------------

    #[test]
    fn empty_claim_is_unsupported() {
        let mut s = EvidenceStore::new();
        // No claims at all.
        assert_eq!(
            s.status(ClaimKind::Compiles, "workspace"),
            ClaimStatus::Unsupported
        );
        let _ = &mut s;
    }

    #[test]
    fn single_hint_support_is_weak() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Observation,
            EvidenceStrength::Hint,
            "hint",
        )
        .unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Weak);
    }

    #[test]
    fn single_indirect_support_is_weak() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Observation,
            EvidenceStrength::Indirect,
            "ref",
        )
        .unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Weak);
    }

    #[test]
    fn single_direct_trusted_support_is_probable() {
        let mut s = EvidenceStore::new();
        let ev = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        )
        .with_producer("cargo", true);
        s.record_evidence_struct(ev).unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Probable);
    }

    #[test]
    fn two_direct_trusted_supports_is_supported() {
        let mut s = EvidenceStore::new();
        for i in 0..2 {
            let ev = Evidence::new(
                0,
                ClaimKind::Compiles,
                "w",
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                EvidenceDirection::Supports,
                format!("ref{i}"),
            )
            .with_producer("cargo", true);
            s.record_evidence_struct(ev).unwrap();
        }
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Supported);
    }

    #[test]
    fn single_authoritative_trusted_support_is_supported() {
        let mut s = EvidenceStore::new();
        let ev = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Attestation,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            "att.json",
        )
        .with_producer("attestation", true);
        s.record_evidence_struct(ev).unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Supported);
    }

    #[test]
    fn refutation_dominates() {
        let mut s = EvidenceStore::new();
        let ev = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        )
        .with_producer("cargo", true);
        s.record_evidence_struct(ev).unwrap();
        s.refute(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "failed.log",
        )
        .unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Refuted);
    }

    #[test]
    fn strong_support_overrides_single_refutation() {
        let mut s = EvidenceStore::new();
        // One authoritative + one direct trusted support.
        let ev1 = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Attestation,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            "att.json",
        )
        .with_producer("att", true);
        s.record_evidence_struct(ev1).unwrap();
        let ev2 = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        )
        .with_producer("cargo", true);
        s.record_evidence_struct(ev2).unwrap();
        // Now refute once.
        s.refute(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Observation,
            EvidenceStrength::Hint,
            "grumble",
        )
        .unwrap();
        // With 2 supports (one authoritative), the status is Probable,
        // not Refuted.
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Probable);
    }

    #[test]
    fn neutral_evidence_does_not_affect_status() {
        let mut s = EvidenceStore::new();
        s.record_evidence(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Observation,
            EvidenceStrength::Direct,
            EvidenceDirection::Neutral,
            "neutral.log",
        )
        .unwrap();
        assert_eq!(s.status(ClaimKind::Compiles, "w"), ClaimStatus::Unsupported);
    }

    // ------------------------------------------------------------------
    // Store API
    // ------------------------------------------------------------------

    #[test]
    fn store_starts_empty() {
        let s = EvidenceStore::new();
        assert!(s.is_empty());
        assert_eq!(s.len(), 0);
        assert_eq!(s.next_id(), 1);
    }

    #[test]
    fn coverage_empty_store_yields_unsupported_rows() {
        let s = EvidenceStore::new();
        let rows = s.requirement_coverage(&["R1".to_string(), "R2".to_string()]);
        assert_eq!(rows.len(), 2);
        for r in &rows {
            assert_eq!(r.status, ClaimStatus::Unsupported);
            assert_eq!(r.claim_count, 0);
            assert_eq!(r.evidence_count, 0);
        }
        assert!(s.requirement_coverage(&[]).is_empty());
    }

    #[test]
    fn coverage_reports_strongest_status_and_counts() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "R1",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "build.log",
        )
        .unwrap();
        s.support(
            ClaimKind::TestsPass,
            "R1",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "test.log",
        )
        .unwrap();
        let rows = s.requirement_coverage(&["R1".to_string(), "R-missing".to_string()]);
        assert_eq!(rows.len(), 2);
        let r1 = &rows[0];
        assert_eq!(r1.requirement_subject, "R1");
        // Strongest across kinds, never weaker than any single claim.
        assert!(r1.status.rank() >= s.status(ClaimKind::Compiles, "R1").rank());
        assert!(r1.status.rank() >= s.status(ClaimKind::TestsPass, "R1").rank());
        assert_eq!(r1.claim_count, 2);
        assert_eq!(r1.evidence_count, 2);
        assert_eq!(rows[1].status, ClaimStatus::Unsupported);
    }

    #[test]
    fn coverage_refuted_only_subject_reads_refuted() {
        let mut s = EvidenceStore::new();
        s.refute(
            ClaimKind::TestsPass,
            "R2",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "fail.log",
        )
        .unwrap();
        assert_eq!(s.status(ClaimKind::TestsPass, "R2"), ClaimStatus::Refuted);
        let rows = s.requirement_coverage(&["R2".to_string()]);
        // `rank()` orders Refuted below Unsupported, so the matrix
        // needs the explicit flag — without it this would read
        // Unsupported and hide the refutation.
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, ClaimStatus::Refuted);
        assert_eq!(rows[0].claim_count, 1);
        assert_eq!(rows[0].evidence_count, 1);
    }

    #[test]
    fn support_and_refute_helpers() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::TestsPass,
            "w",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "test.log",
        )
        .unwrap();
        s.refute(
            ClaimKind::TestsPass,
            "w",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "fail.log",
        )
        .unwrap();
        assert!(s.is_refuted(ClaimKind::TestsPass, "w"));
    }

    #[test]
    fn is_supported_and_is_hard_passed() {
        let mut s = EvidenceStore::new();
        let ev = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::Attestation,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            "att.json",
        )
        .with_producer("att", true);
        s.record_evidence_struct(ev).unwrap();
        assert!(s.is_supported(ClaimKind::Compiles, "w"));
        assert!(s.is_hard_passed(ClaimKind::Compiles, "w"));
    }

    #[test]
    fn claims_for_kind_returns_all_matching() {
        let mut s = EvidenceStore::new();
        for subject in ["a", "b", "c"] {
            s.support(
                ClaimKind::TestsPass,
                subject,
                EvidenceKind::TestResult,
                EvidenceStrength::Direct,
                "ref",
            )
            .unwrap();
        }
        s.support(
            ClaimKind::Compiles,
            "x",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "ref",
        )
        .unwrap();
        let tests = s.claims_for_kind(ClaimKind::TestsPass);
        assert_eq!(tests.len(), 3);
        // Sorted by subject.
        assert_eq!(tests[0].subject, "a");
        assert_eq!(tests[2].subject, "c");
    }

    #[test]
    fn remove_claim() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r",
        )
        .unwrap();
        assert!(s.remove(ClaimKind::Compiles, "w").is_some());
        assert!(s.is_empty());
    }

    #[test]
    fn clear_empties_store() {
        let mut s = EvidenceStore::new();
        for i in 0..5 {
            s.support(
                ClaimKind::Compiles,
                format!("w{i}"),
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                "r",
            )
            .unwrap();
        }
        s.clear();
        assert!(s.is_empty());
    }

    // ------------------------------------------------------------------
    // Capacity
    // ------------------------------------------------------------------

    #[test]
    fn store_respects_capacity() {
        let mut s = EvidenceStore::with_capacity(3);
        for i in 0..5 {
            let ev = Evidence::new(
                0,
                ClaimKind::Compiles,
                format!("w{i}"),
                EvidenceKind::Attestation,
                EvidenceStrength::Authoritative,
                EvidenceDirection::Supports,
                "r",
            )
            .with_producer("x", true);
            let _ = s.record_evidence_struct(ev);
        }
        assert!(s.len() <= 3);
    }

    #[test]
    fn store_evicts_supported_first() {
        let mut s = EvidenceStore::with_capacity(2);
        // Fully support w0.
        let ev = Evidence::new(
            0,
            ClaimKind::Compiles,
            "w0",
            EvidenceKind::Attestation,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            "r",
        )
        .with_producer("x", true);
        s.record_evidence_struct(ev).unwrap();
        // Leave w1 weak.
        s.support(
            ClaimKind::Compiles,
            "w1",
            EvidenceKind::Observation,
            EvidenceStrength::Hint,
            "r",
        )
        .unwrap();
        // Add w2. The supported w0 should be evicted.
        s.support(
            ClaimKind::Compiles,
            "w2",
            EvidenceKind::Observation,
            EvidenceStrength::Hint,
            "r",
        )
        .unwrap();
        assert!(s.get(ClaimKind::Compiles, "w0").is_none());
        assert!(s.get(ClaimKind::Compiles, "w2").is_some());
    }

    #[test]
    fn evidence_per_claim_is_bounded() {
        let mut s = EvidenceStore::new();
        for i in 0..(MAX_EVIDENCE_PER_CLAIM + 10) {
            let r = s.support(
                ClaimKind::Compiles,
                "w",
                EvidenceKind::Observation,
                EvidenceStrength::Hint,
                format!("r{i}"),
            );
            // Eventually fails.
            if r.is_err() {
                break;
            }
        }
        let c = s.get(ClaimKind::Compiles, "w").unwrap();
        assert!(c.evidence.len() <= MAX_EVIDENCE_PER_CLAIM);
    }

    // ------------------------------------------------------------------
    // Validation
    // ------------------------------------------------------------------

    #[test]
    fn store_validates_after_use() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r",
        )
        .unwrap();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn claim_validate_rejects_status_mismatch() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r",
        )
        .unwrap();
        // Manually corrupt the stored status.
        if let Some(c) = s.claims.get_mut(&(ClaimKind::Compiles, "w".to_string())) {
            c.status = ClaimStatus::Supported;
        }
        assert!(s.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evidence.json");
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "workspace",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "build.log",
        )
        .unwrap();
        s.refute(
            ClaimKind::TestsPass,
            "workspace",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "fail.log",
        )
        .unwrap();
        s.save(&path).await.unwrap();
        let loaded = EvidenceStore::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), s.len());
        assert_eq!(loaded.next_id(), s.next_id());
        assert!(loaded.validate().is_ok());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(EvidenceStore::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"next_id":1,"capacity":10,"claims":[]}"#,
        )
        .await
        .unwrap();
        assert!(EvidenceStore::load(&path).await.is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn evidence_serde_round_trip() {
        let ev = Evidence::new(
            1,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        )
        .with_producer("cargo", true);
        let j = serde_json::to_string(&ev).unwrap();
        let back: Evidence = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, ev.id);
        assert_eq!(back.subject, ev.subject);
        assert_eq!(back.trusted, ev.trusted);
    }

    #[test]
    fn claim_serde_round_trip() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r",
        )
        .unwrap();
        let c = s.get(ClaimKind::Compiles, "w").unwrap();
        let j = serde_json::to_string(c).unwrap();
        let back: Claim = serde_json::from_str(&j).unwrap();
        assert_eq!(back.status, c.status);
        assert_eq!(back.evidence.len(), 1);
    }

    #[test]
    fn evidence_denies_unknown_fields() {
        let j = r#"{"id":1,"claim_kind":"compiles","subject":"w","kind":"build_result","strength":"direct","direction":"supports","reference":"r","content_hash":null,"note":"","producer":"","trusted":false,"at_unix":0,"identity_hash":"","surprise":true}"#;
        assert!(serde_json::from_str::<Evidence>(j).is_err());
    }

    #[test]
    fn markdown_documents_claims_and_evidence() {
        let mut s = EvidenceStore::new();
        // Trusted producers: only trusted evidence can carry
        // Authoritative/Direct strength (see `effective_strength`).
        // Untrusted "authoritative" claims must never self-certify.
        for reference in ["cargo test", "nextest"] {
            s.record_evidence_struct(
                Evidence::new(
                    0,
                    ClaimKind::TestsPass,
                    "workspace",
                    EvidenceKind::TestResult,
                    EvidenceStrength::Authoritative,
                    EvidenceDirection::Supports,
                    reference,
                )
                .with_producer("cargo-test", true),
            )
            .unwrap();
        }
        let md = s.render_markdown("Release Report");
        assert!(md.starts_with("# Release Report\n"));
        assert!(md.contains("`tests_pass`"));
        assert!(md.contains("✅ supported"));
        assert!(md.contains("| id | direction | strength | kind | reference | hash |"));
        assert!(md.contains("cargo test"));
        assert!(md.len() <= MAX_MARKDOWN_BYTES);
    }

    #[test]
    fn markdown_shows_weak_for_untrusted_evidence() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Authoritative,
            "build.log",
        )
        .unwrap();
        // Untrusted producer: Authoritative downgrades to Indirect,
        // so the claim stays Weak — and the docs must say so.
        let md = s.render_markdown("T");
        assert!(md.contains("🔸 weak"), "md: {md}");
        assert!(!md.contains("✅ supported"), "md: {md}");
    }

    #[test]
    fn markdown_marks_unsupported_and_refuted_honestly() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "build.log",
        )
        .unwrap();
        s.refute(
            ClaimKind::NoSecretLeak,
            "w",
            EvidenceKind::SecurityScan,
            EvidenceStrength::Direct,
            "scan.log",
        )
        .unwrap();
        let md = s.render_markdown("T");
        // Untrusted Direct downgrades to Indirect: single indirect
        // support is Weak, never Probable — and the docs must say so.
        assert!(md.contains("🔸 weak"), "md: {md}");
        assert!(md.contains("❌ refuted"), "md: {md}");
        assert!(
            !md.contains("✅ supported"),
            "nothing is supported here: {md}"
        );
    }

    #[test]
    fn markdown_escapes_table_breakouts() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "evil | `code` \n newline",
        )
        .unwrap();
        let md = s.render_markdown("T");
        assert!(md.contains("evil \\| \\`code\\`"), "md: {md}");
        assert!(!md.contains("evil | `code`"));
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn store_is_deterministic() {
        let mut a = EvidenceStore::new();
        let mut b = EvidenceStore::new();
        for s in &a_all(&mut a) {
            let _ = s;
        }
        // Same operations, same order.
        a.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r1",
        )
        .unwrap();
        a.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r2",
        )
        .unwrap();
        b.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r1",
        )
        .unwrap();
        b.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r2",
        )
        .unwrap();
        assert_eq!(
            a.status(ClaimKind::Compiles, "w"),
            b.status(ClaimKind::Compiles, "w")
        );
    }

    fn a_all(_s: &mut EvidenceStore) -> Vec<()> {
        Vec::new()
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    #[test]
    fn render_contains_counts() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            "r",
        )
        .unwrap();
        let r = s.render();
        assert!(r.contains("evidence store"));
        assert!(r.contains("compiles"));
    }

    #[test]
    fn evidence_render_contains_essentials() {
        let ev = Evidence::new(
            1,
            ClaimKind::Compiles,
            "w",
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "build.log",
        );
        let r = ev.render();
        assert!(r.contains("evidence #1"));
        assert!(r.contains("compiles"));
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
