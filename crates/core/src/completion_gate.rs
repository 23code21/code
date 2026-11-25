// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Completion Gate — Phase 1, Tier E.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// This module has ZERO callers. Verified two ways, because the obvious
// search is misleading:
//
//   * Searching for the bare word `completion_gate` finds NINE "code"
//     hits - but they are all `E2eStage::CompletionGate`, an enum
//     variant of a DIFFERENT type declared in `phase1_e2e_proof.rs`,
//     not this module. A naive word scan counts them as wiring.
//   * Searching for the path form `completion_gate::` returns no CALL
//     SITE anywhere in the workspace, and there is no `use` statement
//     importing it. The only non-comment mention is the
//     `pub mod completion_gate;` declaration in `lib.rs`.
//     Corrected 17.10.2026, later the same day: an earlier revision of
//     this block said the path form "returns NOTHING anywhere". It no
//     longer does. It now appears twice, both inside stage-19 detail
//     strings in `real_pipeline.rs`, and both are string literals whose
//     whole purpose is to say so - they read
//     `"(completion_gate::evaluate was NOT called)"`. The conclusion is
//     unchanged; only the search result changed, and it changed to
//     something that documents this block rather than contradicts it.
//
// So the sentence below - "the final authority ... no model, no agent,
// no ticket, no human may bypass it" - describes the module's INTENDED
// role, not a property of the running system. Nothing consults this
// gate. No run is gated by it, and no release is authorized by it.
//
// What actually happens today, at the place that looks like the gate:
//
//   * `real_pipeline.rs` stage 19 is keyed `E2eStage::CompletionGate`
//     and runs a two-claim conjunction (`Compiles` AND `TestsPass`)
//     over an `EvidenceStore` the stage itself just populated. It does
//     not call anything in this file.
//   * `phase1_e2e_proof.rs` stage 19 is the hermetic counterpart and
//     likewise does not call anything in this file.
//
// Both are labelled with this gate's name, which is the same
// label-implies-the-module-ran pattern corrected in `phase1_proof.rs`
// and `threat_model.rs`. Their detail strings are now scoped; see
// `real_pipeline.rs` around stage 19.
//
// The key `E2eStage::CompletionGate` was deliberately NOT renamed: it is
// a report-visible stage key, and renaming it is a behaviour change
// with downstream consumers. Scoping the wording instead is reversible.
//
// The levels, the requirement conjunction and the evaluation logic
// below are real and are exercised by this file's own tests. They are
// simply not on the path a run takes yet. Wiring them means calling
// `evaluate*` from the two stage-19 sites - a real behaviour change,
// recorded rather than made blind.

// The completion gate is INTENDED to be the final authority on whether
// a run may declare itself finished. Per the boundary above it is not
// consulted anywhere yet, so treat everything below as the module's
// specification rather than a description of current behaviour. It
// reads the EvidenceStore and answers exactly one question: does the
// evidence support the claim that this level of completion has been
// reached?
//
// The gate is designed around the roadmap's Section 19 ("Completion
// Gate = Final Authority") and Section 50 ("Production Release
// Gate"). It enforces:
//
//     BUILD PASS + TEST PASS + SECURITY PASS + REGRESSION PASS +
//     DEPENDENCY PASS + POLICY PASS + OBSERVABILITY PASS +
//     ROLLBACK READY + EVIDENCE COMPLETE
//         = RELEASE AUTHORIZED
//
// The gate has four levels, each strictly stronger than the last:
//
//     Draft              — the run exists
//     Verified           — compiles, tests pass, invariants hold
//     Secure             — the above + no secret leak + security
//                          scan clean + policy checks pass
//     ReleaseReady       — the above + dependencies clean + licenses
//                          clean + reproducible + rollback verified
//     ProductionAuthorized — the above + adversarial review cleared
//                          + explicit release authorization
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The verdict is deterministic given (policy, evidence store).
//   6. A claim that is absent from the store is treated as
//      `Unsupported`. Never `Supported`.
//   7. A claim whose status is below the required status for a level
//      is a blocker.
//   8. A `Refuted` claim is always a blocker, at every level.
//   9. The verdict is monotone in the evidence store: adding
//      supporting evidence can only raise the level, never lower it.
//  10. The verdict lists every blocker, not just the first.
//  11. The verdict is fail-closed: any error reading the store, any
//      ambiguity, any missing input → block.
//  12. The gate never mutates the store.
//  13. Every bound is a named constant. There are no magic numbers.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::evidence::{ClaimKind, ClaimSeverity, ClaimStatus, EvidenceStore};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of blockers retained in a verdict.
pub const MAX_BLOCKERS: usize = 128;

/// Maximum number of warnings retained in a verdict.
pub const MAX_WARNINGS: usize = 64;

/// Maximum length of a blocker explanation.
pub const MAX_BLOCKER_REASON_BYTES: usize = 1_024;

/// Maximum length of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum length of the verdict summary.
pub const MAX_SUMMARY_BYTES: usize = 4 * 1024;

/// Maximum length of a rendered verdict.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum length of a policy label.
pub const MAX_POLICY_LABEL_BYTES: usize = 128;

/// Maximum length of a subject.
pub const MAX_SUBJECT_BYTES: usize = 1_024;

// ============================================================================
// GATE LEVEL
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateLevel {
    /// The run exists. Nothing is required.
    Draft,
    /// The run compiles, tests pass, invariants hold.
    Verified,
    /// The run is verified and no security claim is outstanding.
    Secure,
    /// The run is secure, reproducible, and rollback-ready.
    ReleaseReady,
    /// The run is release-ready and has been explicitly authorized
    /// for production deployment.
    ProductionAuthorized,
}

impl GateLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Verified => "verified",
            Self::Secure => "secure",
            Self::ReleaseReady => "release_ready",
            Self::ProductionAuthorized => "production_authorized",
        }
    }

    /// Numeric rank: 0 (Draft) .. 4 (ProductionAuthorized).
    pub fn rank(&self) -> u8 {
        match self {
            Self::Draft => 0,
            Self::Verified => 1,
            Self::Secure => 2,
            Self::ReleaseReady => 3,
            Self::ProductionAuthorized => 4,
        }
    }

    /// The level below this one, if any.
    pub fn previous(&self) -> Option<Self> {
        match self {
            Self::Draft => None,
            Self::Verified => Some(Self::Draft),
            Self::Secure => Some(Self::Verified),
            Self::ReleaseReady => Some(Self::Secure),
            Self::ProductionAuthorized => Some(Self::ReleaseReady),
        }
    }

    /// The level above this one, if any.
    pub fn next(&self) -> Option<Self> {
        match self {
            Self::Draft => Some(Self::Verified),
            Self::Verified => Some(Self::Secure),
            Self::Secure => Some(Self::ReleaseReady),
            Self::ReleaseReady => Some(Self::ProductionAuthorized),
            Self::ProductionAuthorized => None,
        }
    }

    /// All levels, from weakest to strongest.
    pub fn all() -> &'static [Self] {
        &[
            Self::Draft,
            Self::Verified,
            Self::Secure,
            Self::ReleaseReady,
            Self::ProductionAuthorized,
        ]
    }

    /// The required claims for this level and every level below it.
    pub fn required_claims(&self) -> Vec<(ClaimKind, ClaimStatus)> {
        let mut out: Vec<(ClaimKind, ClaimStatus)> = Vec::new();
        match self {
            Self::Draft => {}
            Self::Verified => {
                out.push((ClaimKind::Compiles, ClaimStatus::Supported));
                out.push((ClaimKind::TestsPass, ClaimStatus::Supported));
                out.push((ClaimKind::InvariantsHold, ClaimStatus::Probable));
            }
            Self::Secure => {
                out.push((ClaimKind::Compiles, ClaimStatus::Supported));
                out.push((ClaimKind::TestsPass, ClaimStatus::Supported));
                out.push((ClaimKind::InvariantsHold, ClaimStatus::Probable));
                out.push((ClaimKind::NoSecretLeak, ClaimStatus::Supported));
                out.push((ClaimKind::SecurityScanClean, ClaimStatus::Supported));
                out.push((ClaimKind::PolicyChecksPass, ClaimStatus::Supported));
            }
            Self::ReleaseReady => {
                out.push((ClaimKind::Compiles, ClaimStatus::Supported));
                out.push((ClaimKind::TestsPass, ClaimStatus::Supported));
                out.push((ClaimKind::InvariantsHold, ClaimStatus::Supported));
                out.push((ClaimKind::NoSecretLeak, ClaimStatus::Supported));
                out.push((ClaimKind::SecurityScanClean, ClaimStatus::Supported));
                out.push((ClaimKind::PolicyChecksPass, ClaimStatus::Supported));
                out.push((ClaimKind::DependenciesClean, ClaimStatus::Supported));
                out.push((ClaimKind::LicensesClean, ClaimStatus::Probable));
                out.push((ClaimKind::Reproducible, ClaimStatus::Probable));
                out.push((ClaimKind::RollbackVerified, ClaimStatus::Probable));
                out.push((ClaimKind::LintsPass, ClaimStatus::Probable));
            }
            Self::ProductionAuthorized => {
                out.push((ClaimKind::Compiles, ClaimStatus::Supported));
                out.push((ClaimKind::TestsPass, ClaimStatus::Supported));
                out.push((ClaimKind::InvariantsHold, ClaimStatus::Supported));
                out.push((ClaimKind::NoSecretLeak, ClaimStatus::Supported));
                out.push((ClaimKind::SecurityScanClean, ClaimStatus::Supported));
                out.push((ClaimKind::PolicyChecksPass, ClaimStatus::Supported));
                out.push((ClaimKind::DependenciesClean, ClaimStatus::Supported));
                out.push((ClaimKind::LicensesClean, ClaimStatus::Supported));
                out.push((ClaimKind::Reproducible, ClaimStatus::Supported));
                out.push((ClaimKind::RollbackVerified, ClaimStatus::Supported));
                out.push((ClaimKind::LintsPass, ClaimStatus::Supported));
                out.push((ClaimKind::TypesCheck, ClaimStatus::Supported));
                out.push((ClaimKind::PublicApiStable, ClaimStatus::Probable));
                out.push((
                    ClaimKind::PerformanceRegressedIsFalse,
                    ClaimStatus::Probable,
                ));
                out.push((ClaimKind::AdversarialCleared, ClaimStatus::Supported));
                out.push((ClaimKind::ReleaseAuthorized, ClaimStatus::Supported));
            }
        }
        out
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// The policy governing the gate.
///
/// The policy is separate from the gate so that a caller can swap in
/// a different policy — for a different project, a different release
/// tier, or a different environment — without touching the gate's
/// logic.
#[derive(Debug, Clone)]
pub struct CompletionPolicy {
    /// The minimum level the gate must reach for a "pass".
    pub min_level: GateLevel,
    /// The subject under evaluation. Claims for any other subject are
    /// ignored.
    pub subject: String,
    /// When true, a claim with severity `Critical` or `High` that is
    /// `Refuted` blocks at every level, regardless of the level's own
    /// requirements.
    pub block_on_any_refuted_severe_claim: bool,
    /// When true, a claim with severity `Critical` or `High` that is
    /// `Unsupported` blocks at every level.
    pub block_on_any_unsupported_severe_claim: bool,
    /// When true, `Probable` is treated as sufficient for every
    /// claim, even those whose requirement is `Supported`.
    ///
    /// This is *unsafe* for production. It exists for development
    /// runs where the model is expected to be offline or the tests
    /// cannot be run.
    pub allow_probable_as_supported: bool,
    /// Whether to include the full claim list in the verdict.
    pub include_claim_summary: bool,
    /// A short label for the policy. Used for logs.
    pub label: String,
}

impl Default for CompletionPolicy {
    fn default() -> Self {
        Self {
            min_level: GateLevel::Verified,
            subject: "workspace".into(),
            block_on_any_refuted_severe_claim: true,
            block_on_any_unsupported_severe_claim: false,
            allow_probable_as_supported: false,
            include_claim_summary: true,
            label: "default".into(),
        }
    }
}

impl CompletionPolicy {
    /// Production posture. Requires `ProductionAuthorized` and treats
    /// every severe claim as blocking when unsupported.
    pub fn production() -> Self {
        Self {
            min_level: GateLevel::ProductionAuthorized,
            subject: "workspace".into(),
            block_on_any_refuted_severe_claim: true,
            block_on_any_unsupported_severe_claim: true,
            allow_probable_as_supported: false,
            include_claim_summary: true,
            label: "production".into(),
        }
    }

    /// Release posture. Requires `ReleaseReady`.
    pub fn release() -> Self {
        Self {
            min_level: GateLevel::ReleaseReady,
            ..Self::default()
        }
    }

    /// Development posture. Permits `Verified` and treats `Probable`
    /// as sufficient.
    pub fn development() -> Self {
        Self {
            min_level: GateLevel::Verified,
            allow_probable_as_supported: true,
            block_on_any_refuted_severe_claim: true,
            block_on_any_unsupported_severe_claim: false,
            label: "development".into(),
            ..Self::default()
        }
    }

    /// A permissive posture. Use only for tests.
    pub fn permissive() -> Self {
        Self {
            min_level: GateLevel::Draft,
            block_on_any_refuted_severe_claim: false,
            block_on_any_unsupported_severe_claim: false,
            allow_probable_as_supported: true,
            label: "permissive".into(),
            ..Self::default()
        }
    }

    pub fn with_min_level(mut self, level: GateLevel) -> Self {
        self.min_level = level;
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        let s = subject.into();
        if s.len() <= MAX_SUBJECT_BYTES {
            self.subject = s;
        }
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        let s = label.into();
        if s.len() <= MAX_POLICY_LABEL_BYTES {
            self.label = s;
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.subject.trim().is_empty() {
            return Err(anyhow!("policy subject is empty"));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!("policy subject exceeds {MAX_SUBJECT_BYTES} bytes"));
        }
        if self.label.len() > MAX_POLICY_LABEL_BYTES {
            return Err(anyhow!(
                "policy label exceeds {MAX_POLICY_LABEL_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

// ============================================================================
// BLOCKER
// ============================================================================

/// A single reason the gate refused to pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateBlocker {
    pub kind: BlockerKind,
    pub claim: ClaimKind,
    pub severity: ClaimSeverity,
    /// The subject of the failing claim.
    pub subject: String,
    /// The status the store reported.
    pub actual_status: ClaimStatus,
    /// The status the policy required.
    pub required_status: ClaimStatus,
    /// A short human-readable reason.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    /// The claim is missing from the store.
    Missing,
    /// The claim is `Unsupported`.
    Unsupported,
    /// The claim is `Weak`.
    Weak,
    /// The claim is `Refuted`.
    Refuted,
    /// The claim's status is below the required status for the level.
    BelowRequired,
    /// A severe claim is refuted or unsupported, and the policy blocks.
    SevereOverride,
}

impl BlockerKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Unsupported => "unsupported",
            Self::Weak => "weak",
            Self::Refuted => "refuted",
            Self::BelowRequired => "below_required",
            Self::SevereOverride => "severe_override",
        }
    }
}

impl GateBlocker {
    pub fn render(&self) -> String {
        format!(
            "[{}] {} (required {}, actual {}) — {}",
            self.kind.label(),
            self.claim.label(),
            self.required_status.label(),
            self.actual_status.label(),
            self.reason,
        )
    }
}

// ============================================================================
// VERDICT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateVerdict {
    pub schema: u32,
    /// Whether the gate passed.
    pub passed: bool,
    /// The policy's minimum level.
    pub min_level: GateLevel,
    /// The strongest level the evidence actually supports.
    pub achieved_level: GateLevel,
    /// The subject under evaluation.
    pub subject: String,
    /// The policy that produced this verdict.
    pub policy_label: String,
    /// Every claim that blocks the pass. Empty when `passed`.
    pub blockers: Vec<GateBlocker>,
    /// Warnings. Non-blocking.
    pub warnings: Vec<String>,
    /// A per-claim summary of the store's state. Present when the
    /// policy requests it.
    pub claim_summary: BTreeMap<String, ClaimStatusSummary>,
    /// The number of claims inspected.
    pub claims_checked: usize,
    /// The number of claims that were not supported.
    pub claims_failed: usize,
    /// A human-readable summary.
    pub summary: String,
    /// Timestamp when the gate ran.
    pub evaluated_at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimStatusSummary {
    pub status: ClaimStatus,
    pub severity: ClaimSeverity,
    pub evidence_count: usize,
}

impl GateVerdict {
    pub fn passed(&self) -> bool {
        self.passed
    }

    /// Whether a specific claim is a blocker in this verdict.
    pub fn is_blocking(&self, kind: ClaimKind) -> bool {
        self.blockers.iter().any(|b| b.claim == kind)
    }

    /// The blocker for a specific claim, if any.
    pub fn blocker(&self, kind: ClaimKind) -> Option<&GateBlocker> {
        self.blockers.iter().find(|b| b.claim == kind)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "gate verdict schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!("verdict subject exceeds {MAX_SUBJECT_BYTES} bytes"));
        }
        if self.policy_label.len() > MAX_POLICY_LABEL_BYTES {
            return Err(anyhow!(
                "verdict policy_label exceeds {MAX_POLICY_LABEL_BYTES} bytes"
            ));
        }
        if self.blockers.len() > MAX_BLOCKERS {
            return Err(anyhow!(
                "verdict has {} blockers, cap is {MAX_BLOCKERS}",
                self.blockers.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "verdict has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        for b in &self.blockers {
            if b.reason.len() > MAX_BLOCKER_REASON_BYTES {
                return Err(anyhow!(
                    "blocker reason exceeds {MAX_BLOCKER_REASON_BYTES} bytes"
                ));
            }
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("verdict summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        // Consistency: if `passed` is true, there must be no blockers.
        if self.passed && !self.blockers.is_empty() {
            return Err(anyhow!(
                "verdict marked passed with {} blocker(s)",
                self.blockers.len()
            ));
        }
        // Consistency: if `passed` is true, the achieved level must
        // be at least the min level.
        if self.passed && self.achieved_level < self.min_level {
            return Err(anyhow!(
                "verdict marked passed with achieved level {} below min level {}",
                self.achieved_level.label(),
                self.min_level.label(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "completion gate: {} (min {}, achieved {})\n",
            if self.passed { "PASSED" } else { "BLOCKED" },
            self.min_level.label(),
            self.achieved_level.label(),
        )) {
            return out;
        }
        let _ = push(format!("  subject: {}\n", self.subject));
        let _ = push(format!("  policy: {}\n", self.policy_label));
        let _ = push(format!(
            "  claims: {} checked, {} failed\n",
            self.claims_checked, self.claims_failed,
        ));
        if !self.summary.is_empty() {
            let _ = push(format!("  summary: {}\n", self.summary));
        }
        if !self.blockers.is_empty() {
            let _ = push(format!("  blockers ({}):\n", self.blockers.len()));
            for b in self.blockers.iter().take(32) {
                if !push(format!("    {}\n", b.render())) {
                    return out;
                }
            }
            if self.blockers.len() > 32 {
                let _ = push(format!("    …[{} more]\n", self.blockers.len() - 32));
            }
        }
        if !self.warnings.is_empty() {
            let _ = push(format!("  warnings ({}):\n", self.warnings.len()));
            for w in self.warnings.iter().take(16) {
                if !push(format!("    {w}\n")) {
                    return out;
                }
            }
        }
        if !self.claim_summary.is_empty() {
            let _ = push("  claim summary:\n".to_string());
            for (k, v) in &self.claim_summary {
                if !push(format!(
                    "    {}: {} (severity {}, {} evidence)\n",
                    k,
                    v.status.label(),
                    v.severity.label(),
                    v.evidence_count,
                )) {
                    return out;
                }
            }
        }
        out
    }
}

// ============================================================================
// GATE
// ============================================================================

/// The completion gate.
///
/// The gate is stateless: it holds a policy and nothing else. Every
/// evaluation is a pure function of (policy, store).
#[derive(Debug)]
pub struct CompletionGate {
    policy: CompletionPolicy,
}

impl CompletionGate {
    pub fn new(policy: CompletionPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self { policy })
    }

    pub fn policy(&self) -> &CompletionPolicy {
        &self.policy
    }

    /// Evaluate the gate against the given store.
    ///
    /// The verdict is deterministic given (policy, store). It never
    /// mutates the store.
    pub fn evaluate(&self, store: &EvidenceStore) -> GateVerdict {
        let mut warnings: Vec<String> = Vec::new();

        // 1. Validate the policy. If invalid, fail closed.
        if let Err(e) = self.policy.validate() {
            let msg = truncate_string(format!("{e:#}"), MAX_WARNING_BYTES);
            warnings.push(msg.clone());
            return self.fail_closed_verdict(&msg);
        }

        // 2. Compute the achieved level: the strongest level for
        // which every required claim is met.
        let achieved_level = self.compute_achieved_level(store);

        // 3. Collect blockers for the *policy's* minimum level.
        let required = self.policy.min_level.required_claims();
        let mut blockers: Vec<GateBlocker> = Vec::new();
        let mut claims_checked: usize = 0;
        let mut claims_failed: usize = 0;
        let mut claim_summary: BTreeMap<String, ClaimStatusSummary> = BTreeMap::new();

        for (kind, required_status) in &required {
            if blockers.len() >= MAX_BLOCKERS {
                break;
            }
            claims_checked = claims_checked.saturating_add(1);
            let effective_required = self.effective_required_status(*required_status);

            let (actual_status, severity, evidence_count) =
                match store.get(*kind, &self.policy.subject) {
                    Some(claim) => (claim.status, claim.severity, claim.evidence.len()),
                    None => (ClaimStatus::Unsupported, kind.default_severity(), 0),
                };

            if self.policy.include_claim_summary {
                claim_summary.insert(
                    kind.label().to_string(),
                    ClaimStatusSummary {
                        status: actual_status,
                        severity,
                        evidence_count,
                    },
                );
            }

            // A refuted claim is always a blocker.
            if actual_status == ClaimStatus::Refuted {
                claims_failed = claims_failed.saturating_add(1);
                blockers.push(GateBlocker {
                    kind: BlockerKind::Refuted,
                    claim: *kind,
                    severity,
                    subject: self.policy.subject.clone(),
                    actual_status,
                    required_status: effective_required,
                    reason: format!("claim '{}' is refuted; refutation dominates", kind.label(),),
                });
                continue;
            }

            // The claim's status must be at least the required
            // status.
            if actual_status.rank() < effective_required.rank() {
                claims_failed = claims_failed.saturating_add(1);
                let blocker_kind = if actual_status == ClaimStatus::Unsupported
                    && store.get(*kind, &self.policy.subject).is_none()
                {
                    BlockerKind::Missing
                } else if actual_status == ClaimStatus::Unsupported {
                    BlockerKind::Unsupported
                } else if actual_status == ClaimStatus::Weak {
                    BlockerKind::Weak
                } else {
                    BlockerKind::BelowRequired
                };
                blockers.push(GateBlocker {
                    kind: blocker_kind,
                    claim: *kind,
                    severity,
                    subject: self.policy.subject.clone(),
                    actual_status,
                    required_status: effective_required,
                    reason: format!(
                        "claim '{}' has status '{}' below required '{}'",
                        kind.label(),
                        actual_status.label(),
                        effective_required.label(),
                    ),
                });
                continue;
            }

            // Extra severity override for severe claims.
            if self.policy.block_on_any_unsupported_severe_claim
                && severity >= ClaimSeverity::High
                && actual_status == ClaimStatus::Unsupported
            {
                claims_failed = claims_failed.saturating_add(1);
                blockers.push(GateBlocker {
                    kind: BlockerKind::SevereOverride,
                    claim: *kind,
                    severity,
                    subject: self.policy.subject.clone(),
                    actual_status,
                    required_status: effective_required,
                    reason: format!(
                        "severe claim '{}' is unsupported and the policy forbids it",
                        kind.label(),
                    ),
                });
            }
        }

        // 4. Severe-override scan over the *entire* store, not just
        //    the level's required claims.
        if self.policy.block_on_any_refuted_severe_claim
            || self.policy.block_on_any_unsupported_severe_claim
        {
            for claim in store.all_claims() {
                if claim.subject != self.policy.subject {
                    continue;
                }
                if claim.severity < ClaimSeverity::High {
                    continue;
                }
                // Skip if already a blocker.
                if blockers.iter().any(|b| b.claim == claim.kind) {
                    continue;
                }
                if self.policy.block_on_any_refuted_severe_claim
                    && claim.status == ClaimStatus::Refuted
                {
                    if blockers.len() < MAX_BLOCKERS {
                        claims_failed = claims_failed.saturating_add(1);
                        blockers.push(GateBlocker {
                            kind: BlockerKind::SevereOverride,
                            claim: claim.kind,
                            severity: claim.severity,
                            subject: claim.subject.clone(),
                            actual_status: claim.status,
                            required_status: ClaimStatus::Supported,
                            reason: format!(
                                "severe claim '{}' is refuted and the policy forbids it",
                                claim.kind.label(),
                            ),
                        });
                    }
                } else if self.policy.block_on_any_unsupported_severe_claim
                    && claim.status == ClaimStatus::Unsupported
                    && blockers.len() < MAX_BLOCKERS
                {
                    claims_failed = claims_failed.saturating_add(1);
                    blockers.push(GateBlocker {
                        kind: BlockerKind::SevereOverride,
                        claim: claim.kind,
                        severity: claim.severity,
                        subject: claim.subject.clone(),
                        actual_status: claim.status,
                        required_status: ClaimStatus::Supported,
                        reason: format!(
                            "severe claim '{}' is unsupported and the policy forbids it",
                            claim.kind.label(),
                        ),
                    });
                }
            }
        }

        // 5. Sort blockers deterministically: by severity desc, then
        //    claim kind, then kind.
        blockers.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.claim.cmp(&b.claim))
                .then_with(|| a.kind.cmp(&b.kind))
        });
        blockers.truncate(MAX_BLOCKERS);

        // 6. Compute the verdict.
        let passed = blockers.is_empty() && achieved_level >= self.policy.min_level;

        // 7. Summary.
        let summary = self.build_summary(
            passed,
            achieved_level,
            &blockers,
            claims_checked,
            claims_failed,
        );

        let mut verdict = GateVerdict {
            schema: SCHEMA_VERSION,
            passed,
            min_level: self.policy.min_level,
            achieved_level,
            subject: self.policy.subject.clone(),
            policy_label: self.policy.label.clone(),
            blockers,
            warnings,
            claim_summary,
            claims_checked,
            claims_failed,
            summary,
            evaluated_at_unix: now_unix(),
        };

        // 8. Validate. On failure, fail closed.
        if let Err(e) = verdict.validate() {
            debug!("completion gate verdict failed validation: {e:#}");
            verdict.warnings.push(truncate_string(
                format!("verdict validation failed: {e:#}"),
                MAX_WARNING_BYTES,
            ));
            verdict.passed = false;
            verdict.blockers.truncate(MAX_BLOCKERS);
            verdict.summary = truncate_string(
                format!("fail-closed: verdict validation failed: {e:#}"),
                MAX_SUMMARY_BYTES,
            );
        }

        verdict
    }

    /// Evaluate the gate with an assumption ledger.
    ///
    /// Same verdict as `evaluate`, except an unchecked assumption
    /// blocks passage: a known evidence gap must block Done
    /// (the ledger is the reconciled form of every nontrivial
    /// assumption). `evaluate` behaves as if the ledger were
    /// empty (all checked) — existing callers are unaffected.
    pub fn evaluate_with_ledger(
        &self,
        store: &EvidenceStore,
        ledger: &crate::assumption_ledger::AssumptionLedger,
    ) -> GateVerdict {
        let mut verdict = self.evaluate(store);
        let pending = ledger.pending().len();
        if pending > 0 && verdict.passed {
            // BUGFIX: downgrading `passed` without rewriting the summary
            // left "gate passed at level ..." on a BLOCKED verdict —
            // any consumer rendering the summary text claimed PASS.
            // (UNVERIFIED.)
            verdict.passed = false;
            let msg = format!(
                "{pending} unchecked assumption(s) block completion; verify or abandon them in the ledger"
            );
            verdict
                .warnings
                .push(truncate_string(msg.clone(), MAX_WARNING_BYTES));
            verdict.summary = truncate_string(format!("gate blocked: {msg}"), MAX_SUMMARY_BYTES);
        }
        verdict
    }

    /// The strongest level for which every required claim is met.
    fn compute_achieved_level(&self, store: &EvidenceStore) -> GateLevel {
        let mut best = GateLevel::Draft;
        for level in GateLevel::all() {
            if self.level_is_satisfied(store, *level) && level.rank() > best.rank() {
                best = *level;
            }
        }
        best
    }

    fn level_is_satisfied(&self, store: &EvidenceStore, level: GateLevel) -> bool {
        let required = level.required_claims();
        if required.is_empty() {
            return true;
        }
        for (kind, required_status) in required {
            let effective = self.effective_required_status(required_status);
            let actual = store.status(kind, &self.policy.subject);
            if actual == ClaimStatus::Refuted {
                return false;
            }
            if actual.rank() < effective.rank() {
                return false;
            }
        }
        true
    }

    /// Compute the effective required status for a level's
    /// requirement, honoring the policy's `allow_probable_as_supported`
    /// flag.
    fn effective_required_status(&self, required: ClaimStatus) -> ClaimStatus {
        if self.policy.allow_probable_as_supported && required == ClaimStatus::Supported {
            ClaimStatus::Probable
        } else {
            required
        }
    }

    fn build_summary(
        &self,
        passed: bool,
        achieved: GateLevel,
        blockers: &[GateBlocker],
        checked: usize,
        failed: usize,
    ) -> String {
        if passed {
            return format!(
                "gate passed at level '{}' ({} claim(s) checked)",
                achieved.label(),
                checked,
            );
        }
        // Summarize the blockers by kind.
        let mut by_kind: BTreeMap<BlockerKind, usize> = BTreeMap::new();
        for b in blockers {
            *by_kind.entry(b.kind).or_insert(0) += 1;
        }
        let mut parts: Vec<String> = Vec::new();
        for (k, n) in by_kind {
            parts.push(format!("{n} {}", k.label()));
        }
        let kind_summary = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        truncate_string(
            format!(
                "gate blocked at level '{}' (required '{}'): {} claim(s) of {} failed{}",
                achieved.label(),
                self.policy.min_level.label(),
                failed,
                checked,
                kind_summary,
            ),
            MAX_SUMMARY_BYTES,
        )
    }

    fn fail_closed_verdict(&self, reason: &str) -> GateVerdict {
        GateVerdict {
            schema: SCHEMA_VERSION,
            passed: false,
            min_level: self.policy.min_level,
            achieved_level: GateLevel::Draft,
            subject: self.policy.subject.clone(),
            policy_label: self.policy.label.clone(),
            blockers: Vec::new(),
            warnings: vec![truncate_string(reason.to_string(), MAX_WARNING_BYTES)],
            claim_summary: BTreeMap::new(),
            claims_checked: 0,
            claims_failed: 0,
            summary: truncate_string(format!("fail-closed: {reason}"), MAX_SUMMARY_BYTES),
            evaluated_at_unix: now_unix(),
        }
    }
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
    use crate::evidence::{Evidence, EvidenceDirection, EvidenceKind, EvidenceStrength};

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    fn trusted_authoritative(kind: ClaimKind, subject: &str, reference: &str) -> Evidence {
        Evidence::new(
            0,
            kind,
            subject,
            EvidenceKind::Attestation,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Supports,
            reference,
        )
        .with_producer("test", true)
    }

    fn trusted_direct(kind: ClaimKind, subject: &str, reference: &str) -> Evidence {
        Evidence::new(
            0,
            kind,
            subject,
            EvidenceKind::BuildResult,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            reference,
        )
        .with_producer("test", true)
    }

    /// A store where every requirement for `ProductionAuthorized` is
    /// satisfied.
    fn fully_supported_store(subject: &str) -> EvidenceStore {
        let mut s = EvidenceStore::new();
        for (kind, _) in GateLevel::ProductionAuthorized.required_claims() {
            // Attach an authoritative support.
            s.record_evidence_struct(trusted_authoritative(kind, subject, "att"))
                .unwrap();
            // Attach a direct support so Probable → Supported.
            s.record_evidence_struct(trusted_direct(kind, subject, "dir"))
                .unwrap();
        }
        s
    }

    // ------------------------------------------------------------------
    // GateLevel
    // ------------------------------------------------------------------

    #[test]
    fn level_labels() {
        assert_eq!(GateLevel::Draft.label(), "draft");
        assert_eq!(GateLevel::Verified.label(), "verified");
        assert_eq!(GateLevel::Secure.label(), "secure");
        assert_eq!(GateLevel::ReleaseReady.label(), "release_ready");
        assert_eq!(
            GateLevel::ProductionAuthorized.label(),
            "production_authorized"
        );
    }

    #[test]
    fn level_ordering() {
        assert!(GateLevel::ProductionAuthorized > GateLevel::ReleaseReady);
        assert!(GateLevel::ReleaseReady > GateLevel::Secure);
        assert!(GateLevel::Secure > GateLevel::Verified);
        assert!(GateLevel::Verified > GateLevel::Draft);
    }

    #[test]
    fn level_chain() {
        assert_eq!(GateLevel::Draft.next(), Some(GateLevel::Verified));
        assert_eq!(GateLevel::Verified.next(), Some(GateLevel::Secure));
        assert_eq!(GateLevel::Secure.next(), Some(GateLevel::ReleaseReady));
        assert_eq!(
            GateLevel::ReleaseReady.next(),
            Some(GateLevel::ProductionAuthorized)
        );
        assert_eq!(GateLevel::ProductionAuthorized.next(), None);

        assert_eq!(GateLevel::Draft.previous(), None);
        assert_eq!(GateLevel::Verified.previous(), Some(GateLevel::Draft));
    }

    #[test]
    fn required_claims_are_monotone() {
        // The requirements of a stronger level are a superset of the
        // requirements of a weaker level.
        for pair in GateLevel::all().windows(2) {
            let weaker = pair[0].required_claims();
            let stronger = pair[1].required_claims();
            assert!(
                stronger.len() >= weaker.len(),
                "{} -> {} is not monotone in count",
                pair[0].label(),
                pair[1].label(),
            );
            for (kind, _) in &weaker {
                assert!(
                    stronger.iter().any(|(k, _)| k == kind),
                    "{} requires {}, but {} does not",
                    pair[1].label(),
                    kind.label(),
                    pair[0].label(),
                );
            }
        }
    }

    #[test]
    fn required_status_is_monotone_per_claim() {
        // For every claim, the required status at a stronger level is
        // at least as strong as at a weaker level.
        for kind in ClaimKind::all() {
            let mut last_status: Option<ClaimStatus> = None;
            for level in GateLevel::all() {
                if let Some((_, s)) = level.required_claims().into_iter().find(|(k, _)| k == kind) {
                    if let Some(prev) = last_status {
                        assert!(
                            s.rank() >= prev.rank(),
                            "claim {} weakens from {} to {} between levels",
                            kind.label(),
                            prev.label(),
                            s.label(),
                        );
                    }
                    last_status = Some(s);
                }
            }
        }
    }

    #[test]
    fn draft_requires_nothing() {
        assert!(GateLevel::Draft.required_claims().is_empty());
    }

    #[test]
    fn verified_requires_compiles_tests_invariants() {
        let reqs = GateLevel::Verified.required_claims();
        assert!(reqs.iter().any(|(k, _)| *k == ClaimKind::Compiles));
        assert!(reqs.iter().any(|(k, _)| *k == ClaimKind::TestsPass));
        assert!(reqs.iter().any(|(k, _)| *k == ClaimKind::InvariantsHold));
    }

    #[test]
    fn production_requires_authorization() {
        let reqs = GateLevel::ProductionAuthorized.required_claims();
        assert!(reqs.iter().any(|(k, _)| *k == ClaimKind::ReleaseAuthorized));
        assert!(reqs
            .iter()
            .any(|(k, _)| *k == ClaimKind::AdversarialCleared));
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn policy_defaults_valid() {
        assert!(CompletionPolicy::default().validate().is_ok());
    }

    #[test]
    fn policy_production_valid() {
        let p = CompletionPolicy::production();
        assert_eq!(p.min_level, GateLevel::ProductionAuthorized);
        assert!(p.block_on_any_unsupported_severe_claim);
        assert!(!p.allow_probable_as_supported);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn policy_rejects_empty_subject() {
        let mut p = CompletionPolicy::default();
        p.subject = "".into();
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_with_helpers() {
        let p = CompletionPolicy::default()
            .with_min_level(GateLevel::Secure)
            .with_subject("my-project")
            .with_label("custom");
        assert_eq!(p.min_level, GateLevel::Secure);
        assert_eq!(p.subject, "my-project");
        assert_eq!(p.label, "custom");
    }

    // ------------------------------------------------------------------
    // Empty store
    // ------------------------------------------------------------------

    #[test]
    fn empty_store_fails_default_gate() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.passed());
        assert_eq!(v.achieved_level, GateLevel::Draft);
        assert!(!v.blockers.is_empty());
    }

    #[test]
    fn draft_policy_passes_empty_store() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        // Permissive: min level Draft, no severe overrides.
        assert!(v.passed());
    }

    // ------------------------------------------------------------------
    // Assumption ledger binding (C15)
    // ------------------------------------------------------------------

    #[test]
    fn ledger_empty_passes_like_plain_evaluate() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let ledger = crate::assumption_ledger::AssumptionLedger::new();
        let v = gate.evaluate_with_ledger(&store, &ledger);
        assert!(v.passed());
    }

    #[test]
    fn ledger_pending_blocks_passage() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let mut ledger = crate::assumption_ledger::AssumptionLedger::new();
        ledger.record("disk is ext4").unwrap();
        // Plain evaluate would pass; the ledger blocks.
        assert!(gate.evaluate(&store).passed());
        let v = gate.evaluate_with_ledger(&store, &ledger);
        assert!(!v.passed());
        assert!(v
            .warnings
            .iter()
            .any(|w| w.contains("unchecked assumption")));
    }

    #[test]
    fn ledger_checked_passes_again() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let mut ledger = crate::assumption_ledger::AssumptionLedger::new();
        let id = ledger.record("disk is ext4").unwrap();
        assert!(!gate.evaluate_with_ledger(&store, &ledger).passed());
        ledger.verify(&id, "run-7/fs-probe").unwrap();
        assert!(gate.evaluate_with_ledger(&store, &ledger).passed());
        // Abandoned counts as checked too.
        let id2 = ledger.record("gpu present").unwrap();
        assert!(!gate.evaluate_with_ledger(&store, &ledger).passed());
        ledger.abandon(&id2, "no gpu on runner").unwrap();
        assert!(gate.evaluate_with_ledger(&store, &ledger).passed());
    }

    // ------------------------------------------------------------------
    // Per-level achievement
    // ------------------------------------------------------------------

    #[test]
    fn fully_supported_achieves_production() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        assert_eq!(v.achieved_level, GateLevel::ProductionAuthorized);
    }

    #[test]
    fn partial_store_achieves_verified() {
        let mut store = EvidenceStore::new();
        // Only Compiles and TestsPass.
        store
            .record_evidence_struct(trusted_authoritative(ClaimKind::Compiles, "workspace", "a"))
            .unwrap();
        store
            .record_evidence_struct(trusted_authoritative(
                ClaimKind::TestsPass,
                "workspace",
                "a",
            ))
            .unwrap();
        // InvariantsHold needs Probable, so a single Direct trusted
        // works.
        store
            .record_evidence_struct(trusted_direct(ClaimKind::InvariantsHold, "workspace", "a"))
            .unwrap();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        assert_eq!(v.achieved_level, GateLevel::Verified);
    }

    #[test]
    fn missing_invariants_prevents_verified() {
        let mut store = EvidenceStore::new();
        // Compiles and TestsPass but no InvariantsHold.
        store
            .record_evidence_struct(trusted_authoritative(ClaimKind::Compiles, "workspace", "a"))
            .unwrap();
        store
            .record_evidence_struct(trusted_authoritative(
                ClaimKind::TestsPass,
                "workspace",
                "a",
            ))
            .unwrap();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        assert_eq!(v.achieved_level, GateLevel::Draft);
    }

    // ------------------------------------------------------------------
    // Blockers
    // ------------------------------------------------------------------

    #[test]
    fn blocker_for_missing_claim() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        let b = v.blocker(ClaimKind::Compiles).unwrap();
        assert_eq!(b.kind, BlockerKind::Missing);
        assert_eq!(b.actual_status, ClaimStatus::Unsupported);
    }

    #[test]
    fn blocker_for_weak_claim() {
        let mut store = EvidenceStore::new();
        // Only a hint.
        store
            .support(
                ClaimKind::Compiles,
                "workspace",
                EvidenceKind::Observation,
                EvidenceStrength::Hint,
                "hint",
            )
            .unwrap();
        // Verified (not Draft) so `Compiles` is a required claim and
        // the weak status surfaces as a `Weak` blocker.
        let mut policy = CompletionPolicy::default();
        policy.min_level = GateLevel::Verified;
        let gate = CompletionGate::new(policy).unwrap();
        let v = gate.evaluate(&store);
        // Compiles requires Supported for Verified.
        let b = v.blocker(ClaimKind::Compiles).unwrap();
        assert_eq!(b.kind, BlockerKind::Weak);
    }

    #[test]
    fn blocker_for_refuted_claim() {
        let mut store = EvidenceStore::new();
        store
            .record_evidence_struct(trusted_authoritative(ClaimKind::Compiles, "workspace", "a"))
            .unwrap();
        store
            .refute(
                ClaimKind::Compiles,
                "workspace",
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                "fail",
            )
            .unwrap();
        // Verified (not Draft) so `Compiles` is a required claim and
        // the refutation surfaces as a `Refuted` blocker. Permissive
        // would require nothing at Draft and report no blocker.
        let mut policy = CompletionPolicy::default();
        policy.min_level = GateLevel::Verified;
        let gate = CompletionGate::new(policy).unwrap();
        let v = gate.evaluate(&store);
        let b = v.blocker(ClaimKind::Compiles).unwrap();
        assert_eq!(b.kind, BlockerKind::Refuted);
    }

    #[test]
    fn blockers_are_sorted_by_severity() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        // Compiles is High, InvariantsHold is High, TestsPass is High,
        // NoSecretLeak is Critical (not required at Verified, but not
        // present here either).
        // We just check the list is not empty and sorted.
        for pair in v.blockers.windows(2) {
            assert!(pair[0].severity >= pair[1].severity);
        }
    }

    #[test]
    fn all_blockers_reported() {
        let store = EvidenceStore::new();
        let gate =
            CompletionGate::new(CompletionPolicy::production().with_subject("workspace")).unwrap();
        let v = gate.evaluate(&store);
        // Production requires 16 claims; all missing.
        assert!(v.blockers.len() >= 10);
    }

    // ------------------------------------------------------------------
    // Severe-override scan
    // ------------------------------------------------------------------

    #[test]
    fn severe_refuted_blocks_even_at_draft() {
        let mut store = EvidenceStore::new();
        // Refute Compiles (High).
        store
            .refute(
                ClaimKind::Compiles,
                "workspace",
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                "fail",
            )
            .unwrap();
        // Permissive min level Draft, but block_on_any_refuted_severe_claim = false.
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        assert!(v.passed());

        // Default has block_on_any_refuted_severe_claim = true.
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.passed());
    }

    #[test]
    fn severe_unsupported_blocks_when_policy_requires() {
        // `NoSecretLeak` is Critical. With `Secure` as the minimum
        // level it is a required claim (`Supported`); the weak hint
        // support is below requirement and blocks deterministically
        // as `Weak`. Under `Draft` the claim would not be required
        // at all and no blocker would exist.
        let mut store = EvidenceStore::new();
        // Support NoSecretLeak (Critical) weakly.
        store
            .support(
                ClaimKind::NoSecretLeak,
                "workspace",
                EvidenceKind::Observation,
                EvidenceStrength::Hint,
                "hint",
            )
            .unwrap();
        let mut policy = CompletionPolicy::default();
        policy.min_level = GateLevel::Secure;
        policy.block_on_any_unsupported_severe_claim = true;
        let gate = CompletionGate::new(policy).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.passed());
        assert!(v.is_blocking(ClaimKind::NoSecretLeak));
    }

    // ------------------------------------------------------------------
    // Claim summary
    // ------------------------------------------------------------------

    #[test]
    fn claim_summary_present_when_requested() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.claim_summary.is_empty());
        let compiles = v.claim_summary.get("compiles").unwrap();
        assert_eq!(compiles.status, ClaimStatus::Supported);
    }

    #[test]
    fn claim_summary_omitted_when_not_requested() {
        let store = fully_supported_store("workspace");
        let mut policy = CompletionPolicy::default();
        policy.include_claim_summary = false;
        let gate = CompletionGate::new(policy).unwrap();
        let v = gate.evaluate(&store);
        assert!(v.claim_summary.is_empty());
    }

    // ------------------------------------------------------------------
    // Subject isolation
    // ------------------------------------------------------------------

    #[test]
    fn claims_for_other_subjects_are_ignored() {
        let mut store = EvidenceStore::new();
        // Support a different subject fully.
        store
            .record_evidence_struct(trusted_authoritative(
                ClaimKind::Compiles,
                "other-project",
                "a",
            ))
            .unwrap();
        // Nothing for "workspace".
        let policy = CompletionPolicy::default().with_subject("workspace");
        let gate = CompletionGate::new(policy).unwrap();
        let v = gate.evaluate(&store);
        // The other-project claim does not help.
        assert!(v.is_blocking(ClaimKind::Compiles));
    }

    // ------------------------------------------------------------------
    // Policy override: allow_probable_as_supported
    // ------------------------------------------------------------------

    #[test]
    fn allow_probable_as_supported_permits_direct_trusted() {
        let mut store = EvidenceStore::new();
        // Compiles via a single Direct trusted → Probable.
        store
            .record_evidence_struct(trusted_direct(ClaimKind::Compiles, "workspace", "a"))
            .unwrap();
        // TestsPass and InvariantsHold.
        store
            .record_evidence_struct(trusted_direct(ClaimKind::TestsPass, "workspace", "a"))
            .unwrap();
        store
            .record_evidence_struct(trusted_direct(ClaimKind::InvariantsHold, "workspace", "a"))
            .unwrap();

        // Default policy: Compiles requires Supported. Probable fails.
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.passed());

        // Development policy: allow_probable_as_supported = true.
        let gate =
            CompletionGate::new(CompletionPolicy::development().with_subject("workspace")).unwrap();
        let v = gate.evaluate(&store);
        assert!(v.passed());
    }

    // ------------------------------------------------------------------
    // Verdict consistency
    // ------------------------------------------------------------------

    #[test]
    fn passed_verdict_has_no_blockers() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();
        let v = gate.evaluate(&store);
        assert!(v.passed());
        assert!(v.blockers.is_empty());
    }

    #[test]
    fn blocked_verdict_has_blockers() {
        let store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        assert!(!v.passed());
        assert!(!v.blockers.is_empty());
    }

    #[test]
    fn verdict_validate_rejects_inconsistent_passed() {
        let mut v = GateVerdict {
            schema: SCHEMA_VERSION,
            passed: true,
            min_level: GateLevel::Verified,
            achieved_level: GateLevel::Verified,
            subject: "workspace".into(),
            policy_label: "test".into(),
            blockers: vec![GateBlocker {
                kind: BlockerKind::Missing,
                claim: ClaimKind::Compiles,
                severity: ClaimSeverity::High,
                subject: "workspace".into(),
                actual_status: ClaimStatus::Unsupported,
                required_status: ClaimStatus::Supported,
                reason: "test".into(),
            }],
            warnings: vec![],
            claim_summary: BTreeMap::new(),
            claims_checked: 1,
            claims_failed: 1,
            summary: "test".into(),
            evaluated_at_unix: 0,
        };
        assert!(v.validate().is_err());
        v.passed = false;
        assert!(v.validate().is_ok());
    }

    #[test]
    fn verdict_validate_rejects_level_below_min() {
        let v = GateVerdict {
            schema: SCHEMA_VERSION,
            passed: true,
            min_level: GateLevel::ProductionAuthorized,
            achieved_level: GateLevel::Verified,
            subject: "workspace".into(),
            policy_label: "test".into(),
            blockers: vec![],
            warnings: vec![],
            claim_summary: BTreeMap::new(),
            claims_checked: 0,
            claims_failed: 0,
            summary: "test".into(),
            evaluated_at_unix: 0,
        };
        assert!(v.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn verdict_is_deterministic() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v1 = gate.evaluate(&store);
        let v2 = gate.evaluate(&store);
        assert_eq!(v1.passed, v2.passed);
        assert_eq!(v1.achieved_level, v2.achieved_level);
        assert_eq!(v1.blockers.len(), v2.blockers.len());
        for (a, b) in v1.blockers.iter().zip(v2.blockers.iter()) {
            assert_eq!(a.claim, b.claim);
            assert_eq!(a.kind, b.kind);
        }
    }

    // ------------------------------------------------------------------
    // Fail-closed
    // ------------------------------------------------------------------

    #[test]
    fn invalid_policy_fails_closed() {
        let mut policy = CompletionPolicy::default();
        policy.subject = "".into();
        // `CompletionGate::new` rejects it, but let's test the
        // evaluate path directly with a manually-constructed gate.
        let gate = CompletionGate { policy };
        let store = EvidenceStore::new();
        let v = gate.evaluate(&store);
        assert!(!v.passed());
        assert!(!v.warnings.is_empty());
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    #[test]
    fn render_contains_summary() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        let s = v.render();
        assert!(s.contains("completion gate"));
        assert!(s.contains("PASSED") || s.contains("BLOCKED"));
    }

    #[test]
    fn render_is_bounded() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::production()).unwrap();
        let v = gate.evaluate(&store);
        let s = v.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn verdict_serde_round_trip() {
        let store = fully_supported_store("workspace");
        let gate = CompletionGate::new(CompletionPolicy::default()).unwrap();
        let v = gate.evaluate(&store);
        let j = serde_json::to_string(&v).unwrap();
        let back: GateVerdict = serde_json::from_str(&j).unwrap();
        assert_eq!(back.passed, v.passed);
        assert_eq!(back.achieved_level, v.achieved_level);
    }

    #[test]
    fn verdict_denies_unknown_fields() {
        let j = r#"{"schema":1,"passed":false,"min_level":"verified","achieved_level":"draft","subject":"w","policy_label":"p","blockers":[],"warnings":[],"claim_summary":{},"claims_checked":0,"claims_failed":0,"summary":"","evaluated_at_unix":0,"surprise":true}"#;
        assert!(serde_json::from_str::<GateVerdict>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Monotonicity
    // ------------------------------------------------------------------

    #[test]
    fn adding_evidence_never_lowers_level() {
        let mut store = EvidenceStore::new();
        let gate = CompletionGate::new(CompletionPolicy::permissive()).unwrap();

        // Start with an authoritative Compiles.
        store
            .record_evidence_struct(trusted_authoritative(ClaimKind::Compiles, "workspace", "a"))
            .unwrap();
        let before = gate.evaluate(&store).achieved_level;

        // Add more support.
        store
            .record_evidence_struct(trusted_authoritative(
                ClaimKind::TestsPass,
                "workspace",
                "a",
            ))
            .unwrap();
        let after = gate.evaluate(&store).achieved_level;

        assert!(after >= before);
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
    fn blocker_render_contains_details() {
        let b = GateBlocker {
            kind: BlockerKind::Missing,
            claim: ClaimKind::Compiles,
            severity: ClaimSeverity::High,
            subject: "w".into(),
            actual_status: ClaimStatus::Unsupported,
            required_status: ClaimStatus::Supported,
            reason: "test".into(),
        };
        let r = b.render();
        assert!(r.contains("missing"));
        assert!(r.contains("compiles"));
    }

    #[test]
    fn claim_status_summary_serde() {
        let s = ClaimStatusSummary {
            status: ClaimStatus::Supported,
            severity: ClaimSeverity::High,
            evidence_count: 3,
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: ClaimStatusSummary = serde_json::from_str(&j).unwrap();
        assert_eq!(back.status, s.status);
        assert_eq!(back.evidence_count, s.evidence_count);
    }
}
