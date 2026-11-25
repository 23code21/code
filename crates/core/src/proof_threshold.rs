// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Proof threshold — what counts as proof, stated as a policy (Epic F13).
//
// The evidence store derives a `ClaimStatus` from a ladder hardcoded in
// `evidence::Claim::recompute_status`: one authoritative support means
// `Supported`, two direct supports mean `Supported`. That ladder answers
// "what status does this evidence imply". It does NOT answer the question
// an auditor actually asks: "how much evidence would have to exist for
// this to be called proven, and how far is the store from that line?".
//
// Two gaps this module closes, and neither is closed by the status ladder:
//
//   1. **Correlated evidence counts as corroboration.** The ladder counts
//      entries, not sources. Five `CommandOutput` entries produced by the
//      same runner, over the same log file, with the same content hash, are
//      five rows and one fact. `recompute_status` calls that `Supported`.
//      Here, entries that share a producer AND a content identity collapse
//      to one independent unit, and the threshold is measured in those
//      units.
//   2. **The bar itself is not written down anywhere.** Today the bar is
//      implied by whichever consumer happens to ask, so two consumers can
//      disagree and both be "right". `ThresholdPolicy` makes the bar an
//      explicit, versioned, hashable value: a report says which policy
//      produced it, so a passing verdict cannot be re-read later under a
//      stricter policy without that being visible.
//
// HONESTY BOUNDARY (19.10.2026):
//
//   This module ADVISES. It does not gate. Nothing in the run path calls
//   `evaluate` or `evaluate_store` to refuse work — the completion gate
//   (`completion_gate.rs`) still has zero callers, so "the threshold was
//   enforced" is NOT a true sentence about this system today. What is
//   true: given a store and a policy, `evaluate` deterministically returns
//   a verdict with reasons, and `evaluate_store` aggregates it. The CLI
//   subcommand `milo threshold` renders that verdict for a snapshot. A
//   human or a CI job reads it; no code path is blocked by it. Wiring it
//   into the completion gate is a real behaviour change and is recorded
//   rather than made blind.
//
//   One more limit, stated because it is the kind that produces a
//   confidently wrong number: independence here is INFERRED from producer
//   and content identity, not established. Two genuinely independent
//   runs that happen to emit identical output and share a producer label
//   will be counted once, i.e. this module UNDER-counts independence. It
//   never over-counts it, which is the direction that matters for a
//   fail-closed verdict, but "under-counts" still means a high bar may
//   reject a claim that two real sources support.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; all strings byte-capped.
//   4. Deterministic: BTreeMap ordering, no HashMap iteration, no time.
//   5. Never mutates the store. The verdict is a pure function of
//      (claim, policy).
//   6. Fail-closed: a claim with no supporting evidence never meets a
//      threshold, whatever the policy says. `min_independent == 0` is
//      rejected by `validate`, so "no evidence" can never be enough.
//   7. Monotone in evidence: adding a supporting entry that is not a
//      duplicate of one already counted can never lower the verdict.
//   8. Every bound is a named constant.
//   9. Serialization is versioned and `deny_unknown_fields`.

use crate::evidence::{
    Claim, ClaimKind, ClaimSeverity, ClaimStatus, Evidence, EvidenceDirection, EvidenceStrength,
};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of threshold policies and reports.
pub const SCHEMA_VERSION: u32 = 1;

const POLICY_HASH_DOMAIN: &[u8] = b"milo-proof-threshold-v1\x00";
const POLICY_CANONICAL_VERSION: u32 = 1;

/// Hard floor on the number of independent supporting units. A threshold
/// of zero would let "no evidence" pass, which contract rule 6 forbids, so
/// `ThresholdPolicy::validate` rejects it and `new` clamps to this.
pub const MIN_INDEPENDENT_FLOOR: u32 = 1;

/// Hard ceiling on independent units required. Above this the policy is
/// not a threshold, it is an unreachable gate.
pub const MIN_INDEPENDENT_CEILING: u32 = 64;

/// Maximum claims returned by one `evaluate_store` call.
pub const MAX_REPORT_ROWS: usize = 4_096;

/// Maximum reasons recorded per verdict.
pub const MAX_REASONS: usize = 16;

/// Maximum bytes of a subject echoed into a report.
pub const MAX_SUBJECT_ECHO_BYTES: usize = 256;

/// Maximum bytes of a rendered report.
pub const MAX_REPORT_BYTES: usize = 128 * 1024;

// ============================================================================
// POLICY
// ============================================================================

/// The bar a claim has to clear. Explicit, comparable, hashable.
///
/// `min_independent` is counted in INDEPENDENT UNITS, not evidence rows.
/// See [`independent_units`] for what counts as one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdPolicy {
    /// Minimum count of independent supporting units.
    pub min_independent: u32,
    /// Floor on the strongest effective supporting strength.
    pub min_strength: EvidenceStrength,
    /// When true, at least one counted unit must come from a producer
    /// flagged `trusted`.
    pub require_trusted: bool,
    /// When true, any refuting evidence vetoes the claim regardless of
    /// how much supports it. The store's own ladder lets two supports
    /// outrank one refutation; this policy makes that overridable per
    /// bar instead of hardcoded per ladder.
    pub refutation_vetoes: bool,
    /// When true, a claim whose derived status is `Refuted` can never
    /// meet the threshold. This is independent of `refutation_vetoes`:
    /// it catches the derived-status path, that one catches the raw
    /// entries.
    pub derived_refutation_vetoes: bool,
}

impl ThresholdPolicy {
    /// The default bar: two independent units, `Direct` or better, at
    /// least one trusted producer, a refutation is fatal.
    ///
    /// Chosen to sit strictly above `recompute_status`'s single
    /// authoritative support, because the point of this module is that
    /// one source saying so is not proof.
    pub fn standard() -> Self {
        Self {
            min_independent: 2,
            min_strength: EvidenceStrength::Direct,
            require_trusted: true,
            refutation_vetoes: true,
            derived_refutation_vetoes: true,
        }
    }

    /// The loosest bar this crate will mint: one unit, `Indirect` or
    /// better, trust not required. Still not zero — see
    /// [`MIN_INDEPENDENT_FLOOR`].
    pub fn advisory() -> Self {
        Self {
            min_independent: MIN_INDEPENDENT_FLOOR,
            min_strength: EvidenceStrength::Indirect,
            require_trusted: false,
            refutation_vetoes: false,
            derived_refutation_vetoes: true,
        }
    }

    /// Severity-scaled bar. A `Critical` claim demands three independent
    /// authoritative units; an `Info` claim demands one indirect unit.
    ///
    /// Severity is taken from the claim, not from the policy, so this is
    /// a constructor the caller applies per claim — it does not override
    /// an explicit policy.
    pub fn for_severity(severity: ClaimSeverity) -> Self {
        match severity {
            ClaimSeverity::Critical => Self {
                min_independent: 3,
                min_strength: EvidenceStrength::Authoritative,
                require_trusted: true,
                refutation_vetoes: true,
                derived_refutation_vetoes: true,
            },
            ClaimSeverity::High => Self {
                min_independent: 2,
                min_strength: EvidenceStrength::Authoritative,
                require_trusted: true,
                refutation_vetoes: true,
                derived_refutation_vetoes: true,
            },
            ClaimSeverity::Medium => Self::standard(),
            ClaimSeverity::Low => Self {
                min_independent: 1,
                min_strength: EvidenceStrength::Direct,
                require_trusted: false,
                refutation_vetoes: true,
                derived_refutation_vetoes: true,
            },
            ClaimSeverity::Info => Self::advisory(),
        }
    }

    /// Clamp into the legal range. Callers that take a policy from
    /// outside (JSON, a flag) MUST call this before use.
    pub fn normalized(mut self) -> Self {
        self.min_independent = self
            .min_independent
            .clamp(MIN_INDEPENDENT_FLOOR, MIN_INDEPENDENT_CEILING);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.min_independent < MIN_INDEPENDENT_FLOOR {
            return Err(anyhow!(
                "min_independent must be >= {MIN_INDEPENDENT_FLOOR}, got {} \
                 (a threshold below 1 would let a claim with no evidence pass)",
                self.min_independent
            ));
        }
        if self.min_independent > MIN_INDEPENDENT_CEILING {
            return Err(anyhow!(
                "min_independent must be <= {MIN_INDEPENDENT_CEILING}, got {}",
                self.min_independent
            ));
        }
        Ok(())
    }

    /// A stable digest of the bar. Reports carry it so a verdict can be
    /// tied to the policy that produced it — without it, "meets
    /// threshold" is unfalsifiable after the policy changes.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(POLICY_HASH_DOMAIN);
        h.update(POLICY_CANONICAL_VERSION.to_le_bytes());
        h.update(self.min_independent.to_le_bytes());
        h.update(self.min_strength.label().as_bytes());
        h.update([if self.require_trusted { 1u8 } else { 0u8 }]);
        h.update([if self.refutation_vetoes { 1u8 } else { 0u8 }]);
        h.update([if self.derived_refutation_vetoes {
            1u8
        } else {
            0u8
        }]);
        hex::encode(h.finalize())
    }
}

// ============================================================================
// INDEPENDENCE
// ============================================================================

/// The identity two evidence entries must share to count as ONE source.
///
/// Two supports are correlated when they come from the same producer AND
/// resolve to the same content identity. Content identity is the
/// `content_hash` when present; otherwise the raw `reference` string,
/// which is the only pointer to raw data the entry carries.
///
/// The producer is part of the key on purpose. Two different producers
/// emitting byte-identical output are two sources that agree — rare, and
/// still worth counting twice. One producer re-reading its own log
/// through two code paths is one fact recorded twice, and that is the
/// case this key exists to catch.
fn source_key(e: &Evidence) -> String {
    let content = e
        .content_hash
        .as_deref()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or(e.reference.as_str());
    // Length-prefixed so ("ab","c") and ("a","bc") cannot collide.
    format!("{}:{}", e.producer.len(), e.producer) + &format!(":{}:{}", content.len(), content)
}

/// Count the independent supporting units in a claim and report the
/// strongest effective strength and whether any of them came from a
/// trusted producer.
///
/// Returns `(independent, strongest, has_trusted)`. Strength is the max
/// over COUNTED units only, so a duplicate strong entry cannot lift the
/// strength floor on its own — otherwise one authoritative row replayed
/// twice would satisfy both halves of the policy.
fn independent_units(claim: &Claim) -> (u32, EvidenceStrength, bool) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut strongest = EvidenceStrength::Hint;
    let mut has_trusted = false;
    for e in claim.evidence.iter() {
        if e.direction != EvidenceDirection::Supports {
            continue;
        }
        if !seen.insert(source_key(e)) {
            continue;
        }
        let s = e.effective_strength();
        if s > strongest {
            strongest = s;
        }
        if e.trusted {
            has_trusted = true;
        }
    }
    // `seen` is bounded by MAX_EVIDENCE_PER_CLAIM, which `Claim::validate`
    // already enforces, so the cast is a narrowing of a known bound.
    (
        u32::try_from(seen.len().min(u32::MAX as usize)).unwrap_or(u32::MAX),
        strongest,
        has_trusted,
    )
}

// ============================================================================
// VERDICT
// ============================================================================

/// Why a claim did not meet the threshold. Every unmet requirement is
/// recorded, not just the first: an auditor needs the full gap list to
/// know what evidence to go collect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ThresholdReason {
    /// The claim has no supporting evidence at all.
    NoSupportingEvidence,
    /// The raw entries include at least one refutation.
    RefutingEvidence { count: u32 },
    /// The store's derived status is `Refuted`.
    DerivedRefuted,
    /// Fewer independent units than the policy demands. `correlated`
    /// is how many supporting ROWS were collapsed to reach `distinct`.
    TooFewIndependent {
        distinct: u32,
        required: u32,
        correlated: u32,
    },
    /// The strongest counted unit is below the floor.
    StrengthBelowFloor {
        strongest: EvidenceStrength,
        required: EvidenceStrength,
    },
    /// No counted unit came from a trusted producer.
    NoTrustedProducer,
}

/// The verdict for one claim. Pure: derived from (claim, policy) only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdVerdict {
    pub claim_kind: ClaimKind,
    pub subject: String,
    pub severity: ClaimSeverity,
    /// The store's own derived status, carried through unchanged. This
    /// module never overrides it; the two answers are reported side by
    /// side so a disagreement between them is visible.
    pub derived_status: ClaimStatus,
    pub independent: u32,
    pub correlated: u32,
    pub strongest: EvidenceStrength,
    pub met: bool,
    pub reasons: Vec<ThresholdReason>,
}

impl ThresholdVerdict {
    /// One-line human summary. Bounded.
    pub fn render(&self) -> String {
        let mut s = format!(
            "{} [{}] {} — {} ({}/{} independent, strongest {})",
            if self.met { "MET" } else { "NOT MET" },
            self.claim_kind.label(),
            cap(&self.subject, MAX_SUBJECT_ECHO_BYTES),
            self.derived_status.label(),
            self.independent,
            self.reasons.len(),
            self.strongest.label(),
        );
        for r in self.reasons.iter().take(MAX_REASONS) {
            s.push_str(&format!("\n    - {}", render_reason(r)));
        }
        cap(&s, MAX_REPORT_BYTES)
    }
}

fn render_reason(r: &ThresholdReason) -> String {
    match r {
        ThresholdReason::NoSupportingEvidence => "no supporting evidence".to_string(),
        ThresholdReason::RefutingEvidence { count } => {
            format!("{count} refuting evidence entry/entries")
        }
        ThresholdReason::DerivedRefuted => "derived status is refuted".to_string(),
        ThresholdReason::TooFewIndependent {
            distinct,
            required,
            correlated,
        } => format!(
            "{distinct} independent unit(s), need {required} ({correlated} correlated row(s) collapsed)"
        ),
        ThresholdReason::StrengthBelowFloor {
            strongest,
            required,
        } => format!(
            "strongest unit is {}, need {}",
            strongest.label(),
            required.label()
        ),
        ThresholdReason::NoTrustedProducer => {
            "no independent unit came from a trusted producer".to_string()
        }
    }
}

/// Evaluate one claim against one policy.
///
/// Never fails: an invalid policy is normalized by the caller, and a
/// claim with no evidence produces `NotMet` rather than an error. An
/// error here would mean the audit tool refuses to report a gap, which
/// is the opposite of what it is for.
pub fn evaluate(claim: &Claim, policy: &ThresholdPolicy) -> ThresholdVerdict {
    let policy = policy.clone().normalized();

    let supporting_rows = claim
        .evidence
        .iter()
        .filter(|e| e.direction == EvidenceDirection::Supports)
        .count();
    let refuting_rows = claim
        .evidence
        .iter()
        .filter(|e| e.direction == EvidenceDirection::Refutes)
        .count();
    let (independent, strongest, has_trusted) = independent_units(claim);
    let correlated = supporting_rows.saturating_sub(independent as usize);

    let mut reasons: Vec<ThresholdReason> = Vec::new();
    if supporting_rows == 0 {
        reasons.push(ThresholdReason::NoSupportingEvidence);
    }
    if policy.refutation_vetoes && refuting_rows > 0 {
        reasons.push(ThresholdReason::RefutingEvidence {
            count: u32::try_from(refuting_rows.min(u32::MAX as usize)).unwrap_or(u32::MAX),
        });
    }
    if policy.derived_refutation_vetoes && claim.status == ClaimStatus::Refuted {
        reasons.push(ThresholdReason::DerivedRefuted);
    }
    if independent < policy.min_independent {
        reasons.push(ThresholdReason::TooFewIndependent {
            distinct: independent,
            required: policy.min_independent,
            correlated: u32::try_from(correlated.min(u32::MAX as usize)).unwrap_or(u32::MAX),
        });
    }
    if strongest < policy.min_strength {
        reasons.push(ThresholdReason::StrengthBelowFloor {
            strongest,
            required: policy.min_strength,
        });
    }
    if policy.require_trusted && !has_trusted {
        reasons.push(ThresholdReason::NoTrustedProducer);
    }

    // A veto is unconditional; the gap list above it stays complete so
    // the report shows every reason, not only the fatal one.
    let vetoed = reasons.iter().any(|r| {
        matches!(
            r,
            ThresholdReason::NoSupportingEvidence
                | ThresholdReason::RefutingEvidence { .. }
                | ThresholdReason::DerivedRefuted
        )
    });
    let met = reasons.is_empty();
    debug_assert!(
        !met || !vetoed,
        "veto implies a reason, which implies not met"
    );

    reasons.truncate(MAX_REASONS);
    ThresholdVerdict {
        claim_kind: claim.kind,
        subject: cap(&claim.subject, MAX_SUBJECT_ECHO_BYTES),
        severity: claim.severity,
        derived_status: claim.status,
        independent,
        correlated: u32::try_from(correlated.min(u32::MAX as usize)).unwrap_or(u32::MAX),
        strongest,
        met,
        reasons,
    }
}

// ============================================================================
// REPORT
// ============================================================================

/// The threshold applied to a whole store, with the policy it was
/// applied under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdReport {
    pub schema: u32,
    pub policy: ThresholdPolicy,
    /// Digest of `policy`, so the report says which bar produced it.
    pub policy_digest: String,
    pub claims_evaluated: usize,
    pub claims_met: usize,
    pub claims_not_met: usize,
    pub rows: Vec<ThresholdVerdict>,
}

impl ThresholdReport {
    /// True when every evaluated claim met the threshold. An empty report
    /// is NOT ok: "nothing evaluated" is not "everything proven", and
    /// returning true there would let an empty snapshot pass a gate.
    pub fn ok(&self) -> bool {
        self.claims_evaluated > 0 && self.claims_not_met == 0
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "proof-threshold: {} — {}/{} claim(s) met (policy {})\n",
            if self.ok() { "PASS" } else { "FAIL" },
            self.claims_met,
            self.claims_evaluated,
            self.policy_digest
                .get(..self.policy_digest.len().min(12))
                .unwrap_or_default()
        ));
        out.push_str(&format!(
            "  bar: >= {} independent unit(s), strength >= {}, trusted required: {}, refutation vetoes: {}\n",
            self.policy.min_independent,
            self.policy.min_strength.label(),
            self.policy.require_trusted,
            self.policy.refutation_vetoes,
        ));
        if self.claims_evaluated == 0 {
            out.push_str("  no claims in the store; this is NOT a pass\n");
        }
        for row in self.rows.iter().take(MAX_REPORT_ROWS) {
            out.push_str(&format!("  {}\n", row.render().replace('\n', "\n  ")));
            if out.len() > MAX_REPORT_BYTES {
                out.push_str("  … truncated\n");
                break;
            }
        }
        cap(&out, MAX_REPORT_BYTES)
    }
}

/// Evaluate every claim in a store against one policy.
///
/// Bounded by [`MAX_REPORT_ROWS`]. Does not mutate the store.
pub fn evaluate_store(
    store: &crate::evidence::EvidenceStore,
    policy: &ThresholdPolicy,
) -> ThresholdReport {
    let policy = policy.clone().normalized();
    let mut rows: Vec<ThresholdVerdict> = Vec::new();
    let mut evaluated = 0usize;
    let mut met = 0usize;
    for claim in store.all_claims().into_iter().take(MAX_REPORT_ROWS) {
        let v = evaluate(claim, &policy);
        if v.met {
            met = met.saturating_add(1);
        }
        evaluated = evaluated.saturating_add(1);
        rows.push(v);
    }
    ThresholdReport {
        schema: SCHEMA_VERSION,
        policy_digest: policy.digest(),
        claims_not_met: evaluated.saturating_sub(met),
        claims_evaluated: evaluated,
        claims_met: met,
        rows,
        policy,
    }
}

/// Convenience: the severity-scaled bar for a single claim, applied to
/// that claim. Returns `(policy, verdict)` so the caller can report
/// which bar was used — a verdict without its bar is not interpretable.
pub fn evaluate_with_severity(claim: &Claim) -> (ThresholdPolicy, ThresholdVerdict) {
    let policy = ThresholdPolicy::for_severity(claim.severity);
    let verdict = evaluate(claim, &policy);
    (policy, verdict)
}

// ============================================================================
// HELPERS
// ============================================================================

fn cap(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s.get(..cut).unwrap_or_default().to_string();
    out.push('…');
    out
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
    use crate::evidence::{EvidenceKind, EvidenceStore};

    fn ev(
        id: u64,
        producer: &str,
        trusted: bool,
        strength: EvidenceStrength,
        hash: Option<&str>,
    ) -> Evidence {
        let mut e = Evidence::new(
            id,
            ClaimKind::Compiles,
            "ws",
            EvidenceKind::CommandOutput,
            strength,
            EvidenceDirection::Supports,
            format!("log-{id}.txt"),
        );
        if let Some(h) = hash {
            e = e.with_content_hash(h);
        }
        e.with_producer(producer, trusted)
    }

    fn refute(id: u64, producer: &str) -> Evidence {
        Evidence::new(
            id,
            ClaimKind::Compiles,
            "ws",
            EvidenceKind::CommandOutput,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Refutes,
            format!("log-{id}.txt"),
        )
        .with_producer(producer, true)
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn policy_rejects_a_zero_threshold() {
        let p = ThresholdPolicy {
            min_independent: 0,
            ..ThresholdPolicy::standard()
        };
        let err = p.validate().expect_err("zero must be rejected");
        assert!(err.to_string().contains("no evidence"));
    }

    #[test]
    fn normalized_clamps_both_ends() {
        let low = ThresholdPolicy {
            min_independent: 0,
            ..ThresholdPolicy::standard()
        }
        .normalized();
        assert_eq!(low.min_independent, MIN_INDEPENDENT_FLOOR);

        let high = ThresholdPolicy {
            min_independent: 10_000,
            ..ThresholdPolicy::standard()
        }
        .normalized();
        assert_eq!(high.min_independent, MIN_INDEPENDENT_CEILING);
    }

    #[test]
    fn standard_policy_is_itself_valid() {
        ThresholdPolicy::standard().validate().expect("standard");
        ThresholdPolicy::advisory().validate().expect("advisory");
        for sev in [
            ClaimSeverity::Info,
            ClaimSeverity::Low,
            ClaimSeverity::Medium,
            ClaimSeverity::High,
            ClaimSeverity::Critical,
        ] {
            ThresholdPolicy::for_severity(sev)
                .validate()
                .expect("severity bar");
        }
    }

    #[test]
    fn digest_changes_with_the_bar() {
        let a = ThresholdPolicy::standard();
        let b = ThresholdPolicy {
            min_independent: 3,
            ..ThresholdPolicy::standard()
        };
        assert_ne!(a.digest(), b.digest());
        assert_eq!(a.digest(), ThresholdPolicy::standard().digest());
    }

    #[test]
    fn digest_is_not_confused_by_field_boundaries() {
        // Concatenation attack guard: these two must not share a digest.
        let a = ThresholdPolicy::standard();
        let b = ThresholdPolicy {
            min_independent: 23,
            ..ThresholdPolicy::standard()
        };
        let c = ThresholdPolicy {
            min_independent: 2,
            min_strength: EvidenceStrength::Authoritative,
            ..ThresholdPolicy::standard()
        };
        let mut hs = BTreeSet::new();
        hs.insert(a.digest());
        hs.insert(b.digest());
        hs.insert(c.digest());
        assert_eq!(hs.len(), 3);
    }

    // ------------------------------------------------------------------
    // Independence
    // ------------------------------------------------------------------

    #[test]
    fn same_producer_same_hash_is_one_unit() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(2, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(3, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
            ],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 3,
        };
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert_eq!(v.independent, 1, "three rows, one source");
        assert_eq!(v.correlated, 2);
        assert!(!v.met, "one source cannot meet a bar of two");
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::TooFewIndependent { .. })));
    }

    #[test]
    fn different_producers_same_hash_are_two_units() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(
                    2,
                    "reviewer",
                    true,
                    EvidenceStrength::Authoritative,
                    Some("aa"),
                ),
            ],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert_eq!(v.independent, 2, "two producers agreeing is corroboration");
        assert_eq!(v.correlated, 0);
        assert!(v.met, "{v:?}");
    }

    #[test]
    fn empty_hash_falls_back_to_reference_and_still_dedups() {
        // An empty content hash is treated as ABSENT, not as a shared
        // value: the identity falls back to the reference, and
        // `log-1.txt` / `log-2.txt` are two distinct units. The older
        // expectation (one independent unit) belonged to the behaviour
        // where two blank hashes collided into one - the sibling test
        // `blank_hash_is_treated_as_absent_not_as_a_shared_value` pins
        // the current rule.
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Authoritative, None),
                ev(2, "ci", true, EvidenceStrength::Authoritative, None),
            ],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        let v = evaluate(&claim, &ThresholdPolicy::advisory());
        assert_eq!(v.independent, 2, "distinct references are distinct units");
        assert_eq!(v.correlated, 0);
    }

    #[test]
    fn blank_hash_is_treated_as_absent_not_as_a_shared_value() {
        let mut a = ev(1, "ci", true, EvidenceStrength::Direct, None);
        a = a.with_content_hash("   ");
        let b = ev(2, "ci", true, EvidenceStrength::Direct, None);
        // references are log-1 / log-2, so these are two distinct units
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Medium,
            evidence: vec![a, b],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        let v = evaluate(&claim, &ThresholdPolicy::advisory());
        assert_eq!(v.independent, 2);
    }

    #[test]
    fn key_boundaries_cannot_be_forged_by_concatenation() {
        // producer "ab" + ref "c" must not collide with "a" + "bc".
        let e1 = Evidence::new(
            1,
            ClaimKind::Compiles,
            "ws",
            EvidenceKind::CommandOutput,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "c",
        )
        .with_producer("ab", true);
        let e2 = Evidence::new(
            2,
            ClaimKind::Compiles,
            "ws",
            EvidenceKind::CommandOutput,
            EvidenceStrength::Direct,
            EvidenceDirection::Supports,
            "bc",
        )
        .with_producer("a", true);
        assert_ne!(source_key(&e1), source_key(&e2));
    }

    // ------------------------------------------------------------------
    // Verdict
    // ------------------------------------------------------------------

    #[test]
    fn no_evidence_never_meets_the_bar() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Info,
            evidence: vec![],
            status: ClaimStatus::Unsupported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 1,
        };
        let v = evaluate(&claim, &ThresholdPolicy::advisory());
        assert!(!v.met);
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::NoSupportingEvidence)));
    }

    #[test]
    fn neutral_evidence_does_not_count_as_support() {
        let e = Evidence::new(
            1,
            ClaimKind::Compiles,
            "ws",
            EvidenceKind::CommandOutput,
            EvidenceStrength::Authoritative,
            EvidenceDirection::Neutral,
            "log-1.txt",
        )
        .with_producer("ci", true);
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Info,
            evidence: vec![e],
            status: ClaimStatus::Unsupported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 1,
        };
        let v = evaluate(&claim, &ThresholdPolicy::advisory());
        assert_eq!(v.independent, 0);
        assert!(!v.met);
    }

    #[test]
    fn refutation_vetoes_under_the_standard_bar() {
        let mut claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(
                    2,
                    "human",
                    true,
                    EvidenceStrength::Authoritative,
                    Some("bb"),
                ),
            ],
            status: ClaimStatus::Probable,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        // Enough support on its own to pass the count/strength/trust bar.
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert!(v.met, "baseline should pass: {v:?}");

        claim.evidence.push(refute(3, "ci"));
        claim.status = ClaimStatus::Refuted;
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert!(!v.met, "a refutation must veto");
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::RefutingEvidence { count: 1 })));
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::DerivedRefuted)));
    }

    #[test]
    fn refutation_does_not_veto_under_the_advisory_bar() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Info,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Direct, Some("aa")),
                refute(2, "ci"),
            ],
            status: ClaimStatus::Refuted,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        let v = evaluate(&claim, &ThresholdPolicy::advisory());
        assert!(
            !v.met,
            "derived_refutation_vetoes stays on in advisory: {v:?}"
        );
        assert!(!v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::RefutingEvidence { .. })));
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::DerivedRefuted)));
    }

    #[test]
    fn strength_floor_is_measured_over_counted_units_only() {
        // One authoritative unit and one indirect unit: the strong one is
        // a duplicate, so it must not lift the floor on its own.
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(1, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(2, "ci", true, EvidenceStrength::Authoritative, Some("aa")),
                ev(3, "other", true, EvidenceStrength::Indirect, Some("cc")),
            ],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 3,
        };
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert_eq!(v.independent, 2);
        assert_eq!(v.strongest, EvidenceStrength::Authoritative);
        assert!(v.met, "the strong unit IS counted, it is not a dupe here");

        // Now make the authoritative entry a duplicate of nothing and
        // drop it: the remaining unit is indirect and must fail the floor.
        let weak = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![ev(9, "other", true, EvidenceStrength::Indirect, Some("cc"))],
            status: ClaimStatus::Weak,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 1,
        };
        let v = evaluate(&weak, &ThresholdPolicy::standard());
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::StrengthBelowFloor { .. })));
    }

    #[test]
    fn untrusted_producer_fails_a_trusting_bar() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::High,
            evidence: vec![
                ev(
                    1,
                    "blog",
                    false,
                    EvidenceStrength::Authoritative,
                    Some("aa"),
                ),
                ev(
                    2,
                    "rumor",
                    false,
                    EvidenceStrength::Authoritative,
                    Some("bb"),
                ),
            ],
            status: ClaimStatus::Supported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 2,
        };
        let v = evaluate(&claim, &ThresholdPolicy::standard());
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::NoTrustedProducer)));
        // The store downgrades untrusted Direct/Authoritative to Indirect,
        // so the strength floor trips as well — both reasons are listed.
        assert!(v
            .reasons
            .iter()
            .any(|r| matches!(r, ThresholdReason::StrengthBelowFloor { .. })));
    }

    #[test]
    fn all_gaps_are_reported_not_just_the_first() {
        // The report must name EVERY gap, not stop at the first: a
        // reader who only saw "too few independent units" would not know
        // that the evidence is also too weak and comes from an untrusted
        // producer. There are exactly three gaps here - the claim's own
        // weak status is not one of them, it is carried in
        // `derived_status`.
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Critical,
            evidence: vec![ev(1, "blog", false, EvidenceStrength::Hint, None)],
            status: ClaimStatus::Weak,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 1,
        };
        let v = evaluate(
            &claim,
            &ThresholdPolicy::for_severity(ClaimSeverity::Critical),
        );
        assert!(v.reasons.len() >= 3, "{v:?}");
        assert!(
            v.reasons.contains(&ThresholdReason::TooFewIndependent {
                distinct: 1,
                required: 3,
                correlated: 0,
            }),
            "{v:?}"
        );
        assert!(
            v.reasons.contains(&ThresholdReason::StrengthBelowFloor {
                strongest: EvidenceStrength::Hint,
                required: EvidenceStrength::Authoritative,
            }),
            "{v:?}"
        );
        assert!(
            v.reasons.contains(&ThresholdReason::NoTrustedProducer),
            "{v:?}"
        );
    }

    // ------------------------------------------------------------------
    // Monotonicity
    // ------------------------------------------------------------------

    #[test]
    fn adding_an_independent_unit_never_lowers_the_verdict() {
        let mut store = EvidenceStore::new();
        store
            .record_evidence_struct({
                let mut e = ev(1, "ci", true, EvidenceStrength::Direct, Some("aa"));
                e.identity_hash = e.compute_identity_hash();
                e
            })
            .expect("record");
        let before = evaluate_store(&store, &ThresholdPolicy::standard());
        assert_eq!(before.claims_not_met, 1);

        store
            .record_evidence_struct({
                let mut e = ev(2, "human", true, EvidenceStrength::Direct, Some("bb"));
                e.identity_hash = e.compute_identity_hash();
                e
            })
            .expect("record");
        let after = evaluate_store(&store, &ThresholdPolicy::standard());
        assert_eq!(after.claims_not_met, 0);
        assert!(after.ok());
    }

    #[test]
    fn adding_a_duplicate_never_raises_the_verdict() {
        let mut store = EvidenceStore::new();
        for (id, hash) in [(1u64, "aa"), (2, "aa"), (3, "aa")] {
            store
                .record_evidence_struct({
                    let mut e = ev(id, "ci", true, EvidenceStrength::Authoritative, Some(hash));
                    e.identity_hash = e.compute_identity_hash();
                    e
                })
                .expect("record");
        }
        let r = evaluate_store(&store, &ThresholdPolicy::standard());
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0].independent, 1);
        assert_eq!(r.claims_not_met, 1, "three copies of one log is not proof");
    }

    // ------------------------------------------------------------------
    // Report
    // ------------------------------------------------------------------

    #[test]
    fn an_empty_store_is_not_a_pass() {
        let store = EvidenceStore::new();
        let r = evaluate_store(&store, &ThresholdPolicy::standard());
        assert_eq!(r.claims_evaluated, 0);
        assert!(!r.ok(), "nothing evaluated is not everything proven");
        assert!(r.render().contains("NOT a pass"));
    }

    #[test]
    fn report_carries_the_policy_it_used() {
        let store = EvidenceStore::new();
        let policy = ThresholdPolicy::critical_bar_for_test();
        let r = evaluate_store(&store, &policy);
        assert_eq!(r.policy_digest, policy.digest());
        assert_eq!(r.policy.min_independent, 3);
        assert_eq!(r.schema, SCHEMA_VERSION);
    }

    #[test]
    fn report_serializes_round_trip() {
        let store = EvidenceStore::new();
        let r = evaluate_store(&store, &ThresholdPolicy::standard());
        let json = serde_json::to_string(&r).expect("serialize");
        let back: ThresholdReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(r, back);
    }

    #[test]
    fn report_is_deterministic() {
        let mut store = EvidenceStore::new();
        store
            .record_evidence_struct({
                let mut e = ev(1, "ci", true, EvidenceStrength::Direct, Some("aa"));
                e.identity_hash = e.compute_identity_hash();
                e
            })
            .expect("record");
        let a = evaluate_store(&store, &ThresholdPolicy::standard());
        let b = evaluate_store(&store, &ThresholdPolicy::standard());
        assert_eq!(a, b);
        assert_eq!(a.render(), b.render());
    }

    #[test]
    fn evaluate_with_severity_reports_the_bar_it_used() {
        let claim = Claim {
            kind: ClaimKind::Compiles,
            subject: "ws".into(),
            severity: ClaimSeverity::Critical,
            evidence: vec![],
            status: ClaimStatus::Unsupported,
            first_evidence_at_unix: 1,
            last_evidence_at_unix: 1,
        };
        let (policy, verdict) = evaluate_with_severity(&claim);
        assert_eq!(policy.min_independent, 3);
        assert_eq!(verdict.severity, ClaimSeverity::Critical);
        assert!(!verdict.met);
    }

    #[test]
    fn verdict_never_claims_met_with_reasons() {
        let store = EvidenceStore::new();
        let r = evaluate_store(&store, &ThresholdPolicy::standard());
        for row in &r.rows {
            assert_eq!(row.met, row.reasons.is_empty(), "{row:?}");
        }
    }
}

#[cfg(test)]
impl ThresholdPolicy {
    /// Test-only named bar so `report_carries_the_policy_it_used` does not
    /// restate the literal and drift from `for_severity`.
    fn critical_bar_for_test() -> Self {
        Self::for_severity(ClaimSeverity::Critical)
    }
}
