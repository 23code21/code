// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Autonomy Quality — a reproducible, transparent measurement.
//
// This module implements the composite metric defined in §24 of the
// Sovereign roadmap. Its purpose is not to make Milo look better.
// Its purpose is to make the system's autonomy *measurable*, so that
// a regression is caught, an improvement is provable, and a claim is
// supported by arithmetic rather than rhetoric.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every score is a pure function of a bounded numeric
//      observation. The formula is documented at the definition
//      site, not inferred from the output.
//   3. A dimension with no observation reports `None`, not `0`. A
//      missing measurement is not a bad score; it is a missing
//      measurement.
//   4. The composite refuses to compute when a required dimension
//      is missing. It does not silently substitute a default.
//   5. The weights are declared, sum to 1.0, and are visible in the
//      report. A caller can recompute the composite by hand.
//   6. The report is content-addressed. Two runs with the same
//      observations produce the same fingerprint.
//   7. Every score is bounded in `[0, 1]`. A value outside that
//      range is a bug in the scoring function, not a rounding
//      concern, and is clamped with a recorded warning.
//   8. The module does not read the network, the filesystem, or a
//      subprocess. It is a pure calculation.
//   9. Observations are validated at construction: fractional
//      dimensions (`Correctness`, `Reliability`, `Recovery`,
//      `EvidenceQuality`) must lie in `[0, 1]`; every other
//      dimension must be non-negative. A caller that provides an
//      out-of-range value gets a typed error, not a silent clamp.
//  10. Every variable-length field that contributes to the
//      fingerprint is length-prefixed. Two distinct observations
//      cannot collide by concatenation.
//  11. **A score is always a finite f64 in `[0, 1]`.** `NaN` and
//      infinity are normalized to `0.0` and flagged as clamped.
//      `weighted_average` treats any non-finite score defensively
//      (as `0.0`) so a future scoring-function regression cannot
//      poison the composite.
//  12. **`verify()` validates the report's well-formedness before
//      trusting the fingerprint.** A report with a NaN score, an
//      out-of-range weight, or a mismatched key cannot pass
//      verification by matching its own (recomputed) hash.
//  13. **Every required dimension must carry a non-zero weight.**
//      A required dimension with weight `0.0` makes the strict-mode
//      requirement unenforceable; the configuration is refused at
//      validation time.
//  14. **A composite with no weighted contribution is `None`, not
//      `Some(0.0)`.** Reporting a numeric zero when nothing was
//      measured is misleading; `None` is honest.
//
// The dimensions are:
//
//   * Correctness          — did the pipeline produce the intended
//                            artifact and pass its tests?
//   * Reliability          — how often did the pipeline succeed
//                            across multiple runs?
//   * Security             — did the Phase-1 exit gate pass?
//   * Independence         — how much human intervention was
//                            required?
//   * Recovery             — when a failure occurred, did the
//                            pipeline recover?
//   * EvidenceQuality      — how complete is the evidence chain?
//   * LongHorizonStability — did the pipeline remain coherent over
//                            a long run?
//   * Efficiency           — tokens and wall-clock per successful
//                            artifact, relative to a declared
//                            reference.
//   * Cost                 — micro-USD per successful artifact,
//                            relative to a declared reference.
//   * HumanIntervention    — the inverse of Independence, presented
//                            as its own number so a caller can
//                            report it separately.
//
// Every formula is monotone in the direction a reasonable engineer
// would expect: a higher input yields a higher score, or a higher
// input yields a lower score, never a non-monotone curve that a
// reader has to reverse-engineer.
//
// THE COMPOSITE:
//
//     AQ = Σ (weight_i × score_i) / Σ (weight_i)
//
// where the sum is over dimensions that have an observation *and*
// carry a strictly positive weight. A dimension with weight `0.0`
// contributes nothing to either the numerator or the denominator.
// If no dimension contributes, the composite is `None`.
//
// This is a weighted average, not a magic number. A caller can
// reproduce it with a calculator given the weights and the scores
// the report prints.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (NaN propagation, critical): `sanitize_score` now
//     normalizes NaN to `0.0`.** The previous revision computed
//     `(clamped - raw).abs() > f64::EPSILON` to detect clamping.
//     For `raw = NaN`, `clamped` is also NaN (because
//     `f64::clamp` propagates NaN), the subtraction yields NaN,
//     and `NaN > EPSILON` is `false` — so a NaN score was
//     recorded with `was_clamped = false`. That NaN then poisoned
//     `weighted_average` (NaN × weight = NaN, NaN + NaN = NaN),
//     producing a NaN composite that serialized to JSON `null`
//     and failed to deserialize. The fix routes every raw score
//     through `sanitize_score`, which explicitly checks
//     `is_nan()`, clamps to `0.0`, and flags the result.
//
//   * **FIXED (misleading zero composite, moderate):
//     `weighted_average` returns `Option<f64>`.** The previous
//     revision returned `0.0` when the denominator was near zero,
//     so a report whose only observation carried weight `0.0`
//     (e.g. `HumanIntervention`) produced `composite =
//     Some(0.0)`. A reader saw "composite: 0.0" and could not
//     distinguish "the system scored zero" from "nothing was
//     measured". The function now returns `None` in that case,
//     and `build_report` propagates the `None`.
//
//   * **FIXED (fingerprint collision, moderate):
//     `compute_fingerprint` now distinguishes "weight present" from
//     "weight absent".** The previous revision used
//     `unwrap_or(0.0)`, so a report with `Correctness = 0.0`
//     explicitly set and a report with `Correctness` missing from
//     the weight map hashed identically. The fix writes a
//     presence/absence marker before the weight bytes and
//     normalizes `-0.0` to `+0.0` so serialization round-trips
//     produce stable fingerprints.
//
//   * **FIXED (unenforceable requirement, moderate): a required
//     dimension with weight `0.0` is now refused by
//     `AutonomyWeights::validate`.** The previous revision allowed
//     `Independence = 0.0`, which meant strict mode still demanded
//     an observation for Independence while the composite ignored
//     its score entirely. The check refuses the configuration.
//
//   * **FIXED (verify bypass, moderate): `verify()` now calls
//     `validate()` first.** The previous revision only compared
//     the fingerprint. A report with a NaN score (whose bit
//     pattern is deterministic) would verify against its own
//     recomputed hash. The new `validate()` catches every
//     well-formedness defect before the fingerprint check, so a
//     malformed report cannot pass verification.
//
//   * **FIXED (documentation drift): the `build_report` doc no
//     longer claims `warnings.len()` is "exactly `MAX_WARNINGS`".**
//     The bound is `at most`; the marker is only appended when
//     truncation actually occurred.
//
//   * **ADDED: `AutonomyQualityReport::validate`.** A public
//     well-formedness check for a report, callable after
//     deserialization.
//
//   * **ADDED: regression tests.**
//     `sanitize_score_normalizes_nan`,
//     `sanitize_score_clamps_out_of_range`,
//     `sanitize_score_passes_in_range`,
//     `weighted_average_returns_none_for_zero_weight`,
//     `weighted_average_defends_against_non_finite_scores`,
//     `fingerprint_distinguishes_missing_from_zero_weight`,
//     `fingerprint_normalizes_negative_zero_weight`,
//     `weights_reject_required_dimension_with_zero_weight`,
//     `verify_rejects_non_finite_score`,
//     `verify_rejects_out_of_range_weight`,
//     `report_validate_accepts_well_formed`,
//     `report_non_strict_no_observations_has_no_composite`.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum length of a justification string.
pub const MAX_JUSTIFICATION_BYTES: usize = 1_024;

/// Maximum length of a note attached to an observation.
pub const MAX_NOTE_BYTES: usize = 512;

/// Maximum length of a unit label.
pub const MAX_UNIT_BYTES: usize = 32;

/// Maximum number of warnings retained in a report.
pub const MAX_WARNINGS: usize = 32;

/// Maximum length of a warning message.
pub const MAX_WARNING_BYTES: usize = 512;

/// A tolerance for the weight sum. Weights must sum to 1.0 within
/// this tolerance, or construction fails. The tolerance exists so a
/// caller can declare weights as 0.15, 0.15, 0.15, ... and not fight
/// floating-point addition.
pub const WEIGHT_SUM_TOLERANCE: f64 = 1e-9;

// ============================================================================
// DIMENSION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyDimension {
    /// Did the pipeline produce the intended artifact and pass its
    /// tests?
    Correctness,
    /// How often did the pipeline succeed across multiple runs?
    Reliability,
    /// Did the Phase-1 exit gate pass?
    Security,
    /// How much human intervention was required?
    Independence,
    /// When a failure occurred, did the pipeline recover?
    Recovery,
    /// How complete is the evidence chain?
    EvidenceQuality,
    /// Did the pipeline remain coherent over a long run?
    LongHorizonStability,
    /// Tokens and wall-clock per successful artifact, relative to a
    /// declared reference.
    Efficiency,
    /// Micro-USD per successful artifact, relative to a declared
    /// reference.
    Cost,
    /// The inverse of Independence. Presented as its own dimension
    /// so a caller can report it separately without a
    /// subtraction.
    HumanIntervention,
}

impl AutonomyDimension {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Correctness => "correctness",
            Self::Reliability => "reliability",
            Self::Security => "security",
            Self::Independence => "independence",
            Self::Recovery => "recovery",
            Self::EvidenceQuality => "evidence_quality",
            Self::LongHorizonStability => "long_horizon_stability",
            Self::Efficiency => "efficiency",
            Self::Cost => "cost",
            Self::HumanIntervention => "human_intervention",
        }
    }

    /// Every dimension, in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::Correctness,
            Self::Reliability,
            Self::Security,
            Self::Independence,
            Self::Recovery,
            Self::EvidenceQuality,
            Self::LongHorizonStability,
            Self::Efficiency,
            Self::Cost,
            Self::HumanIntervention,
        ]
    }

    /// Whether the dimension is required for a strict composite. A
    /// dimension is required when its absence would make the
    /// composite meaningless: correctness, security, evidence
    /// quality, and independence.
    pub fn is_required(&self) -> bool {
        matches!(
            self,
            Self::Correctness | Self::Security | Self::EvidenceQuality | Self::Independence
        )
    }

    /// Whether the dimension's raw value is a fraction in `[0, 1]`.
    ///
    /// The four fraction dimensions are the ones whose scoring
    /// function is the identity map (`Correctness`, `Reliability`,
    /// `Recovery`, `EvidenceQuality`). Every other dimension accepts
    /// a non-negative count or rate.
    pub fn is_fraction(&self) -> bool {
        matches!(
            self,
            Self::Correctness | Self::Reliability | Self::Recovery | Self::EvidenceQuality
        )
    }
}

// ============================================================================
// OBSERVATION
// ============================================================================

/// A raw numeric measurement. Every observation carries its unit and
/// a short note so a reader knows what the number means.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutonomyObservation {
    /// The dimension the observation belongs to.
    pub dimension: AutonomyDimension,
    /// The raw value. Its meaning is defined by the scoring function
    /// for the dimension.
    pub value: f64,
    /// A short unit label ("fraction", "millis", "tokens", "count").
    pub unit: String,
    /// A short human-readable note describing what was measured.
    pub note: String,
    /// How many samples contributed to the value. `1` for a single
    /// measurement; higher for an average.
    pub sample_count: u32,
}

impl AutonomyObservation {
    pub fn new(
        dimension: AutonomyDimension,
        value: f64,
        unit: impl Into<String>,
        note: impl Into<String>,
    ) -> Result<Self> {
        if !value.is_finite() {
            return Err(anyhow!(
                "observation for '{}' has a non-finite value",
                dimension.label()
            ));
        }
        // Range validation. Fraction dimensions must lie in [0, 1];
        // every other dimension must be non-negative. The previous
        // revision accepted any finite value and silently clamped
        // the resulting score, which let a caller report a perfect
        // score from an out-of-range observation.
        if dimension.is_fraction() {
            if value < 0.0 || value > 1.0 {
                return Err(anyhow!(
                    "observation for '{}' must be a fraction in [0, 1], got {value}",
                    dimension.label()
                ));
            }
        } else if value < 0.0 {
            return Err(anyhow!(
                "observation for '{}' must be non-negative, got {value}",
                dimension.label()
            ));
        }
        let unit = truncate_string(unit.into(), MAX_UNIT_BYTES);
        if unit.is_empty() {
            return Err(anyhow!(
                "observation for '{}' has an empty unit",
                dimension.label()
            ));
        }
        let note = truncate_string(note.into(), MAX_NOTE_BYTES);
        Ok(Self {
            dimension,
            value,
            unit,
            note,
            sample_count: 1,
        })
    }

    pub fn with_samples(mut self, n: u32) -> Self {
        self.sample_count = n.max(1);
        self
    }
}

// ============================================================================
// SCORE SANITIZATION
// ============================================================================

/// Sanitize a raw score into `[0, 1]`, returning the clamped value
/// and whether clamping occurred.
///
/// **The NaN case is the load-bearing one.** `f64::clamp` propagates
/// NaN unchanged — every comparison against NaN is `false`, so the
/// method returns `self`. A naive clamp-then-diff detector
/// (`(clamped - raw).abs() > EPSILON`) therefore misses NaN
/// entirely, because `NaN - NaN` is `NaN` and `NaN > EPSILON` is
/// `false`. This function checks `is_nan()` explicitly, normalizes
/// to `0.0`, and flags the result as clamped.
///
/// A NaN score is a bug in the scoring function. The contract says a
/// bug is clamped *and* surfaced; `0.0` is the conservative choice
/// (a scoring function that produced nothing useful cannot claim a
/// high score).
fn sanitize_score(raw: f64) -> (f64, bool) {
    if raw.is_nan() {
        (0.0, true)
    } else if raw < 0.0 {
        (0.0, true)
    } else if raw > 1.0 {
        (1.0, true)
    } else {
        (raw, false)
    }
}

// ============================================================================
// SCORE
// ============================================================================

/// A scored dimension: a value in `[0, 1]` plus the justification.
///
/// The justification is mandatory. A score with no justification is
/// a number without a story, which is exactly what this module is
/// designed to prevent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DimensionScore {
    pub dimension: AutonomyDimension,
    /// The score, in `[0, 1]`. Always finite. Never NaN.
    pub score: f64,
    /// A one-line human-readable explanation of the score.
    pub justification: String,
    /// The observation the score was derived from.
    pub observation: AutonomyObservation,
    /// True when the score was clamped from an out-of-range (or
    /// non-finite) raw value. A clamped score is a signal that the
    /// caller's scoring function produced something outside `[0, 1]`,
    /// which the design contract calls a bug. `build_report` records
    /// a warning for every clamped dimension.
    ///
    /// `#[serde(default)]` keeps backward compatibility: a score
    /// serialized before this field existed deserializes with
    /// `was_clamped = false`.
    #[serde(default)]
    pub was_clamped: bool,
}

impl DimensionScore {
    /// Build a score from a raw, pre-sanitization value. The value
    /// is routed through `sanitize_score`, so a NaN, an infinity, or
    /// an out-of-range value cannot escape this constructor.
    fn new(
        dimension: AutonomyDimension,
        raw_score: f64,
        justification: String,
        observation: AutonomyObservation,
    ) -> Self {
        let (score, was_clamped) = sanitize_score(raw_score);
        Self {
            dimension,
            score,
            was_clamped,
            justification: truncate_string(justification, MAX_JUSTIFICATION_BYTES),
            observation,
        }
    }
}

// ============================================================================
// SCORING FUNCTIONS
// ============================================================================
//
// Each scoring function is a pure, monotone map from a raw
// observation to a score in `[0, 1]`. The formula is documented at
// the definition.
//
// A caller that wants a different formula supplies their own
// `AutonomyQualityConfig` with a different weight map. The formulas
// themselves are the module's declared policy; changing them is a
// code change, not a configuration change.

/// Compute a `DimensionScore` for a single observation.
///
/// Returns `Err` when the dimension has no scoring rule, or when the
/// unit for a structured dimension is malformed.
pub fn score_dimension(obs: &AutonomyObservation) -> Result<DimensionScore> {
    use AutonomyDimension::*;
    let v = obs.value;
    let (raw, justification) = match obs.dimension {
        // Correctness: `value` is a fraction in [0, 1] of
        // successful artifacts out of attempted artifacts.
        // Score = value.
        Correctness => (
            v,
            format!(
                "correctness is the fraction of successful artifacts ({}); raw value {:.4}",
                obs.note, v
            ),
        ),
        // Reliability: `value` is a fraction in [0, 1] of runs that
        // did not terminate in failure. Score = value.
        Reliability => (
            v,
            format!(
                "reliability is the fraction of non-failed runs ({}); raw value {:.4}",
                obs.note, v
            ),
        ),
        // Security: `value` is the number of Phase-1 exit-gate
        // suites that passed. The maximum is declared in the
        // observation's unit as the expected total. The score is
        // `value / expected`, clamped.
        Security => {
            let expected = parse_expected_from_unit(&obs.unit).ok_or_else(|| {
                anyhow!(
                    "security observation unit must be of the form `of N`, got '{}'",
                    obs.unit
                )
            })?;
            let score = if expected == 0.0 {
                0.0
            } else {
                v / expected
            };
            (
                score,
                format!(
                    "security is {v:.0} of {expected:.0} Phase-1 suites passed ({})",
                    obs.note
                ),
            )
        }
        // Independence: `value` is the number of human interventions
        // required. Score = 1 / (1 + value). A run that needed zero
        // interventions scores 1.0; a run that needed one scores
        // 0.5; a run that needed ten scores ~0.091.
        Independence => {
            let score = 1.0 / (1.0 + v.max(0.0));
            (
                score,
                format!(
                    "independence is 1/(1+interventions); {:.0} intervention(s) ({})",
                    v, obs.note
                ),
            )
        }
        // Recovery: `value` is a fraction in [0, 1] of failures that
        // the pipeline recovered from. Score = value.
        Recovery => (
            v,
            format!(
                "recovery is the fraction of failures that were resolved ({}); raw value {:.4}",
                obs.note, v
            ),
        ),
        // Evidence quality: `value` is a fraction in [0, 1] of
        // stages that produced a non-empty artifact. Score = value.
        EvidenceQuality => (
            v,
            format!(
                "evidence quality is the fraction of stages with a non-empty artifact ({}); raw value {:.4}",
                obs.note, v
            ),
        ),
        // Long-horizon stability: `value` is the number of stages
        // the pipeline completed before losing coherence. The
        // expected maximum is declared in the unit as "of N".
        LongHorizonStability => {
            let expected = parse_expected_from_unit(&obs.unit).ok_or_else(|| {
                anyhow!(
                    "long_horizon_stability observation unit must be of the form `of N`, got '{}'",
                    obs.unit
                )
            })?;
            let score = if expected == 0.0 {
                0.0
            } else {
                v / expected
            };
            (
                score,
                format!(
                    "long-horizon stability is {v:.0} of {expected:.0} stages completed ({})",
                    obs.note
                ),
            )
        }
        // Efficiency: `value` is tokens per successful artifact.
        // Score = reference / max(value, reference). A run at or
        // below the reference scores 1.0; a run at twice the
        // reference scores 0.5.
        //
        // The reference is declared in the observation's unit as
        // "tokens/artifact=REF".
        Efficiency => {
            let reference = parse_reference_from_unit(&obs.unit, "tokens/artifact=")
                .ok_or_else(|| {
                    anyhow!(
                        "efficiency observation unit must be `tokens/artifact=REF`, got '{}'",
                        obs.unit
                    )
                })?;
            let score = if v <= 0.0 {
                1.0
            } else if reference <= 0.0 {
                0.0
            } else {
                // Capped at 1.0 IN the formula, not by the sanitizer:
                // beating the reference is a perfect score, not an
                // out-of-range value. Sanitizer-clamping would flag
                // `was_clamped` and misreport excellence as overflow.
                (reference / v).min(1.0)
            };
            (
                score,
                format!(
                    "efficiency is reference/value; reference {reference:.0}, actual {v:.0} ({})",
                    obs.note
                ),
            )
        }
        // Cost: `value` is micro-USD per successful artifact. Same
        // formula as efficiency.
        Cost => {
            let reference = parse_reference_from_unit(&obs.unit, "micros/artifact=")
                .ok_or_else(|| {
                    anyhow!(
                        "cost observation unit must be `micros/artifact=REF`, got '{}'",
                        obs.unit
                    )
                })?;
            let score = if v <= 0.0 {
                1.0
            } else if reference <= 0.0 {
                0.0
            } else {
                (reference / v).min(1.0)
            };
            (
                score,
                format!(
                    "cost is reference/value; reference {reference:.0}µ$, actual {v:.0}µ$ ({})",
                    obs.note
                ),
            )
        }
        // Human intervention: `value` is the number of interventions
        // as its own number. Score = 1 / (1 + value), identical to
        // Independence but presented separately.
        HumanIntervention => {
            let score = 1.0 / (1.0 + v.max(0.0));
            (
                score,
                format!(
                    "human intervention score is 1/(1+interventions); {:.0} intervention(s) ({})",
                    v, obs.note
                ),
            )
        }
    };
    Ok(DimensionScore::new(
        obs.dimension,
        raw,
        justification,
        obs.clone(),
    ))
}

/// Parse a unit of the form `"of N"` and return `N`.
fn parse_expected_from_unit(unit: &str) -> Option<f64> {
    let trimmed = unit.trim();
    let rest = trimmed.strip_prefix("of ")?;
    rest.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
}

/// Parse a unit of the form `"<prefix>REF"` and return `REF`.
fn parse_reference_from_unit(unit: &str, prefix: &str) -> Option<f64> {
    let trimmed = unit.trim();
    let rest = trimmed.strip_prefix(prefix)?;
    rest.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
}

// ============================================================================
// WEIGHTS
// ============================================================================

/// The declared weight of every dimension. The weights sum to 1.0
/// (within `WEIGHT_SUM_TOLERANCE`) and are visible in the report.
///
/// A caller who wants a different weighting supplies a different
/// `AutonomyQualityConfig`. The default below reflects the priority
/// declared in the Sovereign roadmap §29:
/// `CORRECTNESS > SECURITY > RELIABILITY > LATENCY > COST`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutonomyWeights {
    pub weights: BTreeMap<AutonomyDimension, f64>,
}

impl Default for AutonomyWeights {
    fn default() -> Self {
        let mut weights: BTreeMap<AutonomyDimension, f64> = BTreeMap::new();
        // Correctness and Security are the two load-bearing
        // dimensions. Together they carry half the weight.
        weights.insert(AutonomyDimension::Correctness, 0.25);
        weights.insert(AutonomyDimension::Security, 0.25);
        // Reliability and Evidence Quality follow.
        weights.insert(AutonomyDimension::Reliability, 0.15);
        weights.insert(AutonomyDimension::EvidenceQuality, 0.10);
        // Independence and Recovery matter but are secondary.
        weights.insert(AutonomyDimension::Independence, 0.05);
        weights.insert(AutonomyDimension::Recovery, 0.05);
        // Long-horizon stability carries the same weight as the
        // other secondary dimensions.
        weights.insert(AutonomyDimension::LongHorizonStability, 0.05);
        // Efficiency and Cost carry the remaining weight.
        weights.insert(AutonomyDimension::Efficiency, 0.05);
        weights.insert(AutonomyDimension::Cost, 0.05);
        // Human Intervention is a *reporting* dimension: it is
        // shown but not weighted, because it is mathematically
        // redundant with Independence. It is explicitly not
        // `is_required()`, so a zero weight here is legal.
        weights.insert(AutonomyDimension::HumanIntervention, 0.0);
        Self { weights }
    }
}

impl AutonomyWeights {
    /// Sum of all weights. Finite if every weight is finite;
    /// `validate()` rejects non-finite weights before this is
    /// called in production.
    pub fn sum(&self) -> f64 {
        self.weights.values().copied().sum()
    }

    /// Validate: every dimension must have an entry; the sum must be
    /// 1.0 (within tolerance); every weight must be in `[0, 1]`;
    /// every *required* dimension must have a non-zero weight.
    ///
    /// **The required-dimension check is load-bearing.** A required
    /// dimension with weight `0.0` makes strict mode unenforceable:
    /// the observation is mandated, but the score does not affect
    /// the composite. A configuration that requests enforcement it
    /// cannot deliver is refused.
    ///
    /// `HumanIntervention` is not required, so its documented zero
    /// weight is legal.
    pub fn validate(&self) -> Result<()> {
        for d in AutonomyDimension::all() {
            if !self.weights.contains_key(d) {
                return Err(anyhow!(
                    "weights are missing an entry for dimension '{}'",
                    d.label()
                ));
            }
            let w = self.weights[d];
            if !w.is_finite() || w < 0.0 || w > 1.0 {
                return Err(anyhow!(
                    "weight for '{}' is out of range [0, 1]: {w}",
                    d.label()
                ));
            }
            if d.is_required() && w == 0.0 {
                return Err(anyhow!(
                    "required dimension '{}' must have a non-zero weight \
                     (got 0.0); strict-mode enforcement would be \
                     unenforceable",
                    d.label()
                ));
            }
        }
        let sum = self.sum();
        if !sum.is_finite() {
            return Err(anyhow!("weight sum is not finite: {sum}"));
        }
        if (sum - 1.0).abs() > WEIGHT_SUM_TOLERANCE {
            return Err(anyhow!(
                "weights must sum to 1.0 (within {WEIGHT_SUM_TOLERANCE}); got {sum}"
            ));
        }
        Ok(())
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct AutonomyQualityConfig {
    pub weights: AutonomyWeights,
    /// When `true`, every required dimension must have an
    /// observation, or the composite is refused.
    pub strict: bool,
}

impl Default for AutonomyQualityConfig {
    fn default() -> Self {
        Self {
            weights: AutonomyWeights::default(),
            strict: true,
        }
    }
}

impl AutonomyQualityConfig {
    pub fn with_weights(mut self, w: AutonomyWeights) -> Self {
        self.weights = w;
        self
    }

    pub fn with_strict(mut self, on: bool) -> Self {
        self.strict = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        self.weights.validate()
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomyQualityReport {
    pub schema: u32,
    pub generated_at_unix: i64,
    /// The scores, keyed by dimension. A dimension that received no
    /// observation is absent from the map. That absence is
    /// information; it is not a zero score.
    pub scores: BTreeMap<AutonomyDimension, DimensionScore>,
    /// Every dimension the caller requested but did not supply. A
    /// caller can print this list to see what is unmeasured.
    pub missing_dimensions: Vec<AutonomyDimension>,
    /// The composite in `[0, 1]`, or `None` when a required
    /// dimension is missing in strict mode, or when no observed
    /// dimension carried a strictly positive weight.
    pub composite: Option<f64>,
    /// The weights used to compute the composite. Present even when
    /// the composite is `None`, so a reader can see what was
    /// requested.
    pub weights: BTreeMap<AutonomyDimension, f64>,
    /// Every warning generated during scoring.
    pub warnings: Vec<String>,
    /// Content-addressed fingerprint over every observation and
    /// every weight.
    pub fingerprint: String,
}

impl AutonomyQualityReport {
    /// Validate the report's well-formedness. Call this after
    /// deserializing a report from untrusted storage, before trusting
    /// any field.
    ///
    /// The check covers:
    ///   * the schema version,
    ///   * every score key matches its value's dimension,
    ///   * every score is finite and in `[0, 1]`,
    ///   * the composite (when present) is finite and in `[0, 1]`,
    ///   * every weight is finite and in `[0, 1]`,
    ///   * every warning is within `MAX_WARNING_BYTES`,
    ///   * `missing_dimensions` is exactly the set of dimensions
    ///     absent from `scores`.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        for (d, s) in &self.scores {
            if *d != s.dimension {
                return Err(anyhow!(
                    "score key '{}' does not match the score's own \
                     dimension '{}'",
                    d.label(),
                    s.dimension.label()
                ));
            }
            if !s.score.is_finite() {
                return Err(anyhow!(
                    "score for '{}' is not finite: {}",
                    d.label(),
                    s.score
                ));
            }
            if !(0.0..=1.0).contains(&s.score) {
                return Err(anyhow!(
                    "score for '{}' is outside [0, 1]: {}",
                    d.label(),
                    s.score
                ));
            }
        }
        if let Some(c) = self.composite {
            if !c.is_finite() {
                return Err(anyhow!("composite is not finite: {c}"));
            }
            if !(0.0..=1.0).contains(&c) {
                return Err(anyhow!("composite is outside [0, 1]: {c}"));
            }
        }
        for (d, w) in &self.weights {
            if !w.is_finite() {
                return Err(anyhow!("weight for '{}' is not finite: {w}", d.label()));
            }
            if !(0.0..=1.0).contains(w) {
                return Err(anyhow!("weight for '{}' is outside [0, 1]: {w}", d.label()));
            }
        }
        // Completeness: every dimension must have a weight entry. A
        // report with a silently dropped weight would compute (and
        // fingerprint) a different composite than a complete one
        // while looking equally valid. `build_report` always writes
        // the full map, so only tampering trips this.
        for d in AutonomyDimension::all() {
            if !self.weights.contains_key(d) {
                return Err(anyhow!(
                    "weight map is missing an entry for dimension '{}'",
                    d.label()
                ));
            }
        }
        // `missing_dimensions` must be exactly the complement of the
        // score keys. A caller who manually edits the list would
        // otherwise see a report that claims a dimension was
        // measured (because it's in `scores`) but also missing
        // (because it's in `missing_dimensions`), or vice versa.
        let derived: Vec<AutonomyDimension> = AutonomyDimension::all()
            .iter()
            .copied()
            .filter(|d| !self.scores.contains_key(d))
            .collect();
        if derived != self.missing_dimensions {
            return Err(anyhow!(
                "missing_dimensions does not match the score key set \
                 (derived {} entries, stored {})",
                derived.len(),
                self.missing_dimensions.len()
            ));
        }
        Ok(())
    }

    /// Verify the report: well-formedness first, then fingerprint.
    ///
    /// **The order matters.** A report with a NaN score, an
    /// out-of-range weight, or a tampered `missing_dimensions` list
    /// would fail `validate`; without that check first, the
    /// fingerprint comparison could succeed against the report's own
    /// (recomputed) hash.
    pub fn verify(&self) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let mut copy = self.clone();
        copy.fingerprint = String::new();
        compute_fingerprint(&copy) == self.fingerprint
    }

    /// Render a human-readable table.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("autonomy quality report\n");
        out.push_str("=======================\n");
        out.push_str(&format!(
            "  composite: {}\n",
            match self.composite {
                Some(c) => format!("{c:.4}"),
                None => "(not computed: required dimension missing)".into(),
            }
        ));
        out.push_str(&format!(
            "  fingerprint: {}\n\n",
            self.fingerprint
                .get(..self.fingerprint.len().min(16))
                .unwrap_or_default()
        ));
        out.push_str("  dimension              weight    score   justification\n");
        out.push_str("  ---------------------  ------  -------  ---------------\n");
        for d in AutonomyDimension::all() {
            let w = self.weights.get(d).copied().unwrap_or(0.0);
            match self.scores.get(d) {
                Some(s) => {
                    let clamped_marker = if s.was_clamped { " (clamped)" } else { "" };
                    out.push_str(&format!(
                        "  {:<21}  {:>6.3}  {:>7.4}{}  {}\n",
                        d.label(),
                        w,
                        s.score,
                        clamped_marker,
                        truncate_string(s.justification.clone(), 160)
                    ));
                }
                None => {
                    out.push_str(&format!(
                        "  {:<21}  {:>6.3}  {:>7}  (no observation)\n",
                        d.label(),
                        w,
                        "-"
                    ));
                }
            }
        }
        if !self.missing_dimensions.is_empty() {
            out.push_str("\n  unmeasured dimensions:\n");
            for d in &self.missing_dimensions {
                out.push_str(&format!("    - {}\n", d.label()));
            }
        }
        if !self.warnings.is_empty() {
            out.push_str("\n  warnings:\n");
            for w in &self.warnings {
                out.push_str(&format!("    - {w}\n"));
            }
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Write a variable-length byte string into the hash, prefixed with
/// its length as a little-endian `u64`.
///
/// **This is the discipline that prevents collisions.** Without the
/// length prefix, two observations whose `unit` and `note` are
/// adjacent in the hash stream can produce the same byte sequence
/// from different field values. The prefix makes each field
/// unambiguously delineated.
fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

fn compute_fingerprint(r: &AutonomyQualityReport) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-autonomy-quality-v1\x00");
    h.update(r.schema.to_le_bytes());
    // Sort by dimension for determinism.
    for d in AutonomyDimension::all() {
        // Every dimension is length-prefixed, so a caller cannot
        // craft two observations whose concatenated bytes collide.
        write_len_prefixed(&mut h, d.label().as_bytes());
        if let Some(s) = r.scores.get(d) {
            // Presence marker.
            write_len_prefixed(&mut h, b"present");
            h.update(s.observation.value.to_bits().to_le_bytes());
            h.update(s.score.to_bits().to_le_bytes());
            h.update([if s.was_clamped { 1u8 } else { 0u8 }]);
            write_len_prefixed(&mut h, s.observation.unit.as_bytes());
            write_len_prefixed(&mut h, s.observation.note.as_bytes());
            h.update(s.observation.sample_count.to_le_bytes());
            write_len_prefixed(&mut h, s.justification.as_bytes());
        } else {
            write_len_prefixed(&mut h, b"absent");
        }
    }
    // Weights. Distinguish "present" from "absent" so a report with
    // an explicitly zero weight and a report with a missing weight
    // entry hash differently. Normalize `-0.0` to `+0.0` so a
    // serialization round-trip is stable (f64 `==` treats the two
    // as equal; the bit patterns differ).
    for d in AutonomyDimension::all() {
        write_len_prefixed(&mut h, d.label().as_bytes());
        match r.weights.get(d) {
            Some(w) => {
                write_len_prefixed(&mut h, b"weight-present");
                let normalized = if *w == 0.0 { 0.0 } else { *w };
                h.update(normalized.to_bits().to_le_bytes());
            }
            None => write_len_prefixed(&mut h, b"weight-absent"),
        }
    }
    if let Some(c) = r.composite {
        h.update(b"composite:present\x00");
        // Normalize `-0.0` to `+0.0` for the same reason as the
        // weights above.
        let normalized = if c == 0.0 { 0.0 } else { c };
        h.update(normalized.to_bits().to_le_bytes());
    } else {
        h.update(b"composite:absent\x00");
    }
    // The missing-dimension list is derivable from `scores`, but a
    // caller who manually edits `missing_dimensions` should be
    // caught by the fingerprint, so we include it.
    h.update((r.missing_dimensions.len() as u64).to_le_bytes());
    for d in &r.missing_dimensions {
        write_len_prefixed(&mut h, d.label().as_bytes());
    }
    hex::encode(h.finalize())
}

// ============================================================================
// COMPOSITION
// ============================================================================

/// Build a report from a list of observations.
///
/// The observations are scored by `score_dimension`, the resulting
/// `DimensionScore`s are stored keyed by dimension, and the
/// composite is computed as a weighted average over the dimensions
/// that have an observation *and* carry a strictly positive weight.
///
/// In strict mode, a required dimension that has no observation
/// causes the composite to be `None` and a warning to be recorded.
/// The scores themselves are still present in the report.
///
/// The warnings vector is bounded by `MAX_WARNINGS`. When the
/// number of warnings exceeds the cap, the last slot is reserved
/// for a "suppressed" marker. The final length is `at most`
/// `MAX_WARNINGS`; it is exactly `MAX_WARNINGS` only when
/// truncation actually occurred.
pub fn build_report(
    cfg: &AutonomyQualityConfig,
    observations: Vec<AutonomyObservation>,
) -> Result<AutonomyQualityReport> {
    cfg.validate()?;

    let mut scores: BTreeMap<AutonomyDimension, DimensionScore> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();

    for obs in observations {
        match score_dimension(&obs) {
            Ok(score) => {
                if scores.contains_key(&obs.dimension) {
                    warnings.push(format!(
                        "duplicate observation for '{}' overwrote the earlier score",
                        obs.dimension.label()
                    ));
                }
                if score.was_clamped {
                    // Design contract #7: a clamped score is a bug in
                    // the scoring function and must be surfaced.
                    warnings.push(format!(
                        "score for '{}' was clamped from raw value {:.6}",
                        obs.dimension.label(),
                        obs.value
                    ));
                }
                scores.insert(obs.dimension, score);
            }
            Err(e) => {
                warnings.push(format!(
                    "observation for '{}' could not be scored: {e}",
                    obs.dimension.label()
                ));
            }
        }
    }

    let missing_dimensions: Vec<AutonomyDimension> = AutonomyDimension::all()
        .iter()
        .copied()
        .filter(|d| !scores.contains_key(d))
        .collect();

    // Refuse the composite in strict mode when a required dimension
    // is missing. Otherwise compute the weighted average over the
    // observed dimensions that carry a strictly positive weight.
    let mut composite: Option<f64> = None;
    if cfg.strict {
        let missing_required: Vec<AutonomyDimension> = missing_dimensions
            .iter()
            .copied()
            .filter(AutonomyDimension::is_required)
            .collect();
        if missing_required.is_empty() {
            composite = weighted_average(&cfg.weights, &scores);
        } else {
            warnings.push(format!(
                "composite not computed: strict mode requires {} missing dimension(s): {}",
                missing_required.len(),
                missing_required
                    .iter()
                    .map(AutonomyDimension::label)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    } else {
        composite = weighted_average(&cfg.weights, &scores);
    }

    // Cap warnings exactly. The final length must be at most
    // MAX_WARNINGS. When the current length exceeds the cap,
    // truncate to cap-1 and append the marker.
    if warnings.len() > MAX_WARNINGS {
        warnings.truncate(MAX_WARNINGS.saturating_sub(1));
        warnings.push(format!(
            "additional warnings suppressed (cap {MAX_WARNINGS})"
        ));
    }
    for w in warnings.iter_mut() {
        *w = truncate_string(std::mem::take(w), MAX_WARNING_BYTES);
    }
    // The truncation above can only shrink the vector, so this is
    // a defensive final bound.
    warnings.truncate(MAX_WARNINGS);

    let mut report = AutonomyQualityReport {
        schema: SCHEMA_VERSION,
        generated_at_unix: now_unix(),
        scores,
        missing_dimensions,
        composite,
        weights: cfg.weights.weights.clone(),
        warnings,
        fingerprint: String::new(),
    };
    report.fingerprint = compute_fingerprint(&report);
    // Self-check: the constructed report must be well-formed. If
    // this fails, it is a bug in this function, not in the caller's
    // data.
    report.validate()?;
    Ok(report)
}

/// Weighted average over the dimensions that have an observation and
/// a strictly positive weight.
///
/// Returns `None` when no dimension contributes — either because
/// `scores` is empty, or because every observed dimension has weight
/// `0.0` (e.g. only `HumanIntervention` was measured). A numeric
/// `0.0` in that case would be misleading: it would read as "the
/// system scored zero" when the truth is "nothing was measured".
///
/// **Defensive against non-finite scores.** `sanitize_score` already
/// guarantees every score in the map is finite; the check here is
/// the last line of defence against a future refactor that
/// constructs a `DimensionScore` by hand (the struct fields are
/// public). A non-finite score is treated as `0.0`.
fn weighted_average(
    weights: &AutonomyWeights,
    scores: &BTreeMap<AutonomyDimension, DimensionScore>,
) -> Option<f64> {
    let mut numerator = 0.0f64;
    let mut denominator = 0.0f64;
    for (d, s) in scores {
        let w = weights.weights.get(d).copied().unwrap_or(0.0);
        // Skip a dimension that carries no weight: it contributes
        // nothing to the numerator or the denominator. The `w <=
        // 0.0` check also filters out `-0.0`.
        if !w.is_finite() || w <= 0.0 {
            continue;
        }
        let s_score = if s.score.is_finite() { s.score } else { 0.0 };
        numerator += w * s_score;
        denominator += w;
    }
    if denominator <= f64::EPSILON {
        return None;
    }
    let avg = numerator / denominator;
    if !avg.is_finite() {
        return None;
    }
    Some(avg.clamp(0.0, 1.0))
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
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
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

    // ---------------------------------------------------------------
    // Observation validation
    // ---------------------------------------------------------------

    #[test]
    fn observation_rejects_non_finite() {
        let r =
            AutonomyObservation::new(AutonomyDimension::Correctness, f64::NAN, "fraction", "test");
        assert!(r.is_err());
        let r = AutonomyObservation::new(
            AutonomyDimension::Correctness,
            f64::INFINITY,
            "fraction",
            "test",
        );
        assert!(r.is_err());
    }

    #[test]
    fn observation_rejects_empty_unit() {
        let r = AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "", "test");
        assert!(r.is_err());
    }

    #[test]
    fn observation_accepts_a_valid_value() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Correctness,
            0.95,
            "fraction",
            "95/100 artifacts succeeded",
        )
        .unwrap();
        assert_eq!(o.value, 0.95);
        assert_eq!(o.sample_count, 1);
    }

    #[test]
    fn observation_with_samples_floors_at_one() {
        let o = AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test")
            .unwrap()
            .with_samples(0);
        assert_eq!(o.sample_count, 1);
    }

    // ---------------------------------------------------------------
    // Observation range validation — the semantic-bound regression suite
    // ---------------------------------------------------------------

    #[test]
    fn observation_rejects_fraction_above_one() {
        // The regression test for the semantic-range defect. A
        // fraction dimension must reject values > 1.0. The previous
        // revision silently clamped the score.
        let r = AutonomyObservation::new(
            AutonomyDimension::Correctness,
            95.0,
            "fraction",
            "95 out of 100 (raw count, not a fraction)",
        );
        assert!(r.is_err(), "a fraction above 1.0 must be rejected");
    }

    #[test]
    fn observation_rejects_negative_fraction() {
        let r = AutonomyObservation::new(AutonomyDimension::Reliability, -0.1, "fraction", "test");
        assert!(r.is_err(), "a negative fraction must be rejected");
    }

    #[test]
    fn observation_rejects_negative_count() {
        let r = AutonomyObservation::new(AutonomyDimension::Independence, -1.0, "count", "test");
        assert!(r.is_err(), "a negative count must be rejected");
    }

    #[test]
    fn observation_rejects_negative_security() {
        let r = AutonomyObservation::new(AutonomyDimension::Security, -1.0, "of 9", "test");
        assert!(r.is_err(), "a negative security count must be rejected");
    }

    #[test]
    fn observation_accepts_boundary_values() {
        // The four fraction dimensions accept 0.0 and 1.0 exactly.
        for dim in [
            AutonomyDimension::Correctness,
            AutonomyDimension::Reliability,
            AutonomyDimension::Recovery,
            AutonomyDimension::EvidenceQuality,
        ] {
            AutonomyObservation::new(dim, 0.0, "fraction", "test").unwrap();
            AutonomyObservation::new(dim, 1.0, "fraction", "test").unwrap();
        }
        // Count dimensions accept 0.0 exactly.
        AutonomyObservation::new(AutonomyDimension::Independence, 0.0, "count", "test").unwrap();
        // Non-fraction dimensions accept arbitrarily large
        // non-negative values.
        AutonomyObservation::new(
            AutonomyDimension::Efficiency,
            1_000_000.0,
            "tokens/artifact=1000",
            "test",
        )
        .unwrap();
    }

    #[test]
    fn observation_accepts_fraction_boundary_exact() {
        // Boundary: exactly 1.0 is accepted, 1.0 + epsilon is
        // rejected.
        let ok = AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test");
        assert!(ok.is_ok());
        let err = AutonomyObservation::new(
            AutonomyDimension::Correctness,
            1.0 + 1e-9,
            "fraction",
            "test",
        );
        assert!(err.is_err());
    }

    // ---------------------------------------------------------------
    // sanitize_score — the NaN-normalization regression suite
    // ---------------------------------------------------------------

    #[test]
    fn sanitize_score_normalizes_nan() {
        // The critical regression test. Before the fix, a NaN raw
        // value passed through `clamp` unchanged and was not flagged
        // as clamped, because `NaN - NaN` is `NaN` and
        // `NaN > EPSILON` is `false`.
        let (score, was_clamped) = sanitize_score(f64::NAN);
        assert_eq!(score, 0.0, "NaN must normalize to 0.0");
        assert!(was_clamped, "NaN must be flagged as clamped");
        // And the sanitized value is finite, so a downstream
        // `to_bits()` fingerprint is stable.
        assert!(score.is_finite());
    }

    #[test]
    fn sanitize_score_normalizes_positive_infinity() {
        let (score, was_clamped) = sanitize_score(f64::INFINITY);
        assert_eq!(score, 1.0);
        assert!(was_clamped);
    }

    #[test]
    fn sanitize_score_normalizes_negative_infinity() {
        let (score, was_clamped) = sanitize_score(f64::NEG_INFINITY);
        assert_eq!(score, 0.0);
        assert!(was_clamped);
    }

    #[test]
    fn sanitize_score_clamps_out_of_range() {
        assert_eq!(sanitize_score(-0.1), (0.0, true));
        assert_eq!(sanitize_score(1.1), (1.0, true));
        assert_eq!(sanitize_score(1e300), (1.0, true));
        assert_eq!(sanitize_score(-1e300), (0.0, true));
    }

    #[test]
    fn sanitize_score_passes_in_range() {
        assert_eq!(sanitize_score(0.0), (0.0, false));
        assert_eq!(sanitize_score(0.5), (0.5, false));
        assert_eq!(sanitize_score(1.0), (1.0, false));
    }

    // ---------------------------------------------------------------
    // Scoring: correctness, reliability
    // ---------------------------------------------------------------

    #[test]
    fn score_correctness_is_identity() {
        let o = AutonomyObservation::new(AutonomyDimension::Correctness, 0.75, "fraction", "test")
            .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.75).abs() < 1e-9);
        assert!(!s.was_clamped);
        assert!(s.justification.contains("0.7500"));
    }

    #[test]
    fn score_reliability_is_identity() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Reliability,
            0.9,
            "fraction",
            "9/10 runs did not fail",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.9).abs() < 1e-9);
        assert!(!s.was_clamped);
    }

    // ---------------------------------------------------------------
    // Scoring: security
    // ---------------------------------------------------------------

    #[test]
    fn score_security_uses_declared_maximum() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Security,
            7.0,
            "of 9",
            "7 of 9 Phase-1 suites passed",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 7.0 / 9.0).abs() < 1e-9);
        assert!(!s.was_clamped);
        assert!(s.justification.contains("7 of 9"));
    }

    #[test]
    fn score_security_refuses_a_malformed_unit() {
        let o = AutonomyObservation::new(AutonomyDimension::Security, 7.0, "suites", "malformed")
            .unwrap();
        assert!(score_dimension(&o).is_err());
    }

    #[test]
    fn score_security_clamps_at_one() {
        // 10 of 9 is over the maximum; the score must be 1.0 and
        // must be flagged as clamped.
        let o =
            AutonomyObservation::new(AutonomyDimension::Security, 10.0, "of 9", "over").unwrap();
        let s = score_dimension(&o).unwrap();
        assert_eq!(s.score, 1.0);
        assert!(
            s.was_clamped,
            "over-max security must be flagged as clamped"
        );
    }

    // ---------------------------------------------------------------
    // Scoring: independence and human intervention
    // ---------------------------------------------------------------

    #[test]
    fn score_independence_zero_interventions_is_one() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Independence,
            0.0,
            "count",
            "no interventions",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert_eq!(s.score, 1.0);
        assert!(!s.was_clamped);
    }

    #[test]
    fn score_independence_one_intervention_is_half() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Independence,
            1.0,
            "count",
            "one intervention",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.5).abs() < 1e-9);
        assert!(!s.was_clamped);
    }

    #[test]
    fn score_human_intervention_matches_independence() {
        let a = AutonomyObservation::new(AutonomyDimension::Independence, 3.0, "count", "test")
            .unwrap();
        let b =
            AutonomyObservation::new(AutonomyDimension::HumanIntervention, 3.0, "count", "test")
                .unwrap();
        let sa = score_dimension(&a).unwrap();
        let sb = score_dimension(&b).unwrap();
        assert!((sa.score - sb.score).abs() < 1e-9);
    }

    // ---------------------------------------------------------------
    // Scoring: recovery, evidence quality
    // ---------------------------------------------------------------

    #[test]
    fn score_recovery_is_identity() {
        let o =
            AutonomyObservation::new(AutonomyDimension::Recovery, 0.6, "fraction", "test").unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.6).abs() < 1e-9);
        assert!(!s.was_clamped);
    }

    #[test]
    fn score_evidence_quality_is_identity() {
        let o =
            AutonomyObservation::new(AutonomyDimension::EvidenceQuality, 0.8, "fraction", "test")
                .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.8).abs() < 1e-9);
        assert!(!s.was_clamped);
    }

    // ---------------------------------------------------------------
    // Scoring: long-horizon stability
    // ---------------------------------------------------------------

    #[test]
    fn score_long_horizon_uses_declared_maximum() {
        let o = AutonomyObservation::new(
            AutonomyDimension::LongHorizonStability,
            18.0,
            "of 21",
            "18 of 21 stages completed",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 18.0 / 21.0).abs() < 1e-9);
    }

    // ---------------------------------------------------------------
    // Scoring: efficiency and cost
    // ---------------------------------------------------------------

    #[test]
    fn score_efficiency_below_reference_is_one() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Efficiency,
            500.0,
            "tokens/artifact=1000",
            "500 tokens per artifact, reference is 1000",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert_eq!(s.score, 1.0);
        assert!(!s.was_clamped);
    }

    #[test]
    fn score_efficiency_at_twice_reference_is_half() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Efficiency,
            2000.0,
            "tokens/artifact=1000",
            "twice the reference",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.5).abs() < 1e-9);
        assert!(!s.was_clamped);
    }

    #[test]
    fn score_cost_matches_efficiency_formula() {
        let o = AutonomyObservation::new(
            AutonomyDimension::Cost,
            5000.0,
            "micros/artifact=2500",
            "twice the reference cost",
        )
        .unwrap();
        let s = score_dimension(&o).unwrap();
        assert!((s.score - 0.5).abs() < 1e-9);
    }

    #[test]
    fn score_efficiency_refuses_malformed_unit() {
        let o = AutonomyObservation::new(AutonomyDimension::Efficiency, 500.0, "tokens", "test")
            .unwrap();
        assert!(score_dimension(&o).is_err());
    }

    // ---------------------------------------------------------------
    // Weights
    // ---------------------------------------------------------------

    #[test]
    fn default_weights_sum_to_one() {
        let w = AutonomyWeights::default();
        assert!((w.sum() - 1.0).abs() < WEIGHT_SUM_TOLERANCE);
        assert!(w.validate().is_ok());
    }

    #[test]
    fn default_weights_cover_every_dimension() {
        let w = AutonomyWeights::default();
        for d in AutonomyDimension::all() {
            assert!(
                w.weights.contains_key(d),
                "missing weight for '{}'",
                d.label()
            );
        }
    }

    #[test]
    fn weights_reject_a_missing_dimension() {
        let mut w = AutonomyWeights::default();
        w.weights.remove(&AutonomyDimension::Security);
        assert!(w.validate().is_err());
    }

    #[test]
    fn weights_reject_a_bad_sum() {
        let mut w = AutonomyWeights::default();
        w.weights.insert(AutonomyDimension::Correctness, 0.5);
        // Now the sum is > 1.
        assert!(w.validate().is_err());
    }

    #[test]
    fn weights_reject_a_negative_value() {
        let mut w = AutonomyWeights::default();
        w.weights.insert(AutonomyDimension::Correctness, -0.1);
        assert!(w.validate().is_err());
    }

    #[test]
    fn weights_reject_nan_value() {
        let mut w = AutonomyWeights::default();
        w.weights.insert(AutonomyDimension::Correctness, f64::NAN);
        assert!(w.validate().is_err());
    }

    #[test]
    fn weights_reject_infinite_value() {
        let mut w = AutonomyWeights::default();
        w.weights
            .insert(AutonomyDimension::Correctness, f64::INFINITY);
        assert!(w.validate().is_err());
    }

    #[test]
    fn weights_reject_required_dimension_with_zero_weight() {
        // The regression test for the unenforceable-requirement
        // defect. A required dimension with weight 0.0 means strict
        // mode demands an observation that does not affect the
        // composite. The configuration must be refused.
        let mut w = AutonomyWeights::default();
        // Move Correctness's 0.25 weight elsewhere so the sum still
        // equals 1.0, then zero Correctness.
        w.weights.insert(AutonomyDimension::Correctness, 0.0);
        w.weights.insert(AutonomyDimension::Reliability, 0.40);
        let r = w.validate();
        assert!(
            r.is_err(),
            "a required dimension with weight 0.0 must be refused"
        );
    }

    #[test]
    fn weights_allow_non_required_dimension_with_zero_weight() {
        // HumanIntervention is not required; its documented zero
        // weight must remain legal.
        let w = AutonomyWeights::default();
        assert_eq!(w.weights[&AutonomyDimension::HumanIntervention], 0.0);
        assert!(w.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // Report: composition
    // ---------------------------------------------------------------

    #[test]
    fn report_with_no_observations_has_no_composite() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        assert!(r.composite.is_none());
        assert_eq!(r.missing_dimensions.len(), AutonomyDimension::all().len());
        assert!(r.verify());
    }

    #[test]
    fn report_non_strict_no_observations_has_no_composite() {
        // Even in non-strict mode, a report with no observations has
        // nothing to average. The previous revision returned
        // `Some(0.0)`, which reads as "scored zero" when the truth
        // is "nothing was measured".
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let r = build_report(&cfg, vec![]).unwrap();
        assert!(
            r.composite.is_none(),
            "an observation-free report must not report a numeric composite"
        );
    }

    #[test]
    fn report_with_missing_required_dimension_refuses_composite() {
        // Supply only Correctness. Security, EvidenceQuality, and
        // Independence are required and missing.
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        assert!(r.composite.is_none());
        assert!(r.warnings.iter().any(|w| w.contains("strict")));
    }

    #[test]
    fn report_with_all_required_dimensions_computes_composite() {
        let cfg = AutonomyQualityConfig::default();
        let obs = vec![
            AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test")
                .unwrap(),
            AutonomyObservation::new(
                AutonomyDimension::Security,
                9.0,
                "of 9",
                "all suites passed",
            )
            .unwrap(),
            AutonomyObservation::new(
                AutonomyDimension::EvidenceQuality,
                1.0,
                "fraction",
                "all stages had artifacts",
            )
            .unwrap(),
            AutonomyObservation::new(
                AutonomyDimension::Independence,
                0.0,
                "count",
                "no interventions",
            )
            .unwrap(),
        ];
        let r = build_report(&cfg, obs).unwrap();
        assert!(r.composite.is_some(), "{:?}", r.warnings);
        let c = r.composite.unwrap();
        assert!(c > 0.9, "composite should be high, got {c}");
        assert!(c <= 1.0);
    }

    #[test]
    fn report_non_strict_allows_partial_composite() {
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs = vec![AutonomyObservation::new(
            AutonomyDimension::Correctness,
            0.5,
            "fraction",
            "half succeeded",
        )
        .unwrap()];
        let r = build_report(&cfg, obs).unwrap();
        assert!(r.composite.is_some());
        // Only Correctness has weight in the numerator and
        // denominator, so the composite equals the correctness
        // score.
        assert!((r.composite.unwrap() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn report_is_deterministic() {
        let cfg = AutonomyQualityConfig::default();
        let make = || {
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.9, "fraction", "test")
                    .unwrap(),
                AutonomyObservation::new(AutonomyDimension::Security, 8.0, "of 9", "test").unwrap(),
                AutonomyObservation::new(
                    AutonomyDimension::EvidenceQuality,
                    0.95,
                    "fraction",
                    "test",
                )
                .unwrap(),
                AutonomyObservation::new(AutonomyDimension::Independence, 1.0, "count", "test")
                    .unwrap(),
            ]
        };
        let a = build_report(&cfg, make()).unwrap();
        let b = build_report(&cfg, make()).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.composite, b.composite);
    }

    #[test]
    fn report_fingerprint_detects_tamper() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.9, "fraction", "test")
                    .unwrap(),
            ];
        let mut r = build_report(&cfg, obs).unwrap();
        assert!(r.verify());
        r.composite = Some(1.0);
        assert!(!r.verify());
    }

    #[test]
    fn report_weights_are_visible() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        // Every dimension has a weight entry.
        for d in AutonomyDimension::all() {
            assert!(
                r.weights.contains_key(d),
                "weights must be visible for '{}'",
                d.label()
            );
        }
    }

    #[test]
    fn report_records_missing_dimensions() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        assert!(r.missing_dimensions.contains(&AutonomyDimension::Security));
        assert!(r
            .missing_dimensions
            .contains(&AutonomyDimension::EvidenceQuality));
        assert!(r
            .missing_dimensions
            .contains(&AutonomyDimension::Independence));
        assert!(!r
            .missing_dimensions
            .contains(&AutonomyDimension::Correctness));
    }

    // ---------------------------------------------------------------
    // Clamping regression suite
    // ---------------------------------------------------------------

    #[test]
    fn clamped_score_is_flagged_and_warned() {
        // The clamping regression test. An out-of-range raw value
        // (where the scoring function produces a value outside
        // [0, 1]) must set `was_clamped` and produce a warning.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs = vec![AutonomyObservation::new(
            AutonomyDimension::Security,
            10.0,
            "of 9",
            "over the max",
        )
        .unwrap()];
        let r = build_report(&cfg, obs).unwrap();
        let sec = r.scores.get(&AutonomyDimension::Security).unwrap();
        assert!(
            sec.was_clamped,
            "the over-max security score must be flagged"
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("clamped")),
            "expected a clamping warning, got {:?}",
            r.warnings
        );
    }

    #[test]
    fn non_clamped_score_is_not_flagged() {
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Security, 5.0, "of 9", "in range")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        let sec = r.scores.get(&AutonomyDimension::Security).unwrap();
        assert!(!sec.was_clamped);
        assert!(!r.warnings.iter().any(|w| w.contains("clamped")));
    }

    // ---------------------------------------------------------------
    // Warning cap regression suite
    // ---------------------------------------------------------------

    #[test]
    fn warnings_cap_is_exact() {
        // The off-by-one regression test. Construct a report whose
        // warnings would exceed the cap, and verify the final
        // length is at most MAX_WARNINGS.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let mut obs = Vec::new();
        for _ in 0..(MAX_WARNINGS + 10) {
            // Clamped security finding.
            obs.push(
                AutonomyObservation::new(AutonomyDimension::Security, 100.0, "of 9", "duplicate")
                    .unwrap(),
            );
        }
        let r = build_report(&cfg, obs).unwrap();
        assert!(
            r.warnings.len() <= MAX_WARNINGS,
            "warnings exceeded cap: {} > {}",
            r.warnings.len(),
            MAX_WARNINGS
        );
        // And the cap was actually hit: the truncation marker is
        // present.
        assert!(
            r.warnings.iter().any(|w| w.contains("suppressed")),
            "expected a suppression marker, got {:?}",
            r.warnings
        );
    }

    // ---------------------------------------------------------------
    // Fingerprint collision-resistance regression suite
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_collision_resistant_across_field_boundaries() {
        // The collision-resistance regression test. Two reports
        // whose observation fields differ only in how they split
        // across the `unit`/`note` boundary must produce different
        // fingerprints.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let make = |unit: &str, note: &str| {
            let obs =
                vec![
                    AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, unit, note)
                        .unwrap(),
                ];
            build_report(&cfg, obs).unwrap()
        };
        let a = make("ab", "c");
        let b = make("a", "bc");
        assert_ne!(
            a.fingerprint, b.fingerprint,
            "unit/note boundary must not collide"
        );
    }

    #[test]
    fn fingerprint_distinguishes_duplicate_dimension_order() {
        // Even if two reports have the same dimension count, the
        // fingerprint must distinguish them if their values differ.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let make = |value: f64| {
            let obs = vec![AutonomyObservation::new(
                AutonomyDimension::Correctness,
                value,
                "fraction",
                "test",
            )
            .unwrap()];
            build_report(&cfg, obs).unwrap()
        };
        assert_ne!(make(0.4).fingerprint, make(0.6).fingerprint);
    }

    #[test]
    fn fingerprint_distinguishes_missing_from_zero_weight() {
        // The regression test for the fingerprint collision. A
        // report with an explicit 0.0 weight and a report with a
        // missing weight entry must hash differently.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let a = build_report(&cfg, obs.clone()).unwrap();
        // Build a second report and manually remove a weight.
        let mut b = build_report(&cfg, obs).unwrap();
        b.weights.remove(&AutonomyDimension::HumanIntervention);
        // Recompute b's fingerprint over the tampered map.
        b.fingerprint = String::new();
        b.fingerprint = compute_fingerprint(&b);
        // Now the two reports differ only in the weight map's
        // presence of HumanIntervention (weight 0.0 vs missing).
        // Their fingerprints must differ.
        assert_ne!(
            a.fingerprint, b.fingerprint,
            "a missing weight entry must not hash the same as an explicit 0.0"
        );
        // And `a` still verifies (it was built cleanly).
        assert!(a.verify());
        // `b`'s fingerprint was recomputed, but `b.validate()` will
        // fail because `HumanIntervention` is missing.
        assert!(b.validate().is_err());
    }

    #[test]
    fn fingerprint_normalizes_negative_zero_weight() {
        // Two reports whose weight maps differ only in `-0.0` vs
        // `+0.0` must hash identically, because `-0.0 == 0.0` on
        // f64 and the map is semantic.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let mut a = build_report(&cfg, obs.clone()).unwrap();
        let mut b = build_report(&cfg, obs).unwrap();
        // Both have HumanIntervention = 0.0. Overwrite one with -0.0.
        b.weights.insert(AutonomyDimension::HumanIntervention, -0.0);
        // Recompute b's fingerprint over the new map.
        b.fingerprint = String::new();
        b.fingerprint = compute_fingerprint(&b);
        // `a`'s fingerprint was computed from the same `+0.0`
        // weight (via the default config). We recompute `a` for
        // parity, then compare.
        a.fingerprint = String::new();
        a.fingerprint = compute_fingerprint(&a);
        assert_eq!(
            a.fingerprint, b.fingerprint,
            "-0.0 and +0.0 must hash identically"
        );
    }

    // ---------------------------------------------------------------
    // weighted_average — Option<f64> regression suite
    // ---------------------------------------------------------------

    #[test]
    fn weighted_average_returns_none_for_zero_weight() {
        // The regression test for the misleading-zero composite. A
        // report whose only observation carries a weight of 0.0
        // must produce a `None` composite, not `Some(0.0)`.
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs = vec![AutonomyObservation::new(
            AutonomyDimension::HumanIntervention,
            5.0,
            "count",
            "only zero-weight dimension",
        )
        .unwrap()];
        let r = build_report(&cfg, obs).unwrap();
        assert!(
            r.composite.is_none(),
            "a report with only a zero-weight observation must not \
             produce a numeric composite (got {:?})",
            r.composite
        );
    }

    #[test]
    fn weighted_average_returns_none_for_empty_scores() {
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let r = build_report(&cfg, vec![]).unwrap();
        assert!(r.composite.is_none());
    }

    #[test]
    fn weighted_average_defends_against_non_finite_scores() {
        // Manually construct a report with a NaN score (bypassing
        // the sanitizing constructor) and verify `weighted_average`
        // does not produce a NaN composite.
        let mut cfg = AutonomyQualityConfig::default();
        cfg.strict = false;
        // The observation is valid at construction; we will tamper
        // with the resulting score post-hoc.
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let mut r = build_report(&cfg, obs).unwrap();
        // Tamper: replace the score with NaN by direct field access.
        if let Some(s) = r.scores.get_mut(&AutonomyDimension::Correctness) {
            s.score = f64::NAN;
        }
        // Compute the composite directly via the private function.
        let c = weighted_average(&cfg.weights, &r.scores);
        // The composite is `Some(0.0)` — the NaN contribution was
        // treated as 0.0. It is never NaN.
        assert!(c.is_some());
        assert!(c.unwrap().is_finite());
        assert_eq!(c.unwrap(), 0.0);
    }

    // ---------------------------------------------------------------
    // verify — the well-formedness-first regression suite
    // ---------------------------------------------------------------

    #[test]
    fn verify_rejects_non_finite_score() {
        // A report with a tampered NaN score must fail verification.
        // The previous revision would have passed, because the
        // fingerprint was computed over the NaN's own bits.
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let mut r = build_report(&cfg, obs).unwrap();
        if let Some(s) = r.scores.get_mut(&AutonomyDimension::Correctness) {
            s.score = f64::NAN;
        }
        assert!(
            !r.verify(),
            "a report with a non-finite score must fail verification"
        );
    }

    #[test]
    fn verify_rejects_out_of_range_weight() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let mut r = build_report(&cfg, obs).unwrap();
        r.weights.insert(AutonomyDimension::Correctness, 2.0);
        assert!(
            !r.verify(),
            "a report with an out-of-range weight must fail verification"
        );
    }

    #[test]
    fn verify_rejects_tampered_missing_dimensions() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let mut r = build_report(&cfg, obs).unwrap();
        // Remove a dimension from `missing_dimensions` that is
        // genuinely missing.
        r.missing_dimensions
            .retain(|d| *d != AutonomyDimension::Security);
        assert!(
            !r.verify(),
            "a report whose missing_dimensions is out of sync with \
             its scores must fail verification"
        );
    }

    // ---------------------------------------------------------------
    // Report validate
    // ---------------------------------------------------------------

    #[test]
    fn report_validate_accepts_well_formed() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 1.0, "fraction", "test")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn report_validate_rejects_wrong_schema() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        let mut r = r;
        r.schema = 99;
        assert!(r.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Report: render and JSON
    // ---------------------------------------------------------------

    #[test]
    fn report_render_contains_every_dimension() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        let s = r.render();
        for d in AutonomyDimension::all() {
            assert!(
                s.contains(d.label()),
                "render must mention dimension '{}'",
                d.label()
            );
        }
    }

    #[test]
    fn report_render_shows_missing() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        let s = r.render();
        assert!(s.contains("no observation"));
        assert!(s.contains("not computed") || s.contains("missing"));
    }

    #[test]
    fn report_render_shows_clamped_marker() {
        let cfg = AutonomyQualityConfig::default().with_strict(false);
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Security, 100.0, "of 9", "over")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        let s = r.render();
        assert!(
            s.contains("clamped"),
            "render must show the clamped marker: {s}"
        );
    }

    #[test]
    fn report_export_json_is_valid() {
        let cfg = AutonomyQualityConfig::default();
        let r = build_report(&cfg, vec![]).unwrap();
        let j = r.export_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["schema"], SCHEMA_VERSION);
        assert!(v.get("scores").is_some());
        assert!(v.get("composite").is_some());
    }

    // ---------------------------------------------------------------
    // Weight validation
    // ---------------------------------------------------------------

    #[test]
    fn config_rejects_bad_weights() {
        let mut w = AutonomyWeights::default();
        w.weights.insert(AutonomyDimension::Correctness, 0.5);
        let cfg = AutonomyQualityConfig::default().with_weights(w);
        assert!(build_report(&cfg, vec![]).is_err());
    }

    // ---------------------------------------------------------------
    // Unit helpers
    // ---------------------------------------------------------------

    #[test]
    fn parse_expected_from_unit_accepts_valid() {
        assert_eq!(parse_expected_from_unit("of 9"), Some(9.0));
        assert_eq!(parse_expected_from_unit(" of 10 "), Some(10.0));
    }

    #[test]
    fn parse_expected_from_unit_rejects_bad() {
        assert!(parse_expected_from_unit("9").is_none());
        assert!(parse_expected_from_unit("of").is_none());
        assert!(parse_expected_from_unit("of abc").is_none());
        assert!(parse_expected_from_unit("of 0").is_none());
    }

    #[test]
    fn parse_reference_from_unit_accepts_valid() {
        assert_eq!(
            parse_reference_from_unit("tokens/artifact=1000", "tokens/artifact="),
            Some(1000.0)
        );
    }

    #[test]
    fn parse_reference_from_unit_rejects_bad() {
        assert!(parse_reference_from_unit("tokens", "tokens/artifact=").is_none());
        assert!(parse_reference_from_unit("tokens/artifact=abc", "tokens/artifact=").is_none());
    }

    #[test]
    fn dimension_is_required() {
        assert!(AutonomyDimension::Correctness.is_required());
        assert!(AutonomyDimension::Security.is_required());
        assert!(AutonomyDimension::EvidenceQuality.is_required());
        assert!(AutonomyDimension::Independence.is_required());
        assert!(!AutonomyDimension::Efficiency.is_required());
        assert!(!AutonomyDimension::Cost.is_required());
        assert!(!AutonomyDimension::HumanIntervention.is_required());
    }

    #[test]
    fn dimension_is_fraction() {
        assert!(AutonomyDimension::Correctness.is_fraction());
        assert!(AutonomyDimension::Reliability.is_fraction());
        assert!(AutonomyDimension::Recovery.is_fraction());
        assert!(AutonomyDimension::EvidenceQuality.is_fraction());
        assert!(!AutonomyDimension::Security.is_fraction());
        assert!(!AutonomyDimension::Independence.is_fraction());
        assert!(!AutonomyDimension::Efficiency.is_fraction());
        assert!(!AutonomyDimension::Cost.is_fraction());
    }

    #[test]
    fn dimension_all_is_stable() {
        let all = AutonomyDimension::all();
        assert_eq!(all.len(), 10);
        for d in all {
            assert!(!d.label().is_empty());
        }
    }

    // ---------------------------------------------------------------
    // Serde
    // ---------------------------------------------------------------

    #[test]
    fn dimension_score_serde_backward_compat() {
        // A score serialized before `was_clamped` existed must
        // deserialize with `was_clamped = false`.
        let j = r#"{
            "dimension": "correctness",
            "score": 0.5,
            "justification": "test",
            "observation": {
                "dimension": "correctness",
                "value": 0.5,
                "unit": "fraction",
                "note": "test",
                "sample_count": 1
            }
        }"#;
        let s: DimensionScore = serde_json::from_str(j).unwrap();
        assert!(!s.was_clamped);
    }

    #[test]
    fn observation_serde_round_trip() {
        let o = AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
            .unwrap();
        let j = serde_json::to_string(&o).unwrap();
        let back: AutonomyObservation = serde_json::from_str(&j).unwrap();
        assert_eq!(back, o);
    }

    #[test]
    fn report_serde_round_trip() {
        let cfg = AutonomyQualityConfig::default();
        let obs =
            vec![
                AutonomyObservation::new(AutonomyDimension::Correctness, 0.5, "fraction", "test")
                    .unwrap(),
            ];
        let r = build_report(&cfg, obs).unwrap();
        let j = serde_json::to_string(&r).unwrap();
        let back: AutonomyQualityReport = serde_json::from_str(&j).unwrap();
        assert!(back.verify());
        assert_eq!(back.fingerprint, r.fingerprint);
    }
}
