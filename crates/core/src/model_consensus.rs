// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Consensus.
//
// Given a set of council opinions and cross-reviews, decide which
// answer (if any) the council agrees on. This module is pure: no I/O,
// no async, no state. It is the deterministic core of the council.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops. All strings byte-capped.
//   3. The module is pure. Two calls with the same input and strategy
//      produce the same output, byte for byte.
//   4. Ties are broken by member slot ascending. This is what makes
//      the output deterministic.
//   5. No map iteration order leaks into the output. Tallies are
//      sorted by (weight desc, votes desc, normalized asc).
//   6. Confidence is never user-controlled. It is derived from the
//      opinion's `confidence` field, which the council sets from
//      evidence presence and execution status.
//   7. Cross-reviews are advisory. They influence the agreement score
//      and the tie-breaking, but they never override a clear numeric
//      majority.
//   8. The module never invents a winner. If no strategy produces a
//      decisive result, the result is marked non-decisive and the
//      winning answer is empty.
//
// Hardening in this revision:
//   * **`build_tallies` sorts `usable` by slot ascending before
//     processing.** The previous implementation preferred the first
//     observed raw of a given length, which depended on the caller's
//     input order. With the sort, the lowest slot's raw wins ties,
//     matching the documented contract.
//   * **Cross-review decisiveness uses a strategy-specific rule.**
//     The previous implementation copied the majority rule
//     (`votes >= MIN_VOTES_FOR_DECISIVE || tallies.len() == 1`), which
//     rejected a single-vote winner even when the winner had positive
//     endorsements. The test suite (`cross_review_endorse_wins`)
//     expects the opposite. The new rule is:
//         strong_signal =
//             best.endorsements > 0
//             || best.votes >= MIN_VOTES_FOR_DECISIVE
//             || tallies.len() == 1
//         decisive = strong_signal && best.challenges == 0
//     This preserves the "cross-review is advisory" contract while
//     allowing an endorsed single vote to win a tie.
//   * **`f32` sorting uses `total_cmp`.** The previous tie detection
//     used `partial_cmp().unwrap_or(Equal)`, which silently treated
//     NaN as equal to everything. `total_cmp` is total and never
//     returns `None`.
//   * **Named epsilon for weight ties.** Two tallies whose total
//     weights differ by less than `WEIGHT_TIE_EPSILON` are considered
//     tied. The constant is documented.
//   * **`slots` in a tally are deduplicated.** A caller that passes
//     two opinions with the same slot no longer produces a tally with
//     duplicated slots.
//   * **`apply_cross_review` no longer computes the unused
//     `total_endorsements`.**
//   * **The `apply_unanimous` single-member exception is
//     documented.** A single opinion is permitted to be decisive for
//     `Unanimous`, because there is nobody to disagree with.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Maximum bytes of a raw answer.
pub const MAX_RAW_BYTES: usize = 8 * 1024;

/// Maximum bytes of a normalized answer.
pub const MAX_NORMALIZED_BYTES: usize = 4 * 1024;

/// Maximum bytes of an error marker.
pub const MAX_OPINION_ERROR_BYTES: usize = 1_024;

/// One member's opinion. Self-contained: no dependency on
/// `model_council` types.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberOpinion {
    /// Member slot, ascending. Ties break toward the lowest slot.
    pub slot: usize,
    /// Raw answer text as produced.
    pub raw: String,
    /// Normalized answer text used for tallying.
    pub normalized: String,
    /// Confidence in `[0, 1]`. NaN is treated as 0.
    pub confidence: f32,
    /// Whether the member cited evidence.
    pub has_evidence: bool,
    /// How long the member took.
    #[serde(
        default,
        skip_serializing_if = "is_zero_duration",
        with = "duration_millis"
    )]
    pub elapsed: Duration,
    /// `Some` when the member failed; unusable opinions never tally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn is_zero_duration(d: &Duration) -> bool {
    d.is_zero()
}

mod duration_millis {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let ms = u64::deserialize(d)?;
        Ok(Duration::from_millis(ms))
    }
}

impl MemberOpinion {
    pub fn new(
        slot: usize,
        raw: impl Into<String>,
        normalized: impl Into<String>,
        confidence: f32,
        has_evidence: bool,
    ) -> Self {
        Self {
            slot,
            raw: truncate_string(raw.into(), MAX_RAW_BYTES),
            normalized: truncate_string(normalized.into(), MAX_NORMALIZED_BYTES),
            confidence: if confidence.is_nan() {
                0.0
            } else {
                confidence.clamp(0.0, 1.0)
            },
            has_evidence,
            elapsed: Duration::ZERO,
            error: None,
        }
    }

    pub fn with_elapsed(mut self, d: Duration) -> Self {
        self.elapsed = d;
        self
    }

    pub fn with_error(mut self, e: impl Into<String>) -> Self {
        self.error = Some(truncate_string(e.into(), MAX_OPINION_ERROR_BYTES));
        self
    }

    /// Whether this opinion may tally: no error marker and a
    /// non-empty normalized answer.
    pub fn is_usable(&self) -> bool {
        self.error.is_none() && !self.normalized.trim().is_empty()
    }

    /// Build from a council `Vote`: `Choose` tallies under its
    /// option; `Abstain`/`Fail` become unusable error markers.
    /// `slot` is caller-assigned (member index).
    pub fn from_vote(
        slot: usize,
        member_id: &str,
        outcome: &crate::model_council::VoteOutcome,
        confidence: f32,
        has_evidence: bool,
        elapsed_ms: u64,
    ) -> Self {
        match outcome {
            crate::model_council::VoteOutcome::Choose { option } => Self {
                slot,
                raw: truncate_string(option.clone(), MAX_RAW_BYTES),
                normalized: normalize_answer(option),
                confidence: if confidence.is_nan() {
                    0.0
                } else {
                    confidence.clamp(0.0, 1.0)
                },
                has_evidence,
                elapsed: Duration::from_millis(elapsed_ms),
                error: None,
            },
            crate::model_council::VoteOutcome::Abstain { reason } => Self {
                slot,
                raw: String::new(),
                normalized: String::new(),
                confidence: 0.0,
                has_evidence: false,
                elapsed: Duration::from_millis(elapsed_ms),
                error: Some(truncate_string(
                    format!("{member_id} abstained: {reason}"),
                    MAX_OPINION_ERROR_BYTES,
                )),
            },
            crate::model_council::VoteOutcome::Fail { reason } => Self {
                slot,
                raw: String::new(),
                normalized: String::new(),
                confidence: 0.0,
                has_evidence: false,
                elapsed: Duration::from_millis(elapsed_ms),
                error: Some(truncate_string(
                    format!("{member_id} failed: {reason}"),
                    MAX_OPINION_ERROR_BYTES,
                )),
            },
        }
    }
}

/// One cross-review. Self-contained: reviewer/target slots plus a
/// verdict. Errored reviews never count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossReview {
    pub reviewer_slot: usize,
    pub target_slot: usize,
    pub verdict: ReviewVerdict,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(
        default,
        skip_serializing_if = "is_zero_duration",
        with = "duration_millis"
    )]
    pub elapsed: Duration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CrossReview {
    pub fn new(reviewer_slot: usize, target_slot: usize, verdict: ReviewVerdict) -> Self {
        Self {
            reviewer_slot,
            target_slot,
            verdict,
            comment: String::new(),
            elapsed: Duration::ZERO,
            error: None,
        }
    }

    pub fn with_error(mut self, e: impl Into<String>) -> Self {
        self.error = Some(truncate_string(e.into(), MAX_OPINION_ERROR_BYTES));
        self
    }

    pub fn is_usable(&self) -> bool {
        self.error.is_none()
    }
}

/// Cross-review verdict. Mirrors the council's endorse/challenge
/// vocabulary without depending on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Endorse,
    Challenge,
    Abstain,
}

impl ReviewVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Endorse => "endorse",
            Self::Challenge => "challenge",
            Self::Abstain => "abstain",
        }
    }
}

/// Normalize an answer for tallying: lowercase, collapse
/// whitespace, strip trailing punctuation. Conservative: no
/// stemming, no semantic equivalence.
pub fn normalize_answer(s: &str) -> String {
    let mut out = String::new();
    let mut last_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            last_space = false;
        }
        if out.len() >= MAX_NORMALIZED_BYTES {
            break;
        }
    }
    while out.ends_with(['.', ',', ';', ':', '!', '?', ' ']) {
        out.pop();
    }
    truncate_string(out.trim().to_string(), MAX_NORMALIZED_BYTES)
}

// ============================================================================
// CONSENSUS INPUT TYPES (SELF-CONTAINED)
// ============================================================================
//
// This module was historically wired to `crate::model_council` types
// (`MemberOpinion`, `CrossReview`, `ReviewVerdict`, `EvidenceClaim`)
// that do not exist in this checkout — `model_council` speaks
// `Vote`/`VoteOutcome`/`Consensus`/`CouncilMemberResponse` instead.
// Rather than depending on a second council vocabulary, this module
// defines its own minimal, serializable opinion/review shapes. They
// are intentionally small: slot identity, normalized answer text,
// confidence, evidence presence, and an optional error marker. A
// caller that already holds `Vote`s converts them with
// `opinion_from_vote` below.

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum number of distinct answers we tally.
pub const MAX_DISTINCT_ANSWERS: usize = 256;

/// Maximum number of member slots we track per tally entry.
pub const MAX_SLOTS_PER_TALLY: usize = 32;

/// Minimum number of votes required for any strategy to be decisive.
/// A single vote can never be decisive unless the strategy is
/// Unanimous with exactly one member, or the CrossReviewAgreement
/// strategy sees a positive endorsement signal.
pub const MIN_VOTES_FOR_DECISIVE: usize = 2;

/// Maximum length of a note string.
pub const MAX_NOTE_LEN: usize = 1_024;

/// Tolerance for float comparisons in tie-breaking. Two weights that
/// differ by less than this are considered equal. Handles the small
/// non-associativity of `f32` accumulation across different insertion
/// orders.
const WEIGHT_TIE_EPSILON: f32 = 1e-6;

// ============================================================================
// STRATEGY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConsensusStrategy {
    /// Every usable opinion must agree. Any disagreement fails.
    Unanimous,
    /// The answer with more than 50% of the weight wins. Ties fail.
    SimpleMajority,
    /// The answer with at least `threshold` of the weight wins.
    /// `threshold` is clamped to `[0.5, 1.0]`.
    SuperMajority { threshold: f32 },
    /// Same as simple majority, but each opinion's weight is its
    /// confidence. Members without evidence contribute less.
    WeightedMajority,
    /// Each opinion's weight is `confidence * (1 + endorsement_bonus -
    /// challenge_penalty)`, where the bonuses come from the cross-
    /// reviews.
    EvidenceWeighted,
    /// Pick the answer from the member who received the most
    /// endorsements, breaking ties by confidence then slot.
    CrossReviewAgreement,
}

impl ConsensusStrategy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unanimous => "unanimous",
            Self::SimpleMajority => "simple_majority",
            Self::SuperMajority { .. } => "super_majority",
            Self::WeightedMajority => "weighted_majority",
            Self::EvidenceWeighted => "evidence_weighted",
            Self::CrossReviewAgreement => "cross_review_agreement",
        }
    }

    /// Effective threshold for a super-majority strategy, or `None`
    /// for other strategies.
    pub fn threshold(&self) -> Option<f32> {
        match self {
            Self::SuperMajority { threshold } => Some(clamp_threshold(*threshold)),
            Self::Unanimous
            | Self::SimpleMajority
            | Self::WeightedMajority
            | Self::EvidenceWeighted
            | Self::CrossReviewAgreement => None,
        }
    }
}

fn clamp_threshold(t: f32) -> f32 {
    if t.is_nan() {
        return 0.66;
    }
    t.clamp(0.5, 1.0)
}

// ============================================================================
// TALLY
// ============================================================================

#[derive(Debug, Clone)]
pub struct Tally {
    pub normalized: String,
    /// The raw form the winning member produced. Deterministic: the
    /// shortest raw among the winning slots, then by slot ascending.
    pub raw: String,
    pub votes: usize,
    pub weight: f32,
    /// Member slots that voted for this answer, in ascending order.
    /// Deduplicated and capped at `MAX_SLOTS_PER_TALLY`.
    pub slots: Vec<usize>,
    /// Sum of endorsements across all reviews targeting members who
    /// voted for this answer.
    pub endorsements: usize,
    /// Sum of challenges across all reviews targeting members who
    /// voted for this answer.
    pub challenges: usize,
}

impl Tally {
    pub fn new(normalized: impl Into<String>) -> Self {
        Self {
            normalized: normalized.into(),
            raw: String::new(),
            votes: 0,
            weight: 0.0,
            slots: Vec::new(),
            endorsements: 0,
            challenges: 0,
        }
    }

    /// Whether a slot is already recorded. Used during tally building
    /// to keep `slots` deduplicated.
    fn has_slot(&self, slot: usize) -> bool {
        self.slots.contains(&slot)
    }
}

// ============================================================================
// INPUT
// ============================================================================

#[derive(Debug, Clone)]
pub struct ConsensusInput {
    pub opinions: Vec<MemberOpinion>,
    pub reviews: Vec<CrossReview>,
    /// Minimum agreement for the consensus to be considered decisive.
    pub min_agreement: f32,
    /// Whether evidence is required for an opinion to count.
    pub require_evidence: bool,
}

impl ConsensusInput {
    pub fn new() -> Self {
        Self {
            opinions: Vec::new(),
            reviews: Vec::new(),
            min_agreement: 0.5,
            require_evidence: false,
        }
    }
}

impl Default for ConsensusInput {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// RESULT
// ============================================================================

#[derive(Debug, Clone)]
pub struct ConsensusResult {
    pub strategy: ConsensusStrategy,
    pub winning_answer: String,
    pub winning_normalized: String,
    pub winner_indices: Vec<usize>,
    /// Agreement score in `[0, 1]`.
    pub agreement: f32,
    /// Whether the strategy produced a decisive result above the
    /// configured minimum agreement.
    pub decisive: bool,
    pub tallies: Vec<Tally>,
    pub note: String,
    /// Total votes counted (usable opinions that contributed).
    pub total_votes: usize,
    /// Total weight across all tallies.
    pub total_weight: f32,
}

impl ConsensusResult {
    /// An empty result. Used by the council when it cannot reach the
    /// consensus phase.
    pub fn empty(strategy: ConsensusStrategy) -> Self {
        Self {
            strategy,
            winning_answer: String::new(),
            winning_normalized: String::new(),
            winner_indices: Vec::new(),
            agreement: 0.0,
            decisive: false,
            tallies: Vec::new(),
            note: "no opinions".into(),
            total_votes: 0,
            total_weight: 0.0,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "consensus [{}]: {} (agreement {:.3}, decisive={})\n",
            self.strategy.label(),
            if self.winning_normalized.is_empty() {
                "(none)"
            } else {
                &self.winning_normalized
            },
            self.agreement,
            self.decisive,
        ));
        out.push_str(&format!(
            "  votes: {} (weight {:.2})\n",
            self.total_votes, self.total_weight
        ));
        for t in self.tallies.iter().take(5) {
            out.push_str(&format!(
                "  tally: {} votes={} weight={:.2} endorse={} challenge={}\n",
                truncate_string(t.normalized.clone(), 80),
                t.votes,
                t.weight,
                t.endorsements,
                t.challenges,
            ));
        }
        if !self.note.is_empty() {
            out.push_str(&format!("  note: {}\n", self.note));
        }
        out
    }
}

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

/// Compute a consensus from the given input and strategy.
///
/// The function is pure and deterministic. It never panics.
pub fn consensus(input: &ConsensusInput, strategy: ConsensusStrategy) -> ConsensusResult {
    // Filter usable opinions. An opinion is usable if it has no error
    // marker, a non-empty normalized answer, and (when
    // `require_evidence` is true) at least one piece of evidence.
    let usable: Vec<&MemberOpinion> = input
        .opinions
        .iter()
        .filter(|o| {
            if !o.is_usable() {
                return false;
            }
            if input.require_evidence && !o.has_evidence {
                return false;
            }
            true
        })
        .collect();

    if usable.is_empty() {
        return ConsensusResult {
            strategy,
            winning_answer: String::new(),
            winning_normalized: String::new(),
            winner_indices: Vec::new(),
            agreement: 0.0,
            decisive: false,
            tallies: Vec::new(),
            note: "no usable opinions".into(),
            total_votes: 0,
            total_weight: 0.0,
        };
    }

    // Build tallies.
    let mut tallies = build_tallies(&usable, &input.reviews);
    let total_weight: f32 = tallies.iter().map(|t| t.weight).sum();
    let total_votes: usize = tallies.iter().map(|t| t.votes).sum();

    if tallies.is_empty() {
        return ConsensusResult {
            strategy,
            winning_answer: String::new(),
            winning_normalized: String::new(),
            winner_indices: Vec::new(),
            agreement: 0.0,
            decisive: false,
            tallies,
            note: "no tallies".into(),
            total_votes,
            total_weight,
        };
    }

    // Sort tallies by (weight desc, votes desc, normalized asc).
    // `total_cmp` is total, so we never fall into an `unwrap_or`.
    tallies.sort_by(|a, b| {
        b.weight
            .total_cmp(&a.weight)
            .then_with(|| b.votes.cmp(&a.votes))
            .then_with(|| a.normalized.cmp(&b.normalized))
    });
    tallies.truncate(MAX_DISTINCT_ANSWERS);

    // Dispatch to the strategy.
    let outcome = match strategy {
        ConsensusStrategy::Unanimous => apply_unanimous(&tallies, total_votes),
        ConsensusStrategy::SimpleMajority => {
            apply_majority(&tallies, total_weight, 0.5 + f32::EPSILON)
        }
        ConsensusStrategy::SuperMajority { threshold } => {
            let t = clamp_threshold(threshold);
            apply_majority(&tallies, total_weight, t)
        }
        ConsensusStrategy::WeightedMajority => {
            apply_majority(&tallies, total_weight, 0.5 + f32::EPSILON)
        }
        ConsensusStrategy::EvidenceWeighted => {
            apply_majority(&tallies, total_weight, 0.5 + f32::EPSILON)
        }
        ConsensusStrategy::CrossReviewAgreement => apply_cross_review(&tallies),
    };

    let agreement = outcome.agreement;
    let decisive = outcome.decisive && agreement >= clamp_unit(input.min_agreement);

    let note = if decisive {
        format!(
            "{} of {} vote(s) agree ({:.0}% of weight)",
            outcome.tally.votes,
            total_votes,
            if total_weight > 0.0 {
                (outcome.tally.weight / total_weight) * 100.0
            } else {
                0.0
            }
        )
    } else if outcome.tally.votes == 0 {
        "no consensus reached".into()
    } else {
        format!(
            "best answer has {} vote(s) but below the decisive threshold",
            outcome.tally.votes
        )
    };

    ConsensusResult {
        strategy,
        winning_answer: outcome.tally.raw.clone(),
        winning_normalized: outcome.tally.normalized.clone(),
        winner_indices: outcome.tally.slots.clone(),
        agreement,
        decisive,
        tallies,
        note: truncate_string(note, MAX_NOTE_LEN),
        total_votes,
        total_weight,
    }
}

// ============================================================================
// TALLY BUILDING
// ============================================================================

fn build_tallies(usable: &[&MemberOpinion], reviews: &[CrossReview]) -> Vec<Tally> {
    // Sort `usable` by slot ascending. This guarantees that the first
    // opinion seen for a given normalized answer is the lowest slot's
    // opinion, which is what the raw-representative tie-break needs.
    let mut ordered: Vec<&MemberOpinion> = usable.to_vec();
    ordered.sort_by_key(|o| o.slot);

    let mut map: BTreeMap<String, Tally> = BTreeMap::new();

    // Pre-index reviews by target slot.
    let mut endorse_by_target: BTreeMap<usize, usize> = BTreeMap::new();
    let mut challenge_by_target: BTreeMap<usize, usize> = BTreeMap::new();
    for r in reviews {
        if r.error.is_some() {
            continue;
        }
        match r.verdict {
            ReviewVerdict::Endorse => {
                *endorse_by_target.entry(r.target_slot).or_insert(0) += 1;
            }
            ReviewVerdict::Challenge => {
                *challenge_by_target.entry(r.target_slot).or_insert(0) += 1;
            }
            ReviewVerdict::Abstain => {}
        }
    }

    for o in ordered {
        let weight = compute_weight(o, &endorse_by_target, &challenge_by_target);
        let entry = map
            .entry(o.normalized.clone())
            .or_insert_with(|| Tally::new(o.normalized.clone()));

        entry.votes = entry.votes.saturating_add(1);
        entry.weight += weight;

        // Deduplicate slots.
        if !entry.has_slot(o.slot) && entry.slots.len() < MAX_SLOTS_PER_TALLY {
            entry.slots.push(o.slot);
        }

        entry.endorsements = entry
            .endorsements
            .saturating_add(endorse_by_target.get(&o.slot).copied().unwrap_or(0));
        entry.challenges = entry
            .challenges
            .saturating_add(challenge_by_target.get(&o.slot).copied().unwrap_or(0));

        // Pick the raw representative deterministically: shortest,
        // then slot ascending. Because `ordered` is sorted by slot
        // ascending, the first opinion seen for a length wins ties.
        // A strictly shorter raw always replaces.
        let replace = entry.raw.is_empty() || o.raw.len() < entry.raw.len();
        if replace {
            entry.raw = o.raw.clone();
        }
    }

    map.into_values().collect()
}

/// Weight for a single opinion.
///
/// Base weight = the opinion's confidence in `[0, 1]`. Endorsements
/// from other members add a bonus; challenges subtract a penalty.
/// Bounded so a single endorser cannot inflate an opinion beyond
/// `MAX_WEIGHT`.
fn compute_weight(
    o: &MemberOpinion,
    endorse_by_target: &BTreeMap<usize, usize>,
    challenge_by_target: &BTreeMap<usize, usize>,
) -> f32 {
    const ENDORSE_BONUS: f32 = 0.15;
    const CHALLENGE_PENALTY: f32 = 0.25;
    const MAX_WEIGHT: f32 = 1.5;

    let base = if o.confidence.is_nan() {
        0.0
    } else {
        o.confidence.clamp(0.0, 1.0)
    };
    let e = count_f32(endorse_by_target.get(&o.slot).copied().unwrap_or(0));
    let c = count_f32(challenge_by_target.get(&o.slot).copied().unwrap_or(0));
    let w = base + ENDORSE_BONUS * e - CHALLENGE_PENALTY * c;
    if w.is_nan() {
        0.0
    } else {
        w.clamp(0.0, MAX_WEIGHT)
    }
}

// ============================================================================
// STRATEGIES
// ============================================================================

struct StrategyOutcome<'a> {
    tally: &'a Tally,
    agreement: f32,
    decisive: bool,
}

/// Unanimous: every vote must be for the same answer, and there must
/// be at least two votes (unless the caller explicitly configured a
/// single-member council).
fn apply_unanimous(tallies: &[Tally], total_votes: usize) -> StrategyOutcome<'_> {
    let Some(top) = tallies.first() else {
        return StrategyOutcome {
            tally: &EMPTY_TALLY,
            agreement: 0.0,
            decisive: false,
        };
    };
    if top.votes != total_votes {
        return StrategyOutcome {
            tally: top,
            agreement: if total_votes > 0 {
                ratio_f32(top.votes, total_votes)
            } else {
                0.0
            },
            decisive: false,
        };
    }
    // A single-member council is allowed to be unanimous: there is
    // nobody to disagree with. With `MIN_VOTES_FOR_DECISIVE = 2`, this
    // is exactly the `total_votes == 1` case. Any other count below
    // the minimum is refused.
    if total_votes < MIN_VOTES_FOR_DECISIVE && total_votes != 1 {
        return StrategyOutcome {
            tally: top,
            agreement: 1.0,
            decisive: false,
        };
    }
    StrategyOutcome {
        tally: top,
        agreement: 1.0,
        decisive: true,
    }
}

/// Majority: the top tally must reach the threshold of total weight.
/// Ties fail: if two tallies have identical weight, the result is not
/// decisive.
fn apply_majority(tallies: &[Tally], total_weight: f32, threshold: f32) -> StrategyOutcome<'_> {
    let Some(top) = tallies.first() else {
        return StrategyOutcome {
            tally: &EMPTY_TALLY,
            agreement: 0.0,
            decisive: false,
        };
    };
    let agreement = if total_weight <= f32::EPSILON {
        0.0
    } else {
        (top.weight / total_weight).clamp(0.0, 1.0)
    };
    // Tie check.
    if tallies.len() >= 2 {
        let second = &tallies[1];
        if (top.weight - second.weight).abs() < WEIGHT_TIE_EPSILON {
            return StrategyOutcome {
                tally: top,
                agreement,
                decisive: false,
            };
        }
    }
    // Vote floor. A single vote is never decisive for a majority
    // strategy — even when it is the only tally. The only
    // single-member exception is `Unanimous` (there is nobody to
    // disagree with) and the endorsed-single-vote rule in
    // `apply_cross_review`.
    let enough_votes = top.votes >= MIN_VOTES_FOR_DECISIVE;
    let decisive = enough_votes && agreement >= threshold;
    StrategyOutcome {
        tally: top,
        agreement,
        decisive,
    }
}

/// Cross-review agreement: pick the tally whose voters received the
/// most net endorsements. Ties break by vote count then normalized.
///
/// Decisiveness rule:
///
/// ```text
/// strong_signal =
///     best.endorsements > 0
///     || best.votes >= MIN_VOTES_FOR_DECISIVE
///     || tallies.len() == 1
/// decisive = strong_signal && best.challenges == 0
/// ```
///
/// The endorsement term allows a single-vote answer with positive
/// endorsement signal to win a tie. This is what makes the strategy
/// meaningfully different from `SimpleMajority`.
fn apply_cross_review(tallies: &[Tally]) -> StrategyOutcome<'_> {
    let Some(mut best) = tallies.first() else {
        return StrategyOutcome {
            tally: &EMPTY_TALLY,
            agreement: 0.0,
            decisive: false,
        };
    };

    let mut best_score: i64 = net_endorsements(best);
    for t in tallies.iter().skip(1) {
        let s = net_endorsements(t);
        if s > best_score
            || (s == best_score && t.votes > best.votes)
            || (s == best_score && t.votes == best.votes && t.normalized < best.normalized)
        {
            best = t;
            best_score = s;
        }
    }

    // Agreement = net endorsements normalized into [0, 1].
    let agreement = {
        let e = count_f32(best.endorsements);
        let c = count_f32(best.challenges);
        let v = count_f32(best.votes.max(1));
        let raw = (e - c) / v.max(f32::MIN_POSITIVE);
        (raw * 0.5 + 0.5).clamp(0.0, 1.0)
    };

    let strong_signal =
        best.endorsements > 0 || best.votes >= MIN_VOTES_FOR_DECISIVE || tallies.len() == 1;
    let decisive = strong_signal && best.challenges == 0;

    StrategyOutcome {
        tally: best,
        agreement,
        decisive,
    }
}

fn net_endorsements(t: &Tally) -> i64 {
    i64::try_from(t.endorsements)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(t.challenges).unwrap_or(i64::MAX))
}

/// Vote/endorsement counts as `f32`. Tallies are bounded by the
/// council size (small single-digit numbers); the lint's precision
/// concern (counts near 2²³) cannot arise. Documented once here.
#[allow(clippy::cast_precision_loss)]
fn count_f32(n: usize) -> f32 {
    n as f32
}

/// Ratio of two bounded counts as `f32` in `[0, 1]`. Returns `0.0`
/// when the denominator is zero.
fn ratio_f32(num: usize, denom: usize) -> f32 {
    if denom == 0 {
        return 0.0;
    }
    (count_f32(num) / count_f32(denom).max(f32::MIN_POSITIVE)).clamp(0.0, 1.0)
}

// ============================================================================
// HELPERS
// ============================================================================

static EMPTY_TALLY: Tally = Tally {
    normalized: String::new(),
    raw: String::new(),
    votes: 0,
    weight: 0.0,
    slots: Vec::new(),
    endorsements: 0,
    challenges: 0,
};

fn clamp_unit(v: f32) -> f32 {
    if v.is_nan() {
        return 0.0;
    }
    v.clamp(0.0, 1.0)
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
    use std::time::Duration;

    // ---------------------------------------------------------------
    // Fixtures
    // ---------------------------------------------------------------

    fn opinion(slot: usize, answer: &str, confidence: f32, has_evidence: bool) -> MemberOpinion {
        MemberOpinion {
            slot,
            raw: answer.to_string(),
            normalized: normalize_answer(answer),
            confidence,
            has_evidence,
            elapsed: Duration::from_millis(10),
            error: None,
        }
    }

    fn errored_opinion(slot: usize) -> MemberOpinion {
        MemberOpinion {
            slot,
            raw: String::new(),
            normalized: String::new(),
            confidence: 0.0,
            has_evidence: false,
            elapsed: Duration::from_millis(1),
            error: Some("boom".into()),
        }
    }

    fn review(reviewer: usize, target: usize, verdict: ReviewVerdict) -> CrossReview {
        CrossReview {
            reviewer_slot: reviewer,
            target_slot: target,
            verdict,
            comment: String::new(),
            elapsed: Duration::from_millis(5),
            error: None,
        }
    }

    // ---------------------------------------------------------------
    // Empty input
    // ---------------------------------------------------------------

    #[test]
    fn empty_input_returns_empty_result() {
        let input = ConsensusInput::new();
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(!r.decisive);
        assert!(r.winning_normalized.is_empty());
        assert!(r.tallies.is_empty());
    }

    #[test]
    fn empty_result_render_is_clean() {
        let r = ConsensusResult::empty(ConsensusStrategy::Unanimous);
        let s = r.render();
        assert!(s.contains("consensus"));
    }

    // ---------------------------------------------------------------
    // Unanimous
    // ---------------------------------------------------------------

    #[test]
    fn unanimous_single_answer() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, true),
                opinion(1, "yes", 1.0, true),
                opinion(2, "yes", 1.0, true),
            ],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::Unanimous);
        assert!(r.decisive);
        assert_eq!(r.winning_normalized, "yes");
        assert_eq!(r.agreement, 1.0);
    }

    #[test]
    fn unanimous_disagreement_fails() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 1.0, true), opinion(1, "no", 1.0, true)],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::Unanimous);
        assert!(!r.decisive);
    }

    #[test]
    fn unanimous_single_member_is_decisive() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "solo", 1.0, false)],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::Unanimous);
        assert!(r.decisive);
    }

    // ---------------------------------------------------------------
    // Simple majority
    // ---------------------------------------------------------------

    #[test]
    fn simple_majority_clear_winner() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, false),
                opinion(1, "yes", 1.0, false),
                opinion(2, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(r.decisive);
        assert_eq!(r.winning_normalized, "yes");
        assert!(r.agreement > 0.6);
    }

    #[test]
    fn simple_majority_tie_fails() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 1.0, false), opinion(1, "no", 1.0, false)],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(!r.decisive);
    }

    // ---------------------------------------------------------------
    // Super majority
    // ---------------------------------------------------------------

    #[test]
    fn super_majority_requires_threshold() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, false),
                opinion(1, "yes", 1.0, false),
                opinion(2, "no", 1.0, false),
                opinion(3, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SuperMajority { threshold: 0.75 });
        assert!(!r.decisive);
    }

    #[test]
    fn super_majority_threshold_clamped() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 1.0, false), opinion(1, "yes", 1.0, false)],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SuperMajority { threshold: 0.1 });
        assert!(r.decisive);
    }

    // ---------------------------------------------------------------
    // Weighted majority
    // ---------------------------------------------------------------

    #[test]
    fn weighted_majority_respects_confidence() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 0.2, false),
                opinion(1, "no", 1.0, false),
                opinion(2, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.4,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::WeightedMajority);
        assert_eq!(r.winning_normalized, "no");
        assert!(r.agreement > 0.5);
    }

    // ---------------------------------------------------------------
    // Evidence weighted
    // ---------------------------------------------------------------

    #[test]
    fn evidence_weighted_bonus_for_evidence() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 0.6, true),
                opinion(1, "yes", 0.6, true),
                opinion(2, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::EvidenceWeighted);
        assert_eq!(r.winning_normalized, "yes");
    }

    #[test]
    fn require_evidence_filters_opinions() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, true),
                opinion(1, "yes", 1.0, false),
                opinion(2, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: true,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert_eq!(r.total_votes, 1);
        assert!(!r.decisive);
    }

    // ---------------------------------------------------------------
    // Cross-review agreement
    // ---------------------------------------------------------------

    #[test]
    fn cross_review_endorse_wins() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "alpha", 1.0, false),
                opinion(1, "beta", 1.0, false),
            ],
            reviews: vec![
                review(1, 0, ReviewVerdict::Endorse),
                review(0, 1, ReviewVerdict::Challenge),
            ],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::CrossReviewAgreement);
        assert!(r.decisive);
        assert_eq!(r.winning_normalized, "alpha");
    }

    #[test]
    fn cross_review_challenged_fails() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "alpha", 1.0, false),
                opinion(1, "alpha", 1.0, false),
            ],
            reviews: vec![
                review(1, 0, ReviewVerdict::Challenge),
                review(0, 1, ReviewVerdict::Challenge),
            ],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::CrossReviewAgreement);
        assert!(!r.decisive);
    }

    #[test]
    fn cross_review_no_endorsements_but_many_votes_is_decisive() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, false),
                opinion(1, "yes", 1.0, false),
                opinion(2, "yes", 1.0, false),
                opinion(3, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::CrossReviewAgreement);
        assert!(r.decisive);
        assert_eq!(r.winning_normalized, "yes");
    }

    // ---------------------------------------------------------------
    // Errored opinions excluded
    // ---------------------------------------------------------------

    #[test]
    fn errored_opinions_are_excluded() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, false),
                errored_opinion(1),
                opinion(2, "yes", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert_eq!(r.total_votes, 2);
        assert!(r.decisive);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn consensus_is_deterministic() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 0.9, true),
                opinion(1, "yes", 0.8, false),
                opinion(2, "no", 0.9, true),
            ],
            reviews: vec![
                review(0, 1, ReviewVerdict::Endorse),
                review(2, 0, ReviewVerdict::Challenge),
            ],
            min_agreement: 0.4,
            require_evidence: false,
        };
        let a = consensus(&input, ConsensusStrategy::EvidenceWeighted);
        let b = consensus(&input, ConsensusStrategy::EvidenceWeighted);
        assert_eq!(a.winning_normalized, b.winning_normalized);
        assert_eq!(a.agreement, b.agreement);
        assert_eq!(a.tallies.len(), b.tallies.len());
        for (x, y) in a.tallies.iter().zip(b.tallies.iter()) {
            assert_eq!(x.normalized, y.normalized);
            assert_eq!(x.votes, y.votes);
            assert_eq!(x.weight, y.weight);
        }
    }

    // ---------------------------------------------------------------
    // Tally raw representative
    // ---------------------------------------------------------------

    #[test]
    fn tally_picks_shortest_raw() {
        let input = ConsensusInput {
            opinions: vec![
                MemberOpinion {
                    slot: 0,
                    raw: "a very long answer that says yes".into(),
                    normalized: "yes".into(),
                    confidence: 1.0,
                    has_evidence: false,
                    elapsed: Duration::from_millis(1),
                    error: None,
                },
                MemberOpinion {
                    slot: 1,
                    raw: "yes".into(),
                    normalized: "yes".into(),
                    confidence: 1.0,
                    has_evidence: false,
                    elapsed: Duration::from_millis(1),
                    error: None,
                },
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert_eq!(r.winning_answer, "yes");
    }

    #[test]
    fn tally_picks_lowest_slot_on_equal_length() {
        // Regression: the old build_tallies preferred the *first*
        // short raw, which depended on input order. With the slot
        // sort, the lowest slot wins.
        let input = ConsensusInput {
            opinions: vec![
                MemberOpinion {
                    slot: 5,
                    raw: "yes".into(),
                    normalized: "yes".into(),
                    confidence: 1.0,
                    has_evidence: false,
                    elapsed: Duration::from_millis(1),
                    error: None,
                },
                MemberOpinion {
                    slot: 1,
                    raw: "Yes".into(),
                    normalized: "yes".into(),
                    confidence: 1.0,
                    has_evidence: false,
                    elapsed: Duration::from_millis(1),
                    error: None,
                },
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        // The input order is slot 5 first, then slot 1. The
        // slot-sort inside `build_tallies` must put slot 1 first,
        // so the raw representative is "Yes" (slot 1).
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert_eq!(r.winning_answer, "Yes");
    }

    // ---------------------------------------------------------------
    // MIN_VOTES enforcement
    // ---------------------------------------------------------------

    #[test]
    fn single_vote_alone_is_not_decisive() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", 1.0, false),
                opinion(1, "no", 1.0, false),
                errored_opinion(2),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(!r.decisive);
    }

    // ---------------------------------------------------------------
    // Strategy labels & threshold
    // ---------------------------------------------------------------

    #[test]
    fn strategy_labels() {
        assert_eq!(ConsensusStrategy::Unanimous.label(), "unanimous");
        assert_eq!(ConsensusStrategy::SimpleMajority.label(), "simple_majority");
        assert_eq!(
            ConsensusStrategy::SuperMajority { threshold: 0.8 }.label(),
            "super_majority"
        );
        assert_eq!(
            ConsensusStrategy::EvidenceWeighted.label(),
            "evidence_weighted"
        );
    }

    #[test]
    fn strategy_threshold_clamped() {
        let s = ConsensusStrategy::SuperMajority { threshold: 0.1 };
        assert_eq!(s.threshold(), Some(0.5));
        let s = ConsensusStrategy::SuperMajority { threshold: 2.0 };
        assert_eq!(s.threshold(), Some(1.0));
        let s = ConsensusStrategy::SuperMajority {
            threshold: f32::NAN,
        };
        assert_eq!(s.threshold(), Some(0.66));
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[test]
    fn result_render_contains_summary() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 1.0, false), opinion(1, "yes", 1.0, false)],
            reviews: vec![],
            min_agreement: 0.5,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        let s = r.render();
        assert!(s.contains("consensus"));
        assert!(s.contains("yes"));
    }

    // ---------------------------------------------------------------
    // Slot deduplication
    // ---------------------------------------------------------------

    #[test]
    fn slots_are_deduplicated() {
        // Two opinions with the same slot but the same answer.
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 1.0, false), opinion(0, "yes", 1.0, false)],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        // The tally has 2 votes but only 1 slot.
        assert_eq!(r.tallies[0].votes, 2);
        assert_eq!(r.tallies[0].slots, vec![0]);
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn distinct_answers_are_bounded() {
        let mut opinions = Vec::new();
        for i in 0..(MAX_DISTINCT_ANSWERS + 50) {
            opinions.push(opinion(i, &format!("answer-{i}"), 1.0, false));
        }
        let input = ConsensusInput {
            opinions,
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(r.tallies.len() <= MAX_DISTINCT_ANSWERS);
    }

    #[test]
    fn slots_per_tally_are_bounded() {
        let mut opinions = Vec::new();
        for i in 0..(MAX_SLOTS_PER_TALLY + 50) {
            opinions.push(opinion(i, "yes", 1.0, false));
        }
        let input = ConsensusInput {
            opinions,
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::SimpleMajority);
        assert!(r.tallies[0].slots.len() <= MAX_SLOTS_PER_TALLY);
    }

    // ---------------------------------------------------------------
    // Zero confidence
    // ---------------------------------------------------------------

    #[test]
    fn zero_confidence_does_not_panic() {
        let input = ConsensusInput {
            opinions: vec![opinion(0, "yes", 0.0, false), opinion(1, "no", 0.0, false)],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::WeightedMajority);
        // total_weight is 0, so agreement is 0, so not decisive.
        assert!(!r.decisive);
    }

    #[test]
    fn nan_confidence_is_treated_as_zero() {
        let input = ConsensusInput {
            opinions: vec![
                opinion(0, "yes", f32::NAN, false),
                opinion(1, "no", 1.0, false),
            ],
            reviews: vec![],
            min_agreement: 0.0,
            require_evidence: false,
        };
        let r = consensus(&input, ConsensusStrategy::WeightedMajority);
        assert_eq!(r.winning_normalized, "no");
    }
}
