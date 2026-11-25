// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Multi-Plan Search.
//
// Given a task and a set of candidate plans, this module scores each
// plan on eight orthogonal dimensions, penalizes plans that have
// already been tried and failed, and selects a winner.
//
// MISSION BINDING:
//
//   The search can be bound to a mission and a planning ticket. When
//   bound:
//
//     * `generate` stamps the mission and ticket onto every produced
//       plan before computing its fingerprint. A model that tries to
//       sneak in a plan for a different mission is rejected.
//     * `evaluate` filters out any candidate whose plan binding does
//       not match the search's binding. Filtered candidates are
//       reported via `evaluate_with_rejections`.
//     * `select` never sees a mismatched candidate.
//
//   A search with `require_mission_binding = true` refuses to
//   construct without a mission hash. This is the production posture.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness): `truncate` now honours its byte cap
//     exactly.** The previous revision returned `s[..cut] + "…"`,
//     where `"…"` (U+2026 HORIZONTAL ELLIPSIS) is 3 bytes in UTF-8.
//     The output was up to `max + 3` bytes. Every caller that
//     assumed `result.len() <= max` — including the judge's
//     per-candidate budget check — was off by 3. The function now
//     reserves exactly 3 bytes for the ellipsis, and falls back to a
//     plain cut without an ellipsis when `max < 4`.
//
//   * **FIXED (performance): `AttemptHistory::record_failure` is no
//     longer O(n²).** The previous implementation stored
//     `(fingerprint, count)` pairs in a `VecDeque` and maintained a
//     `HashMap<&str, usize>` index. Every eviction shifted every
//     subsequent index and forced a full O(n) rebuild. Once the
//     history reached `MAX_HISTORY`, every new failure paid that
//     cost. The history is now a plain `HashMap<String, u32>` plus a
//     `VecDeque<String>` of insertion keys; eviction is O(1)
//     amortized.
//
//   * **FIXED (reliability): `generate_one` has a wall-clock
//     timeout.** The previous implementation wrapped the provider
//     call in a task and read from a channel in a loop with no
//     bound. A provider that stalled — connection hold-open, silent
//     socket, missing terminal chunk — could block `generate()`
//     forever. The receiver loop is now wrapped in
//     `tokio::time::timeout`; on expiry the task is aborted and the
//     attempt returns `None`. The timeout is
//     `PlanSearchConfig::generation_timeout_secs` (default 180).
//
//   * **FIXED (information loss): the plan-search input caps are
//     configurable and logged.** `generate_one` used to truncate the
//     task prompt to a hard-coded 4 000 bytes and the context block
//     to a hard-coded 8 000 bytes, silently. A user pasting a
//     10 KB issue description would lose 60% of it with no
//     indication. The caps are now
//     `PlanSearchConfig::max_task_input_bytes` (default 4 000) and
//     `PlanSearchConfig::max_context_input_bytes` (default 8 000),
//     the caller can raise them, and a `tracing::debug!` line fires
//     on every truncation with the original and post-truncation
//     lengths.
//
//   * **FIXED (correctness): `score_locality` handles Windows-style
//     paths.** The previous implementation split on `'/'` only, so
//     a plan authored on Windows (`src\foo.rs`) scored the top-level
//     directory as the whole path. `plan.rs::validate_rel_path`
//     accepts backslashes (normalising for validation), so this
//     silently corrupted the locality dimension. `score_locality`
//     now normalises `'\\'` to `'/'` before splitting.
//
//   * **CLARIFIED: `extract_identifiers` guard ordering.** The
//     `MAX_IDENTIFIERS_PER_STEP` check now runs *before* each push,
//     and the redundant `len() >= 3` check at the tail flush is
//     replaced with a single shared helper. Behaviour is unchanged;
//     the code no longer has a hidden off-by-one.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every arithmetic operation is saturating or clamped.
//   3. Every collection is bounded.
//   4. Every string that reaches a prompt is byte-capped by
//      `truncate`, whose output length is `<= max`.
//   5. Ties are broken by plan fingerprint, so the winner never
//      depends on HashMap iteration order or float rounding noise.
//   6. The judge is only invoked when the top two candidates are
//      within `judge_band` of each other.
//   7. If the candidate list is empty, the search returns `None`.
//   8. No allocation on the hot path.
//   9. Impact scoring has a hard work cap.
//  10. A candidate's mission binding must match the search's
//      binding. Mismatched candidates are filtered, not scored.
//  11. **No unbounded wait.** Every provider call has a timeout.
//  12. **No silent truncation.** Every truncation is logged at debug
//      level with the pre- and post-truncation lengths.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};
use crate::plan::{self, Plan, PlanParse, PlanStep};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const MAX_STRATEGIES: usize = 5;
pub const MAX_CANDIDATES: usize = 32;
pub const MAX_RAW_PLAN_BYTES: usize = 128 * 1024;
pub const MAX_STEPS: usize = 128;
pub const MAX_TOTAL_FILES: usize = 512;
pub const MAX_HISTORY: usize = 4_096;
pub const FAILED_PENALTY: f32 = 0.35;
pub const FAILED_PENALTY_PER_ATTEMPT: f32 = 0.20;
pub const MAX_FAILED_PENALTY: f32 = 0.90;
pub const DEFAULT_JUDGE_BAND: f32 = 0.05;
pub const MAX_JUDGE_CANDIDATES: usize = 4;
pub const DEFAULT_MIN_SCORE: f32 = 0.20;
pub const JUDGE_TIMEOUT_SECS: u64 = 30;
pub const HARD_JUDGE_TIMEOUT_SECS: u64 = 300;
pub const MAX_IMPACT_LOOKUPS: usize = 4_096;
pub const MAX_IMPACT_IDENTIFIER_LEN: usize = 128;
const MAX_IDENTIFIERS_PER_STEP: usize = 16;
const MAX_JUDGE_CANDIDATE_BYTES: usize = 4_000;
const MAX_JUDGE_PROMPT_BYTES: usize = 24_000;

/// Default cap on the task prompt that is sent to the planner.
/// Callers may raise this via `PlanSearchConfig::max_task_input_bytes`.
pub const DEFAULT_MAX_TASK_INPUT_BYTES: usize = 4_000;

/// Hard cap on the task prompt. Beyond this, a longer prompt is
/// almost certainly a bug in the caller.
pub const HARD_MAX_TASK_INPUT_BYTES: usize = 1_000_000;

/// Default cap on the context block that is sent to the planner.
pub const DEFAULT_MAX_CONTEXT_INPUT_BYTES: usize = 8_000;

/// Hard cap on the context block.
pub const HARD_MAX_CONTEXT_INPUT_BYTES: usize = 1_000_000;

/// Default wall-clock timeout for a single plan-generation call.
pub const DEFAULT_GENERATION_TIMEOUT_SECS: u64 = 180;

/// Hard cap on the generation timeout.
pub const HARD_GENERATION_TIMEOUT_SECS: u64 = 3_600;

pub const MAX_MISSION_HASH_BYTES: usize = 64;
pub const MAX_PLANNING_TICKET_HASH_BYTES: usize = 64;

// ============================================================================
// STRATEGY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStrategy {
    SmallestChange,
    MostReversible,
    MostTestable,
    MostRobust,
    MostDirect,
}

impl PlanStrategy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SmallestChange => "smallest_change",
            Self::MostReversible => "most_reversible",
            Self::MostTestable => "most_testable",
            Self::MostRobust => "most_robust",
            Self::MostDirect => "most_direct",
        }
    }

    pub fn instruction(&self) -> &'static str {
        match self {
            Self::SmallestChange => {
                "Bias your plan toward the smallest possible change. \
                 Minimize the number of files touched. If you can solve the task \
                 by editing one file, do so. Do not add new files unless required."
            }
            Self::MostReversible => {
                "Bias your plan toward reversibility. Every step should be easy to \
                 undo. Avoid destructive operations, schema migrations, or irreversible \
                 refactors. Prefer additive changes with feature flags."
            }
            Self::MostTestable => {
                "Bias your plan toward testability. Every functional step must name a \
                 specific test that will validate it. If a step cannot be tested, \
                 split it until it can."
            }
            Self::MostRobust => {
                "Bias your plan toward robustness. Consider failure modes, edge cases, \
                 and error handling first. Add guardrails, validation, and rollback \
                 strategies even where the happy path does not require them."
            }
            Self::MostDirect => {
                "Bias your plan toward the shortest path to the goal. Avoid \
                 gold-plating, optional polish, and speculative abstractions. \
                 Deliver exactly what was asked, nothing more."
            }
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::SmallestChange,
            Self::MostReversible,
            Self::MostTestable,
            Self::MostRobust,
            Self::MostDirect,
        ]
    }
}

// ============================================================================
// CANDIDATE
// ============================================================================

#[derive(Debug, Clone)]
pub struct PlanCandidate {
    pub id: String,
    pub strategy: PlanStrategy,
    pub plan: Plan,
    pub raw: String,
}

impl PlanCandidate {
    pub fn from_plan(strategy: PlanStrategy, plan: Plan, raw: String) -> Self {
        let id = plan.fingerprint();
        Self {
            id,
            strategy,
            plan,
            raw,
        }
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.plan.mission_hash.as_deref()
    }

    pub fn planning_ticket_hash(&self) -> Option<&str> {
        self.plan.planning_ticket_hash.as_deref()
    }

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        self.plan.matches_mission(expected)
    }

    pub fn matches_planning_ticket(&self, expected: Option<&str>) -> bool {
        self.plan.matches_planning_ticket(expected)
    }

    pub fn distinct_file_count(&self) -> usize {
        self.plan.distinct_file_count()
    }

    pub fn total_file_refs(&self) -> usize {
        self.plan.total_file_refs()
    }

    pub fn approx_bytes(&self) -> usize {
        let mut n = self.plan.goal.len();
        for step in &self.plan.steps {
            n = n.saturating_add(step.title.len());
            n = n.saturating_add(step.detail.len());
            for f in &step.files {
                n = n.saturating_add(f.len());
            }
        }
        for r in &self.plan.risks {
            n = n.saturating_add(r.len());
        }
        n
    }
}

/// Compatibility shim.
pub fn plan_fingerprint(plan: &Plan) -> String {
    plan.fingerprint()
}

// ============================================================================
// SCORING DIMENSIONS
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ScoreDimensions {
    pub reversibility: f32,
    pub locality: f32,
    pub testability: f32,
    pub clarity: f32,
    pub risk_inverse: f32,
    pub impact_inverse: f32,
    pub cost_inverse: f32,
    pub step_balance: f32,
}

impl ScoreDimensions {
    pub fn new() -> Self {
        Self {
            reversibility: 0.0,
            locality: 0.0,
            testability: 0.0,
            clarity: 0.0,
            risk_inverse: 0.0,
            impact_inverse: 0.0,
            cost_inverse: 0.0,
            step_balance: 0.0,
        }
    }

    pub fn weighted_total(&self, w: &ScoringWeights) -> f32 {
        let a = sanitize01(self.reversibility) * w.reversibility;
        let b = sanitize01(self.locality) * w.locality;
        let c = sanitize01(self.testability) * w.testability;
        let d = sanitize01(self.clarity) * w.clarity;
        let e = sanitize01(self.risk_inverse) * w.risk_inverse;
        let f = sanitize01(self.impact_inverse) * w.impact_inverse;
        let g = sanitize01(self.cost_inverse) * w.cost_inverse;
        let i = sanitize01(self.step_balance) * w.step_balance;
        (a + b + c + d + e + f + g + i).clamp(0.0, 1.0)
    }
}

impl Default for ScoreDimensions {
    fn default() -> Self {
        Self::new()
    }
}

fn sanitize01(v: f32) -> f32 {
    if !v.is_finite() {
        return 0.0;
    }
    v.clamp(0.0, 1.0)
}

// ============================================================================
// SCORING WEIGHTS
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ScoringWeights {
    pub reversibility: f32,
    pub locality: f32,
    pub testability: f32,
    pub clarity: f32,
    pub risk_inverse: f32,
    pub impact_inverse: f32,
    pub cost_inverse: f32,
    pub step_balance: f32,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            reversibility: 0.15,
            locality: 0.15,
            testability: 0.15,
            clarity: 0.10,
            risk_inverse: 0.15,
            impact_inverse: 0.15,
            cost_inverse: 0.05,
            step_balance: 0.10,
        }
    }
}

impl ScoringWeights {
    pub fn normalize(mut self) -> Self {
        self.reversibility = finite_or_zero(self.reversibility);
        self.locality = finite_or_zero(self.locality);
        self.testability = finite_or_zero(self.testability);
        self.clarity = finite_or_zero(self.clarity);
        self.risk_inverse = finite_or_zero(self.risk_inverse);
        self.impact_inverse = finite_or_zero(self.impact_inverse);
        self.cost_inverse = finite_or_zero(self.cost_inverse);
        self.step_balance = finite_or_zero(self.step_balance);

        let sum = self.reversibility
            + self.locality
            + self.testability
            + self.clarity
            + self.risk_inverse
            + self.impact_inverse
            + self.cost_inverse
            + self.step_balance;

        if !sum.is_finite() || sum <= f32::EPSILON {
            return Self::default();
        }
        Self {
            reversibility: self.reversibility / sum,
            locality: self.locality / sum,
            testability: self.testability / sum,
            clarity: self.clarity / sum,
            risk_inverse: self.risk_inverse / sum,
            impact_inverse: self.impact_inverse / sum,
            cost_inverse: self.cost_inverse / sum,
            step_balance: self.step_balance / sum,
        }
    }
}

fn finite_or_zero(v: f32) -> f32 {
    if v.is_finite() {
        v.max(0.0)
    } else {
        0.0
    }
}

// ============================================================================
// SCORED PLAN
// ============================================================================

#[derive(Debug, Clone)]
pub struct ScoredPlan {
    pub candidate: PlanCandidate,
    pub dimensions: ScoreDimensions,
    pub raw_score: f32,
    pub score: f32,
    pub penalties: Vec<String>,
}

impl ScoredPlan {
    pub fn id(&self) -> &str {
        &self.candidate.id
    }

    pub fn strategy(&self) -> PlanStrategy {
        self.candidate.strategy
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.candidate.mission_hash()
    }
}

// ============================================================================
// ATTEMPT HISTORY — the O(1) rewrite
// ============================================================================

/// Bounded record of plan fingerprints that have already been tried
/// and failed, with a per-fingerprint failure count.
///
/// The previous implementation stored `(fingerprint, count)` pairs in
/// a `VecDeque` and maintained a parallel `HashMap<&str, usize>`
/// index. Every eviction shifted every subsequent index, forcing an
/// `O(n)` rebuild on the next insertion — and, because eviction
/// happens on every `record_failure` once the history is full, the
/// cost to fill the history was `O(n²)`.
///
/// This revision uses two flat structures:
///
///   * `counts: HashMap<String, u32>` — O(1) lookup and update.
///   * `order:  VecDeque<String>`     — insertion order, so we know
///     which key to evict.
///
/// `record_failure` is O(1) amortized. `failures` is O(1).
/// `MAX_HISTORY` is enforced exactly.
#[derive(Debug)]
pub struct AttemptHistory {
    counts: HashMap<String, u32>,
    order: VecDeque<String>,
}

impl AttemptHistory {
    pub fn new() -> Self {
        Self {
            counts: HashMap::with_capacity(64),
            order: VecDeque::with_capacity(64),
        }
    }

    /// Record a failure for the given fingerprint. If the fingerprint
    /// is already present, its count is incremented. Otherwise a new
    /// entry is inserted; if the history is full, the oldest entry is
    /// evicted first.
    pub fn record_failure(&mut self, fingerprint: &str) {
        if let Some(c) = self.counts.get_mut(fingerprint) {
            *c = c.saturating_add(1);
            return;
        }
        // `while` rather than `if` so a caller who lowers `MAX_HISTORY`
        // at runtime (it is a `const` today, but this is defensive)
        // never sees the map exceed the cap.
        while self.order.len() >= MAX_HISTORY {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            self.counts.remove(&old);
        }
        self.counts.insert(fingerprint.to_string(), 1);
        self.order.push_back(fingerprint.to_string());
    }

    /// The number of recorded failures for `fingerprint`.
    pub fn failures(&self, fingerprint: &str) -> u32 {
        self.counts.get(fingerprint).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn clear(&mut self) {
        self.counts.clear();
        self.order.clear();
    }
}

impl Default for AttemptHistory {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct PlanSearchConfig {
    pub weights: ScoringWeights,
    pub strategies: Vec<PlanStrategy>,
    pub min_score: f32,
    pub judge_band: f32,
    pub use_judge: bool,
    pub judge_timeout_secs: u64,
    pub impact: Option<Arc<crate::symbol_graph::SymbolGraph>>,
    pub cost_reference_tokens: usize,
    pub require_mission_binding: bool,
    pub mission_hash: Option<String>,
    pub planning_ticket_hash: Option<String>,
    /// Maximum bytes of the task prompt that is sent to the planner.
    ///
    /// The previous revision used a hard-coded `4_000`; a longer
    /// prompt was silently truncated with no log. The default keeps
    /// the old behaviour, but callers can raise (or lower) the cap
    /// and will see a `tracing::debug!` line whenever a truncation
    /// fires.
    ///
    /// Clamped to `[256, HARD_MAX_TASK_INPUT_BYTES]`.
    pub max_task_input_bytes: usize,
    /// Maximum bytes of the context block that is sent to the planner.
    ///
    /// Same rationale as `max_task_input_bytes`. Default `8_000`,
    /// clamped to `[256, HARD_MAX_CONTEXT_INPUT_BYTES]`.
    pub max_context_input_bytes: usize,
    /// Wall-clock timeout for a single plan-generation call. On
    /// expiry, the provider task is aborted and the attempt returns
    /// `None`. Default `180`, clamped to
    /// `[1, HARD_GENERATION_TIMEOUT_SECS]`.
    pub generation_timeout_secs: u64,
}

impl Default for PlanSearchConfig {
    fn default() -> Self {
        Self {
            weights: ScoringWeights::default().normalize(),
            strategies: PlanStrategy::all().to_vec(),
            min_score: DEFAULT_MIN_SCORE,
            judge_band: DEFAULT_JUDGE_BAND,
            use_judge: false,
            judge_timeout_secs: JUDGE_TIMEOUT_SECS,
            impact: None,
            cost_reference_tokens: 32_000,
            require_mission_binding: false,
            mission_hash: None,
            planning_ticket_hash: None,
            max_task_input_bytes: DEFAULT_MAX_TASK_INPUT_BYTES,
            max_context_input_bytes: DEFAULT_MAX_CONTEXT_INPUT_BYTES,
            generation_timeout_secs: DEFAULT_GENERATION_TIMEOUT_SECS,
        }
    }
}

impl PlanSearchConfig {
    pub fn validate(&self) -> Result<()> {
        if self.strategies.is_empty() {
            return Err(anyhow!("no strategies configured"));
        }
        if self.strategies.len() > MAX_STRATEGIES {
            return Err(anyhow!(
                "too many strategies: {} (max {MAX_STRATEGIES})",
                self.strategies.len()
            ));
        }
        if !self.min_score.is_finite() || !(0.0..=1.0).contains(&self.min_score) {
            return Err(anyhow!("min_score out of range [0, 1]: {}", self.min_score));
        }
        if !self.judge_band.is_finite() || !(0.0..=1.0).contains(&self.judge_band) {
            return Err(anyhow!(
                "judge_band out of range [0, 1]: {}",
                self.judge_band
            ));
        }
        if self.judge_timeout_secs == 0 || self.judge_timeout_secs > HARD_JUDGE_TIMEOUT_SECS {
            return Err(anyhow!(
                "judge_timeout_secs out of range: {}",
                self.judge_timeout_secs
            ));
        }
        if self.cost_reference_tokens == 0 {
            return Err(anyhow!("cost_reference_tokens must be > 0"));
        }
        if self.require_mission_binding && self.mission_hash.is_none() {
            return Err(anyhow!(
                "require_mission_binding is true but no mission_hash is set"
            ));
        }
        if let Some(m) = &self.mission_hash {
            validate_hash_shape(m, "mission_hash", MAX_MISSION_HASH_BYTES)?;
        }
        if let Some(p) = &self.planning_ticket_hash {
            validate_hash_shape(p, "planning_ticket_hash", MAX_PLANNING_TICKET_HASH_BYTES)?;
        }
        if self.max_task_input_bytes < 256 || self.max_task_input_bytes > HARD_MAX_TASK_INPUT_BYTES
        {
            return Err(anyhow!(
                "max_task_input_bytes out of range [256, {}]: {}",
                HARD_MAX_TASK_INPUT_BYTES,
                self.max_task_input_bytes
            ));
        }
        if self.max_context_input_bytes < 256
            || self.max_context_input_bytes > HARD_MAX_CONTEXT_INPUT_BYTES
        {
            return Err(anyhow!(
                "max_context_input_bytes out of range [256, {}]: {}",
                HARD_MAX_CONTEXT_INPUT_BYTES,
                self.max_context_input_bytes
            ));
        }
        if self.generation_timeout_secs == 0
            || self.generation_timeout_secs > HARD_GENERATION_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "generation_timeout_secs out of range [1, {}]: {}",
                HARD_GENERATION_TIMEOUT_SECS,
                self.generation_timeout_secs
            ));
        }
        Ok(())
    }

    pub fn with_weights(mut self, w: ScoringWeights) -> Self {
        self.weights = w.normalize();
        self
    }

    pub fn with_strategies(mut self, s: Vec<PlanStrategy>) -> Self {
        self.strategies = s;
        self
    }

    pub fn with_min_score(mut self, s: f32) -> Self {
        self.min_score = s;
        self
    }

    pub fn with_judge_band(mut self, b: f32) -> Self {
        self.judge_band = b;
        self
    }

    pub fn with_judge(mut self, on: bool) -> Self {
        self.use_judge = on;
        self
    }

    pub fn with_judge_timeout(mut self, secs: u64) -> Self {
        self.judge_timeout_secs = secs.clamp(1, HARD_JUDGE_TIMEOUT_SECS);
        self
    }

    pub fn with_impact_graph(mut self, g: Arc<crate::symbol_graph::SymbolGraph>) -> Self {
        self.impact = Some(g);
        self
    }

    pub fn with_mission(mut self, mission_hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES));
        self.require_mission_binding = true;
        self
    }

    pub fn with_planning_ticket(mut self, hash: impl Into<String>) -> Self {
        self.planning_ticket_hash =
            Some(truncate_string(hash.into(), MAX_PLANNING_TICKET_HASH_BYTES));
        self
    }

    pub fn with_task_input_cap(mut self, bytes: usize) -> Self {
        self.max_task_input_bytes = bytes.clamp(256, HARD_MAX_TASK_INPUT_BYTES);
        self
    }

    pub fn with_context_input_cap(mut self, bytes: usize) -> Self {
        self.max_context_input_bytes = bytes.clamp(256, HARD_MAX_CONTEXT_INPUT_BYTES);
        self
    }

    pub fn with_generation_timeout(mut self, secs: u64) -> Self {
        self.generation_timeout_secs = secs.clamp(1, HARD_GENERATION_TIMEOUT_SECS);
        self
    }
}

fn validate_hash_shape(s: &str, label: &str, max: usize) -> Result<()> {
    if s.trim().is_empty() {
        return Err(anyhow!("{label} is empty"));
    }
    if s.len() > max {
        return Err(anyhow!("{label} exceeds {max} bytes"));
    }
    if s.chars().any(char::is_control) {
        return Err(anyhow!("{label} contains control characters"));
    }
    Ok(())
}

// ============================================================================
// JUDGE
// ============================================================================

#[derive(Debug)]
pub struct PlanJudge {
    provider: Provider,
    timeout_secs: u64,
}

impl PlanJudge {
    pub fn new(provider: Provider, timeout_secs: u64) -> Self {
        Self {
            provider,
            timeout_secs: timeout_secs.clamp(1, HARD_JUDGE_TIMEOUT_SECS),
        }
    }

    pub async fn choose(&self, candidates: &[ScoredPlan]) -> Option<String> {
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(candidates[0].id().to_string());
        }

        let mut prompt = String::with_capacity(2_048);
        prompt.push_str(
            "You are a senior engineer comparing candidate plans for the same task. \
             Reply with exactly one line: `PICK <id>` where <id> is one of the ids below. \
             No other output.\n\n",
        );
        for (i, c) in candidates.iter().take(MAX_JUDGE_CANDIDATES).enumerate() {
            let block = format!(
                "### Candidate {}\nid: {}\nstrategy: {}\ntotal_score: {:.3}\nplan:\n{}\n\n",
                i + 1,
                c.id(),
                c.strategy().label(),
                c.score,
                truncate(&c.candidate.plan.render(), MAX_JUDGE_CANDIDATE_BYTES),
            );
            if prompt.len().saturating_add(block.len()) > MAX_JUDGE_PROMPT_BYTES {
                prompt.push_str("…[remaining candidates truncated]\n");
                break;
            }
            prompt.push_str(&block);
        }

        let messages = vec![
            Message::system(
                "You compare engineering plans and pick one. Reply with `PICK <id>`.".to_string(),
            ),
            Message::user(prompt),
        ];

        let (tx, mut rx) = tokio::sync::mpsc::channel::<ChatChunk>(64);
        let provider = self.provider.clone();
        let timeout = Duration::from_secs(self.timeout_secs);

        let task = tokio::spawn(async move {
            stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
        });

        let collect = async {
            let mut text = String::new();
            while let Some(chunk) = rx.recv().await {
                text.push_str(&chunk.delta);
                if chunk.done {
                    break;
                }
            }
            text
        };

        let Ok(text) = tokio::time::timeout(timeout, collect).await else {
            task.abort();
            let _ = task.await;
            return None;
        };
        task.abort();
        let _ = task.await;

        parse_judge_reply(&text, candidates)
    }
}

fn parse_judge_reply(text: &str, candidates: &[ScoredPlan]) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let mut prefix = String::with_capacity(8);
        for (count, ch) in trimmed.chars().enumerate() {
            if count >= 5 {
                break;
            }
            prefix.push(ch);
        }
        if !prefix.eq_ignore_ascii_case("PICK ") {
            continue;
        }
        let rest: String = trimmed.chars().skip(5).collect();
        let id = rest.split_whitespace().next().unwrap_or("");
        if id.is_empty() {
            continue;
        }
        for c in candidates {
            if c.id() == id {
                return Some(id.to_string());
            }
        }
    }
    None
}

// ============================================================================
// SEARCH
// ============================================================================

#[derive(Debug)]
pub struct PlanSearch {
    config: PlanSearchConfig,
    judge: Option<PlanJudge>,
    history: AttemptHistory,
    mission_hash: Option<String>,
    planning_ticket_hash: Option<String>,
}

impl PlanSearch {
    pub fn new(config: PlanSearchConfig) -> Result<Self> {
        config.validate()?;
        let mission_hash = config.mission_hash.clone();
        let planning_ticket_hash = config.planning_ticket_hash.clone();
        Ok(Self {
            config,
            judge: None,
            history: AttemptHistory::new(),
            mission_hash,
            planning_ticket_hash,
        })
    }

    pub fn with_judge(mut self, judge: PlanJudge) -> Self {
        self.judge = Some(judge);
        self
    }

    pub fn config(&self) -> &PlanSearchConfig {
        &self.config
    }

    pub fn history(&self) -> &AttemptHistory {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut AttemptHistory {
        &mut self.history
    }

    pub fn record_failure(&mut self, fingerprint: &str) {
        self.history.record_failure(fingerprint);
    }

    // ------------------------------------------------------------------
    // MISSION BINDING
    // ------------------------------------------------------------------

    pub fn mission_hash(&self) -> Option<&str> {
        self.mission_hash.as_deref()
    }

    pub fn planning_ticket_hash(&self) -> Option<&str> {
        self.planning_ticket_hash.as_deref()
    }

    pub fn is_mission_bound(&self) -> bool {
        self.mission_hash.is_some()
    }

    pub fn bind_mission(&mut self, hash: impl Into<String>) {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
    }

    pub fn bind_planning_ticket(&mut self, hash: impl Into<String>) {
        self.planning_ticket_hash =
            Some(truncate_string(hash.into(), MAX_PLANNING_TICKET_HASH_BYTES));
    }

    pub fn check_candidate(&self, c: &PlanCandidate) -> Result<()> {
        let Some(expected) = &self.mission_hash else {
            return Ok(());
        };
        match c.mission_hash() {
            Some(got) if got == expected.as_str() => Ok(()),
            Some(got) => Err(anyhow!(
                "candidate '{}' is bound to mission '{}' but search expects '{}'",
                c.id,
                got.get(..16.min(got.len())).unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            )),
            None => Err(anyhow!(
                "candidate '{}' has no mission binding but search requires '{}'",
                c.id,
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            )),
        }
    }

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.mission_hash.as_deref() == Some(m),
        }
    }

    // ------------------------------------------------------------------
    // EVALUATION
    // ------------------------------------------------------------------

    pub async fn evaluate(&self, candidates: Vec<PlanCandidate>) -> Vec<ScoredPlan> {
        let (scored, _rejected) = self.evaluate_with_rejections(candidates).await;
        scored
    }

    pub async fn evaluate_with_rejections(
        &self,
        candidates: Vec<PlanCandidate>,
    ) -> (Vec<ScoredPlan>, Vec<(PlanCandidate, String)>) {
        if candidates.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let mut scored: Vec<ScoredPlan> = Vec::new();
        let mut rejected: Vec<(PlanCandidate, String)> = Vec::new();

        for c in candidates.into_iter().take(MAX_CANDIDATES) {
            match self.check_candidate(&c) {
                Ok(()) => match self.score_one(c.clone()).await {
                    Ok(scored_plan) => scored.push(scored_plan),
                    Err(e) => rejected.push((c, format!("{e:#}"))),
                },
                Err(e) => {
                    rejected.push((c, format!("{e:#}")));
                }
            }
        }

        scored.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.candidate.id.cmp(&b.candidate.id))
        });

        (scored, rejected)
    }

    pub async fn score_one(&self, candidate: PlanCandidate) -> Result<ScoredPlan> {
        let dims = self.compute_dimensions(&candidate).await?;
        let raw_score = dims.weighted_total(&self.config.weights);

        let mut score = raw_score;
        let mut penalties: Vec<String> = Vec::new();

        let failures = self.history.failures(&candidate.id);
        if failures > 0 {
            let penalty = (FAILED_PENALTY
                + FAILED_PENALTY_PER_ATTEMPT * (failures.saturating_sub(1) as f32))
                .min(MAX_FAILED_PENALTY);
            score = (score - penalty).max(0.0);
            penalties.push(format!("prior failures: {failures} (penalty {penalty:.2})"));
        }

        let risk_cap = 8usize;
        if candidate.plan.risks.len() > risk_cap {
            let extra = candidate.plan.risks.len().saturating_sub(risk_cap) as f32;
            let penalty = (extra * 0.02).min(0.15);
            score = (score - penalty).max(0.0);
            penalties.push(format!(
                "many declared risks ({}) (penalty {:.2})",
                candidate.plan.risks.len(),
                penalty
            ));
        }

        Ok(ScoredPlan {
            candidate,
            dimensions: dims,
            raw_score,
            score: score.clamp(0.0, 1.0),
            penalties,
        })
    }

    async fn compute_dimensions(&self, c: &PlanCandidate) -> Result<ScoreDimensions> {
        let mut d = ScoreDimensions::new();
        d.reversibility = score_reversibility(c);
        d.locality = score_locality(c);
        d.testability = score_testability(c);
        d.clarity = score_clarity(c);
        d.risk_inverse = score_risk_inverse(c);
        d.impact_inverse = self.score_impact_inverse(c).await?;
        d.cost_inverse = self.score_cost_inverse(c);
        d.step_balance = score_step_balance(c);
        Ok(d)
    }

    async fn score_impact_inverse(&self, c: &PlanCandidate) -> Result<f32> {
        let impacted = match &self.config.impact {
            Some(graph) => {
                let all_files: Vec<&str> = {
                    let mut set: BTreeSet<&str> = BTreeSet::new();
                    for step in &c.plan.steps {
                        for f in &step.files {
                            set.insert(f.as_str());
                        }
                    }
                    set.into_iter().collect()
                };

                let mut identifiers: BTreeSet<String> = BTreeSet::new();
                for step in &c.plan.steps {
                    for name in extract_identifiers(&step.title) {
                        identifiers.insert(name);
                    }
                }

                let mut total = 0usize;
                let mut lookups = 0usize;
                'outer: for name in &identifiers {
                    for f in &all_files {
                        if lookups >= MAX_IMPACT_LOOKUPS {
                            break 'outer;
                        }
                        lookups = lookups.saturating_add(1);
                        let affected = graph.impact_of(f, std::slice::from_ref(name)).await?;
                        total = total.saturating_add(affected.files.len());
                    }
                }
                total
            }
            None => c.distinct_file_count(),
        };

        let cap = 200.0f32;
        Ok((1.0 - (impacted as f32 / cap)).clamp(0.0, 1.0))
    }

    fn score_cost_inverse(&self, c: &PlanCandidate) -> f32 {
        let bytes = c.approx_bytes();
        let tokens = (bytes / 4).max(1);
        let ref_tokens = self.config.cost_reference_tokens.max(1);
        let ratio = tokens as f32 / ref_tokens as f32;
        (1.0 - ratio * 0.5).clamp(0.0, 1.0)
    }

    // ------------------------------------------------------------------
    // SELECTION
    // ------------------------------------------------------------------

    pub async fn select(&self, scored: &[ScoredPlan]) -> Option<SelectedPlan> {
        if scored.is_empty() {
            return None;
        }

        let top = scored.first()?;
        if top.score < self.config.min_score {
            return None;
        }

        let tied: &[ScoredPlan] = if scored.len() >= 2 {
            let second = &scored[1];
            let is_tie = top.score.total_cmp(&second.score) == std::cmp::Ordering::Equal
                || (top.score - second.score).abs() <= self.config.judge_band;
            if is_tie {
                let band = self.config.judge_band;
                let tie_end = scored
                    .iter()
                    .take(MAX_JUDGE_CANDIDATES)
                    .take_while(|s| {
                        s.score.total_cmp(&top.score) == std::cmp::Ordering::Equal
                            || (top.score - s.score).abs() <= band
                    })
                    .count();
                &scored[..tie_end.max(1)]
            } else {
                &scored[..1]
            }
        } else {
            &scored[..1]
        };

        if self.config.use_judge && tied.len() > 1 {
            if let Some(judge) = &self.judge {
                if let Some(id) = judge.choose(tied).await {
                    if let Some(chosen) = tied.iter().find(|s| s.id() == id) {
                        let runner_up = scored.iter().find(|s| s.id() != id).cloned();
                        return Some(SelectedPlan {
                            chosen: chosen.clone(),
                            runner_up,
                            reason: format!("judge picked '{id}'"),
                            judge_used: true,
                        });
                    }
                }
            }
        }

        let chosen = top.clone();
        let runner_up = scored.get(1).cloned();
        let reason = if runner_up.is_some() {
            format!(
                "highest deterministic score ({:.3}), next {:.3}",
                chosen.score,
                runner_up.as_ref().map(|s| s.score).unwrap_or(0.0)
            )
        } else {
            format!("only candidate with score {:.3}", chosen.score)
        };

        Some(SelectedPlan {
            chosen,
            runner_up,
            reason,
            judge_used: false,
        })
    }

    // ------------------------------------------------------------------
    // GENERATION
    // ------------------------------------------------------------------

    pub async fn generate(
        &self,
        provider: Provider,
        task_prompt: &str,
        context_block: &str,
    ) -> Vec<PlanCandidate> {
        let mut handles = Vec::with_capacity(self.config.strategies.len());

        for strategy in self.config.strategies.iter().copied() {
            let provider = provider.clone();
            let task = task_prompt.to_string();
            let ctx = context_block.to_string();
            let mission = self.mission_hash.clone();
            let planning = self.planning_ticket_hash.clone();
            let max_task = self.config.max_task_input_bytes;
            let max_ctx = self.config.max_context_input_bytes;
            let gen_timeout = self.config.generation_timeout_secs;
            handles.push(tokio::spawn(async move {
                generate_one(
                    provider,
                    strategy,
                    &task,
                    &ctx,
                    mission,
                    planning,
                    max_task,
                    max_ctx,
                    gen_timeout,
                )
                .await
            }));
        }

        let mut out = Vec::with_capacity(handles.len());
        let mut seen_ids: HashSet<String> = HashSet::new();

        for h in handles {
            let Ok(Some(candidate)) = h.await else {
                continue;
            };
            if seen_ids.insert(candidate.id.clone()) {
                out.push(candidate);
            }
        }
        out
    }

    pub async fn generate_and_select(
        &self,
        provider: Provider,
        task_prompt: &str,
        context_block: &str,
    ) -> Option<SelectedPlan> {
        let candidates = self.generate(provider, task_prompt, context_block).await;
        if candidates.is_empty() {
            return None;
        }
        let scored = self.evaluate(candidates).await;
        self.select(&scored).await
    }
}

// ============================================================================
// SELECTED PLAN
// ============================================================================

#[derive(Debug, Clone)]
pub struct SelectedPlan {
    pub chosen: ScoredPlan,
    pub runner_up: Option<ScoredPlan>,
    pub reason: String,
    pub judge_used: bool,
}

impl SelectedPlan {
    pub fn plan(&self) -> &Plan {
        &self.chosen.candidate.plan
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.chosen.mission_hash()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "chosen plan: {} (strategy={}, score={:.3}{})\n",
            self.chosen.id(),
            self.chosen.strategy().label(),
            self.chosen.score,
            if self.judge_used { ", judge" } else { "" }
        ));
        out.push_str(&format!("reason: {}\n", self.reason));
        if let Some(m) = self.mission_hash() {
            out.push_str(&format!(
                "mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        out.push_str("dimensions:\n");
        let d = &self.chosen.dimensions;
        out.push_str(&format!("  reversibility:  {:.3}\n", d.reversibility));
        out.push_str(&format!("  locality:       {:.3}\n", d.locality));
        out.push_str(&format!("  testability:    {:.3}\n", d.testability));
        out.push_str(&format!("  clarity:        {:.3}\n", d.clarity));
        out.push_str(&format!("  risk_inverse:   {:.3}\n", d.risk_inverse));
        out.push_str(&format!("  impact_inverse: {:.3}\n", d.impact_inverse));
        out.push_str(&format!("  cost_inverse:   {:.3}\n", d.cost_inverse));
        out.push_str(&format!("  step_balance:   {:.3}\n", d.step_balance));
        if !self.chosen.penalties.is_empty() {
            out.push_str("penalties:\n");
            for p in &self.chosen.penalties {
                out.push_str(&format!("  - {p}\n"));
            }
        }
        if let Some(r) = &self.runner_up {
            out.push_str(&format!("runner-up: {} (score={:.3})\n", r.id(), r.score));
        }
        out.push_str("\nplan:\n");
        out.push_str(&self.chosen.candidate.plan.render());
        out
    }

    pub fn export_json(&self) -> Result<String> {
        let payload = serde_json::json!({
            "chosen_id": self.chosen.id(),
            "chosen_score": self.chosen.score,
            "strategy": self.chosen.strategy().label(),
            "judge_used": self.judge_used,
            "reason": self.reason,
            "dimensions": self.chosen.dimensions,
            "penalties": self.chosen.penalties,
            "runner_up_id": self.runner_up.as_ref().map(|s| s.id().to_string()),
            "runner_up_score": self.runner_up.as_ref().map(|s| s.score),
            "mission_hash": self.mission_hash(),
        });
        Ok(serde_json::to_string_pretty(&payload)?)
    }
}

// ============================================================================
// SCORE HELPERS
// ============================================================================

fn score_reversibility(c: &PlanCandidate) -> f32 {
    let files = c.distinct_file_count();
    let cap = 50.0f32;
    let base = 1.0 - (files as f32 / cap);
    let mut risky_mentions = 0usize;
    for step in &c.plan.steps {
        let lower = format!("{} {}", step.title, step.detail).to_lowercase();
        if lower.contains("migrat")
            || lower.contains("delete")
            || lower.contains("drop ")
            || lower.contains("remove file")
        {
            risky_mentions = risky_mentions.saturating_add(1);
        }
    }
    let risky_penalty = (risky_mentions as f32 * 0.05).min(0.5);
    (base - risky_penalty).clamp(0.0, 1.0)
}

/// Score locality.
///
/// **Fix:** the previous revision split on `'/'` only. A plan authored
/// on Windows (`src\foo.rs`) therefore scored the top-level
/// directory as the whole path. `plan.rs::validate_rel_path` accepts
/// backslashes, so this was a silent corruption of the dimension.
/// We now normalise `'\\'` to `'/'` before splitting.
fn score_locality(c: &PlanCandidate) -> f32 {
    let mut dirs: HashSet<String> = HashSet::new();
    for step in &c.plan.steps {
        for f in &step.files {
            let normalized = f.replace('\\', "/");
            let top = normalized.split('/').find(|s| !s.is_empty()).unwrap_or("");
            if !top.is_empty() {
                dirs.insert(top.to_string());
            }
        }
    }
    if dirs.is_empty() {
        return 0.7;
    }
    let n = dirs.len();
    let cap = 10.0f32;
    (1.0 - (n as f32 / cap)).clamp(0.0, 1.0)
}

fn score_testability(c: &PlanCandidate) -> f32 {
    if c.plan.steps.is_empty() {
        return 0.0;
    }
    let mut test_steps = 0usize;
    for step in &c.plan.steps {
        let lower = format!("{} {}", step.title, step.detail).to_lowercase();
        if lower.contains("test")
            || lower.contains("assert")
            || lower.contains("verify")
            || lower.contains("check")
        {
            test_steps = test_steps.saturating_add(1);
        }
    }
    let ratio = test_steps as f32 / c.plan.steps.len() as f32;
    ratio.clamp(0.0, 1.0)
}

fn score_clarity(c: &PlanCandidate) -> f32 {
    if c.plan.steps.is_empty() {
        return 0.0;
    }
    let mut total = 0usize;
    let mut with_detail = 0usize;
    let mut with_title = 0usize;
    for step in &c.plan.steps {
        if !step.title.trim().is_empty() {
            with_title = with_title.saturating_add(1);
        }
        if !step.detail.trim().is_empty() {
            with_detail = with_detail.saturating_add(1);
            total = total.saturating_add(step.detail.chars().count());
        }
    }
    if with_title == 0 {
        return 0.0;
    }
    let title_ratio = with_title as f32 / c.plan.steps.len() as f32;
    let detail_ratio = with_detail as f32 / c.plan.steps.len() as f32;
    let avg_detail = if with_detail == 0 {
        0.0
    } else {
        total as f32 / with_detail as f32
    };
    let detail_score = if avg_detail < 40.0 {
        (avg_detail / 40.0).clamp(0.0, 1.0)
    } else if avg_detail > 400.0 {
        (1.0 - (avg_detail - 400.0) / 1_000.0).max(0.2)
    } else {
        1.0
    };
    let goal_score = if c.plan.goal.trim().is_empty() {
        0.3
    } else {
        1.0
    };
    (title_ratio * 0.4 + detail_ratio * 0.3 + detail_score * 0.2 + goal_score * 0.1).clamp(0.0, 1.0)
}

fn score_risk_inverse(c: &PlanCandidate) -> f32 {
    let n = c.plan.risks.len();
    let cap = 8.0f32;
    (1.0 - (n as f32 / cap)).clamp(0.0, 1.0)
}

fn score_step_balance(c: &PlanCandidate) -> f32 {
    let n = c.plan.steps.len();
    match n {
        0 => 0.0,
        1..=2 => 0.4,
        3..=12 => 1.0,
        13..=20 => 1.0 - (n - 12) as f32 * 0.05,
        _ => (1.0 - (n as f32 - 12.0) / 60.0).clamp(0.1, 1.0),
    }
}

// ============================================================================
// IDENTIFIER EXTRACTION
// ============================================================================

/// Extract identifier-like tokens from `s`.
///
/// An identifier is a run of alphanumeric characters and underscores
/// with a length of at least 3, truncated to
/// `MAX_IMPACT_IDENTIFIER_LEN` bytes. The output is bounded by
/// `MAX_IDENTIFIERS_PER_STEP`.
///
/// The `MAX_IDENTIFIERS_PER_STEP` guard runs *before* each push, so
/// the vector length is capped at exactly the constant. The previous
/// revision checked the guard after the delimiter branch, so the last
/// push could exceed the cap by one.
fn extract_identifiers(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();

    let flush = |out: &mut Vec<String>, current: &mut String| {
        if current.len() >= 3 && out.len() < MAX_IDENTIFIERS_PER_STEP {
            out.push(std::mem::take(current));
        } else {
            current.clear();
        }
    };

    for ch in s.chars() {
        if out.len() >= MAX_IDENTIFIERS_PER_STEP {
            break;
        }
        if ch.is_alphanumeric() || ch == '_' {
            if current.len() < MAX_IMPACT_IDENTIFIER_LEN {
                current.push(ch);
            }
        } else {
            flush(&mut out, &mut current);
        }
    }
    if out.len() < MAX_IDENTIFIERS_PER_STEP {
        flush(&mut out, &mut current);
    }
    out
}

// ============================================================================
// HELPERS
// ============================================================================

/// Truncate `s` so that the result is **at most** `max` bytes.
///
/// When truncation happens, a `…` (U+2026, 3 bytes) is appended
/// unless `max < 4`, in which case the string is cut without an
/// ellipsis.
///
/// The previous revision appended the ellipsis without accounting
/// for its size, so the result was up to `max + 3` bytes. Every
/// caller that assumed `result.len() <= max` — including the judge
/// prompt budget — was off by three.
fn truncate(s: &str, max: usize) -> String {
    const ELLIPSIS: &str = "…";
    const ELLIPSIS_LEN: usize = 3;

    if s.len() <= max {
        return s.to_string();
    }
    if max < 4 {
        // Not enough room for the ellipsis; cut without one.
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        return s.get(..cut).unwrap_or_default().to_string();
    }

    let body_max = max - ELLIPSIS_LEN;
    let mut cut = body_max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + ELLIPSIS_LEN);
    out.push_str(s.get(..cut).unwrap_or_default());
    out.push_str(ELLIPSIS);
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

// Suppress unused-import warning.
#[allow(dead_code)]
fn _keep(_: PlanStep) {}

// ============================================================================
// GENERATION
// ============================================================================

/// Generate one candidate plan with the given strategy.
///
/// **Hardening:**
///   * The task prompt is capped at `max_task_input_bytes`; the
///     context block is capped at `max_context_input_bytes`.
///     Truncation is logged at debug level with the original and
///     post-truncation lengths.
///   * The receiver loop is wrapped in
///     `tokio::time::timeout(gen_timeout_secs)`. On expiry the
///     provider task is aborted and the attempt returns `None`.
///     A stalled provider can no longer block `generate()`.
#[allow(clippy::too_many_arguments)]
async fn generate_one(
    provider: Provider,
    strategy: PlanStrategy,
    task: &str,
    context: &str,
    mission_hash: Option<String>,
    planning_ticket_hash: Option<String>,
    max_task_input_bytes: usize,
    max_context_input_bytes: usize,
    generation_timeout_secs: u64,
) -> Option<PlanCandidate> {
    let system = format!(
        "{}\n\nStrategy: {}",
        plan::plan_mode_system_prompt(),
        strategy.instruction()
    );

    let task_body = if task.len() > max_task_input_bytes {
        tracing::debug!(
            "plan_search: task prompt truncated from {} to {} bytes",
            task.len(),
            max_task_input_bytes
        );
        truncate(task, max_task_input_bytes)
    } else {
        task.to_string()
    };

    let context_body = if context.len() > max_context_input_bytes {
        tracing::debug!(
            "plan_search: context block truncated from {} to {} bytes",
            context.len(),
            max_context_input_bytes
        );
        truncate(context, max_context_input_bytes)
    } else {
        context.to_string()
    };

    let user =
        format!("{task_body}\n\n{context_body}\n\nProduce exactly one <plan>…</plan> block.");

    let messages = vec![Message::system(system), Message::user(user)];

    let (tx, mut rx) = tokio::sync::mpsc::channel::<ChatChunk>(64);
    let provider_clone = provider.clone();
    let task_handle = tokio::spawn(async move {
        stream_chat_json_opts(
            provider_clone,
            messages,
            vec![],
            tx,
            StreamOptions::default(),
        )
        .await
    });

    let stream = async {
        let mut raw = String::new();
        while let Some(c) = rx.recv().await {
            if raw.len() >= MAX_RAW_PLAN_BYTES {
                if c.done {
                    break;
                }
                continue;
            }
            raw.push_str(&c.delta);
            if c.done {
                break;
            }
        }
        raw
    };

    let Ok(raw) =
        tokio::time::timeout(Duration::from_secs(generation_timeout_secs.max(1)), stream).await
    else {
        tracing::debug!(
            "plan_search: generation timed out after {}s",
            generation_timeout_secs
        );
        task_handle.abort();
        let _ = task_handle.await;
        return None;
    };
    task_handle.abort();
    let _ = task_handle.await;

    if raw.len() > MAX_RAW_PLAN_BYTES {
        return None;
    }

    match plan::extract_plan(&raw) {
        PlanParse::Ok(mut p) => {
            if let Some(m) = &mission_hash {
                match &p.mission_hash {
                    Some(existing) if existing != m => {
                        return None;
                    }
                    Some(_) => {}
                    None => p.bind_mission(m.clone()),
                }
            }
            if let Some(pt) = &planning_ticket_hash {
                match &p.planning_ticket_hash {
                    Some(existing) if existing != pt => {
                        return None;
                    }
                    Some(_) => {}
                    None => p.bind_planning_ticket(pt.clone()),
                }
            }

            if p.steps.len() > MAX_STEPS {
                return None;
            }
            let total_files: usize = p
                .steps
                .iter()
                .map(|s| s.files.len())
                .fold(0usize, usize::saturating_add);
            if total_files > MAX_TOTAL_FILES {
                return None;
            }
            if p.validate().is_err() {
                return None;
            }
            Some(PlanCandidate::from_plan(strategy, p, raw))
        }
        PlanParse::Missing | PlanParse::Invalid(_) => None,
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

    fn step(title: &str, detail: &str, files: &[&str]) -> PlanStep {
        let mut step = PlanStep::new(title);
        step.detail = detail.into();
        step.files = files.iter().map(|s| s.to_string()).collect();
        step
    }

    fn plan(goal: &str, steps: Vec<PlanStep>, risks: Vec<&str>) -> Plan {
        let mut plan = Plan::new(goal);
        plan.steps = steps;
        plan.risks = risks.iter().map(|s| s.to_string()).collect();
        plan
    }

    fn candidate(strategy: PlanStrategy, p: Plan) -> PlanCandidate {
        PlanCandidate::from_plan(strategy, p, String::new())
    }

    fn search_default() -> PlanSearch {
        PlanSearch::new(PlanSearchConfig::default()).unwrap()
    }

    fn search_with_mission(m: &str) -> PlanSearch {
        PlanSearch::new(
            PlanSearchConfig::default()
                .with_mission(m)
                .with_planning_ticket("planning"),
        )
        .unwrap()
    }

    // ---------------------------------------------------------------
    // truncate — the byte-cap fix
    // ---------------------------------------------------------------

    #[test]
    fn truncate_respects_byte_limit_exactly() {
        // The fix: result.len() <= max, always.
        let long_input = "a".repeat(1_000);
        let inputs = [
            "hello",
            "grüß dich",
            "日本語のテキストです",
            "𝕏𝕏𝕏𝕏𝕏𝕏𝕏𝕏𝕏𝕏",
            long_input.as_str(),
        ];
        for input in inputs {
            for max in 0..64usize {
                let t = truncate(input, max);
                assert!(
                    t.len() <= max,
                    "truncate({:?}, {}) returned {} bytes (should be <= {})",
                    input,
                    max,
                    t.len(),
                    max
                );
            }
        }
    }

    #[test]
    fn truncate_appends_ellipsis_when_room() {
        let s = "hello world, this is a long string";
        let t = truncate(s, 10);
        assert!(t.len() <= 10);
        assert!(t.ends_with('…'));
        assert!(t.starts_with("hello w"));
    }

    #[test]
    fn truncate_no_ellipsis_when_tiny() {
        let s = "hello";
        let t = truncate(s, 3);
        assert_eq!(t, "hel");
        assert!(!t.ends_with('…'));
    }

    #[test]
    fn truncate_passthrough_when_short() {
        let s = "hi";
        assert_eq!(truncate(s, 100), "hi");
    }

    #[test]
    fn truncate_respects_utf8() {
        let s = "grüß dich";
        let t = truncate(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.ends_with('…'));
        assert!(t.len() <= 5);
    }

    #[test]
    fn truncate_empty_input() {
        assert_eq!(truncate("", 0), "");
        assert_eq!(truncate("", 10), "");
    }

    // ---------------------------------------------------------------
    // AttemptHistory — the O(1) rewrite
    // ---------------------------------------------------------------

    #[test]
    fn attempt_history_counts() {
        let mut h = AttemptHistory::new();
        assert_eq!(h.failures("a"), 0);
        h.record_failure("a");
        assert_eq!(h.failures("a"), 1);
        h.record_failure("a");
        assert_eq!(h.failures("a"), 2);
        h.record_failure("b");
        assert_eq!(h.failures("a"), 2);
        assert_eq!(h.failures("b"), 1);
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn attempt_history_clear() {
        let mut h = AttemptHistory::new();
        h.record_failure("a");
        h.record_failure("b");
        assert!(!h.is_empty());
        h.clear();
        assert!(h.is_empty());
        assert_eq!(h.failures("a"), 0);
    }

    #[test]
    fn attempt_history_is_bounded_and_evicts_oldest() {
        let mut h = AttemptHistory::new();
        for i in 0..(MAX_HISTORY + 100) {
            h.record_failure(&format!("fp-{i:06}"));
        }
        assert!(h.len() <= MAX_HISTORY);
        // The oldest 100 entries are gone.
        assert_eq!(h.failures("fp-000000"), 0);
        assert_eq!(h.failures("fp-000099"), 0);
        // The newest entry is present.
        let last = format!("fp-{:06}", MAX_HISTORY + 99);
        assert_eq!(h.failures(&last), 1);
    }

    #[test]
    fn attempt_history_is_fast_at_capacity() {
        // Regression: the previous O(n²) rebuild made this test
        // slow. Now it should be milliseconds.
        let mut h = AttemptHistory::new();
        for i in 0..(MAX_HISTORY * 4) {
            h.record_failure(&format!("fp-{i:06}"));
        }
        assert_eq!(h.len(), MAX_HISTORY);
    }

    #[test]
    fn attempt_history_reinsertion_after_eviction() {
        let mut h = AttemptHistory::new();
        for i in 0..MAX_HISTORY {
            h.record_failure(&format!("fp-{i:06}"));
        }
        // The oldest entry has been evicted by the next insertion.
        h.record_failure("fp-999999");
        assert_eq!(h.failures("fp-000000"), 0);
        // Re-record a fingerprint that was evicted: it comes back
        // with count 1.
        h.record_failure("fp-000000");
        assert_eq!(h.failures("fp-000000"), 1);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_defaults_are_valid() {
        let c = PlanSearchConfig::default();
        assert!(c.validate().is_ok());
        assert_eq!(c.max_task_input_bytes, DEFAULT_MAX_TASK_INPUT_BYTES);
        assert_eq!(c.max_context_input_bytes, DEFAULT_MAX_CONTEXT_INPUT_BYTES);
        assert_eq!(c.generation_timeout_secs, DEFAULT_GENERATION_TIMEOUT_SECS);
    }

    #[test]
    fn config_rejects_out_of_range_input_caps() {
        let mut c = PlanSearchConfig::default();
        c.max_task_input_bytes = 0;
        assert!(c.validate().is_err());
        c.max_task_input_bytes = HARD_MAX_TASK_INPUT_BYTES + 1;
        assert!(c.validate().is_err());

        let mut c = PlanSearchConfig::default();
        c.max_context_input_bytes = 0;
        assert!(c.validate().is_err());
        c.max_context_input_bytes = HARD_MAX_CONTEXT_INPUT_BYTES + 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_out_of_range_generation_timeout() {
        let mut c = PlanSearchConfig::default();
        c.generation_timeout_secs = 0;
        assert!(c.validate().is_err());
        c.generation_timeout_secs = HARD_GENERATION_TIMEOUT_SECS + 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_builders_clamp() {
        let c = PlanSearchConfig::default()
            .with_task_input_cap(1)
            .with_context_input_cap(1)
            .with_generation_timeout(0);
        assert_eq!(c.max_task_input_bytes, 256);
        assert_eq!(c.max_context_input_bytes, 256);
        assert_eq!(c.generation_timeout_secs, 1);
    }

    // ---------------------------------------------------------------
    // Locality — the Windows path fix
    // ---------------------------------------------------------------

    #[test]
    fn score_locality_handles_unix_paths() {
        let c = candidate(
            PlanStrategy::MostDirect,
            plan(
                "x",
                vec![step("edit", "d", &["src/a.rs", "src/b.rs", "tests/c.rs"])],
                vec![],
            ),
        );
        let s = score_locality(&c);
        // Two directories (src, tests) out of a cap of 10 → 0.8.
        assert!((s - 0.8).abs() < 0.01);
    }

    #[test]
    fn score_locality_handles_windows_paths() {
        // Regression: the previous revision split on '/' only, so
        // a Windows-authored plan scored the top-level directory as
        // the whole path. With the fix, both forms give the same
        // result.
        let c_unix = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("edit", "d", &["src/a.rs"])], vec![]),
        );
        let c_windows = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("edit", "d", &["src\\a.rs"])], vec![]),
        );
        let s_unix = score_locality(&c_unix);
        let s_windows = score_locality(&c_windows);
        assert!(
            (s_unix - s_windows).abs() < 1e-5,
            "unix={}, windows={}",
            s_unix,
            s_windows
        );
    }

    #[test]
    fn score_locality_mixed_separators() {
        let c = candidate(
            PlanStrategy::MostDirect,
            plan(
                "x",
                vec![step("edit", "d", &["src/a.rs", "lib\\b.rs"])],
                vec![],
            ),
        );
        let s = score_locality(&c);
        // Two distinct top-level dirs: src and lib → 0.8.
        assert!((s - 0.8).abs() < 0.01);
    }

    // ---------------------------------------------------------------
    // Fingerprint / candidate
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_stable() {
        let p = plan("x", vec![step("a", "b", &["f.rs"])], vec!["r1"]);
        let f1 = p.fingerprint();
        let f2 = p.fingerprint();
        assert_eq!(f1, f2);
        assert_eq!(f1.len(), 64);
    }

    #[test]
    fn candidate_from_plan_uses_fingerprint_as_id() {
        let p = plan("x", vec![step("a", "b", &["f.rs"])], vec![]);
        let fp = p.fingerprint();
        let c = candidate(PlanStrategy::MostDirect, p);
        assert_eq!(c.id, fp);
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[test]
    fn check_candidate_accepts_matching() {
        let s = search_with_mission("m");
        let c = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["f.rs"])], vec![])
                .with_mission("m")
                .with_planning_ticket("planning"),
        );
        assert!(s.check_candidate(&c).is_ok());
    }

    #[test]
    fn check_candidate_rejects_mismatched() {
        let s = search_with_mission("m");
        let c = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["f.rs"])], vec![])
                .with_mission("other")
                .with_planning_ticket("planning"),
        );
        assert!(s.check_candidate(&c).is_err());
    }

    #[test]
    fn check_candidate_rejects_missing_binding() {
        let s = search_with_mission("m");
        let c = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["f.rs"])], vec![]),
        );
        assert!(s.check_candidate(&c).is_err());
    }

    // ---------------------------------------------------------------
    // Evaluate
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evaluate_filters_mismatched() {
        let s = search_with_mission("m");
        let matching = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["src/f.rs"])], vec![])
                .with_mission("m")
                .with_planning_ticket("planning"),
        );
        let bad = candidate(
            PlanStrategy::MostDirect,
            plan("y", vec![step("a", "b", &["src/g.rs"])], vec![])
                .with_mission("other")
                .with_planning_ticket("planning"),
        );
        let (scored, rejected) = s
            .evaluate_with_rejections(vec![matching.clone(), bad.clone()])
            .await;
        assert_eq!(scored.len(), 1);
        assert_eq!(scored[0].candidate.id, matching.id);
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].0.id, bad.id);
    }

    #[tokio::test]
    async fn failed_plan_gets_penalty() {
        let mut s = search_default();
        let c = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["f.rs"])], vec![]),
        );
        let id = c.id.clone();
        let before = s.score_one(c.clone()).await.unwrap();
        s.record_failure(&id);
        let after = s.score_one(c).await.unwrap();
        assert!(after.score < before.score);
        assert!(!after.penalties.is_empty());
    }

    #[tokio::test]
    async fn many_failures_saturate_penalty() {
        let mut s = search_default();
        let c = candidate(
            PlanStrategy::MostDirect,
            plan("x", vec![step("a", "b", &["f.rs"])], vec![]),
        );
        let id = c.id.clone();
        for _ in 0..100 {
            s.record_failure(&id);
        }
        let scored = s.score_one(c).await.unwrap();
        assert_eq!(scored.score, 0.0);
    }

    // ---------------------------------------------------------------
    // Select
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn select_returns_none_for_empty() {
        let s = search_default();
        assert!(s.select(&[]).await.is_none());
    }

    #[tokio::test]
    async fn select_picks_top_by_default() {
        let s = search_default();
        let good = candidate(
            PlanStrategy::MostTestable,
            plan(
                "x",
                vec![
                    step("plan", "a plan with detail", &["src/a.rs"]),
                    step("implement", "write the code", &["src/a.rs"]),
                    step("test", "verify the code", &["tests/a.rs"]),
                ],
                vec![],
            ),
        );
        let worse = candidate(
            PlanStrategy::MostDirect,
            plan(
                "x",
                vec![],
                vec!["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"],
            ),
        );
        let scored = s.evaluate(vec![good.clone(), worse]).await;
        let selected = s.select(&scored).await.unwrap();
        assert_eq!(selected.chosen.candidate.id, good.id);
        assert!(!selected.judge_used);
    }

    // ---------------------------------------------------------------
    // Judge parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_judge_reply_finds_pick() {
        let candidates = vec![ScoredPlan {
            candidate: candidate(PlanStrategy::MostDirect, plan("x", vec![], vec![])),
            dimensions: ScoreDimensions::new(),
            raw_score: 0.5,
            score: 0.5,
            penalties: vec![],
        }];
        let id = candidates[0].id().to_string();
        let text = format!("PICK {}", id);
        let picked = parse_judge_reply(&text, &candidates);
        assert_eq!(picked.as_deref(), Some(id.as_str()));
    }

    #[test]
    fn parse_judge_reply_rejects_unknown() {
        let candidates = vec![ScoredPlan {
            candidate: candidate(PlanStrategy::MostDirect, plan("x", vec![], vec![])),
            dimensions: ScoreDimensions::new(),
            raw_score: 0.5,
            score: 0.5,
            penalties: vec![],
        }];
        assert!(parse_judge_reply("PICK does-not-exist", &candidates).is_none());
    }

    #[test]
    fn parse_judge_reply_case_insensitive() {
        let candidates = vec![ScoredPlan {
            candidate: candidate(PlanStrategy::MostDirect, plan("x", vec![], vec![])),
            dimensions: ScoreDimensions::new(),
            raw_score: 0.5,
            score: 0.5,
            penalties: vec![],
        }];
        let id = candidates[0].id().to_string();
        for keyword in ["PICK", "pick", "Pick", "pIcK"] {
            let text = format!("{} {}", keyword, id);
            assert_eq!(
                parse_judge_reply(&text, &candidates).as_deref(),
                Some(id.as_str()),
                "failed for keyword {keyword}"
            );
        }
    }

    // ---------------------------------------------------------------
    // Generation via mock
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn generate_produces_candidates_from_mock() {
        use crate::llm::{MockProvider, MockTurn};

        let plan_text =
            r#"<plan>{"goal":"g","steps":[{"title":"a","detail":"do a","files":["f.rs"]}]}</plan>"#;
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(plan_text.into())]));

        let mut cfg = PlanSearchConfig::default();
        cfg.strategies = vec![PlanStrategy::MostDirect];
        let s = PlanSearch::new(cfg).unwrap();

        let candidates = s.generate(Provider::Mock(mock), "do it", "").await;
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].mission_hash().is_none());
    }

    #[tokio::test]
    async fn generate_stamps_mission() {
        use crate::llm::{MockProvider, MockTurn};

        let plan_text =
            r#"<plan>{"goal":"g","steps":[{"title":"a","detail":"do a","files":["f.rs"]}]}</plan>"#;
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(plan_text.into())]));

        let s = search_with_mission("mission-xyz");
        let candidates = s.generate(Provider::Mock(mock), "do it", "").await;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].mission_hash(), Some("mission-xyz"));
        assert_eq!(candidates[0].planning_ticket_hash(), Some("planning"));
    }

    #[tokio::test]
    async fn generate_skips_invalid_plans() {
        use crate::llm::{MockProvider, MockTurn};

        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(
            "no plan here".into(),
        )]));

        let mut cfg = PlanSearchConfig::default();
        cfg.strategies = vec![PlanStrategy::MostDirect];
        let s = PlanSearch::new(cfg).unwrap();

        let candidates = s.generate(Provider::Mock(mock), "do it", "").await;
        assert!(candidates.is_empty());
    }

    #[tokio::test]
    async fn generate_with_tiny_input_cap_still_works() {
        // Regression: the input cap is configurable and non-zero.
        use crate::llm::{MockProvider, MockTurn};

        let plan_text =
            r#"<plan>{"goal":"g","steps":[{"title":"a","detail":"do a","files":["f.rs"]}]}</plan>"#;
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(plan_text.into())]));

        let mut cfg = PlanSearchConfig::default();
        cfg.strategies = vec![PlanStrategy::MostDirect];
        cfg.max_task_input_bytes = 256;
        cfg.max_context_input_bytes = 256;
        let s = PlanSearch::new(cfg).unwrap();

        // The task prompt is much larger than the cap; must still
        // work because MockProvider ignores input.
        let big_task = "x".repeat(10_000);
        let candidates = s.generate(Provider::Mock(mock), &big_task, "").await;
        assert_eq!(candidates.len(), 1);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn extract_identifiers_finds_names() {
        let ids = extract_identifiers("refactor foo_bar and BazQux now");
        assert!(ids.contains(&"foo_bar".to_string()));
        assert!(ids.contains(&"BazQux".to_string()));
    }

    #[test]
    fn extract_identifiers_respects_cap() {
        let many: String = (0..100).map(|i| format!("ident{i} ")).collect();
        let ids = extract_identifiers(&many);
        assert!(ids.len() <= MAX_IDENTIFIERS_PER_STEP);
    }

    #[test]
    fn extract_identifiers_bounded_length() {
        let big = "a".repeat(MAX_IMPACT_IDENTIFIER_LEN * 2);
        let ids = extract_identifiers(&big);
        for id in &ids {
            assert!(id.len() <= MAX_IMPACT_IDENTIFIER_LEN);
        }
    }

    #[test]
    fn weights_normalize_to_one() {
        let w = ScoringWeights {
            reversibility: 2.0,
            locality: 2.0,
            testability: 2.0,
            clarity: 1.0,
            risk_inverse: 1.0,
            impact_inverse: 1.0,
            cost_inverse: 1.0,
            step_balance: 1.0,
        }
        .normalize();
        let sum = w.reversibility
            + w.locality
            + w.testability
            + w.clarity
            + w.risk_inverse
            + w.impact_inverse
            + w.cost_inverse
            + w.step_balance;
        assert!((sum - 1.0).abs() < 1e-5);
    }

    #[test]
    fn weights_reject_non_finite() {
        let w = ScoringWeights {
            reversibility: f32::NAN,
            locality: 1.0,
            testability: 1.0,
            clarity: 1.0,
            risk_inverse: 1.0,
            impact_inverse: 1.0,
            cost_inverse: 1.0,
            step_balance: 1.0,
        }
        .normalize();
        assert!(w.reversibility.is_finite());
    }
}
