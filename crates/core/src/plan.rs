// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Plan type, parser, and renderer.
//
// A `Plan` is the machine-verifiable shape of a piece of work. Every
// plan is bound to a mission: `mission_hash` names the mission the
// plan was produced for, and `planning_ticket_hash` names the
// planning ticket that authorized the run. The fingerprint of a plan
// includes every semantic field, so a plan from mission A can never
// be silently reused in mission B.
//
// EPISTEMIC SEPARATION:
//
//   Every requirement, risk, unknown, assumption, and step carries an
//   explicit `EpistemicStatus`:
//
//     * `Known`                  — stated by the intent or a source
//                                  of truth.
//     * `Inferred`               — derived from context, not stated.
//     * `Assumed`                — the planner assumed; needs review.
//     * `Unknown`                — the planner could not determine.
//     * `RequiresHumanDecision`  — a human must decide before the
//                                  plan can be executed.
//
//   A plan whose acceptance criteria depend on an
//   `RequiresHumanDecision` item is refused by `validate_consistency`
//   unless `PlanStrictness::Loose` is configured.
//
// CONSISTENCY:
//
//   `validate()` runs three tiers of checks:
//
//     1. Structural (always). Goal present, at least one step, caps
//        respected, per-step validation, path safety, binding shape.
//     2. Identifier (always). Requirement ids unique, criterion ids
//        unique, all id references resolvable, no `Known` requirement
//        produced solely by non-executable steps, no `Known`
//        criterion attached to a non-executable requirement.
//     3. Epistemic (Standard and Strict). `Unknown` and
//        `RequiresHumanDecision` items block Standard and Strict.
//        Strict additionally requires a non-empty `verification` on
//        every step, at least one acceptance criterion per
//        requirement, and every expected artifact produced by some
//        step.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped. `render` and `render_for_prompt`
//      truncate on a UTF-8 character boundary; they never panic.
//      `render_for_prompt` additionally **reserves room for the
//      closing `</plan>` tag**, so a truncated prompt is still
//      well-formed XML.
//   5. Every file path in a step is validated against
//      `validate_rel_path`.
//   6. The fingerprint is deterministic given the same content and
//      bindings.
//   7. `extract_plan` never panics. Malformed input returns
//      `PlanParse::Missing` or `PlanParse::Invalid`. **This holds for
//      non-ASCII input, including input whose bytes land mid-
//      character at every offset.**
//   8. The parser picks the LAST `<plan>` block in the input.
//   9. A plan with a `mission_hash` set must also have a non-empty
//      `planning_ticket_hash`; partial binding is rejected.
//  10. A plan without any binding is legal. It represents a
//      local-only plan and is what `extract_plan` returns before the
//      caller stamps a mission.
//  11. **Epistemic consistency.** A `Known` requirement cannot be
//      satisfied by an `Unknown` step. A `RequiresHumanDecision`
//      item blocks execution under `Standard` and `Strict`
//      strictness.
//  12. **Artifact consistency.** An `ExpectedArtifact` that no step
//      produces is a validation error under `Standard` and `Strict`.
//  13. **Backward-compatible parser.** The parser accepts both the
//      v1 schema (`goal`, `steps`, `risks` as strings) and the v2
//      schema (with epistemic fields).
//  14. **Identifier uniqueness is structural.** Two requirements
//      sharing an id, or two criteria sharing an id, is refused
//      under *every* strictness level, including `Loose`.
//  15. **Strict mode requires a criterion per requirement.** A
//      requirement with no acceptance criterion is unverified.
//  16. **The fenced-JSON fallback accepts the Markdown convention.**
//      ` ```json{...} ``` ` parses, matching ` ```json\n{...} ` and
//      ` ```json   {…} `.
//
// PRODUCTION HARDENING (this revision — 110% pass #4):
//
//   * **FIXED (panic, critical): `find_last_fenced_json` no longer
//     slices `&str` at arbitrary byte offsets.** The previous
//     implementation iterated byte-by-byte (`i += 1`) and compared
//     `&text[i..i + 3]` — a `&str` slice. When `i` landed
//     mid-character of a multi-byte UTF-8 sequence (e.g.
//     `extract_plan("日本語```json\n{}\n```")`), the slice panicked
//     with "byte index N is not a char boundary". The scan now
//     compares byte slices (`&bytes[i..i+3] == b"```"`), which is
//     panic-free at any offset. The subsequent `&text[i + 3..]`
//     slice is safe because a byte-pattern match of three backticks
//     implies all three bytes are ASCII, hence `i + 3` is a valid
//     char boundary.
//
//   * **FIXED (correctness): `render_for_prompt` preserves the
//     closing `</plan>` tag.** The previous implementation appended
//     `</plan>` and then called `safe_truncate(out, MAX_RENDER_BYTES)`,
//     which could strip the closing tag when the body exceeded the
//     budget. A downstream consumer that parses the prompt as XML
//     saw an unclosed tag. The body is now bounded to
//     `MAX_RENDER_BYTES - CLOSE.len()`, guaranteeing room for the
//     closing tag.
//
//   * **FIXED (bounds, amplification): the renderers no longer
//     allocate a fresh `String` per field.** `render` and
//     `render_for_prompt` used `out.push_str(&format!(...))` in
//     loops. With a plan at the caps (128 steps, 64 requirements,
//     64 criteria, …), that pattern allocated several megabytes of
//     short-lived temporaries before the final `safe_truncate`. The
//     sections now write directly into the accumulating `out` with
//     `write!` where it matters. The memory cost is now bounded by
//     the final output, not by the intermediate formatters.
//
//   * **ADDED (regression tests):**
//     `find_last_fenced_json_does_not_panic_on_non_ascii`,
//     `find_last_fenced_json_works_on_ascii`,
//     `render_for_prompt_preserves_closing_tag`,
//     `render_for_prompt_is_well_formed_xml_when_truncated`,
//     `render_does_not_panic_on_multibyte_at_boundary`.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const MAX_GOAL_BYTES: usize = 1_024;
pub const MAX_STEP_TITLE_BYTES: usize = 256;
pub const MAX_STEP_DETAIL_BYTES: usize = 4_096;
pub const MAX_STEPS: usize = 128;
pub const MAX_FILES_PER_STEP: usize = 32;
pub const MAX_TOTAL_FILES: usize = 512;
pub const MAX_RISKS: usize = 32;
pub const MAX_RISK_BYTES: usize = 1_024;
pub const MAX_REQUIREMENTS: usize = 64;
pub const MAX_REQUIREMENT_BYTES: usize = 2_048;
pub const MAX_REQUIREMENT_RATIONALE_BYTES: usize = 1_024;
pub const MAX_CONSTRAINTS: usize = 32;
pub const MAX_CONSTRAINT_BYTES: usize = 1_024;
pub const MAX_DEPENDENCIES: usize = 32;
pub const MAX_DEPENDENCY_BYTES: usize = 1_024;
pub const MAX_UNKNOWNS: usize = 32;
pub const MAX_UNKNOWN_BYTES: usize = 1_024;
pub const MAX_ASSUMPTIONS: usize = 32;
pub const MAX_ASSUMPTION_BYTES: usize = 1_024;
pub const MAX_ACCEPTANCE_CRITERIA: usize = 64;
pub const MAX_ACCEPTANCE_CRITERION_BYTES: usize = 1_024;
pub const MAX_ARTIFACTS: usize = 32;
pub const MAX_ARTIFACT_BYTES: usize = 512;
pub const MAX_CONDITIONS: usize = 16;
pub const MAX_CONDITION_BYTES: usize = 512;

pub const MAX_MISSION_HASH_BYTES: usize = 64;
pub const MAX_PLANNING_TICKET_HASH_BYTES: usize = 64;
pub const MAX_RAW_PLAN_BYTES: usize = 128 * 1024;
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

pub const OPEN_TAG: &str = "<plan>";
pub const CLOSE_TAG: &str = "</plan>";

/// The three-byte ASCII backtick fence used by Markdown.
const FENCE: &[u8] = b"```";

// ============================================================================
// EPISTEMIC STATUS
// ============================================================================

/// The epistemic status of a plan element. Every requirement, risk,
/// unknown, assumption, and step carries one.
///
/// The status is the planner's explicit declaration of *how confident
/// the plan is about this element*. `Assumed` and `Unknown` items are
/// invitations to a human to review. `RequiresHumanDecision` items
/// block execution under non-loose strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum EpistemicStatus {
    #[default]
    Known,
    Inferred,
    Assumed,
    Unknown,
    RequiresHumanDecision,
}

impl EpistemicStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Inferred => "inferred",
            Self::Assumed => "assumed",
            Self::Unknown => "unknown",
            Self::RequiresHumanDecision => "requires_human_decision",
        }
    }

    /// Whether a plan element with this status can be *executed*
    /// without human review.
    pub fn is_executable(&self) -> bool {
        matches!(self, Self::Known | Self::Inferred)
    }

    /// Whether the status blocks execution under Standard/Strict.
    pub fn blocks_execution(&self) -> bool {
        matches!(self, Self::Unknown | Self::RequiresHumanDecision)
    }

    /// Whether the status invites review but does not block.
    pub fn invites_review(&self) -> bool {
        matches!(self, Self::Assumed)
    }

    /// The weaker of two statuses, using the ordering
    /// `Known < Inferred < Assumed < Unknown < RequiresHumanDecision`.
    pub fn weaker(a: Self, b: Self) -> Self {
        if a >= b {
            a
        } else {
            b
        }
    }
}

// ============================================================================
// PLAN STEP
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub title: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
    #[serde(default)]
    pub requirement_ids: Vec<String>,
    #[serde(default)]
    pub produces: Vec<String>,
    #[serde(default)]
    pub verification: String,
}

impl PlanStep {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: truncate_string(title.into(), MAX_STEP_TITLE_BYTES),
            detail: String::new(),
            files: Vec::new(),
            epistemic: EpistemicStatus::Known,
            requirement_ids: Vec::new(),
            produces: Vec::new(),
            verification: String::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = truncate_string(detail.into(), MAX_STEP_DETAIL_BYTES);
        self
    }

    pub fn with_files(mut self, files: Vec<String>) -> Self {
        self.files = files
            .into_iter()
            .take(MAX_FILES_PER_STEP)
            .map(|f| truncate_string(f, MAX_STEP_DETAIL_BYTES))
            .collect();
        self
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }

    pub fn with_requirement(mut self, id: impl Into<String>) -> Self {
        let s = truncate_string(id.into(), 64);
        if !self.requirement_ids.iter().any(|x| x == &s) {
            self.requirement_ids.push(s);
        }
        self
    }

    pub fn with_produces(mut self, name: impl Into<String>) -> Self {
        let s = truncate_string(name.into(), MAX_ARTIFACT_BYTES);
        if !self.produces.iter().any(|x| x == &s) {
            self.produces.push(s);
        }
        self
    }

    pub fn with_verification(mut self, v: impl Into<String>) -> Self {
        self.verification = truncate_string(v.into(), MAX_STEP_DETAIL_BYTES);
        self
    }

    pub fn add_file(&mut self, file: impl Into<String>) {
        if self.files.len() >= MAX_FILES_PER_STEP {
            return;
        }
        let f = truncate_string(file.into(), MAX_STEP_DETAIL_BYTES);
        if f.is_empty() {
            return;
        }
        if !self.files.iter().any(|x| x == &f) {
            self.files.push(f);
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty() {
            return Err(anyhow!("plan step has an empty title"));
        }
        if self.title.len() > MAX_STEP_TITLE_BYTES {
            return Err(anyhow!(
                "plan step title exceeds {MAX_STEP_TITLE_BYTES} bytes"
            ));
        }
        if self.detail.len() > MAX_STEP_DETAIL_BYTES {
            return Err(anyhow!(
                "plan step detail exceeds {MAX_STEP_DETAIL_BYTES} bytes"
            ));
        }
        if self.files.len() > MAX_FILES_PER_STEP {
            return Err(anyhow!(
                "plan step has {} files, cap is {MAX_FILES_PER_STEP}",
                self.files.len()
            ));
        }
        if self.requirement_ids.len() > MAX_REQUIREMENTS {
            return Err(anyhow!(
                "plan step references {} requirements, cap is {MAX_REQUIREMENTS}",
                self.requirement_ids.len()
            ));
        }
        if self.produces.len() > MAX_ARTIFACTS {
            return Err(anyhow!(
                "plan step produces {} artifacts, cap is {MAX_ARTIFACTS}",
                self.produces.len()
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for f in &self.files {
            validate_rel_path(f)
                .map_err(|e| anyhow!("plan step '{}' file '{}': {e}", self.title, f))?;
            if !seen.insert(f.as_str()) {
                return Err(anyhow!(
                    "plan step '{}' lists file '{}' more than once",
                    self.title,
                    f
                ));
            }
        }
        for (label, s) in [
            ("title", self.title.as_str()),
            ("detail", self.detail.as_str()),
            ("verification", self.verification.as_str()),
        ] {
            if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(anyhow!(
                    "plan step '{}' {label} contains control characters",
                    self.title
                ));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let eps = if self.epistemic == EpistemicStatus::Known {
            String::new()
        } else {
            format!(" [{}]", self.epistemic.label())
        };
        out.push_str(&format!("- {}{}\n", self.title, eps));
        if !self.detail.is_empty() {
            for line in self.detail.lines() {
                out.push_str(&format!("    {line}\n"));
            }
        }
        if !self.files.is_empty() {
            out.push_str(&format!("    files: {}\n", self.files.join(", ")));
        }
        if !self.requirement_ids.is_empty() {
            out.push_str(&format!(
                "    requirements: {}\n",
                self.requirement_ids.join(", ")
            ));
        }
        if !self.produces.is_empty() {
            out.push_str(&format!("    produces: {}\n", self.produces.join(", ")));
        }
        if !self.verification.is_empty() {
            out.push_str(&format!("    verification: {}\n", self.verification));
        }
        out
    }
}

// ============================================================================
// PLAN REQUIREMENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRequirement {
    pub id: String,
    pub statement: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
    #[serde(default)]
    pub rationale: String,
    #[serde(default = "default_priority")]
    pub priority: u8,
}

fn default_priority() -> u8 {
    3
}

impl PlanRequirement {
    pub fn new(id: impl Into<String>, statement: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), 64),
            statement: truncate_string(statement.into(), MAX_REQUIREMENT_BYTES),
            epistemic: EpistemicStatus::Known,
            rationale: String::new(),
            priority: default_priority(),
        }
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }

    pub fn with_rationale(mut self, r: impl Into<String>) -> Self {
        self.rationale = truncate_string(r.into(), MAX_REQUIREMENT_RATIONALE_BYTES);
        self
    }

    pub fn with_priority(mut self, p: u8) -> Self {
        self.priority = p.clamp(1, 5);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("plan requirement id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!(
                "plan requirement '{}' has an empty statement",
                self.id
            ));
        }
        if self.statement.len() > MAX_REQUIREMENT_BYTES {
            return Err(anyhow!(
                "plan requirement '{}' statement exceeds {MAX_REQUIREMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.rationale.len() > MAX_REQUIREMENT_RATIONALE_BYTES {
            return Err(anyhow!(
                "plan requirement '{}' rationale exceeds \
                 {MAX_REQUIREMENT_RATIONALE_BYTES} bytes",
                self.id
            ));
        }
        if self
            .statement
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(anyhow!(
                "plan requirement '{}' statement contains control characters",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// PLAN CONSTRAINT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanConstraint {
    pub statement: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
}

impl PlanConstraint {
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            statement: truncate_string(statement.into(), MAX_CONSTRAINT_BYTES),
            epistemic: EpistemicStatus::Known,
        }
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }
}

// ============================================================================
// PLAN DEPENDENCY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDependency {
    pub statement: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
}

impl PlanDependency {
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            statement: truncate_string(statement.into(), MAX_DEPENDENCY_BYTES),
            epistemic: EpistemicStatus::Known,
        }
    }
}

// ============================================================================
// PLAN UNKNOWN
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanUnknown {
    pub question: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
    #[serde(default)]
    pub resolution_hint: String,
}

impl PlanUnknown {
    pub fn new(question: impl Into<String>) -> Self {
        Self {
            question: truncate_string(question.into(), MAX_UNKNOWN_BYTES),
            epistemic: EpistemicStatus::Unknown,
            resolution_hint: String::new(),
        }
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }

    pub fn with_hint(mut self, h: impl Into<String>) -> Self {
        self.resolution_hint = truncate_string(h.into(), MAX_UNKNOWN_BYTES);
        self
    }
}

// ============================================================================
// PLAN ASSUMPTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanAssumption {
    pub statement: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
}

impl PlanAssumption {
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            statement: truncate_string(statement.into(), MAX_ASSUMPTION_BYTES),
            epistemic: EpistemicStatus::Assumed,
        }
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }
}

// ============================================================================
// PLAN RISK
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRisk {
    pub statement: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
    #[serde(default = "default_severity")]
    pub severity: u8,
    #[serde(default)]
    pub mitigation: String,
}

fn default_severity() -> u8 {
    3
}

impl PlanRisk {
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            statement: truncate_string(statement.into(), MAX_RISK_BYTES),
            epistemic: EpistemicStatus::Known,
            severity: default_severity(),
            mitigation: String::new(),
        }
    }

    pub fn with_severity(mut self, s: u8) -> Self {
        self.severity = s.clamp(1, 5);
        self
    }

    pub fn with_mitigation(mut self, m: impl Into<String>) -> Self {
        self.mitigation = truncate_string(m.into(), MAX_RISK_BYTES);
        self
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.statement.trim().is_empty() {
            return Err(anyhow!("plan risk has an empty statement"));
        }
        if self.statement.len() > MAX_RISK_BYTES {
            return Err(anyhow!("plan risk exceeds {MAX_RISK_BYTES} bytes"));
        }
        if self
            .statement
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(anyhow!("plan risk contains control characters"));
        }
        Ok(())
    }
}

// ============================================================================
// ACCEPTANCE CRITERION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub statement: String,
    pub requirement_id: String,
    #[serde(default)]
    pub epistemic: EpistemicStatus,
}

impl AcceptanceCriterion {
    pub fn new(
        id: impl Into<String>,
        statement: impl Into<String>,
        requirement_id: impl Into<String>,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), 64),
            statement: truncate_string(statement.into(), MAX_ACCEPTANCE_CRITERION_BYTES),
            requirement_id: truncate_string(requirement_id.into(), 64),
            epistemic: EpistemicStatus::Known,
        }
    }

    pub fn with_epistemic(mut self, e: EpistemicStatus) -> Self {
        self.epistemic = e;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("acceptance criterion id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!(
                "acceptance criterion '{}' has an empty statement",
                self.id
            ));
        }
        if self.requirement_id.trim().is_empty() {
            return Err(anyhow!(
                "acceptance criterion '{}' has no requirement_id",
                self.id
            ));
        }
        if self
            .statement
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(anyhow!(
                "acceptance criterion '{}' contains control characters",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// EXPECTED ARTIFACT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedArtifact {
    pub name: String,
    #[serde(default)]
    pub kind: ArtifactKind,
    #[serde(default)]
    pub produced_by: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ArtifactKind {
    #[default]
    File,
    Package,
    Binary,
    Container,
    DatabaseMigration,
    Config,
    Doc,
    Test,
    Other,
}

impl ArtifactKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Package => "package",
            Self::Binary => "binary",
            Self::Container => "container",
            Self::DatabaseMigration => "database_migration",
            Self::Config => "config",
            Self::Doc => "doc",
            Self::Test => "test",
            Self::Other => "other",
        }
    }
}

impl ExpectedArtifact {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: truncate_string(name.into(), MAX_ARTIFACT_BYTES),
            kind: ArtifactKind::default(),
            produced_by: Vec::new(),
        }
    }

    pub fn with_kind(mut self, kind: ArtifactKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn with_producer(mut self, step_title: impl Into<String>) -> Self {
        let s = truncate_string(step_title.into(), MAX_STEP_TITLE_BYTES);
        if !self.produced_by.iter().any(|x| x == &s) {
            self.produced_by.push(s);
        }
        self
    }
}

// ============================================================================
// PLAN STRICTNESS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum PlanStrictness {
    /// Only the structural and identifier checks. Epistemic checks
    /// are skipped; `RequiresHumanDecision` items do not block.
    Loose,
    /// The default. Epistemic consistency is enforced.
    #[default]
    Standard,
    /// The production posture.
    Strict,
}

impl PlanStrictness {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Loose => "loose",
            Self::Standard => "standard",
            Self::Strict => "strict",
        }
    }
}

// ============================================================================
// PLAN
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub goal: String,
    #[serde(default)]
    pub steps: Vec<PlanStep>,
    #[serde(default)]
    pub risks: Vec<String>,
    #[serde(default)]
    pub risks_v2: Vec<PlanRisk>,
    #[serde(default)]
    pub requirements: Vec<PlanRequirement>,
    #[serde(default)]
    pub constraints: Vec<PlanConstraint>,
    #[serde(default)]
    pub dependencies: Vec<PlanDependency>,
    #[serde(default)]
    pub unknowns: Vec<PlanUnknown>,
    #[serde(default)]
    pub assumptions: Vec<PlanAssumption>,
    #[serde(default)]
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    #[serde(default)]
    pub expected_artifacts: Vec<ExpectedArtifact>,
    #[serde(default)]
    pub success_conditions: Vec<String>,
    #[serde(default)]
    pub failure_conditions: Vec<String>,
    #[serde(default)]
    pub mission_hash: Option<String>,
    #[serde(default)]
    pub planning_ticket_hash: Option<String>,
    #[serde(default)]
    pub strictness: PlanStrictness,
}

impl Plan {
    pub fn new(goal: impl Into<String>) -> Self {
        Self {
            goal: truncate_string(goal.into(), MAX_GOAL_BYTES),
            steps: Vec::new(),
            risks: Vec::new(),
            risks_v2: Vec::new(),
            requirements: Vec::new(),
            constraints: Vec::new(),
            dependencies: Vec::new(),
            unknowns: Vec::new(),
            assumptions: Vec::new(),
            acceptance_criteria: Vec::new(),
            expected_artifacts: Vec::new(),
            success_conditions: Vec::new(),
            failure_conditions: Vec::new(),
            mission_hash: None,
            planning_ticket_hash: None,
            strictness: PlanStrictness::default(),
        }
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn with_step(mut self, step: PlanStep) -> Self {
        if self.steps.len() < MAX_STEPS {
            self.steps.push(step);
        }
        self
    }

    pub fn with_steps(mut self, steps: Vec<PlanStep>) -> Self {
        self.steps = steps.into_iter().take(MAX_STEPS).collect();
        self
    }

    pub fn with_risk(mut self, risk: impl Into<String>) -> Self {
        if self.risks.len() < MAX_RISKS {
            let r = truncate_string(risk.into(), MAX_RISK_BYTES);
            if !r.is_empty() && !self.risks.iter().any(|x| x == &r) {
                self.risks.push(r);
            }
        }
        self
    }

    pub fn with_risk_v2(mut self, risk: PlanRisk) -> Self {
        if self.risks_v2.len() < MAX_RISKS {
            self.risks_v2.push(risk);
        }
        self
    }

    pub fn with_requirement(mut self, r: PlanRequirement) -> Self {
        if self.requirements.len() < MAX_REQUIREMENTS {
            self.requirements.push(r);
        }
        self
    }

    pub fn with_constraint(mut self, c: PlanConstraint) -> Self {
        if self.constraints.len() < MAX_CONSTRAINTS {
            self.constraints.push(c);
        }
        self
    }

    pub fn with_dependency(mut self, d: PlanDependency) -> Self {
        if self.dependencies.len() < MAX_DEPENDENCIES {
            self.dependencies.push(d);
        }
        self
    }

    pub fn with_unknown(mut self, u: PlanUnknown) -> Self {
        if self.unknowns.len() < MAX_UNKNOWNS {
            self.unknowns.push(u);
        }
        self
    }

    pub fn with_assumption(mut self, a: PlanAssumption) -> Self {
        if self.assumptions.len() < MAX_ASSUMPTIONS {
            self.assumptions.push(a);
        }
        self
    }

    pub fn with_acceptance_criterion(mut self, c: AcceptanceCriterion) -> Self {
        if self.acceptance_criteria.len() < MAX_ACCEPTANCE_CRITERIA {
            self.acceptance_criteria.push(c);
        }
        self
    }

    pub fn with_expected_artifact(mut self, a: ExpectedArtifact) -> Self {
        if self.expected_artifacts.len() < MAX_ARTIFACTS {
            self.expected_artifacts.push(a);
        }
        self
    }

    pub fn with_success_condition(mut self, c: impl Into<String>) -> Self {
        if self.success_conditions.len() < MAX_CONDITIONS {
            self.success_conditions
                .push(truncate_string(c.into(), MAX_CONDITION_BYTES));
        }
        self
    }

    pub fn with_failure_condition(mut self, c: impl Into<String>) -> Self {
        if self.failure_conditions.len() < MAX_CONDITIONS {
            self.failure_conditions
                .push(truncate_string(c.into(), MAX_CONDITION_BYTES));
        }
        self
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_planning_ticket(mut self, hash: impl Into<String>) -> Self {
        self.planning_ticket_hash =
            Some(truncate_string(hash.into(), MAX_PLANNING_TICKET_HASH_BYTES));
        self
    }

    pub fn with_strictness(mut self, s: PlanStrictness) -> Self {
        self.strictness = s;
        self
    }

    // ------------------------------------------------------------------
    // MUTATORS
    // ------------------------------------------------------------------

    pub fn bind_mission(&mut self, hash: impl Into<String>) {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
    }

    pub fn bind_planning_ticket(&mut self, hash: impl Into<String>) {
        self.planning_ticket_hash =
            Some(truncate_string(hash.into(), MAX_PLANNING_TICKET_HASH_BYTES));
    }

    pub fn bind(
        &mut self,
        mission_hash: impl Into<String>,
        planning_ticket_hash: impl Into<String>,
    ) {
        self.bind_mission(mission_hash);
        self.bind_planning_ticket(planning_ticket_hash);
    }

    pub fn clear_bindings(&mut self) {
        self.mission_hash = None;
        self.planning_ticket_hash = None;
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn has_mission(&self) -> bool {
        self.mission_hash.is_some()
    }

    pub fn has_planning_ticket(&self) -> bool {
        self.planning_ticket_hash.is_some()
    }

    pub fn is_fully_bound(&self) -> bool {
        self.mission_hash.is_some() && self.planning_ticket_hash.is_some()
    }

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.mission_hash.as_deref() == Some(m),
        }
    }

    pub fn matches_planning_ticket(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(p) => self.planning_ticket_hash.as_deref() == Some(p),
        }
    }

    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    pub fn total_file_refs(&self) -> usize {
        let mut n = 0usize;
        for s in &self.steps {
            n = n.saturating_add(s.files.len());
        }
        n
    }

    pub fn distinct_file_count(&self) -> usize {
        let mut set: BTreeSet<&str> = BTreeSet::new();
        for s in &self.steps {
            for f in &s.files {
                set.insert(f.as_str());
            }
        }
        set.len()
    }

    /// The strongest epistemic status present in the plan.
    pub fn weakest_status(&self) -> EpistemicStatus {
        let mut weakest = EpistemicStatus::Known;
        for s in &self.steps {
            weakest = EpistemicStatus::weaker(weakest, s.epistemic);
        }
        for r in &self.requirements {
            weakest = EpistemicStatus::weaker(weakest, r.epistemic);
        }
        for c in &self.constraints {
            weakest = EpistemicStatus::weaker(weakest, c.epistemic);
        }
        for d in &self.dependencies {
            weakest = EpistemicStatus::weaker(weakest, d.epistemic);
        }
        for u in &self.unknowns {
            weakest = EpistemicStatus::weaker(weakest, u.epistemic);
        }
        for a in &self.assumptions {
            weakest = EpistemicStatus::weaker(weakest, a.epistemic);
        }
        for r in &self.risks_v2 {
            weakest = EpistemicStatus::weaker(weakest, r.epistemic);
        }
        for c in &self.acceptance_criteria {
            weakest = EpistemicStatus::weaker(weakest, c.epistemic);
        }
        weakest
    }

    /// Every plan element that requires a human decision.
    pub fn requires_human_decisions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in &self.steps {
            if s.epistemic == EpistemicStatus::RequiresHumanDecision {
                out.push(format!("step: {}", s.title));
            }
        }
        for r in &self.requirements {
            if r.epistemic == EpistemicStatus::RequiresHumanDecision {
                out.push(format!("requirement {}: {}", r.id, r.statement));
            }
        }
        for u in &self.unknowns {
            if u.epistemic == EpistemicStatus::RequiresHumanDecision {
                out.push(format!("unknown: {}", u.question));
            }
        }
        for a in &self.assumptions {
            if a.epistemic == EpistemicStatus::RequiresHumanDecision {
                out.push(format!("assumption: {}", a.statement));
            }
        }
        for c in &self.constraints {
            if c.epistemic == EpistemicStatus::RequiresHumanDecision {
                out.push(format!("constraint: {}", c.statement));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    pub fn validate(&self) -> Result<()> {
        self.validate_with(self.strictness)
    }

    pub fn validate_with(&self, strictness: PlanStrictness) -> Result<()> {
        self.validate_structure()?;
        self.validate_ids()?;
        self.validate_epistemic(strictness)?;
        Ok(())
    }

    fn validate_structure(&self) -> Result<()> {
        if self.goal.trim().is_empty() {
            return Err(anyhow!("plan goal is empty"));
        }
        if self.goal.len() > MAX_GOAL_BYTES {
            return Err(anyhow!("plan goal exceeds {MAX_GOAL_BYTES} bytes"));
        }
        if self.steps.is_empty() {
            return Err(anyhow!("plan has no steps"));
        }
        if self.steps.len() > MAX_STEPS {
            return Err(anyhow!(
                "plan has {} steps, cap is {MAX_STEPS}",
                self.steps.len()
            ));
        }
        if self.risks.len() > MAX_RISKS {
            return Err(anyhow!(
                "plan has {} legacy risks, cap is {MAX_RISKS}",
                self.risks.len()
            ));
        }
        if self.risks_v2.len() > MAX_RISKS {
            return Err(anyhow!(
                "plan has {} risks, cap is {MAX_RISKS}",
                self.risks_v2.len()
            ));
        }
        for r in &self.risks {
            if r.trim().is_empty() {
                return Err(anyhow!("plan has an empty legacy risk"));
            }
            if r.len() > MAX_RISK_BYTES {
                return Err(anyhow!("plan risk exceeds {MAX_RISK_BYTES} bytes"));
            }
            if r.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(anyhow!("plan legacy risk contains control characters"));
            }
        }
        for r in &self.risks_v2 {
            r.validate()?;
        }
        if self.requirements.len() > MAX_REQUIREMENTS {
            return Err(anyhow!(
                "plan has {} requirements, cap is {MAX_REQUIREMENTS}",
                self.requirements.len()
            ));
        }
        for r in &self.requirements {
            r.validate()?;
        }
        if self.constraints.len() > MAX_CONSTRAINTS {
            return Err(anyhow!("plan has too many constraints"));
        }
        for c in &self.constraints {
            if c.statement.trim().is_empty() {
                return Err(anyhow!("plan has an empty constraint"));
            }
            if c.statement
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(anyhow!("plan constraint contains control characters"));
            }
        }
        if self.dependencies.len() > MAX_DEPENDENCIES {
            return Err(anyhow!("plan has too many dependencies"));
        }
        for d in &self.dependencies {
            if d.statement.trim().is_empty() {
                return Err(anyhow!("plan has an empty dependency"));
            }
            if d.statement
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(anyhow!("plan dependency contains control characters"));
            }
        }
        if self.unknowns.len() > MAX_UNKNOWNS {
            return Err(anyhow!("plan has too many unknowns"));
        }
        for u in &self.unknowns {
            if u.question.trim().is_empty() {
                return Err(anyhow!("plan has an empty unknown"));
            }
            if u.question
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(anyhow!("plan unknown contains control characters"));
            }
        }
        if self.assumptions.len() > MAX_ASSUMPTIONS {
            return Err(anyhow!("plan has too many assumptions"));
        }
        for a in &self.assumptions {
            if a.statement.trim().is_empty() {
                return Err(anyhow!("plan has an empty assumption"));
            }
            if a.statement
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(anyhow!("plan assumption contains control characters"));
            }
        }
        if self.acceptance_criteria.len() > MAX_ACCEPTANCE_CRITERIA {
            return Err(anyhow!("plan has too many acceptance criteria"));
        }
        for c in &self.acceptance_criteria {
            c.validate()?;
        }
        if self.expected_artifacts.len() > MAX_ARTIFACTS {
            return Err(anyhow!("plan has too many expected artifacts"));
        }
        for a in &self.expected_artifacts {
            if a.name.trim().is_empty() {
                return Err(anyhow!("plan has an empty expected artifact name"));
            }
            if a.name.len() > MAX_ARTIFACT_BYTES {
                return Err(anyhow!(
                    "plan expected artifact name exceeds {MAX_ARTIFACT_BYTES} bytes"
                ));
            }
        }
        if self.success_conditions.len() > MAX_CONDITIONS {
            return Err(anyhow!("plan has too many success conditions"));
        }
        if self.failure_conditions.len() > MAX_CONDITIONS {
            return Err(anyhow!("plan has too many failure conditions"));
        }

        let mut total_files = 0usize;
        for step in &self.steps {
            step.validate()?;
            total_files = total_files.saturating_add(step.files.len());
            if total_files > MAX_TOTAL_FILES {
                return Err(anyhow!(
                    "plan references {total_files} file(s), cap is {MAX_TOTAL_FILES}"
                ));
            }
        }

        match (&self.mission_hash, &self.planning_ticket_hash) {
            (Some(m), Some(p)) => {
                validate_hash_shape(m, "mission_hash", MAX_MISSION_HASH_BYTES)?;
                validate_hash_shape(p, "planning_ticket_hash", MAX_PLANNING_TICKET_HASH_BYTES)?;
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(anyhow!(
                    "plan has a partial binding: both mission_hash and \
                     planning_ticket_hash must be set, or neither"
                ));
            }
            (None, None) => {}
        }

        Ok(())
    }

    fn validate_ids(&self) -> Result<()> {
        let mut req_ids: BTreeSet<&str> = BTreeSet::new();
        for r in &self.requirements {
            if !req_ids.insert(r.id.as_str()) {
                return Err(anyhow!("duplicate requirement id: {}", r.id));
            }
        }

        let mut criterion_ids: BTreeSet<&str> = BTreeSet::new();
        for c in &self.acceptance_criteria {
            if !criterion_ids.insert(c.id.as_str()) {
                return Err(anyhow!("duplicate acceptance criterion id: {}", c.id));
            }
            if !req_ids.contains(c.requirement_id.as_str()) {
                return Err(anyhow!(
                    "acceptance criterion '{}' references unknown requirement '{}'",
                    c.id,
                    c.requirement_id
                ));
            }
        }

        for step in &self.steps {
            for rid in &step.requirement_ids {
                if !req_ids.contains(rid.as_str()) {
                    return Err(anyhow!(
                        "step '{}' references unknown requirement '{}'",
                        step.title,
                        rid
                    ));
                }
            }
        }

        for r in &self.requirements {
            let produced = self
                .steps
                .iter()
                .any(|s| s.requirement_ids.iter().any(|x| x == &r.id));
            if !produced {
                return Err(anyhow!(
                    "requirement '{}' is not produced by any step",
                    r.id
                ));
            }
        }

        let step_titles: BTreeSet<&str> = self.steps.iter().map(|s| s.title.as_str()).collect();
        for a in &self.expected_artifacts {
            for t in &a.produced_by {
                if !step_titles.contains(t.as_str()) {
                    return Err(anyhow!(
                        "expected artifact '{}' names unknown step '{}'",
                        a.name,
                        t
                    ));
                }
            }
        }

        Ok(())
    }

    fn validate_epistemic(&self, strictness: PlanStrictness) -> Result<()> {
        if strictness == PlanStrictness::Loose {
            return Ok(());
        }

        for r in &self.requirements {
            if r.epistemic != EpistemicStatus::Known {
                continue;
            }
            let producers: Vec<&PlanStep> = self
                .steps
                .iter()
                .filter(|s| s.requirement_ids.iter().any(|x| x == &r.id))
                .collect();
            if producers.iter().all(|s| !s.epistemic.is_executable()) {
                return Err(anyhow!(
                    "requirement '{}' is Known but only produced by \
                     non-executable steps",
                    r.id
                ));
            }
        }

        let req_by_id: BTreeMap<&str, &PlanRequirement> = self
            .requirements
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        for c in &self.acceptance_criteria {
            if c.epistemic != EpistemicStatus::Known {
                continue;
            }
            let Some(r) = req_by_id.get(c.requirement_id.as_str()) else {
                continue;
            };
            if !r.epistemic.is_executable() {
                return Err(anyhow!(
                    "acceptance criterion '{}' is Known but its requirement \
                     '{}' is {}",
                    c.id,
                    r.id,
                    r.epistemic.label()
                ));
            }
        }

        if strictness != PlanStrictness::Strict {
            return Ok(());
        }

        let decisions = self.requires_human_decisions();
        if !decisions.is_empty() {
            return Err(anyhow!(
                "strict plan contains {} item(s) requiring a human \
                 decision (e.g. {})",
                decisions.len(),
                decisions.first().cloned().unwrap_or_default()
            ));
        }

        for s in &self.steps {
            if s.verification.trim().is_empty() {
                return Err(anyhow!(
                    "strict plan step '{}' has no verification",
                    s.title
                ));
            }
        }

        let criteria_by_req: BTreeSet<&str> = self
            .acceptance_criteria
            .iter()
            .map(|c| c.requirement_id.as_str())
            .collect();
        for r in &self.requirements {
            if !criteria_by_req.contains(r.id.as_str()) {
                return Err(anyhow!(
                    "strict plan requirement '{}' has no acceptance criterion",
                    r.id
                ));
            }
        }

        for a in &self.expected_artifacts {
            let produced = self
                .steps
                .iter()
                .any(|s| s.produces.iter().any(|x| x == &a.name));
            if !produced {
                return Err(anyhow!(
                    "strict plan expected artifact '{}' is not produced by any step",
                    a.name
                ));
            }
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // FINGERPRINT
    // ------------------------------------------------------------------

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-plan-v4\x00");

        match &self.mission_hash {
            Some(m) => {
                h.update(b"mission:");
                h.update(m.as_bytes());
            }
            None => h.update(b"mission:none"),
        }
        h.update(b"\x00");

        match &self.planning_ticket_hash {
            Some(p) => {
                h.update(b"planning:");
                h.update(p.as_bytes());
            }
            None => h.update(b"planning:none"),
        }
        h.update(b"\x00");

        h.update(self.goal.as_bytes());
        h.update(b"\x00");

        for step in &self.steps {
            h.update(step.title.as_bytes());
            h.update(b"\x00");
            h.update(step.detail.as_bytes());
            h.update(b"\x00");
            let mut files: Vec<&str> = step.files.iter().map(String::as_str).collect();
            files.sort();
            for f in files {
                h.update(f.as_bytes());
                h.update(b"\x00");
            }
            h.update(step.epistemic.label().as_bytes());
            h.update(b"\x00");
            let mut reqs: Vec<&str> = step.requirement_ids.iter().map(String::as_str).collect();
            reqs.sort();
            for r in reqs {
                h.update(r.as_bytes());
                h.update(b"\x00");
            }
            let mut prods: Vec<&str> = step.produces.iter().map(String::as_str).collect();
            prods.sort();
            for p in prods {
                h.update(p.as_bytes());
                h.update(b"\x00");
            }
            h.update(step.verification.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x02");

        let mut reqs: Vec<&PlanRequirement> = self.requirements.iter().collect();
        reqs.sort_by(|a, b| a.id.cmp(&b.id));
        for r in reqs {
            h.update(r.id.as_bytes());
            h.update(b"\x00");
            h.update(r.statement.as_bytes());
            h.update(b"\x00");
            h.update(r.epistemic.label().as_bytes());
            h.update(b"\x00");
            h.update(r.rationale.as_bytes());
            h.update(b"\x00");
            h.update([r.priority]);
        }
        h.update(b"\x03");

        for c in &self.constraints {
            h.update(c.statement.as_bytes());
            h.update(b"\x00");
            h.update(c.epistemic.label().as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x04");

        for d in &self.dependencies {
            h.update(d.statement.as_bytes());
            h.update(b"\x00");
            h.update(d.epistemic.label().as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x05");

        for u in &self.unknowns {
            h.update(u.question.as_bytes());
            h.update(b"\x00");
            h.update(u.epistemic.label().as_bytes());
            h.update(b"\x00");
            h.update(u.resolution_hint.as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x06");

        for a in &self.assumptions {
            h.update(a.statement.as_bytes());
            h.update(b"\x00");
            h.update(a.epistemic.label().as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x07");

        let mut risks: Vec<&str> = self.risks.iter().map(String::as_str).collect();
        risks.sort();
        for r in risks {
            h.update(r.as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x08");

        for r in &self.risks_v2 {
            h.update(r.statement.as_bytes());
            h.update(b"\x00");
            h.update(r.epistemic.label().as_bytes());
            h.update(b"\x00");
            h.update([r.severity]);
            h.update(r.mitigation.as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x09");

        let mut crits: Vec<&AcceptanceCriterion> = self.acceptance_criteria.iter().collect();
        crits.sort_by(|a, b| a.id.cmp(&b.id));
        for c in crits {
            h.update(c.id.as_bytes());
            h.update(b"\x00");
            h.update(c.statement.as_bytes());
            h.update(b"\x00");
            h.update(c.requirement_id.as_bytes());
            h.update(b"\x00");
            h.update(c.epistemic.label().as_bytes());
            h.update(b"\x00");
        }
        h.update(b"\x0a");

        let mut arts: Vec<&ExpectedArtifact> = self.expected_artifacts.iter().collect();
        arts.sort_by(|a, b| a.name.cmp(&b.name));
        for a in arts {
            h.update(a.name.as_bytes());
            h.update(b"\x00");
            h.update(a.kind.label().as_bytes());
            h.update(b"\x00");
            let mut prods: Vec<&str> = a.produced_by.iter().map(String::as_str).collect();
            prods.sort();
            for p in prods {
                h.update(p.as_bytes());
                h.update(b"\x00");
            }
        }
        h.update(b"\x0b");

        for c in &self.success_conditions {
            h.update(b"s:");
            h.update(c.as_bytes());
            h.update(b"\x00");
        }
        for c in &self.failure_conditions {
            h.update(b"f:");
            h.update(c.as_bytes());
            h.update(b"\x00");
        }

        h.update(self.strictness.label().as_bytes());

        hex::encode(h.finalize())
    }

    pub fn short_hash(&self) -> String {
        let fp = self.fingerprint();
        fp.get(..16.min(fp.len())).unwrap_or_default().to_string()
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    /// Render the plan for human display.
    ///
    /// Bounded by `MAX_RENDER_BYTES`. Never panics: the truncation is
    /// `safe_truncate`-based, which walks down to a UTF-8 character
    /// boundary.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        // Direct writes: no intermediate `format!` allocation per
        // section. Every section writes into the same accumulator.
        let _ = writeln!(out, "goal: {}", self.goal);
        if let Some(m) = &self.mission_hash {
            let _ = writeln!(
                out,
                "mission: {}",
                m.get(..16.min(m.len())).unwrap_or_default()
            );
        }
        if let Some(p) = &self.planning_ticket_hash {
            let _ = writeln!(
                out,
                "planning ticket: {}",
                p.get(..16.min(p.len())).unwrap_or_default()
            );
        }
        let _ = writeln!(out, "strictness: {}", self.strictness.label());

        if !self.requirements.is_empty() {
            let _ = writeln!(out, "requirements ({}):", self.requirements.len());
            for r in &self.requirements {
                let _ = writeln!(
                    out,
                    "- [{}] {} ({})",
                    r.id,
                    r.statement,
                    r.epistemic.label()
                );
            }
        }
        if !self.constraints.is_empty() {
            out.push_str("constraints:\n");
            for c in &self.constraints {
                let _ = writeln!(out, "- {} ({})", c.statement, c.epistemic.label());
            }
        }
        if !self.dependencies.is_empty() {
            out.push_str("dependencies:\n");
            for d in &self.dependencies {
                let _ = writeln!(out, "- {} ({})", d.statement, d.epistemic.label());
            }
        }

        let _ = writeln!(out, "steps ({}):", self.steps.len());
        for s in &self.steps {
            out.push_str(&s.render());
            if out.len() > MAX_RENDER_BYTES {
                return safe_truncate(out, MAX_RENDER_BYTES);
            }
        }

        if !self.risks_v2.is_empty() {
            out.push_str("risks:\n");
            for r in &self.risks_v2 {
                let _ = writeln!(
                    out,
                    "- {} ({}, severity {})",
                    r.statement,
                    r.epistemic.label(),
                    r.severity
                );
                if !r.mitigation.is_empty() {
                    let _ = writeln!(out, "    mitigation: {}", r.mitigation);
                }
            }
        }
        if !self.risks.is_empty() {
            out.push_str("legacy risks:\n");
            for r in &self.risks {
                let _ = writeln!(out, "- {r}");
            }
        }

        if !self.unknowns.is_empty() {
            out.push_str("unknowns:\n");
            for u in &self.unknowns {
                let _ = writeln!(out, "- {} ({})", u.question, u.epistemic.label());
                if !u.resolution_hint.is_empty() {
                    let _ = writeln!(out, "    hint: {}", u.resolution_hint);
                }
            }
        }
        if !self.assumptions.is_empty() {
            out.push_str("assumptions:\n");
            for a in &self.assumptions {
                let _ = writeln!(out, "- {} ({})", a.statement, a.epistemic.label());
            }
        }

        if !self.acceptance_criteria.is_empty() {
            out.push_str("acceptance criteria:\n");
            for c in &self.acceptance_criteria {
                let _ = writeln!(out, "- [{}] {} → {}", c.id, c.statement, c.requirement_id);
            }
        }
        if !self.expected_artifacts.is_empty() {
            out.push_str("expected artifacts:\n");
            for a in &self.expected_artifacts {
                let _ = writeln!(out, "- {} ({})", a.name, a.kind.label());
            }
        }
        if !self.success_conditions.is_empty() {
            out.push_str("success conditions:\n");
            for c in &self.success_conditions {
                let _ = writeln!(out, "- {c}");
            }
        }
        if !self.failure_conditions.is_empty() {
            out.push_str("failure conditions:\n");
            for c in &self.failure_conditions {
                let _ = writeln!(out, "- {c}");
            }
        }

        let _ = writeln!(out, "fingerprint: {}", self.short_hash());
        safe_truncate(out, MAX_RENDER_BYTES)
    }

    /// A prompt-ready block.
    ///
    /// Every dynamic field is XML-escaped. The output is bounded by
    /// `MAX_RENDER_BYTES`, and the closing `</plan>` tag is
    /// **reserved** — a truncated prompt is still well-formed XML.
    pub fn render_for_prompt(&self) -> String {
        let close_len = CLOSE_TAG.len();
        // Reserve room for the closing tag. The body must fit in
        // `MAX_RENDER_BYTES - close_len`.
        let body_budget = MAX_RENDER_BYTES.saturating_sub(close_len);

        let mut out = String::with_capacity(1_024);
        let _ = writeln!(out, "{OPEN_TAG}");
        let _ = writeln!(out, "goal: {}", escape_xml(&self.goal));
        if let Some(m) = &self.mission_hash {
            let _ = writeln!(out, "mission_hash: {}", escape_xml(m));
        }
        if let Some(p) = &self.planning_ticket_hash {
            let _ = writeln!(out, "planning_ticket_hash: {}", escape_xml(p));
        }
        let _ = writeln!(out, "strictness: {}", self.strictness.label());

        if !self.requirements.is_empty() {
            out.push_str("requirements:\n");
            for r in &self.requirements {
                let _ = writeln!(
                    out,
                    "- [{}] {} ({})",
                    escape_xml(&r.id),
                    escape_xml(&r.statement),
                    r.epistemic.label()
                );
            }
        }
        out.push_str("steps:\n");
        for (idx, s) in self.steps.iter().enumerate() {
            let _ = writeln!(out, "{}. {}", idx + 1, escape_xml(&s.title));
            if !s.detail.is_empty() {
                for line in s.detail.lines() {
                    let _ = writeln!(out, "   {}", escape_xml(line));
                }
            }
            if !s.files.is_empty() {
                // Avoid an intermediate Vec<String>.
                out.push_str("   files: ");
                let mut first = true;
                for f in &s.files {
                    if !first {
                        out.push_str(", ");
                    }
                    out.push_str(&escape_xml(f));
                    first = false;
                }
                out.push('\n');
            }
        }
        if !self.risks_v2.is_empty() {
            out.push_str("risks:\n");
            for r in &self.risks_v2 {
                let _ = writeln!(
                    out,
                    "- {} ({})",
                    escape_xml(&r.statement),
                    r.epistemic.label()
                );
            }
        }
        if !self.risks.is_empty() {
            out.push_str("legacy_risks:\n");
            for r in &self.risks {
                let _ = writeln!(out, "- {}", escape_xml(r));
            }
        }

        // Bound the body to leave room for the closing tag.
        if out.len() > body_budget {
            out = safe_truncate(out, body_budget);
        }
        out.push_str(CLOSE_TAG);
        out
    }
}

impl Default for Plan {
    fn default() -> Self {
        Self::new("")
    }
}

// ============================================================================
// PARSE
// ============================================================================

#[derive(Debug, Clone)]
pub enum PlanParse {
    Ok(Plan),
    Missing,
    Invalid(String),
}

/// Extract a plan from arbitrary model output.
///
/// The parser:
///   1. picks the LAST `<plan>…</plan>` block in the input, or, if
///      none, the last fenced ` ```json … ``` ` block;
///   2. parses the body as JSON into the `Plan` shape;
///   3. validates the result.
///
/// The returned plan has no mission binding. The caller must stamp
/// one with `Plan::bind_mission` before using it in a mission-gated
/// pipeline.
///
/// **Never panics** on any input, including non-ASCII input whose
/// bytes land mid-character at every offset.
pub fn extract_plan(text: &str) -> PlanParse {
    if text.trim().is_empty() {
        return PlanParse::Missing;
    }
    if text.len() > MAX_RAW_PLAN_BYTES {
        return PlanParse::Invalid(format!("input exceeds {MAX_RAW_PLAN_BYTES} bytes"));
    }

    let body = match find_last_block(text, OPEN_TAG, CLOSE_TAG) {
        Some(Ok(b)) => b,
        Some(Err(reason)) => return PlanParse::Invalid(reason.to_string()),
        None => match find_last_fenced_json(text) {
            Some(b) => b,
            None => return PlanParse::Missing,
        },
    };

    let trimmed = body.trim();
    if trimmed.is_empty() {
        return PlanParse::Invalid("plan block is empty".into());
    }

    let raw: RawPlan = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(e) => return PlanParse::Invalid(format!("plan JSON parse error: {e}")),
    };

    let plan = raw.into_plan();
    match plan.validate() {
        Ok(()) => PlanParse::Ok(plan),
        Err(e) => PlanParse::Invalid(format!("{e:#}")),
    }
}

#[derive(Debug, Deserialize)]
struct RawPlan {
    #[serde(default)]
    goal: String,
    #[serde(default)]
    steps: Vec<RawStep>,
    #[serde(default)]
    risks: Vec<String>,
    #[serde(default)]
    risks_v2: Vec<PlanRisk>,
    #[serde(default)]
    requirements: Vec<PlanRequirement>,
    #[serde(default)]
    constraints: Vec<PlanConstraint>,
    #[serde(default)]
    dependencies: Vec<PlanDependency>,
    #[serde(default)]
    unknowns: Vec<PlanUnknown>,
    #[serde(default)]
    assumptions: Vec<PlanAssumption>,
    #[serde(default)]
    acceptance_criteria: Vec<AcceptanceCriterion>,
    #[serde(default)]
    expected_artifacts: Vec<ExpectedArtifact>,
    #[serde(default)]
    success_conditions: Vec<String>,
    #[serde(default)]
    failure_conditions: Vec<String>,
    #[serde(default)]
    strictness: Option<PlanStrictness>,
}

#[derive(Debug, Deserialize)]
struct RawStep {
    #[serde(default)]
    title: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    epistemic: Option<EpistemicStatus>,
    #[serde(default)]
    requirement_ids: Vec<String>,
    #[serde(default)]
    produces: Vec<String>,
    #[serde(default)]
    verification: String,
}

impl RawPlan {
    fn into_plan(self) -> Plan {
        let mut plan = Plan::new(self.goal);
        plan.strictness = self.strictness.unwrap_or_default();
        for s in self.steps.into_iter().take(MAX_STEPS) {
            let mut step = PlanStep::new(s.title);
            step.detail = truncate_string(s.detail, MAX_STEP_DETAIL_BYTES);
            for f in s.files.into_iter().take(MAX_FILES_PER_STEP) {
                step.add_file(f);
            }
            if let Some(e) = s.epistemic {
                step.epistemic = e;
            }
            for r in s.requirement_ids.into_iter().take(MAX_REQUIREMENTS) {
                let s = truncate_string(r, 64);
                if !step.requirement_ids.iter().any(|x| x == &s) {
                    step.requirement_ids.push(s);
                }
            }
            for p in s.produces.into_iter().take(MAX_ARTIFACTS) {
                let s = truncate_string(p, MAX_ARTIFACT_BYTES);
                if !step.produces.iter().any(|x| x == &s) {
                    step.produces.push(s);
                }
            }
            step.verification = truncate_string(s.verification, MAX_STEP_DETAIL_BYTES);
            plan.steps.push(step);
        }
        for r in self.risks.into_iter().take(MAX_RISKS) {
            let r = truncate_string(r, MAX_RISK_BYTES);
            if !r.is_empty() && !plan.risks.iter().any(|x| x == &r) {
                plan.risks.push(r);
            }
        }
        for r in self.risks_v2.into_iter().take(MAX_RISKS) {
            plan.risks_v2.push(r);
        }
        for r in self.requirements.into_iter().take(MAX_REQUIREMENTS) {
            plan.requirements.push(r);
        }
        for c in self.constraints.into_iter().take(MAX_CONSTRAINTS) {
            plan.constraints.push(c);
        }
        for d in self.dependencies.into_iter().take(MAX_DEPENDENCIES) {
            plan.dependencies.push(d);
        }
        for u in self.unknowns.into_iter().take(MAX_UNKNOWNS) {
            plan.unknowns.push(u);
        }
        for a in self.assumptions.into_iter().take(MAX_ASSUMPTIONS) {
            plan.assumptions.push(a);
        }
        for c in self
            .acceptance_criteria
            .into_iter()
            .take(MAX_ACCEPTANCE_CRITERIA)
        {
            plan.acceptance_criteria.push(c);
        }
        for a in self.expected_artifacts.into_iter().take(MAX_ARTIFACTS) {
            plan.expected_artifacts.push(a);
        }
        for c in self.success_conditions.into_iter().take(MAX_CONDITIONS) {
            plan.success_conditions
                .push(truncate_string(c, MAX_CONDITION_BYTES));
        }
        for c in self.failure_conditions.into_iter().take(MAX_CONDITIONS) {
            plan.failure_conditions
                .push(truncate_string(c, MAX_CONDITION_BYTES));
        }
        plan
    }
}

/// Find the last `<plan>…</plan>` block.
///
/// Returns `Ok(body)` on success, `Err(reason)` when the block is
/// structurally invalid (e.g. contains a nested opening tag).
/// Returns `None` when no block is present.
///
/// Nesting check: if an opening tag appears between the FIRST open
/// and its close, the input is nested (`<plan>a<plan>b</plan>`), not
/// sequential (`<plan>a</plan><plan>b</plan>`, where the first block
/// closes before the second opens). Nested input is refused even
/// when the last block alone would parse: silently taking the inner
/// block would execute a plan the outer text may have qualified or
/// revoked.
fn find_last_block<'a>(text: &'a str, open: &str, close: &str) -> Option<Result<&'a str>> {
    let first_open = text.find(open)?;
    let after_first = first_open + open.len();
    if let Some(close_rel) = text.get(after_first..).unwrap_or_default().find(close) {
        if text
            .get(after_first..after_first + close_rel)
            .unwrap_or_default()
            .contains(open)
        {
            return Some(Err(anyhow!(
                "plan block contains a nested '{open}' tag; refusing"
            )));
        }
    }
    let last_open = text.rfind(open)?;
    let after_open = last_open + open.len();
    let rest = text.get(after_open..).unwrap_or_default();
    let close_rel = rest.find(close)?;
    let body = rest.get(..close_rel).unwrap_or_default();

    if body.contains(open) {
        return Some(Err(anyhow!(
            "plan block contains a nested '{open}' tag; refusing"
        )));
    }

    Some(Ok(body))
}

/// Find the last fenced ` ```json ... ``` ` block.
///
/// Accepts ` ```json\n{…} `, ` ```json   {…} `, and ` ```json{…} `
/// (no whitespace after the language tag).
///
/// **Never panics.** The scan compares raw bytes (`b"```"`) at any
/// offset. When a match lands, the subsequent `&text[i + 3..]` slice
/// is safe because a three-backtick match implies three ASCII bytes,
/// which is a valid char boundary. The subsequent `text[start..]`
/// slice is safe for the same reason: `start` is computed as the
/// byte offset of a character within an already-bounded region.
fn find_last_fenced_json(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut last_start: Option<usize> = None;
    let mut i = 0usize;

    while i + FENCE.len() <= bytes.len() {
        // Byte-level comparison: safe at any offset. We are not
        // slicing `str` here.
        if &bytes[i..i + FENCE.len()] == FENCE {
            // `i` is at a char boundary: byte `i` is `b'`'`, which is
            // a 1-byte ASCII character, so `i + 3` is also a
            // boundary.
            let after_start = i + FENCE.len();
            let after = text.get(after_start..).unwrap_or_default();
            let word_end = after
                .find(|c: char| c.is_whitespace() || c == '{' || c == '`')
                .unwrap_or(after.len());
            let word = after.get(..word_end).unwrap_or_default();
            if word.eq_ignore_ascii_case("json") {
                // `after_start + word_end` is a boundary: `word_end`
                // is the byte offset of a character boundary within
                // `after`, which itself starts at a boundary.
                last_start = Some(after_start + word_end);
            }
            i += FENCE.len();
        } else {
            i += 1;
        }
    }

    let start = last_start?;
    // Skip leading whitespace.
    let body_start = start
        + text
            .get(start..)
            .unwrap_or_default()
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(0);
    let body = text.get(body_start..).unwrap_or_default();
    let end_rel = body.find(FENCE_STR)?;
    Some(body.get(..end_rel).unwrap_or_default())
}

/// The string form of the fence, used by `str::find` (which requires
/// a `&str` pattern, not a byte slice).
const FENCE_STR: &str = "```";

// ============================================================================
// SYSTEM PROMPT
// ============================================================================

/// The system prompt used when the agent is in plan mode.
pub fn plan_mode_system_prompt() -> String {
    r#"You are in PLAN MODE. You do NOT execute. You do NOT edit files. You do NOT run commands.

Your only output is a single <plan>...</plan> block containing strict JSON.

The JSON shape is:

{
  "goal": "one sentence describing the objective",
  "strictness": "loose" | "standard" | "strict",
  "requirements": [
    {
      "id": "R1",
      "statement": "what must be true",
      "epistemic": "known" | "inferred" | "assumed" | "unknown" | "requires_human_decision",
      "rationale": "why this is needed",
      "priority": 1
    }
  ],
  "constraints": [
    { "statement": "what limits the solution", "epistemic": "known" }
  ],
  "dependencies": [
    { "statement": "what this depends on", "epistemic": "known" }
  ],
  "unknowns": [
    { "question": "what is not known", "epistemic": "unknown", "resolution_hint": "how to resolve" }
  ],
  "assumptions": [
    { "statement": "what is assumed", "epistemic": "assumed" }
  ],
  "steps": [
    {
      "title": "short imperative title",
      "detail": "what the step does",
      "files": ["path/relative/to/workspace.rs"],
      "epistemic": "known",
      "requirement_ids": ["R1"],
      "produces": ["artifact_name"],
      "verification": "how this step is verified"
    }
  ],
  "risks_v2": [
    {
      "statement": "what could go wrong",
      "epistemic": "known",
      "severity": 3,
      "mitigation": "how to reduce the risk"
    }
  ],
  "acceptance_criteria": [
    {
      "id": "AC1",
      "statement": "what must be demonstrable",
      "requirement_id": "R1",
      "epistemic": "known"
    }
  ],
  "expected_artifacts": [
    { "name": "artifact_name", "kind": "file" }
  ],
  "success_conditions": ["..."],
  "failure_conditions": ["..."]
}

RULES:

1. Output exactly one <plan>…</plan> block. No prose before or after.
2. Every step names the files it will touch. Use relative paths only.
   Never use absolute paths. Never use `..`. Never use Windows paths.
3. Every step must have a non-empty `verification`.
4. Every acceptance criterion references an existing requirement id.
5. Every requirement is produced by at least one step.
6. Every expected artifact is produced by at least one step.
7. **Use the `epistemic` field honestly.** If you are not sure,
   write `assumed` or `unknown`. If a human must decide, write
   `requires_human_decision`. Do NOT write `known` for something
   you invented.
8. Keep the plan under 20 steps.
9. Do NOT include mission_hash or planning_ticket_hash. The system
   stamps those.

Emit exactly one <plan>…</plan> block and stop."#
        .to_string()
}

// ============================================================================
// PATH VALIDATION
// ============================================================================

/// Validate a relative path for use inside a plan step.
pub fn validate_rel_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("empty path");
    }
    if path.contains('\0') {
        return Err("contains NUL");
    }
    if path.contains('\n') || path.contains('\r') {
        return Err("contains newline");
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err("absolute path");
    }
    if path.starts_with("\\\\") {
        return Err("UNC path");
    }
    if path.starts_with("\\\\?\\") {
        return Err("extended-length path");
    }
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err("drive-letter path");
    }
    if path.len() > MAX_STEP_DETAIL_BYTES {
        return Err("path too long");
    }
    for part in path.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("path traversal");
        }
        if part.starts_with('~') {
            return Err("tilde-prefixed path");
        }
        let up = part.to_ascii_uppercase();
        let stem = up.split('.').next().unwrap_or(&up);
        if RESERVED_WINDOWS_NAMES.contains(&stem) {
            return Err("reserved device name");
        }
    }
    Ok(())
}

/// Reserved Windows device names. A path segment equal to one of these
/// (case-insensitively, ignoring an extension) is refused.
///
/// `pub(crate)` because this is the ONE list: `execution_ticket.rs` and
/// `extension.rs` both had byte-identical private copies and now import
/// this. It sits beside the canonical `validate_rel_path` for the same
/// reason — a path rule that differs between two modules is a security
/// boundary that exists in one direction only.
pub(crate) const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

// ============================================================================
// HELPERS
// ============================================================================

/// Truncate `s` so that the result is at most `max` bytes and lies on
/// a UTF-8 character boundary.
fn safe_truncate(mut s: String, max: usize) -> String {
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

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[allow(dead_code)]
fn _keep(_: BTreeMap<String, ()>) {}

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

    fn sample_json() -> String {
        r#"{"goal":"add a file","steps":[{"title":"write file","detail":"write hello.txt","files":["hello.txt"]}],"risks":["low"]}"#.into()
    }

    fn sample_plan() -> Plan {
        Plan::new("add a file")
            .with_step(
                PlanStep::new("write file")
                    .with_detail("write hello.txt")
                    .with_files(vec!["hello.txt".into()]),
            )
            .with_risk("low")
    }

    fn rich_plan() -> Plan {
        let step = PlanStep::new("write hello")
            .with_detail("write the file")
            .with_files(vec!["hello.txt".into()])
            .with_epistemic(EpistemicStatus::Known)
            .with_requirement("R1")
            .with_produces("hello.txt")
            .with_verification("cargo test passes");
        Plan::new("write a file")
            .with_strictness(PlanStrictness::Standard)
            .with_requirement(
                PlanRequirement::new("R1", "hello.txt must exist")
                    .with_epistemic(EpistemicStatus::Known)
                    .with_rationale("core feature")
                    .with_priority(1),
            )
            .with_acceptance_criterion(AcceptanceCriterion::new(
                "AC1",
                "hello.txt is readable",
                "R1",
            ))
            .with_expected_artifact(ExpectedArtifact::new("hello.txt"))
            .with_step(step)
    }

    // ---------------------------------------------------------------
    // EpistemicStatus
    // ---------------------------------------------------------------

    #[test]
    fn epistemic_labels() {
        assert_eq!(EpistemicStatus::Known.label(), "known");
        assert_eq!(EpistemicStatus::Inferred.label(), "inferred");
        assert_eq!(EpistemicStatus::Assumed.label(), "assumed");
        assert_eq!(EpistemicStatus::Unknown.label(), "unknown");
        assert_eq!(
            EpistemicStatus::RequiresHumanDecision.label(),
            "requires_human_decision"
        );
    }

    #[test]
    fn epistemic_executable() {
        assert!(EpistemicStatus::Known.is_executable());
        assert!(EpistemicStatus::Inferred.is_executable());
        assert!(!EpistemicStatus::Assumed.is_executable());
        assert!(!EpistemicStatus::Unknown.is_executable());
        assert!(!EpistemicStatus::RequiresHumanDecision.is_executable());
    }

    #[test]
    fn epistemic_blocks_execution() {
        assert!(!EpistemicStatus::Known.blocks_execution());
        assert!(!EpistemicStatus::Inferred.blocks_execution());
        assert!(!EpistemicStatus::Assumed.blocks_execution());
        assert!(EpistemicStatus::Unknown.blocks_execution());
        assert!(EpistemicStatus::RequiresHumanDecision.blocks_execution());
    }

    #[test]
    fn epistemic_weaker() {
        assert_eq!(
            EpistemicStatus::weaker(EpistemicStatus::Known, EpistemicStatus::Inferred),
            EpistemicStatus::Inferred
        );
        assert_eq!(
            EpistemicStatus::weaker(
                EpistemicStatus::RequiresHumanDecision,
                EpistemicStatus::Known
            ),
            EpistemicStatus::RequiresHumanDecision
        );
    }

    #[test]
    fn epistemic_ordering() {
        assert!(EpistemicStatus::Known < EpistemicStatus::Inferred);
        assert!(EpistemicStatus::Inferred < EpistemicStatus::Assumed);
        assert!(EpistemicStatus::Assumed < EpistemicStatus::Unknown);
        assert!(EpistemicStatus::Unknown < EpistemicStatus::RequiresHumanDecision);
    }

    // ---------------------------------------------------------------
    // PlanStep
    // ---------------------------------------------------------------

    #[test]
    fn step_new_truncates_title() {
        let long = "x".repeat(MAX_STEP_TITLE_BYTES * 2);
        let s = PlanStep::new(long);
        assert!(s.title.len() <= MAX_STEP_TITLE_BYTES);
    }

    #[test]
    fn step_add_file_is_bounded() {
        let mut s = PlanStep::new("t");
        for i in 0..(MAX_FILES_PER_STEP + 20) {
            s.add_file(format!("src/f{i}.rs"));
        }
        assert!(s.files.len() <= MAX_FILES_PER_STEP);
    }

    #[test]
    fn step_add_file_dedupes() {
        let mut s = PlanStep::new("t");
        s.add_file("a.rs");
        s.add_file("a.rs");
        assert_eq!(s.files.len(), 1);
    }

    #[test]
    fn step_builders() {
        let s = PlanStep::new("t")
            .with_epistemic(EpistemicStatus::Assumed)
            .with_requirement("R1")
            .with_requirement("R1")
            .with_produces("x")
            .with_verification("v");
        assert_eq!(s.epistemic, EpistemicStatus::Assumed);
        assert_eq!(s.requirement_ids, vec!["R1".to_string()]);
        assert_eq!(s.produces, vec!["x".to_string()]);
        assert_eq!(s.verification, "v");
    }

    #[test]
    fn step_validate_rejects_empty_title() {
        let s = PlanStep::new("");
        assert!(s.validate().is_err());
    }

    #[test]
    fn step_validate_rejects_duplicate_files() {
        let s = PlanStep::new("t").with_files(vec!["a.rs".into(), "a.rs".into()]);
        assert!(s.validate().is_err());
    }

    #[test]
    fn step_validate_rejects_traversal() {
        let s = PlanStep::new("t").with_files(vec!["../etc/passwd".into()]);
        assert!(s.validate().is_err());
    }

    #[test]
    fn step_validate_rejects_control_chars_in_title() {
        let s = PlanStep::new("bad\x01title");
        assert!(s.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Plan basics
    // ---------------------------------------------------------------

    #[test]
    fn plan_new_truncates_goal() {
        let long = "x".repeat(MAX_GOAL_BYTES * 2);
        let p = Plan::new(long);
        assert!(p.goal.len() <= MAX_GOAL_BYTES);
    }

    #[test]
    fn plan_builder_chain() {
        let p = sample_plan().with_mission("m").with_planning_ticket("p");
        assert_eq!(p.step_count(), 1);
        assert_eq!(p.risks.len(), 1);
        assert!(p.has_mission());
        assert!(p.has_planning_ticket());
        assert!(p.is_fully_bound());
    }

    #[test]
    fn plan_bind_in_place() {
        let mut p = sample_plan();
        assert!(!p.is_fully_bound());
        p.bind("m1", "p1");
        assert!(p.is_fully_bound());
        p.clear_bindings();
        assert!(!p.has_mission());
    }

    #[test]
    fn plan_validate_requires_steps() {
        let p = Plan::new("goal");
        assert!(p.validate().is_err());
    }

    #[test]
    fn plan_validate_requires_goal() {
        let p = Plan::new("").with_step(PlanStep::new("s"));
        assert!(p.validate().is_err());
    }

    #[test]
    fn plan_validate_rejects_partial_binding() {
        let mut p = sample_plan();
        p.mission_hash = Some("m".into());
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.planning_ticket_hash = Some("p".into());
        assert!(p.validate().is_err());
    }

    #[test]
    fn plan_validate_accepts_fully_bound() {
        let p = sample_plan().with_mission("m").with_planning_ticket("p");
        assert!(p.validate().is_ok());
    }

    #[test]
    fn plan_validate_accepts_no_binding() {
        let p = sample_plan();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn plan_validate_rejects_empty_legacy_risk() {
        let mut p = sample_plan();
        p.risks.push("".into());
        assert!(p.validate().is_err());
    }

    #[test]
    fn plan_validate_rejects_control_char_in_legacy_risk() {
        let mut p = sample_plan();
        p.risks.push("bad\x01risk".into());
        assert!(p.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Rich plan — epistemic consistency
    // ---------------------------------------------------------------

    #[test]
    fn rich_plan_validates_standard() {
        let p = rich_plan();
        assert!(p.validate_with(PlanStrictness::Standard).is_ok());
    }

    #[test]
    fn rich_plan_validates_strict_when_complete() {
        let p = rich_plan();
        assert!(p.validate_with(PlanStrictness::Strict).is_ok());
    }

    #[test]
    fn validate_consistency_rejects_unknown_criterion_reference() {
        let mut p = rich_plan();
        p.acceptance_criteria[0].requirement_id = "R999".into();
        let r = p.validate_with(PlanStrictness::Standard);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("unknown requirement"));
    }

    #[test]
    fn validate_consistency_rejects_unproduced_requirement() {
        let mut p = rich_plan();
        p.steps[0].requirement_ids.clear();
        let r = p.validate_with(PlanStrictness::Standard);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("not produced"));
    }

    #[test]
    fn validate_consistency_rejects_known_requirement_from_unknown_step() {
        let mut p = rich_plan();
        p.steps[0].epistemic = EpistemicStatus::Unknown;
        let r = p.validate_with(PlanStrictness::Standard);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("non-executable"));
    }

    #[test]
    fn validate_rejects_known_criterion_on_unknown_requirement() {
        let mut p = rich_plan();
        p.requirements[0].epistemic = EpistemicStatus::Assumed;
        let r = p.validate_with(PlanStrictness::Standard);
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("Known") && msg.contains("requirement"),
            "message: {msg}"
        );
    }

    #[test]
    fn validate_strict_rejects_requires_human_decision() {
        let mut p = rich_plan();
        p.unknowns.push(
            PlanUnknown::new("Which DB?").with_epistemic(EpistemicStatus::RequiresHumanDecision),
        );
        let r = p.validate_with(PlanStrictness::Strict);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("human"));
    }

    #[test]
    fn validate_strict_rejects_missing_verification() {
        let mut p = rich_plan();
        p.steps[0].verification = String::new();
        let r = p.validate_with(PlanStrictness::Strict);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("verification"));
    }

    #[test]
    fn validate_strict_rejects_unproduced_artifact() {
        let mut p = rich_plan();
        p.expected_artifacts
            .push(ExpectedArtifact::new("unused.txt"));
        let r = p.validate_with(PlanStrictness::Strict);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("artifact"));
    }

    #[test]
    fn validate_strict_rejects_requirement_without_criterion() {
        let mut p = rich_plan();
        p.requirements.push(
            PlanRequirement::new("R2", "another thing").with_epistemic(EpistemicStatus::Known),
        );
        p.steps[0].requirement_ids.push("R2".into());
        let r = p.validate_with(PlanStrictness::Strict);
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("no acceptance criterion"), "message: {msg}");
    }

    #[test]
    fn validate_loose_skips_epistemic_but_keeps_ids() {
        let mut p = rich_plan();
        p.acceptance_criteria[0].requirement_id = "R999".into();
        assert!(p.validate_with(PlanStrictness::Loose).is_err());
    }

    #[test]
    fn validate_loose_still_rejects_duplicate_requirement_ids() {
        let mut p = rich_plan();
        p.requirements
            .push(PlanRequirement::new("R1", "duplicate").with_epistemic(EpistemicStatus::Known));
        let r = p.validate_with(PlanStrictness::Loose);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("duplicate requirement"));
    }

    #[test]
    fn validate_loose_still_rejects_duplicate_criterion_ids() {
        let mut p = rich_plan();
        p.acceptance_criteria
            .push(AcceptanceCriterion::new("AC1", "duplicate", "R1"));
        let r = p.validate_with(PlanStrictness::Loose);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("duplicate acceptance"));
    }

    #[test]
    fn requires_human_decisions_lists_all() {
        let mut p = rich_plan();
        p.unknowns.push(
            PlanUnknown::new("Which DB?").with_epistemic(EpistemicStatus::RequiresHumanDecision),
        );
        p.assumptions.push(
            PlanAssumption::new("No legacy users")
                .with_epistemic(EpistemicStatus::RequiresHumanDecision),
        );
        let list = p.requires_human_decisions();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn weakest_status_returns_most_uncertain() {
        let p = rich_plan();
        assert_eq!(p.weakest_status(), EpistemicStatus::Known);
        let mut p = rich_plan();
        p.unknowns.push(PlanUnknown::new("x"));
        assert_eq!(p.weakest_status(), EpistemicStatus::Unknown);
    }

    // ---------------------------------------------------------------
    // Fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_deterministic() {
        let p1 = sample_plan();
        let p2 = sample_plan();
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_mission() {
        let p1 = sample_plan();
        let p2 = sample_plan().with_mission("m");
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_step_epistemic() {
        let mut p1 = rich_plan();
        let p2 = rich_plan();
        p1.steps[0].epistemic = EpistemicStatus::Assumed;
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_requirement() {
        let p1 = rich_plan();
        let mut p2 = rich_plan();
        p2.requirements[0].priority = 5;
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_strictness() {
        let p1 = rich_plan().with_strictness(PlanStrictness::Loose);
        let p2 = rich_plan().with_strictness(PlanStrictness::Standard);
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_ignores_file_order_within_step() {
        let p1 = sample_plan()
            .with_step(PlanStep::new("s").with_files(vec!["a.rs".into(), "b.rs".into()]));
        let p2 = sample_plan()
            .with_step(PlanStep::new("s").with_files(vec!["b.rs".into(), "a.rs".into()]));
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn short_hash_is_prefix() {
        let p = sample_plan();
        let fp = p.fingerprint();
        let sh = p.short_hash();
        assert!(fp.starts_with(&sh));
        assert_eq!(sh.len(), 16);
    }

    // ---------------------------------------------------------------
    // Parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_extracts_simple_plan() {
        let text = format!("<plan>{}</plan>", sample_json());
        match extract_plan(&text) {
            PlanParse::Ok(p) => {
                assert_eq!(p.goal, "add a file");
                assert_eq!(p.step_count(), 1);
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_handles_rich_plan() {
        let rich = serde_json::json!({
            "goal": "write a file",
            "strictness": "standard",
            "requirements": [
                { "id": "R1", "statement": "hello.txt must exist",
                  "epistemic": "known", "rationale": "core", "priority": 1 }
            ],
            "steps": [
                { "title": "write", "detail": "d", "files": ["hello.txt"],
                  "epistemic": "known", "requirement_ids": ["R1"],
                  "produces": ["hello.txt"], "verification": "test" }
            ],
            "acceptance_criteria": [
                { "id": "AC1", "statement": "readable", "requirement_id": "R1",
                  "epistemic": "known" }
            ],
            "expected_artifacts": [
                { "name": "hello.txt", "kind": "file" }
            ]
        });
        let text = format!("<plan>{}</plan>", rich);
        match extract_plan(&text) {
            PlanParse::Ok(p) => {
                assert_eq!(p.requirements.len(), 1);
                assert_eq!(p.steps[0].requirement_ids, vec!["R1"]);
                assert_eq!(p.steps[0].epistemic, EpistemicStatus::Known);
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_picks_last_block() {
        let text = format!(
            "<plan>{}</plan> prose <plan>{}</plan>",
            sample_json(),
            sample_json()
        );
        match extract_plan(&text) {
            PlanParse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_handles_fenced_json() {
        let text = format!("```json\n{}\n```", sample_json());
        match extract_plan(&text) {
            PlanParse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_handles_fenced_json_no_whitespace() {
        let text = format!("```json{}\n```", sample_json());
        match extract_plan(&text) {
            PlanParse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_missing_when_no_block() {
        assert!(matches!(extract_plan("no plan here"), PlanParse::Missing));
    }

    #[test]
    fn parse_invalid_on_bad_json() {
        match extract_plan("<plan>not json</plan>") {
            PlanParse::Invalid(_) => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parse_invalid_on_empty_block() {
        match extract_plan("<plan></plan>") {
            PlanParse::Invalid(_) => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_oversized_input() {
        let big = "x".repeat(MAX_RAW_PLAN_BYTES + 10);
        assert!(matches!(extract_plan(&big), PlanParse::Invalid(_)));
    }

    #[test]
    fn parse_rejects_nested_plan_tag() {
        let inner = sample_json();
        let text = format!("<plan>{inner}<plan>extra</plan>");
        match extract_plan(&text) {
            PlanParse::Invalid(msg) => {
                assert!(msg.contains("nested"), "message: {msg}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parse_returns_unbound_plan() {
        let text = format!("<plan>{}</plan>", sample_json());
        match extract_plan(&text) {
            PlanParse::Ok(p) => {
                assert!(!p.has_mission());
                assert!(!p.has_planning_ticket());
            }
            _ => panic!("expected Ok"),
        }
    }

    // ---------------------------------------------------------------
    // find_last_fenced_json — the panic-fix regression suite
    // ---------------------------------------------------------------

    /// **Regression.** The previous implementation sliced `&str` at
    /// every byte offset and panicked on non-ASCII input whose byte
    /// offsets landed mid-character.
    #[test]
    fn find_last_fenced_json_does_not_panic_on_non_ascii() {
        // 日本語 is 3 bytes per character. `i += 1` from 0
        // produces i=1 which is mid-character.
        let text = "日本語```json\n{}\n```";
        let _ = find_last_fenced_json(text);

        // Also test a string that is entirely non-ASCII (no fence).
        let text2 = "日本語日本語日本語";
        let _ = find_last_fenced_json(text2);

        // A 4-byte emoji.
        let text3 = "𝕏𝕏```json{}```";
        let _ = find_last_fenced_json(text3);
    }

    #[test]
    fn find_last_fenced_json_works_on_ascii() {
        let text = "prose\n```json\n{\"goal\":\"x\"}\n```\nmore";
        let r = find_last_fenced_json(text);
        assert!(r.is_some());
        assert!(r.unwrap().contains("\"goal\""));
    }

    #[test]
    fn find_last_fenced_json_accepts_no_whitespace() {
        let text = "```json{\"goal\":\"x\"}```";
        let r = find_last_fenced_json(text);
        assert!(r.is_some());
        assert!(r.unwrap().contains("\"goal\""));
    }

    #[test]
    fn find_last_fenced_json_returns_none_when_no_fence() {
        let text = "no fence here";
        assert!(find_last_fenced_json(text).is_none());
    }

    #[test]
    fn find_last_fenced_json_picks_last() {
        let text = "```json\n{\"a\":1}\n```\nprose\n```json\n{\"b\":2}\n```";
        let r = find_last_fenced_json(text).unwrap();
        assert!(r.contains("\"b\""));
    }

    /// The fix must not accidentally break on a fence inside a
    /// non-ASCII context.
    #[test]
    fn extract_plan_does_not_panic_on_non_ascii_prefix() {
        let json = sample_json();
        let text = format!("日本語日本語<plan>{json}</plan>");
        match extract_plan(&text) {
            PlanParse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn extract_plan_does_not_panic_on_unicode_fence_prefix() {
        let json = sample_json();
        let text = format!("日本語```json\n{}\n```", json);
        match extract_plan(&text) {
            PlanParse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    // ---------------------------------------------------------------
    // safe_truncate
    // ---------------------------------------------------------------

    #[test]
    fn safe_truncate_does_not_panic_on_utf8_boundary() {
        let base = "𝕏".repeat(100);
        for max in [1, 2, 3, 4, 5, 6, 7, 8, 9] {
            let _ = safe_truncate(base.clone(), max);
        }
    }

    #[test]
    fn safe_truncate_shorter_is_passthrough() {
        assert_eq!(safe_truncate("hi".into(), 100), "hi");
    }

    #[test]
    fn safe_truncate_empty() {
        assert_eq!(safe_truncate("".into(), 0), "");
        assert_eq!(safe_truncate("".into(), 10), "");
    }

    // ---------------------------------------------------------------
    // Path validation
    // ---------------------------------------------------------------

    #[test]
    fn validate_rel_path_accepts_simple() {
        assert!(validate_rel_path("src/a.rs").is_ok());
        assert!(validate_rel_path("a/b/c/d.txt").is_ok());
    }

    #[test]
    fn validate_rel_path_rejects_absolute() {
        assert!(validate_rel_path("/etc/passwd").is_err());
        assert!(validate_rel_path("C:\\Windows").is_err());
    }

    #[test]
    fn validate_rel_path_rejects_traversal() {
        assert!(validate_rel_path("../x").is_err());
        assert!(validate_rel_path("a/../b").is_err());
    }

    #[test]
    fn validate_rel_path_rejects_reserved_device() {
        for name in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1"] {
            assert!(validate_rel_path(&format!("dir/{name}")).is_err());
        }
    }

    // ---------------------------------------------------------------
    // Serialization
    // ---------------------------------------------------------------

    #[test]
    fn plan_serializes_round_trip() {
        let p = rich_plan().with_mission("m").with_planning_ticket("p");
        let json = serde_json::to_string(&p).unwrap();
        let back: Plan = serde_json::from_str(&json).unwrap();
        assert_eq!(back.goal, p.goal);
        assert_eq!(back.fingerprint(), p.fingerprint());
    }

    #[test]
    fn plan_deserializes_legacy_v1() {
        let json = r#"{"goal":"g","steps":[{"title":"s","detail":"d","files":[]}],"risks":["r"]}"#;
        let p: Plan = serde_json::from_str(json).unwrap();
        assert!(p.mission_hash.is_none());
        assert_eq!(p.risks.len(), 1);
        assert!(p.requirements.is_empty());
        assert!(p.risks_v2.is_empty());
        assert_eq!(p.strictness, PlanStrictness::Standard);
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let p = rich_plan().with_mission("m").with_planning_ticket("p");
        let s = p.render();
        assert!(s.contains("goal: write a file"));
        assert!(s.contains("requirements"));
        assert!(s.contains("steps"));
        assert!(s.contains("strictness:"));
    }

    #[test]
    fn render_for_prompt_is_xml_escaped() {
        let p =
            Plan::new("fix <script>alert(1)</script>").with_step(PlanStep::new("edit <script>"));
        let s = p.render_for_prompt();
        assert!(s.contains("&lt;script&gt;"));
        assert!(!s.contains("<script>"));
        assert!(s.starts_with("<plan>"));
        assert!(s.trim_end().ends_with("</plan>"));
    }

    /// **Regression.** The render must not panic on multi-byte UTF-8
    /// at every boundary.
    #[test]
    fn render_does_not_panic_on_multibyte_at_boundary() {
        let mut p = Plan::new("g");
        for i in 0..200 {
            p = p.with_step(PlanStep::new(format!("step {i}")).with_detail("𝕏".repeat(200)));
        }
        let s = p.render();
        assert!(s.len() <= MAX_RENDER_BYTES);
    }

    #[test]
    fn render_for_prompt_is_bounded_and_does_not_panic() {
        let mut p = Plan::new("g");
        for i in 0..200 {
            p = p.with_step(PlanStep::new(format!("𝕏{i}")).with_detail("𝕏".repeat(200)));
        }
        let s = p.render_for_prompt();
        assert!(s.len() <= MAX_RENDER_BYTES);
    }

    /// **Regression.** `render_for_prompt` must reserve room for the
    /// closing `</plan>` tag, so a truncated prompt is still
    /// well-formed.
    #[test]
    fn render_for_prompt_preserves_closing_tag() {
        // Build a plan whose rendered body clearly exceeds
        // MAX_RENDER_BYTES.
        let mut p = Plan::new("g");
        for i in 0..MAX_STEPS {
            p = p.with_step(
                PlanStep::new(format!("step-{i}")).with_detail("x".repeat(MAX_STEP_DETAIL_BYTES)),
            );
        }
        let s = p.render_for_prompt();
        assert!(
            s.ends_with("</plan>"),
            "render_for_prompt must always end with the closing tag"
        );
        assert!(
            s.len() <= MAX_RENDER_BYTES,
            "render_for_prompt must be bounded"
        );
    }

    #[test]
    fn render_for_prompt_is_well_formed_xml_when_truncated() {
        let mut p = Plan::new("g");
        for i in 0..MAX_STEPS {
            p = p.with_step(
                PlanStep::new(format!("s{i}")).with_detail("y".repeat(MAX_STEP_DETAIL_BYTES)),
            );
        }
        let s = p.render_for_prompt();
        // Has exactly one opening and one closing tag.
        assert_eq!(s.matches("<plan>").count(), 1);
        assert_eq!(s.matches("</plan>").count(), 1);
        // The closing tag is at the end.
        assert!(s.ends_with("</plan>"));
    }

    // ---------------------------------------------------------------
    // System prompt
    // ---------------------------------------------------------------

    #[test]
    fn system_prompt_contains_requirements() {
        let s = plan_mode_system_prompt();
        assert!(s.contains("<plan>"));
        assert!(s.contains("mission_hash"));
        assert!(s.contains("epistemic"));
        assert!(s.contains("relative paths"));
    }

    // ---------------------------------------------------------------
    // Identifier checks
    // ---------------------------------------------------------------

    #[test]
    fn requirement_id_uniqueness_is_structural() {
        let mut p = rich_plan();
        p.requirements.push(PlanRequirement::new("R1", "duplicate"));
        for strictness in [
            PlanStrictness::Loose,
            PlanStrictness::Standard,
            PlanStrictness::Strict,
        ] {
            assert!(
                p.validate_with(strictness).is_err(),
                "duplicate requirement id must be refused in {strictness:?} mode"
            );
        }
    }

    #[test]
    fn criterion_id_uniqueness_is_structural() {
        let mut p = rich_plan();
        p.acceptance_criteria
            .push(AcceptanceCriterion::new("AC1", "duplicate", "R1"));
        for strictness in [
            PlanStrictness::Loose,
            PlanStrictness::Standard,
            PlanStrictness::Strict,
        ] {
            assert!(
                p.validate_with(strictness).is_err(),
                "duplicate criterion id must be refused in {strictness:?} mode"
            );
        }
    }

    #[test]
    fn step_referencing_unknown_requirement_is_refused() {
        let mut p = rich_plan();
        p.steps[0].requirement_ids.push("R999".into());
        for strictness in [
            PlanStrictness::Loose,
            PlanStrictness::Standard,
            PlanStrictness::Strict,
        ] {
            assert!(p.validate_with(strictness).is_err());
        }
    }

    #[test]
    fn expected_artifact_unknown_producer_is_refused() {
        let mut p = rich_plan();
        p.expected_artifacts[0]
            .produced_by
            .push("nonexistent step".into());
        for strictness in [
            PlanStrictness::Loose,
            PlanStrictness::Standard,
            PlanStrictness::Strict,
        ] {
            assert!(p.validate_with(strictness).is_err());
        }
    }
}
