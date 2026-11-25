// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Assumption ledger — every nontrivial assumption is recorded and later
// checked (v2 §24). A plan may carry `PlanAssumption`s, but nothing
// reconciles them at completion time: an unchecked assumption is an
// evidence gap, and a known evidence gap must block Done (v2 §34).
//
// This module is that reconciliation. It is deliberately decoupled from
// `plan.rs`: the ledger tracks assumption STATEMENTS from anywhere
// (planner, feasibility preflight, operator note), not plan nodes.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All collections bounded; all strings byte-capped.
//   3. Lifecycle: Pending → Verified | Abandoned. Terminal states are
//      immutable; deciding twice is an error, never a silent overwrite.
//   4. `verify` requires a non-empty evidence reference; `abandon`
//      requires a non-empty reason. A check without proof is fiction.
//   5. Deterministic: BTreeMap order; timestamps are recorded, never
//      used for ordering.
//   6. Serialization is versioned (`deny_unknown_fields`).

use crate::plan::EpistemicStatus;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of ledger records.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum ledger entries. Assumptions beyond this are a planning
/// failure, not a storage problem — fail closed.
pub const MAX_LEDGER_ITEMS: usize = 128;

/// Maximum bytes of one assumption statement.
pub const MAX_STATEMENT_BYTES: usize = 512;

/// Maximum bytes of one evidence reference.
pub const MAX_EVIDENCE_REF_BYTES: usize = 512;

/// Maximum bytes of an abandon reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Epistemic status for a ledger entry that predates the field, and for
/// an assumption recorded without one. `Assumed` and not `Known`: the
/// author wrote it down rather than checking it, which is exactly what
/// `Assumed` means, and `PlanAssumption::new` says the same thing.
fn default_epistemic() -> EpistemicStatus {
    EpistemicStatus::Assumed
}

// ============================================================================
// STATUS + ENTRY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerStatus {
    Pending,
    Verified,
    Abandoned,
}

impl LedgerStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Abandoned => "abandoned",
        }
    }

    pub fn is_terminal(self) -> bool {
        match self {
            Self::Pending => false,
            Self::Verified | Self::Abandoned => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub schema: u32,
    pub id: String,
    pub statement: String,
    pub status: LedgerStatus,
    /// What the *producer* claimed when it recorded this, using the
    /// planner's own vocabulary (`plan::EpistemicStatus`). Separate
    /// from `status`, which is this module's lifecycle.
    ///
    /// It is a separate field because the two answer different
    /// questions. `status` says what happened to the entry; `epistemic`
    /// says how the author stood behind the statement when writing it
    /// down. Folding the second into the first would lose it: an
    /// assumption declared `RequiresHumanDecision` is not a routine
    /// todo, and `Unknown` is not `Assumed` with more doubt.
    ///
    /// `default` so ledgers written before this field existed still
    /// load. `PlanAssumption::new` already defaults to `Assumed`, so
    /// `Assumed` is the honest reading of a missing value rather than
    /// a permissive one.
    ///
    /// The default is an explicit function, not the bare `default`
    /// attribute: that one would require `EpistemicStatus` to implement
    /// `Default`, and it does not - it is an epistemic status, and the
    /// answer to "what is the epistemic status by default" is a
    /// judgement this module should make visibly rather than by
    /// adding a `Default` impl to a shared enum.
    #[serde(default = "default_epistemic")]
    pub epistemic: EpistemicStatus,
    /// Required when `Verified`: what proved the assumption.
    pub evidence_ref: String,
    /// Required when `Abandoned`: why the assumption was dropped.
    pub note: String,
    pub recorded_at_unix: i64,
    pub checked_at_unix: Option<i64>,
}

impl LedgerEntry {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!("ledger schema mismatch: {}", self.schema));
        }
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err(anyhow!("ledger id length out of range"));
        }
        if self.id.trim() != self.id || self.id.contains(char::is_whitespace) {
            return Err(anyhow!("ledger id must be a single token"));
        }
        if self.statement.trim().is_empty() || self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!("ledger statement length out of range"));
        }
        if self.evidence_ref.len() > MAX_EVIDENCE_REF_BYTES {
            return Err(anyhow!("ledger evidence ref exceeds cap"));
        }
        if self.note.len() > MAX_REASON_BYTES {
            return Err(anyhow!("ledger note exceeds cap"));
        }
        match self.status {
            LedgerStatus::Pending => {
                if self.checked_at_unix.is_some() {
                    return Err(anyhow!("pending entry must not carry a check time"));
                }
                if !self.evidence_ref.is_empty() || !self.note.is_empty() {
                    return Err(anyhow!("pending entry must not carry a verdict"));
                }
            }
            LedgerStatus::Verified => {
                if self.checked_at_unix.is_none() {
                    return Err(anyhow!("verified entry must carry a check time"));
                }
                if self.evidence_ref.trim().is_empty() {
                    return Err(anyhow!("verified entry needs an evidence ref"));
                }
            }
            LedgerStatus::Abandoned => {
                if self.checked_at_unix.is_none() {
                    return Err(anyhow!("abandoned entry must carry a check time"));
                }
                if self.note.trim().is_empty() {
                    return Err(anyhow!("abandoned entry needs a reason"));
                }
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "[{}] {} - {}\n",
            self.status.label(),
            self.id,
            truncate_string(self.statement.clone(), 256)
        ));
        // Only when the author claimed less than they might have. A
        // `Pending` entry that was recorded as `Known` needs no note;
        // one recorded as `RequiresHumanDecision` does, because that
        // entry may never be cleared by checking - someone has to
        // decide.
        if self.status == LedgerStatus::Pending && self.epistemic != EpistemicStatus::Assumed {
            out.push_str(&format!("  declared: {}\n", self.epistemic.label()));
        }
        if !self.evidence_ref.is_empty() {
            out.push_str(&format!(
                "  evidence: {}\n",
                truncate_string(self.evidence_ref.clone(), 128)
            ));
        }
        if !self.note.is_empty() {
            out.push_str(&format!(
                "  note: {}\n",
                truncate_string(self.note.clone(), 128)
            ));
        }
        truncate_string(out, 1024)
    }
}

// ============================================================================
// LEDGER
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumptionLedger {
    pub schema: u32,
    pub items: BTreeMap<String, LedgerEntry>,
    pub next_seq: u64,
}

impl AssumptionLedger {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            items: BTreeMap::new(),
            next_seq: 1,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&LedgerEntry> {
        self.items.get(id)
    }

    /// Entries still unchecked. Empty means the gate may pass.
    pub fn pending(&self) -> Vec<&LedgerEntry> {
        self.items
            .values()
            .filter(|e| e.status == LedgerStatus::Pending)
            .collect()
    }

    /// True when no unchecked assumption remains.
    pub fn all_checked(&self) -> bool {
        self.pending().is_empty()
    }

    /// Record an assumption. Empty statements are caller bugs,
    /// rejected fail-closed.
    ///
    /// An unlabelled assumption is `Assumed` - the same default
    /// `PlanAssumption::new` applies, so a caller that never thought
    /// about confidence is recorded as having assumed rather than as
    /// having known.
    pub fn record(&mut self, statement: impl Into<String>) -> Result<String> {
        self.record_with_epistemic(statement, EpistemicStatus::Assumed)
    }

    /// Record an assumption together with the epistemic status its
    /// producer declared.
    ///
    /// This is the path that does not lose information. `PlanAssumption`
    /// carries a status; routing it through `record` alone would flatten
    /// `Unknown` and `RequiresHumanDecision` into `Pending`, which reads
    /// as "go and check this" rather than "nobody may decide this
    /// without a human" - and `EpistemicStatus::blocks_execution()`
    /// already treats those two as a different class from `Assumed`.
    pub fn record_with_epistemic(
        &mut self,
        statement: impl Into<String>,
        epistemic: EpistemicStatus,
    ) -> Result<String> {
        if self.items.len() >= MAX_LEDGER_ITEMS {
            return Err(anyhow!("ledger full at {MAX_LEDGER_ITEMS}"));
        }
        let statement = truncate_string(statement.into(), MAX_STATEMENT_BYTES);
        if statement.trim().is_empty() {
            return Err(anyhow!("ledger needs a non-empty statement"));
        }
        let id = format!("al-{}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        let entry = LedgerEntry {
            schema: SCHEMA_VERSION,
            id: id.clone(),
            statement,
            status: LedgerStatus::Pending,
            epistemic,
            evidence_ref: String::new(),
            note: String::new(),
            recorded_at_unix: now_unix(),
            checked_at_unix: None,
        };
        entry.validate()?;
        self.items.insert(id.clone(), entry);
        Ok(id)
    }

    /// Mark an assumption verified. Requires proof: an empty
    /// evidence reference is rejected, never recorded.
    pub fn verify(&mut self, id: &str, evidence_ref: impl Into<String>) -> Result<()> {
        let evidence_ref = truncate_string(evidence_ref.into(), MAX_EVIDENCE_REF_BYTES);
        if evidence_ref.trim().is_empty() {
            return Err(anyhow!("verify needs a non-empty evidence ref"));
        }
        let entry = self
            .items
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown assumption '{id}'"))?;
        if entry.status.is_terminal() {
            return Err(anyhow!(
                "assumption '{id}' already decided ({})",
                entry.status.label()
            ));
        }
        entry.status = LedgerStatus::Verified;
        entry.evidence_ref = evidence_ref;
        entry.checked_at_unix = Some(now_unix());
        entry.validate()?;
        Ok(())
    }

    /// Drop an assumption with a recorded reason. History is
    /// preserved: the entry stays, terminally.
    pub fn abandon(&mut self, id: &str, reason: impl Into<String>) -> Result<()> {
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        if reason.trim().is_empty() {
            return Err(anyhow!("abandon needs a non-empty reason"));
        }
        let entry = self
            .items
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown assumption '{id}'"))?;
        if entry.status.is_terminal() {
            return Err(anyhow!(
                "assumption '{id}' already decided ({})",
                entry.status.label()
            ));
        }
        entry.status = LedgerStatus::Abandoned;
        entry.note = reason;
        entry.checked_at_unix = Some(now_unix());
        entry.validate()?;
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "assumption ledger: {} entrie(s), {} pending\n",
            self.items.len(),
            self.pending().len()
        ));
        for entry in self.items.values() {
            out.push_str(&entry.render());
        }
        truncate_string(out, 8192)
    }
}

impl Default for AssumptionLedger {
    fn default() -> Self {
        Self::new()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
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

    #[test]
    fn record_and_pending() {
        let mut l = AssumptionLedger::new();
        assert!(l.all_checked());
        let id = l.record("disk is ext4").unwrap();
        assert_eq!(l.len(), 1);
        assert!(!l.all_checked());
        assert_eq!(l.pending().len(), 1);
        assert_eq!(l.get(&id).unwrap().status, LedgerStatus::Pending);
    }

    #[test]
    fn empty_statement_rejected() {
        let mut l = AssumptionLedger::new();
        assert!(l.record("").is_err());
        assert!(l.record("   ").is_err());
        assert!(l.is_empty());
    }

    #[test]
    fn verify_needs_evidence() {
        let mut l = AssumptionLedger::new();
        let id = l.record("disk is ext4").unwrap();
        assert!(l.verify(&id, "").is_err());
        assert!(l.verify(&id, "   ").is_err());
        assert!(!l.all_checked());
        l.verify(&id, "run-7/fs-probe").unwrap();
        assert!(l.all_checked());
        assert_eq!(l.get(&id).unwrap().status, LedgerStatus::Verified);
    }

    #[test]
    fn abandon_needs_reason() {
        let mut l = AssumptionLedger::new();
        let id = l.record("gpu present").unwrap();
        assert!(l.abandon(&id, "").is_err());
        assert!(!l.all_checked());
        l.abandon(&id, "cloud runner has no gpu").unwrap();
        assert!(l.all_checked());
        assert_eq!(l.get(&id).unwrap().status, LedgerStatus::Abandoned);
    }

    #[test]
    fn terminal_states_immutable_and_unknown_rejected() {
        let mut l = AssumptionLedger::new();
        let id = l.record("x").unwrap();
        l.verify(&id, "e").unwrap();
        assert!(l.verify(&id, "e2").is_err());
        assert!(l.abandon(&id, "r").is_err());
        assert!(l.verify("al-9999", "e").is_err());
        assert!(l.abandon("al-9999", "r").is_err());
    }

    #[test]
    fn pending_filters_decided() {
        let mut l = AssumptionLedger::new();
        let a = l.record("a").unwrap();
        let _b = l.record("b").unwrap();
        l.verify(&a, "e").unwrap();
        assert_eq!(l.pending().len(), 1);
        assert_eq!(l.pending()[0].statement, "b");
    }

    #[test]
    fn ledger_bound_enforced() {
        let mut l = AssumptionLedger::new();
        for i in 0..MAX_LEDGER_ITEMS {
            l.record(format!("assumption {i}")).unwrap();
        }
        assert!(l.record("one too many").is_err());
        assert_eq!(l.len(), MAX_LEDGER_ITEMS);
    }

    #[test]
    fn serialization_round_trip() {
        let mut l = AssumptionLedger::new();
        let id = l.record("x").unwrap();
        l.verify(&id, "e").unwrap();
        let j = serde_json::to_string(&l).unwrap();
        let back: AssumptionLedger = serde_json::from_str(&j).unwrap();
        assert!(back.all_checked());
        back.items.values().for_each(|e| e.validate().unwrap());
    }

    #[test]
    fn render_bounded() {
        let mut l = AssumptionLedger::new();
        for i in 0..MAX_LEDGER_ITEMS {
            l.record(format!("assumption {i}")).unwrap();
        }
        assert!(l.render().len() <= 8192);
    }

    // --- declared epistemic status (C15) ------------------------------
    //
    // `PlanAssumption` carries an `EpistemicStatus`, and the five
    // variants are not interchangeable: `blocks_execution()` treats
    // `Unknown` and `RequiresHumanDecision` as a different class from
    // `Assumed`. The ledger had nowhere to keep that, so both landed as
    // `Pending` and rendered identically - an entry that may never be
    // cleared by checking looked like a todo.

    #[test]
    fn unlabelled_record_is_assumed_not_known() {
        // The default has to be the honest one. Defaulting to `Known`
        // would let a caller who never thought about confidence publish
        // an entry that reads as verified knowledge.
        let mut l = AssumptionLedger::new();
        let id = l.record("disk is ext4").unwrap();
        assert_eq!(l.get(&id).unwrap().epistemic, EpistemicStatus::Assumed);
    }

    #[test]
    fn declared_status_is_kept() {
        let mut l = AssumptionLedger::new();
        let id = l
            .record_with_epistemic("no legacy users", EpistemicStatus::RequiresHumanDecision)
            .unwrap();
        assert_eq!(
            l.get(&id).unwrap().epistemic,
            EpistemicStatus::RequiresHumanDecision
        );
        // Still a lifecycle `Pending`: nobody has checked it. The two
        // fields are independent, and must not collapse into each other.
        assert_eq!(l.get(&id).unwrap().status, LedgerStatus::Pending);
        assert!(!l.all_checked());
    }

    #[test]
    fn lifecycle_does_not_erase_the_declaration() {
        let mut l = AssumptionLedger::new();
        let id = l
            .record_with_epistemic("gpu present", EpistemicStatus::Unknown)
            .unwrap();
        l.verify(&id, "run-7/probe").unwrap();
        let e = l.get(&id).unwrap();
        assert_eq!(e.status, LedgerStatus::Verified);
        assert_eq!(
            e.epistemic,
            EpistemicStatus::Unknown,
            "verifying an entry says what happened to it, not how it was \
             declared - the declaration is what the next reader needs"
        );
    }

    #[test]
    fn harder_than_assumed_is_rendered_assumed_is_not() {
        // A `Pending` entry recorded as `Assumed` needs no note. One
        // recorded as `RequiresHumanDecision` does, because that entry
        // cannot be cleared by checking - a person has to decide.
        let mut l = AssumptionLedger::new();
        l.record("plain assumption").unwrap();
        let hard = l
            .record_with_epistemic("needs a human", EpistemicStatus::RequiresHumanDecision)
            .unwrap();
        let out = l.render();
        assert!(
            out.contains(&format!(
                "declared: {}",
                EpistemicStatus::RequiresHumanDecision.label()
            )),
            "harder declaration not rendered: {out}"
        );
        // Exactly one line, so `Assumed` is not being announced too.
        assert_eq!(out.matches("declared:").count(), 1, "{out}");
        // And a terminal entry stops advertising it: the question it
        // raised has been answered.
        l.verify(&hard, "operator decision").unwrap();
        assert!(!l.render().contains("declared:"), "{}", l.render());
    }

    #[test]
    fn ledgers_written_before_the_field_still_load() {
        // The back-compat claim, asserted rather than asserted-in-a-
        // comment. A ledger serialized before `epistemic` existed has no
        // such key; `#[serde(default)]` must fill it. If that default
        // were removed, or were `Known`, every archived ledger would
        // either fail to load or come back overstating itself.
        let legacy = r#"{
            "schema": 1,
            "items": {
                "al-1": {
                    "schema": 1,
                    "id": "al-1",
                    "statement": "disk is ext4",
                    "status": "verified",
                    "evidence_ref": "run-7/probe",
                    "note": "",
                    "recorded_at_unix": 1,
                    "checked_at_unix": 2
                }
            },
            "next_seq": 2
        }"#;
        let back: AssumptionLedger = serde_json::from_str(legacy).unwrap();
        let e = back.get("al-1").expect("legacy entry loads");
        e.validate().expect("legacy entry still validates");
        assert_eq!(e.epistemic, EpistemicStatus::Assumed);
        assert!(back.all_checked());
    }

    #[test]
    fn round_trip_preserves_the_declaration() {
        let mut l = AssumptionLedger::new();
        let id = l
            .record_with_epistemic("inferred, not measured", EpistemicStatus::Inferred)
            .unwrap();
        l.verify(&id, "bench-run-3").unwrap();
        let j = serde_json::to_string(&l).unwrap();
        assert!(
            j.contains("\"inferred\""),
            "epistemic must be on the wire: {j}"
        );
        let back: AssumptionLedger = serde_json::from_str(&j).unwrap();
        assert_eq!(back.get(&id).unwrap().epistemic, EpistemicStatus::Inferred);
    }
}
