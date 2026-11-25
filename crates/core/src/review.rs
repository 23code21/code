// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Review queue — evidence-backed accept/modify/discard over parallel
// workstreams (the local-first answer to Codex-style review queues).
//
// When several agents work in isolated worktrees, their output must
// land somewhere a human (or policy) can review: inline diffs that
// can be accepted, modified, or discarded cleanly. This module is
// that landing zone's state machine.
//
// SCOPE HONESTY (binding): the queue records DECISIONS, it does not
// execute them. Accepting does not merge, discarding does not delete
// the worktree — those are mutating git/filesystem operations and
// belong behind execution tickets in the operator's hands
// (`WorktreeManager::remove`, authorized git flows). A "merge"
// button that only flips a flag would be fiction; a decision record
// with evidence linkage is real and is what this module provides.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; all strings byte-capped.
//   4. Transitions are validated: Pending → terminal only,
//      terminal states immutable. Unknown ids are errors.
//   5. Deterministic: sorted maps, stable fingerprint over decided
//      content (id, worktree, branch, title, summary, status).
//   6. Serialization is versioned (`deny_unknown_fields`).

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model_fabric::error::redact_secrets;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of review records.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum review items per queue.
pub const MAX_REVIEW_ITEMS: usize = 256;

/// Maximum bytes of a review id.
pub const MAX_REVIEW_ID_BYTES: usize = 128;

/// Maximum bytes of a worktree reference.
pub const MAX_WORKTREE_REF_BYTES: usize = 512;

/// Maximum bytes of a branch name.
pub const MAX_BRANCH_BYTES: usize = 256;

/// Maximum bytes of a title.
pub const MAX_TITLE_BYTES: usize = 512;

/// Maximum bytes of a summary/diff-stat block.
pub const MAX_SUMMARY_BYTES: usize = 8 * 1024;

/// Maximum bytes of a decision note.
pub const MAX_NOTE_BYTES: usize = 2 * 1024;

/// Maximum evidence references per item.
pub const MAX_EVIDENCE_REFS: usize = 32;

/// Maximum bytes of one evidence reference.
pub const MAX_EVIDENCE_REF_BYTES: usize = 512;

// ============================================================================
// STATUS + DECISION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    Pending,
    Accepted,
    Modified,
    Discarded,
}

impl ReviewStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Modified => "modified",
            Self::Discarded => "discarded",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Accept { note: String },
    Modify { note: String },
    Discard { note: String },
}

impl ReviewDecision {
    pub fn status(&self) -> ReviewStatus {
        match self {
            Self::Accept { .. } => ReviewStatus::Accepted,
            Self::Modify { .. } => ReviewStatus::Modified,
            Self::Discard { .. } => ReviewStatus::Discarded,
        }
    }

    pub fn note(&self) -> &str {
        match self {
            Self::Accept { note } | Self::Modify { note } | Self::Discard { note } => note,
        }
    }
}

// ============================================================================
// REVIEW ITEM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewItem {
    pub schema: u32,
    pub id: String,
    pub worktree: String,
    pub branch: String,
    pub title: String,
    /// Human summary of the change under review.
    pub summary: String,
    /// `git diff --stat`-style block (informational, capped).
    pub diff_stat: String,
    /// Evidence references (hashes, report ids, run ids).
    pub evidence_refs: Vec<String>,
    pub status: ReviewStatus,
    pub created_at_unix: i64,
    pub decided_at_unix: Option<i64>,
    pub decided_note: String,
}

impl ReviewItem {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!("review schema mismatch: {}", self.schema));
        }
        if self.id.trim().is_empty() || self.id.len() > MAX_REVIEW_ID_BYTES {
            return Err(anyhow!("review id length out of range"));
        }
        if self.id.trim() != self.id || self.id.contains(char::is_whitespace) {
            return Err(anyhow!("review id must be a single token"));
        }
        if self.worktree.trim().is_empty() || self.worktree.len() > MAX_WORKTREE_REF_BYTES {
            return Err(anyhow!("review worktree ref length out of range"));
        }
        if self.branch.trim().is_empty() || self.branch.len() > MAX_BRANCH_BYTES {
            return Err(anyhow!("review branch length out of range"));
        }
        if self.title.trim().is_empty() || self.title.len() > MAX_TITLE_BYTES {
            return Err(anyhow!("review title length out of range"));
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("review summary exceeds cap"));
        }
        if self.diff_stat.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("review diff_stat exceeds cap"));
        }
        if self.decided_note.len() > MAX_NOTE_BYTES {
            return Err(anyhow!("review note exceeds cap"));
        }
        if self.evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(anyhow!("review has too many evidence refs"));
        }
        for r in &self.evidence_refs {
            if r.trim().is_empty() || r.len() > MAX_EVIDENCE_REF_BYTES {
                return Err(anyhow!("review evidence ref out of range"));
            }
        }
        match self.status {
            ReviewStatus::Pending => {
                if self.decided_at_unix.is_some() {
                    return Err(anyhow!("pending review must not carry a decision time"));
                }
            }
            ReviewStatus::Accepted | ReviewStatus::Modified | ReviewStatus::Discarded => {
                if self.decided_at_unix.is_none() {
                    return Err(anyhow!("decided review must carry a decision time"));
                }
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        // P5 — display redaction: title/summary/notes/diff-stats are
        // operator-written free text and may carry a pasted secret.
        // Rendered output (chat, `/reviews`, `milo docs` bundle) passes
        // them through the canonical redactor. The fingerprint below
        // deliberately hashes RAW content (integrity, not display).
        let mut out = String::new();
        out.push_str(&format!(
            "[{}] {} — {} ({}) {}\n",
            self.status.label(),
            self.id,
            redact_secrets(&self.title),
            redact_secrets(&self.branch),
            redact_secrets(&self.worktree)
        ));
        if !self.summary.is_empty() {
            out.push_str(&format!(
                "  {}\n",
                truncate_string(redact_secrets(&self.summary), 512)
            ));
        }
        if !self.decided_note.is_empty() {
            out.push_str(&format!(
                "  decision: {}\n",
                truncate_string(redact_secrets(&self.decided_note), 256)
            ));
        }
        // Recorded scope, not a claim: what the workstream says it
        // touched plus how many evidence refs back it. Reviewers see
        // blast radius without opening the worktree.
        if !self.diff_stat.is_empty() {
            out.push_str(&format!(
                "  diff: {}\n",
                truncate_string(redact_secrets(&self.diff_stat), 512)
            ));
        }
        if !self.evidence_refs.is_empty() {
            out.push_str(&format!(
                "  evidence: {} ref(s)\n",
                self.evidence_refs.len()
            ));
        }
        // Executed marker: decided-but-unexecuted vs. executed must be
        // visually distinct (panel colors by status only). First
        // `executed:` ref, redacted like all display text, two-space
        // indented so panel parsers keep it as a detail line.
        if let Some(marker) = self
            .evidence_refs
            .iter()
            .find(|r| r.starts_with(EXECUTED_REF_PREFIX))
        {
            out.push_str(&format!(
                "  executed: {}\n",
                truncate_string(redact_secrets(marker), 256)
            ));
        }
        truncate_string(out, 2048)
    }
}

// ============================================================================
// REVIEW QUEUE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewQueue {
    pub schema: u32,
    pub items: BTreeMap<String, ReviewItem>,
    pub next_seq: u64,
}

impl ReviewQueue {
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

    pub fn get(&self, id: &str) -> Option<&ReviewItem> {
        self.items.get(id)
    }

    pub fn pending(&self) -> Vec<&ReviewItem> {
        self.items
            .values()
            .filter(|i| i.status == ReviewStatus::Pending)
            .collect()
    }

    /// Submit a workstream for review. One pending item per
    /// `(worktree, branch)` — resubmitting the same stream while it
    /// is undecided is a caller bug, rejected fail-closed.
    pub fn submit(
        &mut self,
        worktree: impl Into<String>,
        branch: impl Into<String>,
        title: impl Into<String>,
        summary: impl Into<String>,
        diff_stat: impl Into<String>,
        evidence_refs: Vec<String>,
    ) -> Result<String> {
        if self.items.len() >= MAX_REVIEW_ITEMS {
            return Err(anyhow!(
                "review queue full at {MAX_REVIEW_ITEMS} — decide or `milo prune` decided items first"
            ));
        }
        let worktree = truncate_string(worktree.into(), MAX_WORKTREE_REF_BYTES);
        let branch = truncate_string(branch.into(), MAX_BRANCH_BYTES);
        let title = truncate_string(title.into(), MAX_TITLE_BYTES);
        let summary = truncate_string(summary.into(), MAX_SUMMARY_BYTES);
        let diff_stat = truncate_string(diff_stat.into(), MAX_SUMMARY_BYTES);
        if worktree.trim().is_empty() || branch.trim().is_empty() || title.trim().is_empty() {
            return Err(anyhow!("review needs worktree, branch, and title"));
        }
        if self.items.values().any(|i| {
            i.status == ReviewStatus::Pending && i.worktree == worktree && i.branch == branch
        }) {
            return Err(anyhow!(
                "workstream '{worktree}' branch '{branch}' already pending review"
            ));
        }
        let mut evidence: Vec<String> = Vec::new();
        for r in evidence_refs {
            if evidence.len() >= MAX_EVIDENCE_REFS {
                break;
            }
            let r = truncate_string(r, MAX_EVIDENCE_REF_BYTES);
            if !r.trim().is_empty() {
                evidence.push(r);
            }
        }
        let id = format!("rv-{}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        let item = ReviewItem {
            schema: SCHEMA_VERSION,
            id: id.clone(),
            worktree,
            branch,
            title,
            summary,
            diff_stat,
            evidence_refs: evidence,
            status: ReviewStatus::Pending,
            created_at_unix: now_unix(),
            decided_at_unix: None,
            decided_note: String::new(),
        };
        item.validate()?;
        self.items.insert(id.clone(), item);
        Ok(id)
    }

    /// Record a decision. Terminal states are immutable; deciding a
    /// decided item is an error, never a silent overwrite.
    pub fn decide(&mut self, id: &str, decision: ReviewDecision) -> Result<()> {
        let item = self
            .items
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown review '{id}'"))?;
        if item.status.is_terminal() {
            return Err(anyhow!(
                "review '{id}' already decided ({})",
                item.status.label()
            ));
        }
        item.status = decision.status();
        item.decided_note = truncate_string(decision.note().to_string(), MAX_NOTE_BYTES);
        item.decided_at_unix = Some(now_unix());
        item.validate()?;
        Ok(())
    }

    /// Bounded GC for the 256-item cap: drop the oldest DECIDED items,
    /// keeping the newest `keep_newest` (saturating, capped at
    /// `MAX_REVIEW_ITEMS`). Pending items are NEVER touched — pruning
    /// cannot lose undecided work. Items with non-conforming ids
    /// (not `rv-N`) are left alone. `next_seq` is monotonic and
    /// unaffected, so the load-time sequence check stays valid.
    /// Surfaced as `milo prune` (`cmd_prune`), which saves
    /// only when something was removed.
    pub fn prune_decided(&mut self, keep_newest: usize) -> usize {
        let keep = keep_newest.min(MAX_REVIEW_ITEMS);
        let mut decided: Vec<(u64, String)> = self
            .items
            .iter()
            .filter(|(_, i)| i.status.is_terminal())
            .filter_map(|(id, _)| {
                id.strip_prefix("rv-")
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(|seq| (seq, id.clone()))
            })
            .collect();
        if decided.len() <= keep {
            return 0;
        }
        decided.sort_unstable();
        let drop_n = decided.len().saturating_sub(keep);
        let mut removed = 0usize;
        for (_, id) in decided.into_iter().take(drop_n) {
            if self.items.remove(&id).is_some() {
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Deterministic fingerprint over decided content, name-ordered.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-review-v1\x00");
        for (id, item) in &self.items {
            h.update(id.as_bytes());
            h.update(b"\x00");
            h.update(item.worktree.as_bytes());
            h.update(b"\x00");
            h.update(item.branch.as_bytes());
            h.update(b"\x00");
            h.update(item.title.as_bytes());
            h.update(b"\x00");
            h.update(item.summary.as_bytes());
            h.update(b"\x00");
            h.update(item.status.label().as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let pending = self.pending().len();
        let mut out = String::new();
        out.push_str(&format!(
            "review queue: {} item(s), {} pending, fingerprint {}\n",
            self.items.len(),
            pending,
            self.fingerprint()
                .get(..16.min(self.fingerprint().len()))
                .unwrap_or_default()
        ));
        for item in self.items.values() {
            out.push_str(&item.render());
        }
        truncate_string(out, 8192)
    }
}

/// Maximum bytes of a persisted review file. The queue itself is
/// capped at 256 items with capped strings, so a legitimate file is
/// far below this; anything larger is corruption or tampering.
pub const MAX_REVIEW_FILE_BYTES: u64 = 1024 * 1024;

/// Default file name of the persisted queue inside `.milo/`.
pub const REVIEW_FILE_NAME: &str = "reviews.json";

/// Prefix of the evidence ref recorded when a decision was executed
/// (`executed:merge:<hash>`, `executed:remove:<id>`,
/// `executed:requeue:<new-id>`). Owned here (lower layer) so both the
/// queue renderer and `review_exec` share one definition.
pub const EXECUTED_REF_PREFIX: &str = "executed:";

/// Canonical review-API contract (P0, one-pass consolidation).
///
/// `ReviewQueue::load` + `REVIEW_FILE_NAME` in this file are the single
/// canonical queue implementation. The CLI surface (`ReviewArgs`,
/// `cmd_review` in `milo-cli`) is a thin argument parser + dispatcher
/// over this queue and `review_exec`; it MUST NOT re-implement queue
/// semantics. Desktop `confirm_review_exec` IPC is the same dispatcher
/// over the chat-bound workspace. No second queue implementation may
/// be introduced alongside this one.
pub fn review_api_contract() -> &'static str {
    "canonical: milo_core::review::ReviewQueue + REVIEW_FILE_NAME; cli: milo_cli::ReviewArgs/cmd_review (thin shim); ipc: confirm_review_exec"
}

/// Canonical queue path for a workspace (P0, one-pass consolidation).
///
/// Single convention shared by the CLI (`cmd_docs`, scheduler `RunOnce`,
/// `cmd_prune`, `cmd_review`), `review_exec::queue_path_for`, and the
/// desktop read path: `<workspace>/.milo/reviews.json`. Callers must use
/// this helper instead of inlining `workspace.join(".milo").join(..)`.
pub fn canonical_queue_path(workspace: &Path) -> std::path::PathBuf {
    workspace.join(".milo").join(REVIEW_FILE_NAME)
}

impl Default for ReviewQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ReviewQueue {
    /// Load the queue from `path`. A missing file is an empty queue
    /// (first use), not an error — every other failure is fail-closed.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let meta =
            std::fs::metadata(path).with_context(|| format!("review stat {}", path.display()))?;
        if !meta.is_file() {
            return Err(anyhow!("review path is not a file: {}", path.display()));
        }
        if meta.len() > MAX_REVIEW_FILE_BYTES {
            return Err(anyhow!(
                "review file {} exceeds {} bytes",
                path.display(),
                MAX_REVIEW_FILE_BYTES
            ));
        }
        let raw = std::fs::read(path).with_context(|| format!("review read {}", path.display()))?;
        let queue: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("review parse {}", path.display()))?;
        if queue.schema != SCHEMA_VERSION {
            return Err(anyhow!("review schema mismatch: {}", queue.schema));
        }
        if queue.items.len() > MAX_REVIEW_ITEMS {
            return Err(anyhow!("review file holds too many items"));
        }
        for item in queue.items.values() {
            item.validate()?;
        }
        // Sequence consistency: `submit` mints `rv-<next_seq>`.
        // A file whose `next_seq` does not exceed every minted id
        // would silently OVERWRITE an item on the next submit
        // (`BTreeMap::insert` replaces). Unreachable for memory-only
        // queues (monotonic seq), reachable for hand-edited files —
        // fail closed.
        let mut max_seq: u64 = 0;
        for id in queue.items.keys() {
            if let Some(n) = id.strip_prefix("rv-").and_then(|s| s.parse::<u64>().ok()) {
                max_seq = max_seq.max(n);
            }
        }
        if queue.next_seq <= max_seq {
            return Err(anyhow!("review file has inconsistent sequence"));
        }
        Ok(queue)
    }

    /// Persist the queue atomically (tmp file + rename). Creates
    /// parent directories. Validates before writing so a corrupt
    /// in-memory state can never poison the file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!("review schema mismatch: {}", self.schema));
        }
        if self.items.len() > MAX_REVIEW_ITEMS {
            return Err(anyhow!(
                "review queue full at {MAX_REVIEW_ITEMS} — decide or `milo prune` decided items first"
            ));
        }
        for item in self.items.values() {
            item.validate()?;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("review mkdir {}", parent.display()))?;
            }
        }
        let raw = serde_json::to_vec_pretty(self).context("review serialize")?;
        if raw.len() as u64 > MAX_REVIEW_FILE_BYTES {
            return Err(anyhow!("review state exceeds file cap"));
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &raw).with_context(|| format!("review write {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("review commit {}", path.display()))?;
        Ok(())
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

    fn submit_sample(q: &mut ReviewQueue) -> String {
        q.submit(
            "wt-1",
            "milo/fix/x",
            "Fix X",
            "Changes X behavior.",
            " x.rs | 2 +-",
            vec!["run-1".into()],
        )
        .unwrap()
    }

    #[test]
    fn submit_and_list_pending() {
        let mut q = ReviewQueue::new();
        let id = submit_sample(&mut q);
        assert_eq!(q.len(), 1);
        assert_eq!(q.pending().len(), 1);
        assert_eq!(q.get(&id).unwrap().status, ReviewStatus::Pending);
    }

    #[test]
    fn duplicate_pending_stream_rejected() {
        let mut q = ReviewQueue::new();
        submit_sample(&mut q);
        assert!(q
            .submit("wt-1", "milo/fix/x", "Again", "", "", vec![])
            .is_err());
        // Same branch, different worktree: allowed.
        assert!(q
            .submit("wt-2", "milo/fix/x", "Again", "", "", vec![])
            .is_ok());
    }

    #[test]
    fn decide_accept_modify_discard() {
        let mut q = ReviewQueue::new();
        let a = submit_sample(&mut q);
        q.decide(
            &a,
            ReviewDecision::Accept {
                note: "lgtm".into(),
            },
        )
        .unwrap();
        assert_eq!(q.get(&a).unwrap().status, ReviewStatus::Accepted);
        assert!(q.pending().is_empty());

        let b = q.submit("wt-2", "milo/fix/y", "Y", "", "", vec![]).unwrap();
        q.decide(
            &b,
            ReviewDecision::Modify {
                note: "rebase first".into(),
            },
        )
        .unwrap();
        assert_eq!(q.get(&b).unwrap().status, ReviewStatus::Modified);

        let c = q.submit("wt-3", "milo/fix/z", "Z", "", "", vec![]).unwrap();
        q.decide(&c, ReviewDecision::Discard { note: "".into() })
            .unwrap();
        assert_eq!(q.get(&c).unwrap().status, ReviewStatus::Discarded);
    }

    #[test]
    fn terminal_states_immutable_and_unknown_rejected() {
        let mut q = ReviewQueue::new();
        let id = submit_sample(&mut q);
        q.decide(&id, ReviewDecision::Accept { note: "".into() })
            .unwrap();
        assert!(q
            .decide(&id, ReviewDecision::Discard { note: "".into() })
            .is_err());
        assert!(q
            .decide("rv-9999", ReviewDecision::Accept { note: "".into() })
            .is_err());
    }

    #[test]
    fn submit_validates_inputs() {
        let mut q = ReviewQueue::new();
        assert!(q.submit("", "b", "t", "", "", vec![]).is_err());
        assert!(q.submit("w", "", "t", "", "", vec![]).is_err());
        assert!(q.submit("w", "b", "", "", "", vec![]).is_err());
    }

    #[test]
    fn fingerprint_deterministic_and_decision_sensitive() {
        let mut a = ReviewQueue::new();
        let mut b = ReviewQueue::new();
        submit_sample(&mut a);
        submit_sample(&mut b);
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 64);
        // Deciding changes the fingerprint (status is covered).
        let id = a.pending()[0].id.clone();
        a.decide(&id, ReviewDecision::Accept { note: "".into() })
            .unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn serialization_round_trip() {
        let mut q = ReviewQueue::new();
        submit_sample(&mut q);
        let j = serde_json::to_string(&q).unwrap();
        let back: ReviewQueue = serde_json::from_str(&j).unwrap();
        assert_eq!(back.len(), 1);
        back.items.values().for_each(|i| i.validate().unwrap());
    }

    #[test]
    fn render_bounded() {
        let mut q = ReviewQueue::new();
        for i in 0..5 {
            q.submit(
                format!("wt-{i}"),
                format!("milo/fix/{i}"),
                format!("Title {i}"),
                "x".repeat(10_000),
                String::new(),
                vec![],
            )
            .unwrap();
        }
        assert!(q.render().len() <= 8192);
    }

    #[test]
    fn missing_file_loads_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        let q = ReviewQueue::load(&path).unwrap();
        assert!(q.is_empty());
    }

    #[test]
    fn save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        let mut q = ReviewQueue::new();
        let id = submit_sample(&mut q);
        q.decide(
            &id,
            ReviewDecision::Accept {
                note: "lgtm".into(),
            },
        )
        .unwrap();
        q.submit("wt-2", "milo/fix/y", "Y", "", "", vec![]).unwrap();
        q.save(&path).unwrap();
        let back = ReviewQueue::load(&path).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back.get(&id).unwrap().status, ReviewStatus::Accepted);
        assert_eq!(back.fingerprint(), q.fingerprint());
    }

    #[test]
    fn corrupt_file_is_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(ReviewQueue::load(&path).is_err());
        std::fs::write(&path, b"{\"schema\":999,\"items\":{},\"next_seq\":1}").unwrap();
        assert!(ReviewQueue::load(&path).is_err());
    }

    #[test]
    fn oversize_file_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        let big = vec![b'x'; (MAX_REVIEW_FILE_BYTES + 16) as usize];
        std::fs::write(&path, &big).unwrap();
        assert!(ReviewQueue::load(&path).is_err());
    }

    #[test]
    fn load_rejects_inconsistent_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        // One item minted as rv-1, but the file claims next_seq 1:
        // the next submit would overwrite rv-1 — fail closed.
        std::fs::write(
            &path,
            br#"{"schema":1,"items":{"rv-1":{"schema":1,"id":"rv-1","worktree":"w","branch":"b","title":"t","summary":"","diff_stat":"","evidence_refs":[],"status":"pending","created_at_unix":0,"decided_at_unix":null,"decided_note":""}},"next_seq":1}"#,
        )
        .unwrap();
        assert!(ReviewQueue::load(&path).is_err());
    }

    #[test]
    fn submit_after_load_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reviews.json");
        let mut q = ReviewQueue::new();
        let first = submit_sample(&mut q);
        assert_eq!(first, "rv-1");
        q.save(&path).unwrap();
        let mut back = ReviewQueue::load(&path).unwrap();
        let second = back
            .submit("wt-2", "milo/fix/y", "Y", "", "", vec![])
            .unwrap();
        assert_eq!(second, "rv-2");
        assert_eq!(back.len(), 2);
    }

    #[test]
    fn api_contract_names_all_surfaces() {
        // P0 — pins the consolidation vocabulary to the implementation:
        // if a second queue/shim appears, this string (and this test)
        // must be updated deliberately, never drifted silently.
        // UNVERIFIED in the editing session (no test run); the asserts
        // below mirror the literal in `review_api_contract()`.
        let c = review_api_contract();
        assert!(c.contains("ReviewQueue"));
        assert!(c.contains("REVIEW_FILE_NAME"));
        assert!(c.contains("cmd_review"));
        assert!(c.contains("confirm_review_exec"));
    }
}
