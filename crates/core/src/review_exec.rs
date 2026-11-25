// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Review execution — acting on recorded decisions (I3 execution slice).
//
// The review queue (`review.rs`) records DECISIONS; it does not execute
// them. This module is the acting side, and it exists precisely so that
// no UI button ever becomes a fiction control: every mutation here
// requires a decided (terminal) item, an execution ticket that
// authorizes exactly the operation, and leaves hash evidence in the
// queue before returning success.
//
// Semantics per decision:
//   * Accept → merge the review branch into the repo's current branch
//     via `GitRepo::merge_no_ff` (in-process, `--no-ff`, fail-closed
//     on dirt and conflicts), then best-effort remove the managed
//     worktree that produced the branch (exactly-one match by branch,
//     never forced).
//   * Discard → remove the managed worktree (exactly-one match by
//     branch, `force = false` so a dirty worktree refuses instead of
//     losing work).
//   * Modify → requeue: submit a new Pending item linked to the old id
//     (`requeues:<old-id>`); the old item stays terminal and gains
//     `executed:requeue:<new-id>`. History is appended, never rewritten.
//
// Fail-closed rules (all return `Err`, never partial success):
//   1. Unknown id, undecided (Pending) item, or already-executed item
//      (an `executed:` evidence ref is present) is refused BEFORE any
//      mutation — including before ticket issuance.
//   2. The branch must validate AND live under `milo/` (the ticket
//      scope is `milo/**`-bound; anything else cannot be authorized).
//   3. The evidence-ref slot is capacity-checked BEFORE mutating git:
//      a merge without a place to record its hash must not happen.
//   4. The ticket is bound to the queue fingerprint at load time: a
//      queue that changed under us authorizes nothing (the consumer
//      expects the same planning hash the issuer minted).
//   5. No silent overwrites: `ensure_queue_unchanged` reloads the
//      queue before every external mutation AND before every save.
//      A concurrent decision that landed in between refuses the run
//      with an error instead of being overwritten. File + git are
//      separate systems, so a residual micro-window remains by
//      construction — the post-mutation check turns it into a loud
//      error (with the merge/remove id for manual reconcile) rather
//      than silent loss.
//   6. Reachable from the CLI (`milo review --execute <id> --yes`,
//      global `--dry-run` intercepts before dispatch) and from the
//      desktop consent dialog (`/execute` parks a single-use
//      `PendingExec`; only explicit Approve calls in).
//
// Design contract:
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops; all strings byte-capped at
//      the boundaries the callees already enforce.
//   3. No shell-outs: git runs in-process (`GitRepo`), worktree
//      removal runs through `WorktreeManager` (which itself shells
//      to `git worktree remove` — the manager's own audited path,
//      authorized here as `git worktree remove **`).

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::execution_ticket::{
    Capability, ExecutionLedger, RequestedAction, SharedLedger, TicketConsumer,
    TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
};
use crate::git::{validate_branch_name, GitRepo};
use crate::review::{canonical_queue_path, ReviewQueue, ReviewStatus, MAX_EVIDENCE_REFS};
use crate::worktree::{WorktreeConfig, WorktreeManager};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Domain tag for the execution mission hash (queue-path-bound).
pub const EXEC_MISSION_DOMAIN: &str = "milo-review-exec-v1";

/// Ticket uses for one execution (merge + optional worktree cleanup).
pub const EXEC_TICKET_USES: u32 = 8;

/// Ticket lifetime (in-range for the default issuer config, mirroring
/// the 3_600s used throughout the crate).
pub const EXEC_TICKET_LIFETIME_SECS: u64 = 3_600;

/// Evidence-ref prefix marking an executed item (single definition in
/// `crate::review`; re-exported here so existing paths keep working).
/// A second execution attempt sees this ref and refuses: history is
/// append-only.
pub use crate::review::EXECUTED_REF_PREFIX;

// ============================================================================
// OUTCOME
// ============================================================================

/// What `execute_decision` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutedAction {
    Merged {
        target: String,
        commit: String,
        worktree_cleaned: Option<String>,
        cleanup_warning: Option<String>,
    },
    Removed {
        worktree_id: String,
    },
    Requeued {
        new_id: String,
    },
}

/// The full execution record.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub review_id: String,
    pub action: ExecutedAction,
    pub evidence_ref: String,
    pub ticket_serial: u64,
}

impl ExecOutcome {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("executed {}: ", self.review_id));
        match &self.action {
            ExecutedAction::Merged {
                target,
                commit,
                worktree_cleaned,
                cleanup_warning,
            } => {
                out.push_str(&format!("merged into {target} ({commit})"));
                if let Some(id) = worktree_cleaned {
                    out.push_str(&format!("; worktree {id} removed"));
                }
                if let Some(w) = cleanup_warning {
                    out.push_str(&format!("; cleanup warning: {w}"));
                }
            }
            ExecutedAction::Removed { worktree_id } => {
                out.push_str(&format!("worktree {worktree_id} removed"));
            }
            ExecutedAction::Requeued { new_id } => {
                out.push_str(&format!("requeued as {new_id}"));
            }
        }
        out.push_str(&format!(
            "\n  evidence: {}\n  ticket serial: #{}\n",
            self.evidence_ref, self.ticket_serial
        ));
        out
    }
}

// ============================================================================
// EXECUTION
// ============================================================================

/// Execute the recorded decision on review `id` in `workspace`.
///
/// `workspace` is the repository root; the queue lives at
/// `<workspace>/.milo/reviews.json` (same convention as the CLI and
/// the desktop). See the module docs for the fail-closed contract.
pub async fn execute_decision(workspace: &Path, id: &str) -> Result<ExecOutcome> {
    crate::kill_switch::check()?;
    let workspace = workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize exec workspace: {}",
            workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "exec workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let id = id.trim();
    if id.is_empty() {
        return Err(anyhow!("exec needs a review id"));
    }
    let queue_path = queue_path_for(&workspace);
    let mut queue = ReviewQueue::load(&queue_path)?;
    let item = queue
        .get(id)
        .ok_or_else(|| anyhow!("unknown review '{id}'"))?
        .clone();
    if item.status == ReviewStatus::Pending {
        return Err(anyhow!(
            "review '{id}' is undecided (pending) — decide first, execution never runs on an undecided stream"
        ));
    }
    if item
        .evidence_refs
        .iter()
        .any(|r| r.starts_with(EXECUTED_REF_PREFIX))
    {
        // P0 — reconcile hint: name the recorded execution ref so the
        // operator can verify/continue manually instead of guessing.
        // Bounded: first matching ref, capped like all evidence refs.
        let prior = item
            .evidence_refs
            .iter()
            .find(|r| r.starts_with(EXECUTED_REF_PREFIX))
            .map(String::as_str)
            .unwrap_or("?");
        return Err(anyhow!(
            "review '{id}' was already executed ({prior}) — history is append-only, refusing a second execution"
        ));
    }
    validate_branch_name(&item.branch)?;
    if !item.branch.starts_with("milo/") {
        return Err(anyhow!(
            "review '{id}' branch '{}' is outside the executable scope (milo/**)",
            item.branch
        ));
    }
    // Capacity BEFORE any mutation: a merge without a slot for its
    // hash evidence must not happen. Modify needs the same slot for
    // its requeue link.
    if item.evidence_refs.len() >= MAX_EVIDENCE_REFS {
        return Err(anyhow!(
            "review '{id}' evidence refs are full — cannot record execution"
        ));
    }

    let fingerprint = queue.fingerprint();
    match item.status {
        ReviewStatus::Accepted => execute_accept(&workspace, &mut queue, &item, &fingerprint).await,
        ReviewStatus::Discarded => {
            execute_discard(&workspace, &mut queue, &item, &fingerprint).await
        }
        ReviewStatus::Modified => {
            execute_modify(&mut queue, &queue_path, &item, &fingerprint).await
        }
        ReviewStatus::Pending => {
            // Unreachable: checked above. Kept explicit so a future
            // status variant fails closed at compile review time.
            Err(anyhow!("review '{id}' is undecided (pending)"))
        }
    }
}

/// Mint a queue-bound execution ticket and register it.
///
/// `planning_hash` is the queue fingerprint at load: the ticket — and
/// therefore every authorization under it — is bound to the exact
/// queue state we decided against.
async fn mint_ticket(
    workspace: &Path,
    planning_hash: &str,
    label: String,
    caps: Vec<Capability>,
) -> Result<(TicketConsumer, u64)> {
    let mut h = Sha256::new();
    h.update(EXEC_MISSION_DOMAIN.as_bytes());
    h.update(b"\x00");
    h.update(workspace.to_string_lossy().as_bytes());
    let mission_hash = hex::encode(h.finalize());
    let ledger: SharedLedger = Arc::new(Mutex::new(ExecutionLedger::new()));
    let issuer = TicketIssuer::new(
        mission_hash.clone(),
        planning_hash.to_string(),
        TicketIssuerConfig::default(),
        ledger.clone(),
    )?;
    let consumer = TicketConsumer::new(
        TicketConsumerConfig::for_mission(mission_hash)
            .with_planning_ticket(planning_hash.to_string())
            .with_owner("review-exec"),
        ledger,
        "review-exec",
    )?;
    let ticket = issuer
        .issue(
            label,
            planning_hash,
            caps,
            EXEC_TICKET_USES,
            EXEC_TICKET_LIFETIME_SECS,
        )
        .await?;
    let serial = ticket.serial;
    consumer.register(ticket).await?;
    Ok((consumer, serial))
}

async fn authorize(consumer: &TicketConsumer, action: RequestedAction, what: &str) -> Result<()> {
    consumer
        .authorize(&action)
        .await
        .with_context(|| format!("authorize {what}"))?;
    Ok(())
}

/// Reload the queue and refuse when its fingerprint moved since
/// `fingerprint` (taken at load time).
///
/// This closes the TOCTOU between `ReviewQueue::load` and
/// `queue.save`: a concurrent `decide`/`submit` landing in between
/// would otherwise be silently overwritten by our save. The check
/// runs before every external mutation (merge, worktree removal)
/// and again before every save — the merge itself is slow, so a
/// decision can land mid-merge too. Callers attach the already-done
/// mutation id to the resulting error for manual reconcile.
fn ensure_queue_unchanged(queue_path: &Path, fingerprint: &str, action: &str) -> Result<()> {
    let fresh = ReviewQueue::load(queue_path)?;
    if fresh.fingerprint() != fingerprint {
        return Err(anyhow!(
            "queue changed during {action} (fingerprint moved) — refusing to overwrite a concurrent decision; retry the execution"
        ));
    }
    Ok(())
}

async fn execute_accept(
    workspace: &Path,
    queue: &mut ReviewQueue,
    item: &crate::review::ReviewItem,
    fingerprint: &str,
) -> Result<ExecOutcome> {
    let repo = GitRepo::open(workspace)?
        .ok_or_else(|| anyhow!("exec workspace is not a git repository"))?;
    let target = repo.current_branch()?;
    let source = item.branch.clone();
    if source == target {
        return Err(anyhow!(
            "review branch '{source}' is the current branch — nothing to merge"
        ));
    }
    let caps = vec![
        Capability::run_command("git merge --no-ff milo/**"),
        Capability::run_command("git worktree remove **"),
    ];
    let (consumer, serial) = mint_ticket(
        workspace,
        fingerprint,
        format!("review-exec-accept-{}", item.id),
        caps,
    )
    .await?;
    authorize(
        &consumer,
        RequestedAction::run_command(
            "git",
            vec!["merge".to_string(), "--no-ff".to_string(), source.clone()],
        ),
        "git merge --no-ff",
    )
    .await?;
    // TOCTOU guard: refuse when a concurrent decision landed after
    // our load and before the merge below (safe retry: nothing has
    // been mutated yet).
    ensure_queue_unchanged(&queue_path_for(workspace), fingerprint, "accept-merge")?;
    let commit = repo.merge_no_ff(&source)?;
    let evidence_ref = format!("{EXECUTED_REF_PREFIX}merge:{commit}");

    // Post-merge hygiene: remove the managed worktree that produced
    // the branch. Best-effort by design (the merge — the decision —
    // is done and evidenced; a missing manager entry is not a merge
    // failure). Never forced: a dirty worktree refuses removal here
    // and the operator cleans it up by hand.
    let manager = WorktreeManager::open(workspace, WorktreeConfig::default()).await;
    let mut worktree_cleaned: Option<String> = None;
    let mut cleanup_warning: Option<String> = None;
    if let Err(e) = &manager {
        cleanup_warning = Some(format!(
            "worktree manager unavailable ({e:#}) — merge recorded, worktree left alone"
        ));
    }
    if let Ok(manager) = manager {
        let candidates: Vec<_> = manager
            .list()
            .await
            .into_iter()
            .filter(|w| w.branch == source)
            .collect();
        if candidates.len() == 1 {
            let wt = &candidates[0];
            let path = wt.path.clone();
            let wid = wt.id.as_str().to_string();
            let auth = authorize(
                &consumer,
                RequestedAction::run_command(
                    "git",
                    vec!["worktree".to_string(), "remove".to_string(), path],
                ),
                "git worktree remove",
            )
            .await;
            match auth {
                Err(e) => {
                    cleanup_warning = Some(format!("authorization failed: {e:#}"));
                }
                Ok(()) => match manager.remove(&wid, false).await {
                    Ok(()) => worktree_cleaned = Some(wid),
                    Err(e) => {
                        cleanup_warning = Some(format!("worktree remove failed: {e:#}"));
                    }
                },
            }
        } else if candidates.len() > 1 {
            cleanup_warning = Some(format!(
                "{} managed worktrees share branch '{source}' — left alone (ambiguous)",
                candidates.len()
            ));
        }
    }

    push_evidence(queue, &item.id, evidence_ref.clone())?;
    // TOCTOU guard: the merge above is slow, so a decision can land
    // mid-merge. On divergence the merge commit already exists — it
    // is named in the error for manual reconcile — but the queue is
    // left untouched instead of silently overwriting the concurrent
    // decision.
    ensure_queue_unchanged(&queue_path_for(workspace), fingerprint, "accept-record")
        .with_context(|| {
            format!("queue changed after merge {commit} — merge exists but is unrecorded; reconcile manually, then retry")
        })?;
    queue.save(&queue_path_for(workspace))?;
    Ok(ExecOutcome {
        review_id: item.id.clone(),
        action: ExecutedAction::Merged {
            target,
            commit,
            worktree_cleaned,
            cleanup_warning,
        },
        evidence_ref,
        ticket_serial: serial,
    })
}

async fn execute_discard(
    workspace: &Path,
    queue: &mut ReviewQueue,
    item: &crate::review::ReviewItem,
    fingerprint: &str,
) -> Result<ExecOutcome> {
    let manager = WorktreeManager::open(workspace, WorktreeConfig::default())
        .await
        .with_context(|| "open worktree manager for discard".to_string())?;
    let candidates: Vec<_> = manager
        .list()
        .await
        .into_iter()
        .filter(|w| w.branch == item.branch)
        .collect();
    if candidates.is_empty() {
        return Err(anyhow!(
            "no managed worktree for branch '{}' — nothing to discard",
            item.branch
        ));
    }
    if candidates.len() > 1 {
        return Err(anyhow!(
            "{} managed worktrees share branch '{}' — refusing an ambiguous discard",
            candidates.len(),
            item.branch
        ));
    }
    let wt = &candidates[0];
    let wid = wt.id.as_str().to_string();
    let path = wt.path.clone();
    let caps = vec![Capability::run_command("git worktree remove **")];
    let (consumer, serial) = mint_ticket(
        workspace,
        fingerprint,
        format!("review-exec-discard-{}", item.id),
        caps,
    )
    .await?;
    authorize(
        &consumer,
        RequestedAction::run_command(
            "git",
            vec!["worktree".to_string(), "remove".to_string(), path],
        ),
        "git worktree remove",
    )
    .await?;
    // TOCTOU guard: refuse when a concurrent decision landed after
    // our load and before the removal below (safe retry: nothing has
    // been mutated yet).
    ensure_queue_unchanged(&queue_path_for(workspace), fingerprint, "discard-remove")?;
    // Never forced: a dirty worktree refuses removal instead of
    // losing work. The operator cleans it up and re-runs.
    manager.remove(&wid, false).await?;
    let evidence_ref = format!("{EXECUTED_REF_PREFIX}remove:{wid}");
    push_evidence(queue, &item.id, evidence_ref.clone())?;
    // TOCTOU guard before the save: on divergence the worktree
    // removal already happened — named in the error for manual
    // reconcile — but the queue is left untouched.
    ensure_queue_unchanged(&queue_path_for(workspace), fingerprint, "discard-record")
        .with_context(|| {
            format!("queue changed after worktree removal {wid} — removal exists but is unrecorded; reconcile manually, then retry")
        })?;
    queue.save(&queue_path_for(workspace))?;
    Ok(ExecOutcome {
        review_id: item.id.clone(),
        action: ExecutedAction::Removed { worktree_id: wid },
        evidence_ref,
        ticket_serial: serial,
    })
}

async fn execute_modify(
    queue: &mut ReviewQueue,
    queue_path: &Path,
    item: &crate::review::ReviewItem,
    fingerprint: &str,
) -> Result<ExecOutcome> {
    // Queue-local: no external mutation, so no execution ticket —
    // the decision record itself is the authorization. The new item
    // links back (`requeues:<old-id>`); the old item gains the
    // execution marker (`executed:requeue:<new-id>`).
    let new_id = queue.submit(
        item.worktree.clone(),
        item.branch.clone(),
        format!("Rework: {}", item.title),
        format!(
            "Rework requested on {} ({}): {}\n\n{}",
            item.id,
            item.status.label(),
            item.decided_note,
            item.summary
        ),
        item.diff_stat.clone(),
        item.evidence_refs
            .iter()
            .cloned()
            .chain(std::iter::once(format!("requeues:{}", item.id)))
            .collect(),
    )?;
    let evidence_ref = format!("{EXECUTED_REF_PREFIX}requeue:{new_id}");
    push_evidence(queue, &item.id, evidence_ref.clone())?;
    // Queue-local path (no external mutation), but the same window
    // exists: a concurrent writer between our load and this save must
    // not be overwritten. Safe retry: nothing external happened.
    ensure_queue_unchanged(queue_path, fingerprint, "requeue-record")?;
    queue.save(queue_path)?;
    Ok(ExecOutcome {
        review_id: item.id.clone(),
        action: ExecutedAction::Requeued { new_id },
        evidence_ref,
        ticket_serial: 0,
    })
}

/// Append an evidence ref to a decided item. Capacity was checked
/// before any mutation; this is the commit step.
fn push_evidence(queue: &mut ReviewQueue, id: &str, evidence_ref: String) -> Result<()> {
    let item = queue
        .items
        .get_mut(id)
        .ok_or_else(|| anyhow!("review '{id}' vanished before evidence"))?;
    if item.evidence_refs.len() >= MAX_EVIDENCE_REFS {
        return Err(anyhow!("review '{id}' evidence refs are full"));
    }
    item.evidence_refs.push(evidence_ref);
    item.validate()?;
    Ok(())
}

/// Workspace-relative queue path (single convention, shared with the
/// CLI and the desktop read path). Delegates to
/// `crate::review::canonical_queue_path` — the one canonical definition.
pub fn queue_path_for(workspace: &Path) -> PathBuf {
    canonical_queue_path(workspace)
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
    use crate::review::ReviewDecision;
    use tempfile::tempdir;

    fn git(dir: &Path, args: &[&str]) {
        let out = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn commit_file(dir: &Path, name: &str, content: &str, msg: &str) {
        std::fs::write(dir.join(name), content).unwrap();
        git(dir, &["add", name]);
        git(dir, &["commit", "-m", msg]);
    }

    fn init_repo(dir: &Path) -> String {
        git(dir, &["init"]);
        git(dir, &["config", "user.email", "test@example.com"]);
        git(dir, &["config", "user.name", "Test"]);
        git(dir, &["config", "commit.gpgsign", "false"]);
        commit_file(dir, "README.md", "hello\n", "initial");
        let out = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["branch", "--show-current"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn queue_in(dir: &Path) -> PathBuf {
        queue_path_for(dir)
    }

    fn submit_decided(dir: &Path, branch: &str, decision: ReviewDecision) -> String {
        let path = queue_in(dir);
        let mut q = ReviewQueue::load(&path).unwrap();
        let id = q
            .submit("wt-1", branch, "Title", "Summary", "", vec![])
            .unwrap();
        q.decide(&id, decision).unwrap();
        q.save(&path).unwrap();
        id
    }

    #[tokio::test]
    async fn accept_merges_branch_and_evidences_hash() {
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        git(dir.path(), &["checkout", "-b", "milo/fix/a"]);
        commit_file(dir.path(), "feat.txt", "feature\n", "feature work");
        git(dir.path(), &["checkout", &base]);
        let id = submit_decided(
            dir.path(),
            "milo/fix/a",
            ReviewDecision::Accept {
                note: "lgtm".into(),
            },
        );
        let outcome = execute_decision(dir.path(), &id).await.unwrap();
        match &outcome.action {
            ExecutedAction::Merged { target, commit, .. } => {
                assert_eq!(target, &base);
                assert_eq!(commit.len(), 40);
            }
            other => panic!("expected merge, got {other:?}"),
        }
        assert!(outcome.evidence_ref.starts_with("executed:merge:"));
        assert!(dir.path().join("feat.txt").exists());
        // Queue persisted with the evidence ref.
        let back = ReviewQueue::load(&queue_in(dir.path())).unwrap();
        assert!(back
            .get(&id)
            .unwrap()
            .evidence_refs
            .contains(&outcome.evidence_ref));
    }

    #[tokio::test]
    async fn double_execute_is_refused() {
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        git(dir.path(), &["checkout", "-b", "milo/fix/d"]);
        commit_file(dir.path(), "feat.txt", "feature\n", "feature work");
        git(dir.path(), &["checkout", &base]);
        let id = submit_decided(
            dir.path(),
            "milo/fix/d",
            ReviewDecision::Accept { note: "".into() },
        );
        execute_decision(dir.path(), &id).await.unwrap();
        let err = execute_decision(dir.path(), &id).await.unwrap_err();
        assert!(format!("{err:#}").contains("already executed"));
    }

    #[test]
    fn queue_guard_passes_when_still_and_refuses_after_concurrent_write() {
        let dir = tempdir().unwrap();
        let path = queue_in(dir.path());
        // Our load: fingerprint at decision time.
        let q = ReviewQueue::load(&path).unwrap();
        let fingerprint = q.fingerprint();
        // Nothing landed in between: the guard passes.
        ensure_queue_unchanged(&path, &fingerprint, "test").unwrap();
        // A concurrent decision lands after our load (separate load,
        // separate save — exactly the interleaving the guard exists
        // for).
        let mut writer = ReviewQueue::load(&path).unwrap();
        writer
            .submit("wt-9", "milo/fix/z", "T", "S", "", vec![])
            .unwrap();
        writer.save(&path).unwrap();
        // Saving over `writer` would lose its item: the guard refuses
        // loudly instead.
        let err = ensure_queue_unchanged(&path, &fingerprint, "test").unwrap_err();
        assert!(format!("{err:#}").contains("concurrent"));
    }

    #[tokio::test]
    async fn undecided_and_unknown_are_refused_before_mutation() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let path = queue_in(dir.path());
        let mut q = ReviewQueue::load(&path).unwrap();
        let pending = q.submit("wt-1", "milo/fix/p", "T", "", "", vec![]).unwrap();
        q.save(&path).unwrap();
        let err = execute_decision(dir.path(), &pending).await.unwrap_err();
        assert!(format!("{err:#}").contains("undecided"));
        let err = execute_decision(dir.path(), "rv-9999").await.unwrap_err();
        assert!(format!("{err:#}").contains("unknown review"));
    }

    #[tokio::test]
    async fn conflicting_merge_is_refused_without_evidence() {
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        git(dir.path(), &["checkout", "-b", "milo/fix/k"]);
        std::fs::write(dir.path().join("README.md"), "theirs\n").unwrap();
        git(dir.path(), &["add", "README.md"]);
        git(dir.path(), &["commit", "-m", "theirs"]);
        git(dir.path(), &["checkout", &base]);
        std::fs::write(dir.path().join("README.md"), "ours\n").unwrap();
        git(dir.path(), &["add", "README.md"]);
        git(dir.path(), &["commit", "-m", "ours"]);
        let id = submit_decided(
            dir.path(),
            "milo/fix/k",
            ReviewDecision::Accept { note: "".into() },
        );
        let err = execute_decision(dir.path(), &id).await.unwrap_err();
        assert!(format!("{err:#}").contains("conflict"));
        // No execution marker: the decision can be retried after a
        // manual resolution, or redirected via modify.
        let back = ReviewQueue::load(&queue_in(dir.path())).unwrap();
        assert!(back
            .get(&id)
            .unwrap()
            .evidence_refs
            .iter()
            .all(|r| !r.starts_with(EXECUTED_REF_PREFIX)));
    }

    #[tokio::test]
    async fn modify_requeues_with_link_and_keeps_history() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let id = submit_decided(
            dir.path(),
            "milo/fix/m",
            ReviewDecision::Modify {
                note: "rebase first".into(),
            },
        );
        let outcome = execute_decision(dir.path(), &id).await.unwrap();
        let new_id = match &outcome.action {
            ExecutedAction::Requeued { new_id } => new_id.clone(),
            other => panic!("expected requeue, got {other:?}"),
        };
        let back = ReviewQueue::load(&queue_in(dir.path())).unwrap();
        assert_eq!(back.len(), 2);
        let new_item = back.get(&new_id).unwrap();
        assert_eq!(new_item.status, ReviewStatus::Pending);
        assert!(new_item.evidence_refs.contains(&format!("requeues:{id}")));
        let old = back.get(&id).unwrap();
        assert_eq!(old.status, ReviewStatus::Modified);
        assert!(old.evidence_refs.contains(&outcome.evidence_ref));
    }

    #[tokio::test]
    async fn discard_removes_managed_worktree() {
        use crate::worktree::{WorktreeConfig, WorktreeManager};
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        git(dir.path(), &["checkout", "-b", "milo/fix/r"]);
        commit_file(dir.path(), "feat.txt", "feature\n", "feature work");
        git(dir.path(), &["checkout", &base]);
        // A managed worktree on the review branch (as the parallel
        // agents would leave it).
        let manager = WorktreeManager::open(dir.path(), WorktreeConfig::default())
            .await
            .unwrap();
        let wt = manager
            .create("milo/fix/r", None, false, None, "review-fixture")
            .await
            .unwrap();
        assert!(Path::new(&wt.path).exists());
        let id = submit_decided(
            dir.path(),
            "milo/fix/r",
            ReviewDecision::Discard { note: "".into() },
        );
        let outcome = execute_decision(dir.path(), &id).await.unwrap();
        match &outcome.action {
            ExecutedAction::Removed { worktree_id } => {
                assert_eq!(worktree_id, wt.id.as_str())
            }
            other => panic!("expected removal, got {other:?}"),
        }
        assert!(outcome.evidence_ref.starts_with("executed:remove:"));
        assert!(!Path::new(&wt.path).exists());
        let manager2 = WorktreeManager::open(dir.path(), WorktreeConfig::default())
            .await
            .unwrap();
        assert!(manager2.get(wt.id.as_str()).await.is_none());
    }

    #[tokio::test]
    async fn discard_without_managed_worktree_is_fail_closed() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let id = submit_decided(
            dir.path(),
            "milo/fix/gone",
            ReviewDecision::Discard { note: "".into() },
        );
        let err = execute_decision(dir.path(), &id).await.unwrap_err();
        assert!(format!("{err:#}").contains("no managed worktree"));
    }

    #[tokio::test]
    async fn branch_outside_scope_is_refused() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let id = submit_decided(
            dir.path(),
            "feature/wild",
            ReviewDecision::Accept { note: "".into() },
        );
        let err = execute_decision(dir.path(), &id).await.unwrap_err();
        assert!(format!("{err:#}").contains("outside the executable scope"));
    }
}
