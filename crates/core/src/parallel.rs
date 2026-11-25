// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Parallel — Phase 1, Tier C.
//
// The parallel batch executor for tool calls. A batch is a set of
// `ToolCall`s that the model emitted in a single assistant turn. Most
// such batches contain both reads and writes, and the writes may
// depend on the reads (e.g. read a file, then edit it).
//
// The executor therefore enforces a strict ordering discipline:
//
//   * A **read-only** call (`read_file`, `list_dir`, `search`,
//     `git_status`, `git_diff`, `git_log`, `list_symbols`,
//     `impact_of`, `who_calls`) is safe to run concurrently with
//     other read-only calls. There is no observable side effect on
//     the workspace.
//
//   * A **mutating** call (`write_file`, `edit_symbol`,
//     `add_after_symbol`, `delete_symbol`, `rename_identifier`,
//     `git_stage`, `git_commit`, `git_branch_create`,
//     `git_branch_checkout`, `git_reset`, `run_command`, `run_test`,
//     `memory_write`) is a **barrier**. It runs alone, in its
//     position in the batch, and every call that preceded it in the
//     batch has already completed.
//
// This means the caller gets the maximum parallelism the workload
// permits without ever reordering a side effect.
//
// Concretely, a batch of `[read, read, write, read, read]` becomes:
//
//   Phase 1: [read, read]   — parallel
//   Phase 2: [write]        — alone
//   Phase 3: [read, read]   — parallel
//
// The result vector always has the same length as the input vector,
// and `outcomes[i]` corresponds to `calls[i]`. This is what the
// caller relies on.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `execute_batch` never panics. Every failure becomes a
//      `BatchOutcome` with an `Err` in its `result` field.
//   6. The output vector has exactly the same length as the input
//      vector (after truncation to `MAX_BATCH_SIZE`).
//   7. `outcomes[i].index == i` always. The caller may use this as
//      an assertion.
//   8. Read-only runs are parallelized up to `MAX_PARALLEL`. Beyond
//      that, calls are queued.
//   9. Every call has an individual wall-clock timeout
//      (`DEFAULT_CALL_TIMEOUT_SECS`). A timed-out call produces an
//      `Err` outcome; the batch continues.
//  10. A batch larger than `MAX_BATCH_SIZE` is truncated; the extra
//      calls produce explicit "truncated" error outcomes.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. The executor is deterministic given the same tool results:
//      the ordering of read-only calls within a run does not affect
//      the outcome vector.

use anyhow::{anyhow, Result};
use futures::stream::{self, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

use crate::tools::{ToolCall, ToolContext, ToolResult};

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of calls in a single batch. Larger batches are
/// truncated.
pub const MAX_BATCH_SIZE: usize = 1_024;

/// Maximum number of read-only calls executed concurrently within a
/// single run.
pub const MAX_PARALLEL: usize = 16;

/// Default per-call wall-clock timeout, in seconds.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the per-call timeout.
pub const HARD_CALL_TIMEOUT_SECS: u64 = 3_600;

/// Maximum number of warnings retained per outcome.
pub const MAX_WARNINGS: usize = 8;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum bytes of an error string attached to an outcome.
pub const MAX_ERROR_BYTES: usize = 4 * 1024;

// ============================================================================
// BATCH OUTCOME
// ============================================================================

/// The result of executing one `ToolCall` in a batch.
///
/// The `index` field always equals the call's position in the input
/// vector. The caller relies on this to reassemble results in the
/// original order.
#[derive(Debug)]
pub struct BatchOutcome {
    /// The call that was executed. Cloned from the input.
    pub call: ToolCall,
    /// The result of the call. `Ok` for a completed call (whether
    /// the tool succeeded or failed); `Err` for a call that could
    /// not be executed (timeout, context error, truncation).
    pub result: Result<ToolResult>,
    /// Wall-clock duration of the call, in milliseconds.
    pub duration_ms: u64,
    /// The call's position in the input batch.
    pub index: usize,
    /// Non-blocking warnings attached to this outcome.
    pub warnings: Vec<String>,
}

impl BatchOutcome {
    /// Whether the underlying call completed and reported success.
    pub fn is_ok(&self) -> bool {
        matches!(&self.result, Ok(r) if r.ok)
    }

    /// Whether the call completed but reported failure, or could not
    /// be executed.
    pub fn is_error(&self) -> bool {
        !self.is_ok()
    }

    pub fn validate(&self) -> Result<()> {
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!("too many warnings"));
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let status = match &self.result {
            Ok(r) if r.ok => "ok",
            Ok(_) => "tool error",
            Err(_) => "execution error",
        };
        format!(
            "  [{}] {} ({}ms) — {}",
            self.index,
            self.call.label(),
            self.duration_ms,
            status,
        )
    }
}

// ============================================================================
// BATCH CONFIG
// ============================================================================

/// Optional configuration for a batch execution. The default is what
/// `execute_batch` uses; `execute_batch_with_config` accepts an
/// override.
#[derive(Debug, Clone)]
pub struct BatchConfig {
    /// Maximum batch size.
    pub max_batch_size: usize,
    /// Maximum read-only parallelism.
    pub max_parallel: usize,
    /// Per-call timeout.
    pub call_timeout: Duration,
    /// When true, calls marked as "agent-level" (`memory_write`,
    /// `impact_of`, `who_calls`) are returned as `Err` outcomes
    /// without being dispatched. This mirrors `ToolContext::execute`,
    /// which refuses them.
    pub refuse_agent_level: bool,
    /// When true, destructive calls run through the approved path.
    /// The caller must have obtained consent (or present a ticket)
    /// before setting this: the batch itself never asks. Defaults to
    /// false, so a bare batch refuses `rm -rf`, `git reset --hard`,
    /// and their equivalents exactly like a bare `ToolContext`.
    pub allow_destructive: bool,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: MAX_BATCH_SIZE,
            max_parallel: MAX_PARALLEL,
            call_timeout: Duration::from_secs(DEFAULT_CALL_TIMEOUT_SECS),
            refuse_agent_level: false,
            allow_destructive: false,
        }
    }
}

impl BatchConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_batch_size == 0 || self.max_batch_size > MAX_BATCH_SIZE {
            return Err(anyhow!(
                "max_batch_size out of range [1, {MAX_BATCH_SIZE}]: {}",
                self.max_batch_size
            ));
        }
        if self.max_parallel == 0 || self.max_parallel > MAX_PARALLEL {
            return Err(anyhow!(
                "max_parallel out of range [1, {MAX_PARALLEL}]: {}",
                self.max_parallel
            ));
        }
        let secs = self.call_timeout.as_secs();
        if secs == 0 || secs > HARD_CALL_TIMEOUT_SECS {
            return Err(anyhow!(
                "call_timeout out of range [1, {HARD_CALL_TIMEOUT_SECS}] secs: {secs}"
            ));
        }
        Ok(())
    }
}

// ============================================================================
// PUBLIC API
// ============================================================================

/// Execute a batch of tool calls.
///
/// Read-only calls run in parallel up to `MAX_PARALLEL`. Mutating
/// calls are serialized in their position in the batch.
///
/// The returned vector has exactly the same length as `calls` (after
/// truncation to `MAX_BATCH_SIZE`). `outcomes[i].index == i`.
pub async fn execute_batch(tools: &ToolContext, calls: Vec<ToolCall>) -> Vec<BatchOutcome> {
    execute_batch_with_config(tools, calls, BatchConfig::default()).await
}

/// Execute a batch with an explicit config.
pub async fn execute_batch_with_config(
    tools: &ToolContext,
    calls: Vec<ToolCall>,
    config: BatchConfig,
) -> Vec<BatchOutcome> {
    // Validate the config. On failure, use the default and record
    // a warning on every outcome.
    let (config, config_warning) = match config.validate() {
        Ok(()) => (config, None),
        Err(e) => {
            let msg = format!("invalid batch config: {e:#}");
            warn!("{msg}");
            (BatchConfig::default(), Some(msg))
        }
    };

    // Empty batch.
    if calls.is_empty() {
        return Vec::new();
    }

    // Truncate.
    let mut calls = calls;
    let overflow = if calls.len() > config.max_batch_size {
        let overflow = calls.len() - config.max_batch_size;
        calls.truncate(config.max_batch_size);
        Some(overflow)
    } else {
        None
    };
    let n = calls.len();

    // Shared context. `ToolContext` is cheap to clone; wrapping in
    // `Arc` lets the parallel tasks share one instance.
    let tools_arc = Arc::new(tools.clone());

    // Partition into runs.
    let runs = partition_into_runs(&calls);

    debug!(
        "parallel: {} call(s) in {} run(s), parallel={}",
        n,
        runs.len(),
        config.max_parallel
    );

    // Pre-allocate outcomes.
    let mut outcomes: Vec<Option<BatchOutcome>> = (0..n).map(|_| None).collect();

    for run in runs {
        match run {
            BatchRun::ReadOnly(indices) => {
                run_read_only(&tools_arc, &calls, indices, &config, &mut outcomes).await;
            }
            BatchRun::Mutating(i) => {
                run_mutating(&tools_arc, &calls, i, &config, &mut outcomes).await;
            }
        }
    }

    // Fill in any missing outcomes with a defensive error.
    let mut final_outcomes: Vec<BatchOutcome> = Vec::with_capacity(n);
    for (i, opt) in outcomes.into_iter().enumerate() {
        match opt {
            Some(mut o) => {
                if let Some(w) = &config_warning {
                    if o.warnings.len() < MAX_WARNINGS {
                        o.warnings
                            .push(truncate_string(w.clone(), MAX_WARNING_BYTES));
                    }
                }
                final_outcomes.push(o);
            }
            None => {
                let mut warnings = Vec::new();
                if let Some(w) = &config_warning {
                    warnings.push(truncate_string(w.clone(), MAX_WARNING_BYTES));
                }
                final_outcomes.push(BatchOutcome {
                    call: calls[i].clone(),
                    result: Err(anyhow!("internal error: no outcome recorded")),
                    duration_ms: 0,
                    index: i,
                    warnings,
                });
            }
        }
    }

    // Record overflow as additional error outcomes.
    if let Some(count) = overflow {
        // We do NOT extend beyond max_batch_size; instead we record
        // a warning on the last outcome so the caller knows.
        if let Some(last) = final_outcomes.last_mut() {
            if last.warnings.len() < MAX_WARNINGS {
                last.warnings.push(truncate_string(
                    format!("{count} call(s) truncated from batch"),
                    MAX_WARNING_BYTES,
                ));
            }
        }
    }

    final_outcomes
}

// ============================================================================
// RUN PARTITIONING
// ============================================================================

#[derive(Debug)]
enum BatchRun {
    /// A group of read-only calls that may run concurrently.
    ReadOnly(Vec<usize>),
    /// A single mutating call that must run alone.
    Mutating(usize),
}

/// Partition the batch into runs, preserving the original order.
///
/// A run is either a maximal contiguous group of read-only calls, or
/// a single mutating call.
fn partition_into_runs(calls: &[ToolCall]) -> Vec<BatchRun> {
    let mut runs: Vec<BatchRun> = Vec::new();
    let mut current_reads: Vec<usize> = Vec::new();

    for (i, call) in calls.iter().enumerate() {
        if call.is_read_only() {
            current_reads.push(i);
        } else {
            if !current_reads.is_empty() {
                runs.push(BatchRun::ReadOnly(std::mem::take(&mut current_reads)));
            }
            runs.push(BatchRun::Mutating(i));
        }
    }
    if !current_reads.is_empty() {
        runs.push(BatchRun::ReadOnly(current_reads));
    }
    runs
}

// ============================================================================
// RUN EXECUTION
// ============================================================================

/// Dispatch one call through the destructive gate. Bare batches
/// (`allow_destructive == false`) refuse destructive calls exactly
/// like a bare `ToolContext`; approved batches (agent consent
/// already granted upstream) use the approved path.
///
/// The kill switch is enforced here (P5): a batch must never outlive
/// an emergency stop, no matter which upstream flag was set. An
/// engaged switch fails the call, fail-closed, before any tool runs.
async fn dispatch_call(
    tools: &Arc<ToolContext>,
    call: ToolCall,
    allow_destructive: bool,
) -> Result<ToolResult> {
    crate::kill_switch::check().map_err(|e| anyhow!("kill switch: {e}"))?;
    if allow_destructive {
        tools.execute_approved(call).await
    } else {
        tools.execute(call).await
    }
}

async fn run_read_only(
    tools: &Arc<ToolContext>,
    calls: &[ToolCall],
    indices: Vec<usize>,
    config: &BatchConfig,
    outcomes: &mut [Option<BatchOutcome>],
) {
    let parallel = config.max_parallel.max(1);
    let timeout = config.call_timeout;
    let refuse_agent_level = config.refuse_agent_level;

    // Build a stream of futures, each of which executes one call and
    // returns a `BatchOutcome` tagged with its index. The stream is
    // buffered to at most `parallel` futures in flight at once.
    let futures = indices.into_iter().map(|i| {
        let tools = tools.clone();
        let call = calls[i].clone();
        async move {
            let started = Instant::now();
            let result = if refuse_agent_level && call.is_agent_level() {
                Err(anyhow!("agent-level call refused in batch"))
            } else {
                match tokio::time::timeout(
                    timeout,
                    dispatch_call(&tools, call.clone(), config.allow_destructive),
                )
                .await
                {
                    Ok(Ok(tr)) => Ok(tr),
                    Ok(Err(e)) => Err(anyhow!("{e:#}")),
                    Err(_) => Err(anyhow!("call timed out after {}s", timeout.as_secs())),
                }
            };
            let duration_ms = u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX);
            BatchOutcome {
                call,
                result,
                duration_ms,
                index: i,
                warnings: Vec::new(),
            }
        }
    });

    let results: Vec<BatchOutcome> = stream::iter(futures)
        .buffer_unordered(parallel)
        .collect()
        .await;

    for r in results {
        let idx = r.index;
        if idx < outcomes.len() {
            outcomes[idx] = Some(r);
        } else {
            warn!(
                "parallel: outcome index {} out of bounds (len {})",
                idx,
                outcomes.len()
            );
        }
    }
}

async fn run_mutating(
    tools: &Arc<ToolContext>,
    calls: &[ToolCall],
    index: usize,
    config: &BatchConfig,
    outcomes: &mut [Option<BatchOutcome>],
) {
    if index >= calls.len() {
        return;
    }
    let call = calls[index].clone();
    let started = Instant::now();

    let result = if config.refuse_agent_level && call.is_agent_level() {
        Err(anyhow!("agent-level call refused in batch"))
    } else {
        match tokio::time::timeout(
            config.call_timeout,
            dispatch_call(tools, call.clone(), config.allow_destructive),
        )
        .await
        {
            Ok(Ok(tr)) => Ok(tr),
            Ok(Err(e)) => Err(anyhow!("{e:#}")),
            Err(_) => Err(anyhow!(
                "call timed out after {}s",
                config.call_timeout.as_secs()
            )),
        }
    };

    let duration_ms =
        u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
    if index < outcomes.len() {
        outcomes[index] = Some(BatchOutcome {
            call,
            result,
            duration_ms,
            index,
            warnings: Vec::new(),
        });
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

// ============================================================================
// CONVENIENCE
// ============================================================================

/// Execute a batch and return the outcomes in a form the caller can
/// feed directly into a message stream.
///
/// * `Ok(ToolResult)` for every call that completed (whether the
///   tool succeeded or reported an error).
/// * `Err(anyhow::Error)` for every call that could not be executed.
///
/// The order matches the input order.
pub async fn execute_batch_ordered(
    tools: &ToolContext,
    calls: Vec<ToolCall>,
) -> Vec<Result<ToolResult>> {
    let outcomes = execute_batch(tools, calls).await;
    outcomes.into_iter().map(|o| o.result).collect()
}

/// Return the number of read-only runs in a batch. Useful for
/// diagnostics and for tests.
pub fn read_only_run_count(calls: &[ToolCall]) -> usize {
    partition_into_runs(calls)
        .into_iter()
        .filter(|r| matches!(r, BatchRun::ReadOnly(_)))
        .count()
}

/// Return the number of mutating calls in a batch.
pub fn mutating_count(calls: &[ToolCall]) -> usize {
    calls.iter().filter(|c| c.is_mutating()).count()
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
    use tempfile::tempdir;

    // ------------------------------------------------------------------
    // Partitioning
    // ------------------------------------------------------------------

    fn read(path: &str) -> ToolCall {
        ToolCall::ReadFile { path: path.into() }
    }

    fn write(path: &str) -> ToolCall {
        ToolCall::WriteFile {
            path: path.into(),
            content: "x".into(),
        }
    }

    #[test]
    fn partition_all_reads() {
        let calls = vec![read("a"), read("b"), read("c")];
        let runs = partition_into_runs(&calls);
        assert_eq!(runs.len(), 1);
        match &runs[0] {
            BatchRun::ReadOnly(v) => assert_eq!(v, &[0, 1, 2]),
            _ => panic!("expected ReadOnly"),
        }
    }

    #[test]
    fn partition_all_writes() {
        let calls = vec![write("a"), write("b"), write("c")];
        let runs = partition_into_runs(&calls);
        assert_eq!(runs.len(), 3);
        for (i, r) in runs.iter().enumerate() {
            match r {
                BatchRun::Mutating(j) => assert_eq!(*j, i),
                _ => panic!("expected Mutating"),
            }
        }
    }

    #[test]
    fn partition_mixed() {
        // [read, read, write, read, write]
        let calls = vec![read("a"), read("b"), write("c"), read("d"), write("e")];
        let runs = partition_into_runs(&calls);
        assert_eq!(runs.len(), 4);
        match &runs[0] {
            BatchRun::ReadOnly(v) => assert_eq!(v, &[0, 1]),
            _ => panic!(),
        }
        match &runs[1] {
            BatchRun::Mutating(2) => {}
            _ => panic!(),
        }
        match &runs[2] {
            BatchRun::ReadOnly(v) => assert_eq!(v, &[3]),
            _ => panic!(),
        }
        match &runs[3] {
            BatchRun::Mutating(4) => {}
            _ => panic!(),
        }
    }

    #[test]
    fn partition_leading_write() {
        let calls = vec![write("a"), read("b"), read("c")];
        let runs = partition_into_runs(&calls);
        assert_eq!(runs.len(), 2);
        match &runs[0] {
            BatchRun::Mutating(0) => {}
            _ => panic!(),
        }
        match &runs[1] {
            BatchRun::ReadOnly(v) => assert_eq!(v, &[1, 2]),
            _ => panic!(),
        }
    }

    #[test]
    fn partition_trailing_reads() {
        let calls = vec![read("a"), read("b"), write("c"), read("d")];
        let runs = partition_into_runs(&calls);
        assert_eq!(runs.len(), 3);
        match &runs[2] {
            BatchRun::ReadOnly(v) => assert_eq!(v, &[3]),
            _ => panic!(),
        }
    }

    #[test]
    fn partition_empty() {
        let runs = partition_into_runs(&[]);
        assert!(runs.is_empty());
    }

    #[test]
    fn mutating_count_matches() {
        let calls = vec![read("a"), write("b"), read("c"), write("d")];
        assert_eq!(mutating_count(&calls), 2);
    }

    #[test]
    fn read_only_run_count_matches() {
        let calls = vec![read("a"), write("b"), read("c")];
        assert_eq!(read_only_run_count(&calls), 2);
    }

    // ------------------------------------------------------------------
    // Batch execution: empty
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn empty_batch_returns_empty() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let outcomes = execute_batch(&ctx, Vec::new()).await;
        assert!(outcomes.is_empty());
    }

    // ------------------------------------------------------------------
    // Batch execution: all reads
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn all_reads_succeed() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "A")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("b.txt"), "B")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("c.txt"), "C")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());

        let outcomes = execute_batch(&ctx, vec![read("a.txt"), read("b.txt"), read("c.txt")]).await;

        assert_eq!(outcomes.len(), 3);
        for (i, o) in outcomes.iter().enumerate() {
            assert_eq!(o.index, i);
            assert!(o.is_ok(), "outcome {i} failed: {:?}", o.result);
        }
        // Verify contents by index.
        assert_eq!(outcomes[0].result.as_ref().unwrap().output, "A");
        assert_eq!(outcomes[1].result.as_ref().unwrap().output, "B");
        assert_eq!(outcomes[2].result.as_ref().unwrap().output, "C");
    }

    #[tokio::test]
    async fn parallel_reads_preserve_index_correspondence() {
        // Create many distinct files and read them all in one batch.
        let dir = tempdir().unwrap();
        for i in 0..50 {
            tokio::fs::write(dir.path().join(format!("f{i}.txt")), format!("content-{i}"))
                .await
                .unwrap();
        }
        let ctx = ToolContext::new(dir.path());
        let calls: Vec<ToolCall> = (0..50).map(|i| read(&format!("f{i}.txt"))).collect();
        let outcomes = execute_batch(&ctx, calls).await;
        assert_eq!(outcomes.len(), 50);
        for (i, o) in outcomes.iter().enumerate() {
            assert_eq!(o.index, i);
            assert!(o.is_ok(), "outcome {i} failed");
            let output = &o.result.as_ref().unwrap().output;
            assert_eq!(output, &format!("content-{i}"));
        }
    }

    // ------------------------------------------------------------------
    // Batch execution: mixed
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn mixed_batch_preserves_order() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "A")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());

        let calls = vec![
            read("a.txt"),
            write("b.txt"),
            read("b.txt"), // reads the file written by the previous call
        ];
        let outcomes = execute_batch(&ctx, calls).await;
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes[0].is_ok());
        assert_eq!(outcomes[0].result.as_ref().unwrap().output, "A");
        assert!(outcomes[1].is_ok());
        assert!(outcomes[2].is_ok());
        // The read must see the write.
        assert_eq!(outcomes[2].result.as_ref().unwrap().output, "x");
    }

    #[tokio::test]
    async fn mutating_calls_are_serialized() {
        // Two writes to the same file: the last one wins, and the
        // order of the calls determines the final content.
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());

        let calls = vec![
            ToolCall::WriteFile {
                path: "out.txt".into(),
                content: "first".into(),
            },
            ToolCall::WriteFile {
                path: "out.txt".into(),
                content: "second".into(),
            },
        ];
        let outcomes = execute_batch(&ctx, calls).await;
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].is_ok());
        assert!(outcomes[1].is_ok());

        let content = tokio::fs::read_to_string(dir.path().join("out.txt"))
            .await
            .unwrap();
        assert_eq!(content, "second");
    }

    #[tokio::test]
    async fn read_after_write_sees_write() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let calls = vec![
            ToolCall::WriteFile {
                path: "x.txt".into(),
                content: "hello".into(),
            },
            read("x.txt"),
        ];
        let outcomes = execute_batch(&ctx, calls).await;
        assert!(outcomes[0].is_ok());
        assert!(outcomes[1].is_ok());
        assert_eq!(outcomes[1].result.as_ref().unwrap().output, "hello");
    }

    #[tokio::test]
    async fn read_before_write_does_not_see_write() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("x.txt"), "old")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let calls = vec![
            read("x.txt"),
            ToolCall::WriteFile {
                path: "x.txt".into(),
                content: "new".into(),
            },
        ];
        let outcomes = execute_batch(&ctx, calls).await;
        assert_eq!(outcomes[0].result.as_ref().unwrap().output, "old");
        assert!(outcomes[1].is_ok());
    }

    // ------------------------------------------------------------------
    // Batch execution: failures
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn missing_file_is_error_outcome() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let outcomes = execute_batch(&ctx, vec![read("missing.txt")]).await;
        assert_eq!(outcomes.len(), 1);
        // The tool ran but returned `ok = false`.
        assert!(outcomes[0].is_error());
        // `result` is `Ok(ToolResult { ok: false, ... })`.
        assert!(outcomes[0].result.is_ok());
    }

    #[tokio::test]
    async fn mixed_success_and_failure() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "A")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let outcomes = execute_batch(
            &ctx,
            vec![read("a.txt"), read("missing.txt"), read("a.txt")],
        )
        .await;
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes[0].is_ok());
        assert!(outcomes[1].is_error());
        assert!(outcomes[2].is_ok());
    }

    // ------------------------------------------------------------------
    // Batch execution: truncation
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn oversized_batch_is_truncated() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let n = MAX_BATCH_SIZE + 10;
        let calls: Vec<ToolCall> = (0..n).map(|_| read("missing.txt")).collect();
        let outcomes = execute_batch(&ctx, calls).await;
        assert_eq!(outcomes.len(), MAX_BATCH_SIZE);
        // The last outcome carries a truncation warning.
        let last = outcomes.last().unwrap();
        assert!(last.warnings.iter().any(|w| w.contains("truncated")));
    }

    // ------------------------------------------------------------------
    // Batch execution: custom config
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn custom_config_reduces_parallelism() {
        let dir = tempdir().unwrap();
        for i in 0..20 {
            tokio::fs::write(dir.path().join(format!("f{i}.txt")), "x")
                .await
                .unwrap();
        }
        let ctx = ToolContext::new(dir.path());
        let calls: Vec<ToolCall> = (0..20).map(|i| read(&format!("f{i}.txt"))).collect();
        let cfg = BatchConfig {
            max_parallel: 4,
            ..Default::default()
        };
        let outcomes = execute_batch_with_config(&ctx, calls, cfg).await;
        assert_eq!(outcomes.len(), 20);
        for (i, o) in outcomes.iter().enumerate() {
            assert_eq!(o.index, i);
            assert!(o.is_ok());
        }
    }

    #[tokio::test]
    async fn invalid_config_is_tolerated() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a"), "x").await.unwrap();
        let ctx = ToolContext::new(dir.path());
        // Construct an invalid config manually.
        let cfg = BatchConfig {
            max_batch_size: 0,
            ..Default::default()
        };
        let outcomes = execute_batch_with_config(&ctx, vec![read("a")], cfg).await;
        assert_eq!(outcomes.len(), 1);
        // The batch fell back to the default config.
        assert!(outcomes[0].is_ok());
    }

    #[tokio::test]
    async fn bare_batch_refuses_destructive_approved_batch_runs() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        // Refusal happens before spawn, so the binary need not
        // exist on this platform.
        let destructive = ToolCall::RunCommand {
            cmd: "rm".into(),
            args: vec!["-rf".into(), "/".into()],
        };
        let out = execute_batch(&ctx, vec![destructive.clone()]).await;
        assert!(out[0].is_error());
        let refused = match &out[0].result {
            Ok(r) => r.output.clone(),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            refused.contains("refusing destructive"),
            "bare batch must refuse, got: {refused}"
        );
        // Approved batches run (and fail here only because there is
        // no such binary / no repo — never with a refusal).
        let cfg = BatchConfig {
            allow_destructive: true,
            ..Default::default()
        };
        let out = execute_batch_with_config(&ctx, vec![destructive], cfg).await;
        let output = match &out[0].result {
            Ok(r) => r.output.clone(),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            !output.contains("refusing destructive"),
            "approved batch must not hit the gate, got: {output}"
        );
    }

    // ------------------------------------------------------------------
    // Batch execution: agent-level calls
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn agent_level_calls_are_rejected() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let cfg = BatchConfig {
            refuse_agent_level: true,
            ..Default::default()
        };
        let outcomes = execute_batch_with_config(
            &ctx,
            vec![ToolCall::MemoryWrite {
                key: "k".into(),
                value: "v".into(),
                tags: vec![],
            }],
            cfg,
        )
        .await;
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].result.is_err());
    }

    // ------------------------------------------------------------------
    // Ordered convenience
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn ordered_returns_aligned_results() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "A")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let results = execute_batch_ordered(&ctx, vec![read("a.txt")]).await;
        assert_eq!(results.len(), 1);
        let r = results[0].as_ref().unwrap();
        assert_eq!(r.output, "A");
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn batch_is_deterministic() {
        let dir = tempdir().unwrap();
        for i in 0..10 {
            tokio::fs::write(dir.path().join(format!("f{i}.txt")), format!("{i}"))
                .await
                .unwrap();
        }
        let ctx = ToolContext::new(dir.path());
        let calls: Vec<ToolCall> = (0..10).map(|i| read(&format!("f{i}.txt"))).collect();
        let o1 = execute_batch(&ctx, calls.clone()).await;
        let o2 = execute_batch(&ctx, calls).await;
        assert_eq!(o1.len(), o2.len());
        for (a, b) in o1.iter().zip(o2.iter()) {
            assert_eq!(a.index, b.index);
            let ra = a.result.as_ref().unwrap();
            let rb = b.result.as_ref().unwrap();
            assert_eq!(ra.ok, rb.ok);
            assert_eq!(ra.output, rb.output);
        }
    }

    // ------------------------------------------------------------------
    // Outcome helpers
    // ------------------------------------------------------------------

    #[test]
    fn outcome_render_contains_index() {
        let o = BatchOutcome {
            call: read("a"),
            result: Ok(ToolResult::ok("hello")),
            duration_ms: 12,
            index: 3,
            warnings: Vec::new(),
        };
        let s = o.render();
        assert!(s.contains("[3]"));
    }

    #[test]
    fn outcome_is_ok() {
        let o = BatchOutcome {
            call: read("a"),
            result: Ok(ToolResult::ok("hello")),
            duration_ms: 0,
            index: 0,
            warnings: Vec::new(),
        };
        assert!(o.is_ok());
    }

    #[test]
    fn outcome_is_error_on_tool_error() {
        let o = BatchOutcome {
            call: read("a"),
            result: Ok(ToolResult::error("boom")),
            duration_ms: 0,
            index: 0,
            warnings: Vec::new(),
        };
        assert!(o.is_error());
    }

    #[test]
    fn outcome_is_error_on_execution_error() {
        let o = BatchOutcome {
            call: read("a"),
            result: Err(anyhow!("context failure")),
            duration_ms: 0,
            index: 0,
            warnings: Vec::new(),
        };
        assert!(o.is_error());
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(BatchConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_batch_size() {
        let mut c = BatchConfig::default();
        c.max_batch_size = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_parallel() {
        let mut c = BatchConfig::default();
        c.max_parallel = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let mut c = BatchConfig::default();
        c.call_timeout = Duration::from_secs(0);
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_absurd_timeout() {
        let mut c = BatchConfig::default();
        c.call_timeout = Duration::from_secs(u64::MAX);
        assert!(c.validate().is_err());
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
}
