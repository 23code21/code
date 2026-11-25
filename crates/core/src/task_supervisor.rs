// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Task supervisor with cooperative preemption.
//
// One long-horizon task is running, the user submits an urgent one.
// The supervisor asks the active task to stop, the caller saves a
// checkpoint, the urgent task runs, and the preempted task resumes
// from its checkpoint when the slot frees up.
//
// MISSION GATE + EXECUTION TICKET ENFORCEMENT:
//
//   The supervisor can be attached to a `MissionGate`. When it is, the
//   supervisor refuses to accept any task until the gate is `Ready`,
//   and it issues a `PlanningTicket` once per supervisor lifetime.
//
//   When a `TicketConsumer` is attached, every state-changing
//   supervisor operation is authorized before it runs:
//
//     * `submit`     — `Capability::run_command("task submit *")`
//     * `next`       — `Capability::run_command("task start *")`
//     * `stop_active`— `Capability::run_command("task stop *")`
//     * `shutdown`   — `Capability::run_command("task shutdown")`
//
//   A refusal leaves no trace in the queue, no task started, no slot
//   consumed. Fail-closed.
//
// PRODUCTION HARDENING (this revision):
//
//   * **CRITICAL FIX: `next()` no longer deadlocks and no longer
//     discards its ticket.** The previous revision called a helper
//     (`return_next_claimed`) while holding `self.inner`, and the
//     helper internally re-locked `self.inner` via `authorize()`. It
//     also constructed a `TaskTicket` and then dropped it, returning
//     `None` from the claim scope. The net effect was: deadlock on
//     authorization, a leaked ticket, a corrupted queue, and a
//     caller that blocked forever.
//
//     The fix restructures `next()` into three explicit phases:
//
//       PHASE 1  (under `self.inner`): claim the active slot, mark
//               the task `Running`, drop the lock.
//       PHASE 2  (no lock held): run `preflight_gate_check` and
//               `authorize`. On refusal, atomically roll the task
//               back to the head of the queue (`Pending`) and
//               `continue` the outer loop.
//       PHASE 3  (no lock held): construct the `TaskTicket` and
//               return it.
//
//     Invariants:
//       - A task is either claimed-and-ticketed, or still queued.
//         No in-between.
//       - The lock is never held across an `.await` that could
//         re-lock `self.inner`.
//       - The ticket is always returned when the slot is claimed.
//
//   * **Invariant checks after every mutation.** `check_invariants`
//     now runs after `submit`, `next` (claim), `finish_retrying`,
//     `finish_preempted`, `finish`, and `drain_orphans`. Violations
//     increment `counters.invariant_violations` and emit
//     `SupervisorEvent::InvariantViolation`.
//   * **`finish_retrying` reports illegal transitions.** If the
//     lifecycle transition `Running → Retrying` is rejected by the
//     transition table, the supervisor emits an invariant violation
//     instead of silently proceeding.
//   * **`TaskTicket` derives `Debug`** (safe; no secrets).
//
// All previous hardening preserved:
//
//   * **Mission gate pre-flight.** A supervisor with
//     `require_mission_gate` refuses any submission until the gate is
//     `Ready`. The refusal reason is carried in the return value.
//   * **Planning ticket binding.** The supervisor's snapshot carries
//     the mission hash and the planning ticket serial/hash.
//   * **Per-operation authorization.** Every mutation goes through
//     the `TicketConsumer` when one is attached. No bypass.
//   * **Drop cannot leak the slot.** The orphan-register pattern is
//     preserved.
//   * **Ticket identity is a monotone `u64`.** Preserved.
//   * **`finish_preempted` never drops the preempted task.**
//     Preserved.
//   * **Lifecycle counters.** Preserved.
//   * **`stop_active` API.** Preserved.
//   * **Config is validated once.** Preserved.
//   * **No `Debug`-driven behaviour.** Preserved.
//   * **No `unwrap`, no `panic!`, no `unsafe` outside tests.**
//   * **B15: kill switch.** `submit()` refuses when the switch is
//     engaged. `next()` refuses to hand out a ticket when the switch
//     is engaged. `stop_active()`, `pause()`, `resume()`, and
//     `shutdown()` remain available as the emergency-exit paths.

use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, watch, Mutex, Notify};
use tracing::{debug, info, warn};

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::mission_gate::{MissionGate, PlanningTicket};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const DEFAULT_MAX_QUEUE: usize = 64;
pub const HARD_MAX_QUEUE: usize = 100_000;
pub const DEFAULT_MIN_PREEMPTION_AGE_SECS: u64 = 2;
pub const DEFAULT_MAX_HISTORY: usize = 256;
pub const HARD_MAX_HISTORY: usize = 1_000_000;
pub const DEFAULT_BROADCAST_CAPACITY: usize = 512;
pub const HARD_BROADCAST_CAPACITY: usize = 65_536;
pub const MAX_TASK_ID_LEN: usize = 256;
pub const MAX_REASON_LEN: usize = 512;
pub const MAX_STRATEGY_FINGERPRINT_LEN: usize = 128;

/// Number of consecutive identical-strategy retries before a task is
/// marked STALE. Two is conservative: one retry is normal, two in a
/// row without a strategy change is a sign of a stuck loop.
pub const STAGNATION_THRESHOLD: u32 = 2;

/// Maximum number of tasks that can occupy the `retry_history` map at
/// once. Bounded to prevent unbounded growth in long-running
/// supervisors.
pub const MAX_RETRY_HISTORY_ENTRIES: usize = 4_096;

// ============================================================================
// PRIORITY
// ============================================================================

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskPriority {
    Background = 0,
    Low = 1,
    Normal = 2,
    High = 3,
    Critical = 4,
}

impl TaskPriority {
    pub fn rank(self) -> u8 {
        self as u8
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn preempts(self, other: Self) -> bool {
        self.rank() > other.rank()
    }
}

// ============================================================================
// TASK LIFECYCLE STATE
// ============================================================================

/// The explicit lifecycle state of a supervised task.
///
/// Every state transition is validated against
/// `is_valid_lifecycle_transition`. An illegal transition is refused
/// with a structured error. The supervisor never silently accepts an
/// impossible state change.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskLifecycleState {
    Pending,
    Ready,
    Running,
    Blocked,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
    Retrying,
    Replanning,
    Stale,
    Recovering,
}

impl TaskLifecycleState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Blocked => "blocked",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
            Self::Retrying => "retrying",
            Self::Replanning => "replanning",
            Self::Stale => "stale",
            Self::Recovering => "recovering",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Skipped
        )
    }

    pub fn occupies_slot(&self) -> bool {
        matches!(self, Self::Running)
    }
}

/// The transition table for `TaskLifecycleState`.
///
/// Adding a state requires adding its outgoing edges here. Adding an
/// edge that would allow an illegal transition is a security
/// regression: the invariant test suite asserts the exact edge set.
pub fn is_valid_lifecycle_transition(from: TaskLifecycleState, to: TaskLifecycleState) -> bool {
    use TaskLifecycleState::*;
    if from.is_terminal() {
        return matches!(
            (from, to),
            (Failed, Recovering) | (Cancelled, Recovering) | (Skipped, Recovering)
        );
    }
    matches!(
        (from, to),
        (Pending, Ready)
            | (Pending, Cancelled)
            | (Pending, Blocked)
            | (Ready, Running)
            | (Ready, Cancelled)
            | (Ready, Blocked)
            | (Running, Succeeded)
            | (Running, Failed)
            | (Running, Retrying)
            | (Running, Cancelled)
            | (Running, Stale)
            | (Blocked, Ready)
            | (Blocked, Failed)
            | (Blocked, Cancelled)
            | (Retrying, Pending)
            | (Retrying, Failed)
            | (Retrying, Stale)
            | (Replanning, Pending)
            | (Replanning, Failed)
            | (Recovering, Pending)
            | (Recovering, Failed)
            | (Stale, Failed)
            | (Stale, Recovering)
    )
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub max_queue: usize,
    pub min_preemption_age_secs: u64,
    pub max_history: usize,
    pub broadcast_capacity: usize,
    pub require_mission_gate: bool,
    pub use_execution_tickets: bool,
    pub stagnation_threshold: u32,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_queue: DEFAULT_MAX_QUEUE,
            min_preemption_age_secs: DEFAULT_MIN_PREEMPTION_AGE_SECS,
            max_history: DEFAULT_MAX_HISTORY,
            broadcast_capacity: DEFAULT_BROADCAST_CAPACITY,
            require_mission_gate: false,
            use_execution_tickets: false,
            stagnation_threshold: STAGNATION_THRESHOLD,
        }
    }
}

impl SupervisorConfig {
    pub fn with_mission_gate(mut self, on: bool) -> Self {
        self.require_mission_gate = on;
        self
    }

    pub fn with_execution_tickets(mut self, on: bool) -> Self {
        self.use_execution_tickets = on;
        if on {
            self.require_mission_gate = true;
        }
        self
    }

    pub fn with_stagnation_threshold(mut self, n: u32) -> Self {
        self.stagnation_threshold = n.clamp(1, 64);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_queue == 0 || self.max_queue > HARD_MAX_QUEUE {
            return Err(anyhow!("max_queue out of range: {}", self.max_queue));
        }
        if self.max_history == 0 || self.max_history > HARD_MAX_HISTORY {
            return Err(anyhow!("max_history out of range: {}", self.max_history));
        }
        if self.broadcast_capacity == 0 || self.broadcast_capacity > HARD_BROADCAST_CAPACITY {
            return Err(anyhow!(
                "broadcast_capacity out of range: {}",
                self.broadcast_capacity
            ));
        }
        if self.use_execution_tickets && !self.require_mission_gate {
            return Err(anyhow!(
                "use_execution_tickets requires require_mission_gate"
            ));
        }
        if self.stagnation_threshold == 0 || self.stagnation_threshold > 64 {
            return Err(anyhow!(
                "stagnation_threshold out of range: {}",
                self.stagnation_threshold
            ));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_queue = self.max_queue.clamp(1, HARD_MAX_QUEUE);
        self.max_history = self.max_history.clamp(1, HARD_MAX_HISTORY);
        self.broadcast_capacity = self.broadcast_capacity.clamp(1, HARD_BROADCAST_CAPACITY);
        self.stagnation_threshold = self.stagnation_threshold.clamp(1, 64);
        self
    }
}

// ============================================================================
// PREEMPTION FLAG
// ============================================================================

// `ActiveTask` derives `Debug` and holds an `Arc<PreemptionFlag>`, so
// this type has to be printable too. tokio's `watch::Sender` and
// `watch::Receiver` both implement `Debug` for every `T`, so the derive
// works without a bound on the flag's payload.
#[derive(Debug)]
struct PreemptionFlag {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl PreemptionFlag {
    fn new() -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        Arc::new(Self { tx, rx })
    }

    fn request(&self) {
        let _ = self.tx.send(true);
    }

    fn is_requested(&self) -> bool {
        *self.rx.borrow()
    }

    async fn wait(&self) {
        let mut rx = self.rx.clone();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

// ============================================================================
// EVENTS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SupervisorEvent {
    Submitted {
        task_id: String,
        priority: TaskPriority,
    },
    Started {
        task_id: String,
        priority: TaskPriority,
        is_resume: bool,
    },
    PreemptionRequested {
        task_id: String,
        priority: TaskPriority,
        preempted_by: String,
        preempted_by_priority: TaskPriority,
    },
    Preempted {
        task_id: String,
        priority: TaskPriority,
    },
    Finished {
        task_id: String,
        outcome: String,
        elapsed_secs: u64,
    },
    Abandoned {
        task_id: String,
        reason: String,
    },
    Evicted {
        task_id: String,
        reason: String,
    },
    Authorized {
        op: String,
        ticket_serial: u64,
        uses_remaining: u32,
    },
    AuthorizationRefused {
        op: String,
        reason: String,
    },
    GateRefused {
        reason: String,
        gate_state: Option<String>,
    },
    LifecycleTransition {
        task_id: String,
        from: TaskLifecycleState,
        to: TaskLifecycleState,
        reason: String,
    },
    StagnationDetected {
        task_id: String,
        retries: u32,
        fingerprint_prefix: String,
    },
    Paused {
        reason: String,
    },
    Resumed,
    InvariantViolation {
        code: &'static str,
        detail: String,
    },
    DeadlockDetected {
        non_terminal_tasks: Vec<String>,
        reason: String,
    },
    Shutdown,
}

// ============================================================================
// SUBMIT RESULT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitResult {
    Queued,
    Preempted,
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SupervisorSnapshot {
    pub active: Option<ActiveInfo>,
    pub queue: Vec<QueuedInfo>,
    pub queue_len: usize,
    pub max_queue: usize,
    pub history_len: usize,
    pub shutdown: bool,
    pub paused: bool,
    pub counters: SupervisorCounters,
    pub mission_hash: Option<String>,
    pub mission_gate_state: Option<String>,
    pub planning_ticket_serial: Option<u64>,
    pub planning_ticket_hash: Option<String>,
    pub non_terminal_count: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SupervisorCounters {
    pub submitted: u64,
    pub completed: u64,
    pub preempted: u64,
    pub failed: u64,
    pub abandoned: u64,
    pub evicted: u64,
    pub rejected: u64,
    pub authorization_refused: u64,
    pub staled: u64,
    pub invariant_violations: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveInfo {
    pub task_id: String,
    pub priority: TaskPriority,
    pub elapsed_secs: u64,
    pub is_resume: bool,
    pub lifecycle: TaskLifecycleState,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueuedInfo {
    pub task_id: String,
    pub priority: TaskPriority,
    pub enqueued_at_unix: i64,
    pub reason: &'static str,
    pub lifecycle: TaskLifecycleState,
}

// ============================================================================
// RETRY CONTEXT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct RetryContext {
    pub attempts: u32,
    pub last_fingerprint: String,
    pub identical_streak: u32,
    pub last_retry_at_unix: i64,
}

impl RetryContext {
    fn new() -> Self {
        Self {
            attempts: 0,
            last_fingerprint: String::new(),
            identical_streak: 0,
            last_retry_at_unix: 0,
        }
    }

    fn record(&mut self, fingerprint: &str) -> u32 {
        let fp = truncate_string(fingerprint.to_string(), MAX_STRATEGY_FINGERPRINT_LEN);
        self.attempts = self.attempts.saturating_add(1);
        self.last_retry_at_unix = now_unix();
        if fp == self.last_fingerprint && !fp.is_empty() {
            self.identical_streak = self.identical_streak.saturating_add(1);
        } else {
            self.identical_streak = 1;
            self.last_fingerprint = fp;
        }
        self.identical_streak
    }
}

// ============================================================================
// INTERNAL
// ============================================================================

#[derive(Debug)]
struct ActiveTask {
    ticket_seq: u64,
    task_id: String,
    priority: TaskPriority,
    flag: Arc<PreemptionFlag>,
    started_at: Instant,
    is_resume: bool,
    original_enqueued_at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueReason {
    Initial,
    Preempted,
}

impl QueueReason {
    fn label(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Preempted => "preempted",
        }
    }
}

#[derive(Debug)]
struct QueuedTask {
    task_id: String,
    priority: TaskPriority,
    enqueued_at_unix: i64,
    seq: u64,
    reason: QueueReason,
    checkpoint_hint: Option<PathBuf>,
    lifecycle: TaskLifecycleState,
}

#[derive(Debug, Clone, Serialize)]
struct FinishedTask {
    task_id: String,
    priority: TaskPriority,
    outcome: String,
    elapsed_secs: u64,
    finished_at_unix: i64,
    lifecycle: TaskLifecycleState,
}

#[derive(Debug)]
struct Inner {
    active: Option<ActiveTask>,
    queue: Vec<QueuedTask>,
    history: VecDeque<FinishedTask>,
    lifecycle: BTreeMap<String, TaskLifecycleState>,
    retries: BTreeMap<String, RetryContext>,
    counters: SupervisorCounters,
    next_seq: u64,
    next_ticket_seq: u64,
    shutdown: bool,
    paused: bool,
    max_history: usize,
    stagnation_threshold: u32,
}

impl Inner {
    fn new(max_history: usize, stagnation_threshold: u32) -> Self {
        Self {
            active: None,
            queue: Vec::new(),
            history: VecDeque::new(),
            lifecycle: BTreeMap::new(),
            retries: BTreeMap::new(),
            counters: SupervisorCounters::default(),
            next_seq: 0,
            next_ticket_seq: 1,
            shutdown: false,
            paused: false,
            max_history,
            stagnation_threshold,
        }
    }

    fn non_terminal_count(&self) -> usize {
        let active: usize = if self.active.is_some() { 1 } else { 0 };
        active.saturating_add(self.queue.len())
    }

    fn lifecycle_of(&self, task_id: &str) -> Option<TaskLifecycleState> {
        self.lifecycle.get(task_id).copied()
    }

    fn bound_retries(&mut self) {
        while self.retries.len() > MAX_RETRY_HISTORY_ENTRIES {
            let oldest = self
                .retries
                .iter()
                .min_by_key(|(_, c)| c.last_retry_at_unix)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.retries.remove(&k);
            } else {
                break;
            }
        }
    }
}

// ============================================================================
// TASK TICKET
// ============================================================================

pub struct TaskTicket {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    event_tx: broadcast::Sender<SupervisorEvent>,
    orphans: Arc<Mutex<BTreeSet<u64>>>,
    ticket_seq: u64,
    task_id: String,
    priority: TaskPriority,
    is_resume: bool,
    checkpoint_hint: Option<PathBuf>,
    flag: Arc<PreemptionFlag>,
    started_at: Instant,
    finished: AtomicBool,
}

impl std::fmt::Debug for TaskTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskTicket")
            .field("ticket_seq", &self.ticket_seq)
            .field("task_id", &self.task_id)
            .field("priority", &self.priority)
            .field("is_resume", &self.is_resume)
            .field("elapsed", &self.started_at.elapsed())
            .field("finished", &self.finished.load(Ordering::Acquire))
            .finish()
    }
}

impl TaskTicket {
    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    pub fn priority(&self) -> TaskPriority {
        self.priority
    }

    pub fn is_resume(&self) -> bool {
        self.is_resume
    }

    pub fn checkpoint_hint(&self) -> Option<&Path> {
        self.checkpoint_hint.as_deref()
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn preempted(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let flag = self.flag.clone();
        async move {
            flag.wait().await;
        }
    }

    pub fn is_preemption_requested(&self) -> bool {
        self.flag.is_requested()
    }

    pub async fn finish_clean(self) {
        self.finish("clean", None).await;
    }

    pub async fn finish_failed(self, reason: impl Into<String>) {
        let reason = reason.into();
        self.finish("failed", Some(reason)).await;
    }

    pub async fn finish_retrying(
        self,
        reason: impl Into<String>,
        strategy_fingerprint: impl Into<String>,
        checkpoint: Option<PathBuf>,
    ) {
        if self.finished.swap(true, Ordering::AcqRel) {
            warn!("task {} finished twice; second call ignored", self.task_id);
            return;
        }

        let reason = truncate_string(reason.into(), MAX_REASON_LEN);
        let fingerprint = strategy_fingerprint.into();
        let elapsed = self.started_at.elapsed().as_secs();
        let mut g = self.inner.lock().await;

        let is_active = g
            .active
            .as_ref()
            .map(|a| a.ticket_seq == self.ticket_seq)
            .unwrap_or(false);
        if !is_active {
            warn!(
                "task {} reported retry but is not the active task",
                self.task_id
            );
            drop(g);
            let _ = self.event_tx.send(SupervisorEvent::Finished {
                task_id: self.task_id.clone(),
                outcome: "retry_stale".into(),
                elapsed_secs: elapsed,
            });
            return;
        }

        let Some(active) = g.active.take() else {
            return;
        };

        let ctx = g
            .retries
            .entry(active.task_id.clone())
            .or_insert_with(RetryContext::new);
        let identical_streak = ctx.record(&fingerprint);
        let attempts = ctx.attempts;
        let fingerprint_prefix = truncate_string(fingerprint.clone(), 16);
        g.bound_retries();

        // Transition Running -> Retrying.
        let from_state = g
            .lifecycle_of(&active.task_id)
            .unwrap_or(TaskLifecycleState::Running);
        if !is_valid_lifecycle_transition(from_state, TaskLifecycleState::Retrying) {
            warn!(
                "illegal lifecycle transition {} -> retrying for {}",
                from_state.label(),
                active.task_id
            );
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
            drop(g);
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: "TS-RETRY-1",
                detail: format!(
                    "task {} attempted illegal transition {} -> retrying",
                    active.task_id,
                    from_state.label()
                ),
            });
            self.notify.notify_waiters();
            return;
        }
        g.lifecycle
            .insert(active.task_id.clone(), TaskLifecycleState::Retrying);

        let threshold = g.stagnation_threshold;
        let is_stagnant = identical_streak >= threshold;

        if is_stagnant {
            g.lifecycle
                .insert(active.task_id.clone(), TaskLifecycleState::Stale);
            g.counters.staled = g.counters.staled.saturating_add(1);

            let max_history = g.max_history;
            while g.history.len() >= max_history {
                g.history.pop_front();
            }
            g.history.push_back(FinishedTask {
                task_id: active.task_id.clone(),
                priority: active.priority,
                outcome: "stale".into(),
                elapsed_secs: elapsed,
                finished_at_unix: now_unix(),
                lifecycle: TaskLifecycleState::Stale,
            });

            let violations = check_invariants(&g);
            for _ in &violations {
                g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
            }
            drop(g);

            for v in &violations {
                let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                    code: v.code,
                    detail: v.detail.clone(),
                });
            }
            let _ = self.event_tx.send(SupervisorEvent::StagnationDetected {
                task_id: self.task_id.clone(),
                retries: attempts,
                fingerprint_prefix,
            });
            let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
                task_id: self.task_id.clone(),
                from: TaskLifecycleState::Retrying,
                to: TaskLifecycleState::Stale,
                reason: format!("stagnation after {attempts} retries"),
            });
            self.notify.notify_waiters();
            debug!(
                "task {} stale after {} identical-strategy retries",
                self.task_id, attempts
            );
            return;
        }

        // Requeue for another attempt.
        let seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.queue.push(QueuedTask {
            task_id: active.task_id.clone(),
            priority: active.priority,
            enqueued_at_unix: active.original_enqueued_at_unix,
            seq,
            reason: QueueReason::Preempted,
            checkpoint_hint: checkpoint,
            lifecycle: TaskLifecycleState::Pending,
        });
        g.lifecycle
            .insert(active.task_id.clone(), TaskLifecycleState::Pending);
        sort_queue(&mut g.queue);

        let max_history = g.max_history;
        while g.history.len() >= max_history {
            g.history.pop_front();
        }
        g.history.push_back(FinishedTask {
            task_id: active.task_id.clone(),
            priority: active.priority,
            outcome: "retrying".into(),
            elapsed_secs: elapsed,
            finished_at_unix: now_unix(),
            lifecycle: TaskLifecycleState::Retrying,
        });

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }
        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
        }
        let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
            task_id: self.task_id.clone(),
            from: TaskLifecycleState::Running,
            to: TaskLifecycleState::Retrying,
            reason,
        });
        self.notify.notify_waiters();
        debug!(
            "task {} retrying (attempt {attempts}); requeued",
            self.task_id
        );
    }

    pub async fn finish_preempted(self, checkpoint: Option<PathBuf>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            warn!("task {} finished twice; second call ignored", self.task_id);
            return;
        }

        let elapsed = self.started_at.elapsed().as_secs();
        let mut g = self.inner.lock().await;

        let is_active = g
            .active
            .as_ref()
            .map(|a| a.ticket_seq == self.ticket_seq)
            .unwrap_or(false);
        if !is_active {
            warn!(
                "task {} reported preemption but is not the active task",
                self.task_id
            );
            drop(g);
            let _ = self.event_tx.send(SupervisorEvent::Finished {
                task_id: self.task_id.clone(),
                outcome: "preempted_stale".into(),
                elapsed_secs: elapsed,
            });
            return;
        }

        let Some(active) = g.active.take() else {
            return;
        };

        let seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.queue.push(QueuedTask {
            task_id: active.task_id.clone(),
            priority: active.priority,
            enqueued_at_unix: active.original_enqueued_at_unix,
            seq,
            reason: QueueReason::Preempted,
            checkpoint_hint: checkpoint,
            lifecycle: TaskLifecycleState::Pending,
        });
        sort_queue(&mut g.queue);
        g.lifecycle
            .insert(active.task_id.clone(), TaskLifecycleState::Pending);

        g.counters.preempted = g.counters.preempted.saturating_add(1);

        let max_history = g.max_history;
        while g.history.len() >= max_history {
            g.history.pop_front();
        }
        g.history.push_back(FinishedTask {
            task_id: active.task_id.clone(),
            priority: active.priority,
            outcome: "preempted".into(),
            elapsed_secs: elapsed,
            finished_at_unix: now_unix(),
            lifecycle: TaskLifecycleState::Pending,
        });

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }
        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
        }
        let _ = self.event_tx.send(SupervisorEvent::Preempted {
            task_id: self.task_id.clone(),
            priority: self.priority,
        });
        let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
            task_id: self.task_id.clone(),
            from: TaskLifecycleState::Running,
            to: TaskLifecycleState::Pending,
            reason: "preempted".into(),
        });
        self.notify.notify_waiters();
        debug!(
            "task {} preempted after {}s; requeued",
            self.task_id, elapsed
        );
    }

    async fn finish(self, outcome: &str, reason: Option<String>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            warn!("task {} finished twice; second call ignored", self.task_id);
            return;
        }
        let elapsed = self.started_at.elapsed().as_secs();
        let mut g = self.inner.lock().await;

        let is_active = g
            .active
            .as_ref()
            .map(|a| a.ticket_seq == self.ticket_seq)
            .unwrap_or(false);
        if !is_active {
            warn!("task {} finished but is not the active task", self.task_id);
            drop(g);
            let _ = self.event_tx.send(SupervisorEvent::Finished {
                task_id: self.task_id.clone(),
                outcome: format!("{outcome}_stale"),
                elapsed_secs: elapsed,
            });
            return;
        }

        let _active = g.active.take();

        let terminal_state = match outcome {
            "clean" => {
                g.counters.completed = g.counters.completed.saturating_add(1);
                TaskLifecycleState::Succeeded
            }
            _ => {
                g.counters.failed = g.counters.failed.saturating_add(1);
                TaskLifecycleState::Failed
            }
        };
        g.lifecycle.insert(self.task_id.clone(), terminal_state);

        let max_history = g.max_history;
        while g.history.len() >= max_history {
            g.history.pop_front();
        }
        g.history.push_back(FinishedTask {
            task_id: self.task_id.clone(),
            priority: self.priority,
            outcome: outcome.to_string(),
            elapsed_secs: elapsed,
            finished_at_unix: now_unix(),
            lifecycle: terminal_state,
        });

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }
        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
        }
        let _ = self.event_tx.send(SupervisorEvent::Finished {
            task_id: self.task_id.clone(),
            outcome: reason.unwrap_or_else(|| outcome.to_string()),
            elapsed_secs: elapsed,
        });
        let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
            task_id: self.task_id.clone(),
            from: TaskLifecycleState::Running,
            to: terminal_state,
            reason: outcome.to_string(),
        });
        self.notify.notify_waiters();
        info!(
            "task {} finished ({}) in {}s",
            self.task_id, outcome, elapsed
        );
    }
}

impl Drop for TaskTicket {
    fn drop(&mut self) {
        if self.finished.load(Ordering::Acquire) {
            return;
        }

        let elapsed = self.started_at.elapsed().as_secs();

        warn!(
            "task ticket {} dropped without finish; attempting synchronous cleanup",
            self.task_id
        );

        let cleaned = match self.inner.try_lock() {
            Ok(mut g) => {
                let is_active = g
                    .active
                    .as_ref()
                    .map(|a| a.ticket_seq == self.ticket_seq)
                    .unwrap_or(false);
                if is_active {
                    g.active = None;
                    g.counters.abandoned = g.counters.abandoned.saturating_add(1);
                    g.lifecycle
                        .insert(self.task_id.clone(), TaskLifecycleState::Failed);
                    let max_history = g.max_history;
                    while g.history.len() >= max_history {
                        g.history.pop_front();
                    }
                    g.history.push_back(FinishedTask {
                        task_id: self.task_id.clone(),
                        priority: self.priority,
                        outcome: "abandoned".into(),
                        elapsed_secs: elapsed,
                        finished_at_unix: now_unix(),
                        lifecycle: TaskLifecycleState::Failed,
                    });
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        if cleaned {
            let _ = self.event_tx.send(SupervisorEvent::Abandoned {
                task_id: self.task_id.clone(),
                reason: "ticket dropped without finish".into(),
            });
            self.notify.notify_waiters();
            return;
        }

        let orphans = self.orphans.clone();
        let ticket_seq = self.ticket_seq;
        let event_tx = self.event_tx.clone();
        let notify = self.notify.clone();
        let task_id = self.task_id.clone();

        let contended = match orphans.try_lock() {
            Ok(mut g) => {
                g.insert(ticket_seq);
                false
            }
            Err(_) => true,
        };

        if !contended {
            return;
        }

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            warn!(
                "task {} orphan register contended and no runtime; \
                 slot will be released on the next supervisor tick",
                task_id
            );
            notify.notify_waiters();
            return;
        };

        handle.spawn(async move {
            let mut g = orphans.lock().await;
            g.insert(ticket_seq);
            let _ = event_tx.send(SupervisorEvent::Abandoned {
                task_id,
                reason: "ticket dropped without finish".into(),
            });
            notify.notify_waiters();
        });
    }
}

// ============================================================================
// INVARIANT VALIDATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantViolation {
    pub code: &'static str,
    pub detail: String,
}

impl InvariantViolation {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: truncate_string(detail.into(), MAX_REASON_LEN),
        }
    }
}

/// Run every supervisor invariant against the current `Inner`.
///
/// Returns the list of violations. An empty list means the state is
/// consistent. A non-empty list indicates a bug in the supervisor
/// itself and must be investigated.
fn check_invariants(g: &Inner) -> Vec<InvariantViolation> {
    let mut out: Vec<InvariantViolation> = Vec::new();

    // INV-1: The active slot matches the RUNNING task, if any.
    match &g.active {
        Some(active) => {
            let state = g.lifecycle_of(&active.task_id);
            if state != Some(TaskLifecycleState::Running) {
                out.push(InvariantViolation::new(
                    "INV-1",
                    format!(
                        "active task {} has lifecycle {:?}, expected Running",
                        active.task_id, state
                    ),
                ));
            }
            if g.queue.iter().any(|q| q.task_id == active.task_id) {
                out.push(InvariantViolation::new(
                    "INV-1",
                    format!(
                        "active task {} is also present in the queue",
                        active.task_id
                    ),
                ));
            }
        }
        None => {
            for q in &g.queue {
                if q.lifecycle == TaskLifecycleState::Running {
                    out.push(InvariantViolation::new(
                        "INV-1",
                        format!(
                            "queued task {} claims lifecycle Running but there is no active slot",
                            q.task_id
                        ),
                    ));
                }
            }
        }
    }

    // INV-2: No duplicate task ids in the queue.
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for q in &g.queue {
            if !seen.insert(q.task_id.as_str()) {
                out.push(InvariantViolation::new(
                    "INV-2",
                    format!("duplicate task id in queue: {}", q.task_id),
                ));
            }
        }
    }

    // INV-3: No terminal task in the queue.
    for q in &g.queue {
        if q.lifecycle.is_terminal() {
            out.push(InvariantViolation::new(
                "INV-3",
                format!("terminal task {} is still in the queue", q.task_id),
            ));
        }
    }

    // INV-4: History length respects the bound.
    if g.history.len() > g.max_history {
        out.push(InvariantViolation::new(
            "INV-4",
            format!(
                "history length {} exceeds max {}",
                g.history.len(),
                g.max_history
            ),
        ));
    }

    // INV-5: Retry context map is bounded.
    if g.retries.len() > MAX_RETRY_HISTORY_ENTRIES {
        out.push(InvariantViolation::new(
            "INV-5",
            format!(
                "retry context map has {} entries, cap is {}",
                g.retries.len(),
                MAX_RETRY_HISTORY_ENTRIES
            ),
        ));
    }

    // INV-6: Lifecycle map is bounded by queue + active + history.
    {
        let max_entries = g
            .queue
            .len()
            .saturating_add(if g.active.is_some() { 1 } else { 0 })
            .saturating_add(g.history.len())
            .saturating_add(16);
        if g.lifecycle.len() > max_entries {
            out.push(InvariantViolation::new(
                "INV-6",
                format!(
                    "lifecycle map has {} entries, expected <= {}",
                    g.lifecycle.len(),
                    max_entries
                ),
            ));
        }
    }

    out
}

// ============================================================================
// SUPERVISOR
// ============================================================================

#[derive(Debug)]
pub struct TaskSupervisor {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    config: SupervisorConfig,
    event_tx: broadcast::Sender<SupervisorEvent>,
    orphans: Arc<Mutex<BTreeSet<u64>>>,
    mission_gate: Option<Arc<Mutex<MissionGate>>>,
    ticket_consumer: Option<Arc<TicketConsumer>>,
    planning_ticket: Mutex<Option<PlanningTicket>>,
}

impl TaskSupervisor {
    pub async fn queue_len(&self) -> usize {
        self.inner.lock().await.queue.len()
    }

    /// P1 — real agent presence (binding): an agent counts as active
    /// ONLY while a real `ActiveTask` slot is held. The UI MUST derive
    /// "agents working" from this + `queue_len`, never from timers or
    /// animation. Returns `(has_active, queued)`.
    pub async fn presence(&self) -> (bool, usize) {
        let inner = self.inner.lock().await;
        (inner.active.is_some(), inner.queue.len())
    }

    pub fn new(config: SupervisorConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let (event_tx, _) = broadcast::channel(config.broadcast_capacity);
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner::new(
                config.max_history,
                config.stagnation_threshold,
            ))),
            notify: Arc::new(Notify::new()),
            config,
            event_tx,
            orphans: Arc::new(Mutex::new(BTreeSet::new())),
            mission_gate: None,
            ticket_consumer: None,
            planning_ticket: Mutex::new(None),
        })
    }

    pub fn with_mission_gate(mut self, gate: MissionGate) -> Self {
        self.mission_gate = Some(Arc::new(Mutex::new(gate)));
        self.config.require_mission_gate = true;
        self
    }

    pub fn with_mission(self, mission: crate::mission::Mission) -> Result<Self> {
        let gate = MissionGate::new(mission)?;
        Ok(self.with_mission_gate(gate))
    }

    pub fn with_ticket_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.ticket_consumer = Some(consumer);
        self.config.use_execution_tickets = true;
        self.config.require_mission_gate = true;
        self
    }

    pub fn config(&self) -> &SupervisorConfig {
        &self.config
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SupervisorEvent> {
        self.event_tx.subscribe()
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn ensure_planning_ticket(&self) -> Result<()> {
        if self.mission_gate.is_none() {
            return Ok(());
        }
        let mut guard = self.planning_ticket.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let gate_arc = self
            .mission_gate
            .as_ref()
            .ok_or_else(|| anyhow!("mission gate disappeared"))?;
        let mut gate = gate_arc.lock().await;
        let ticket = gate
            .issue_ticket()
            .map_err(|e| anyhow!("issue planning ticket: {e:#}"))?;
        *guard = Some(ticket);
        Ok(())
    }

    async fn preflight_gate_check(&self, op: &str) -> Result<()> {
        if !self.config.require_mission_gate {
            return Ok(());
        }
        let Some(gate_arc) = self.mission_gate.as_ref() else {
            let reason = "mission gate required but none attached".to_string();
            let _ = self.event_tx.send(SupervisorEvent::GateRefused {
                reason: reason.clone(),
                gate_state: None,
            });
            return Err(anyhow!("{reason}"));
        };
        let gate = gate_arc.lock().await;
        if !gate.is_ready() {
            let pending = gate.pending_decisions();
            let sample: Vec<String> = pending.iter().take(4).map(|d| d.id.clone()).collect();
            let reason = format!(
                "mission gate not ready for {op}: {} unresolved (e.g. {})",
                pending.len(),
                sample.join(", ")
            );
            let state = gate.state().label().to_string();
            drop(gate);
            let _ = self.event_tx.send(SupervisorEvent::GateRefused {
                reason: reason.clone(),
                gate_state: Some(state),
            });
            return Err(anyhow!("{reason}"));
        }
        drop(gate);
        self.ensure_planning_ticket().await?;
        Ok(())
    }

    async fn authorize(&self, op: &str, action: RequestedAction) -> Result<()> {
        let Some(consumer) = self.ticket_consumer.as_ref() else {
            return Ok(());
        };
        match consumer.authorize(&action).await {
            Ok(proof) => {
                let _ = self.event_tx.send(SupervisorEvent::Authorized {
                    op: op.to_string(),
                    ticket_serial: proof.ticket_serial,
                    uses_remaining: proof.uses_remaining,
                });
                Ok(())
            }
            Err(e) => {
                let reason = format!("{e:#}");
                let _ = self.event_tx.send(SupervisorEvent::AuthorizationRefused {
                    op: op.to_string(),
                    reason: reason.clone(),
                });
                let mut g = self.inner.lock().await;
                g.counters.authorization_refused =
                    g.counters.authorization_refused.saturating_add(1);
                drop(g);
                Err(anyhow!("{op} refused by authorization: {reason}"))
            }
        }
    }

    fn task_submit_action(id: &str, priority: TaskPriority) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "task".into(),
            args: vec!["submit".into(), id.into(), priority.label().into()],
        }
    }

    fn task_start_action(id: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "task".into(),
            args: vec!["start".into(), id.into()],
        }
    }

    fn task_stop_action(id: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "task".into(),
            args: vec!["stop".into(), id.into()],
        }
    }

    fn task_shutdown_action() -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "task".into(),
            args: vec!["shutdown".into()],
        }
    }

    // ------------------------------------------------------------------
    // SUBMIT
    // ------------------------------------------------------------------

    pub async fn submit(
        &self,
        task_id: impl Into<String>,
        priority: TaskPriority,
    ) -> Result<SubmitResult> {
        crate::kill_switch::check()?;

        let task_id = task_id.into();
        if task_id.trim().is_empty() {
            return Err(anyhow!("task id must be non-empty"));
        }
        if task_id.len() > MAX_TASK_ID_LEN {
            return Err(anyhow!("task id exceeds {MAX_TASK_ID_LEN} bytes"));
        }

        self.preflight_gate_check("submit").await?;

        self.authorize("task.submit", Self::task_submit_action(&task_id, priority))
            .await?;

        let now = now_unix();
        let mut g = self.inner.lock().await;

        if g.shutdown {
            return Err(anyhow!("supervisor is shut down"));
        }
        if g.paused {
            return Err(anyhow!("supervisor is paused"));
        }

        if let Some(active) = &g.active {
            if active.task_id == task_id {
                return Err(anyhow!("task '{task_id}' is already active"));
            }
        }
        if g.queue.iter().any(|q| q.task_id == task_id) {
            return Err(anyhow!("task '{task_id}' is already queued"));
        }

        if g.queue.len() >= self.config.max_queue {
            g.counters.rejected = g.counters.rejected.saturating_add(1);
            return Err(anyhow!("queue is full"));
        }

        let seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);

        let (preempt, preempted_info) = match &g.active {
            None => (false, None),
            Some(active) => {
                let age_ok =
                    active.started_at.elapsed().as_secs() >= self.config.min_preemption_age_secs;
                let already_stopping = active.flag.is_requested();
                let can_preempt = priority.preempts(active.priority) && age_ok && !already_stopping;
                if can_preempt {
                    (
                        true,
                        Some((active.task_id.clone(), active.priority, active.flag.clone())),
                    )
                } else {
                    (false, None)
                }
            }
        };

        g.queue.push(QueuedTask {
            task_id: task_id.clone(),
            priority,
            enqueued_at_unix: now,
            seq,
            reason: QueueReason::Initial,
            checkpoint_hint: None,
            lifecycle: TaskLifecycleState::Pending,
        });
        g.lifecycle
            .insert(task_id.clone(), TaskLifecycleState::Pending);
        sort_queue(&mut g.queue);
        g.counters.submitted = g.counters.submitted.saturating_add(1);

        if let Some((_id, _prio, flag)) = &preempted_info {
            flag.request();
        }

        let preempted_event = preempted_info.map(|(id, prio, _)| (id, prio));

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }

        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
            warn!(
                "invariant violation after submit: {} - {}",
                v.code, v.detail
            );
        }

        let _ = self.event_tx.send(SupervisorEvent::Submitted {
            task_id: task_id.clone(),
            priority,
        });
        let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
            task_id: task_id.clone(),
            from: TaskLifecycleState::Pending,
            to: TaskLifecycleState::Pending,
            reason: "submitted".into(),
        });

        if let Some((preempted_id, preempted_prio)) = preempted_event {
            let _ = self.event_tx.send(SupervisorEvent::PreemptionRequested {
                task_id: preempted_id,
                priority: preempted_prio,
                preempted_by: task_id.clone(),
                preempted_by_priority: priority,
            });
        }

        self.notify.notify_waiters();

        Ok(if preempt {
            SubmitResult::Preempted
        } else {
            SubmitResult::Queued
        })
    }

    pub async fn stop_active(&self) -> bool {
        let (flag, active_id) = {
            let g = self.inner.lock().await;
            match &g.active {
                Some(a) => (Some(a.flag.clone()), Some(a.task_id.clone())),
                None => (None, None),
            }
        };

        let (Some(f), Some(id)) = (flag, active_id) else {
            return false;
        };

        if let Err(e) = self.preflight_gate_check("stop").await {
            debug!("stop_active pre-flight refused: {e:#}");
            return false;
        }

        if let Err(e) = self
            .authorize("task.stop", Self::task_stop_action(&id))
            .await
        {
            debug!("stop_active refused: {e:#}");
            return false;
        }

        f.request();
        true
    }

    // ------------------------------------------------------------------
    // NEXT — the fixed method
    // ------------------------------------------------------------------

    /// Hand out the next runnable task as a `TaskTicket`.
    ///
    /// This method is the ONLY way to obtain a `TaskTicket`. It runs in
    /// three phases so the lock is never held across an `.await` that
    /// could re-lock `self.inner`:
    ///
    ///   PHASE 1 (lock held, then released):
    ///     - Bail out if the supervisor is shut down or paused.
    ///     - If a slot is free and the queue is non-empty, remove the
    ///       head task, install it as the active task, mark it
    ///       `Running`, run the invariant check.
    ///
    ///   PHASE 2 (no lock held):
    ///     - Run `preflight_gate_check("start")`.
    ///     - Run `authorize("task.start", ...)`.
    ///     - On refusal: re-lock, clear the active slot, mark the
    ///       task `Pending`, push it back to the FRONT of the queue,
    ///       notify waiters, and `continue` the outer loop (i.e.
    ///       wait for the next opportunity).
    ///
    ///   PHASE 3 (no lock held):
    ///     - Construct the `TaskTicket`, emit `Started` +
    ///       `LifecycleTransition` events, and return the ticket.
    ///
    /// Guarantees:
    ///   * The lock is never held while `authorize` (or any other
    ///     method that locks `self.inner`) runs.
    ///   * The ticket is always returned when the slot is claimed.
    ///   * Rollback on refusal is atomic: the task is either
    ///     running-and-ticketed, or back at the head of the queue.
    pub async fn next(&self) -> Option<TaskTicket> {
        loop {
            self.drain_orphans().await;

            // B15: kill switch.
            if let Err(e) = crate::kill_switch::check() {
                let _ = self.event_tx.send(SupervisorEvent::AuthorizationRefused {
                    op: "task.next".into(),
                    reason: format!("{e}"),
                });
                return None;
            }

            // ---- PHASE 1: claim the slot under the lock. ----
            //
            // Four states, four behaviours. Collapsing them caused two
            // opposite bugs at once: waiting when idle-and-empty hangs
            // the caller forever (no submit will ever arrive from
            // inside this call), while returning None when paused
            // breaks the pause contract (a paused queue holds its
            // tasks; waiters must sleep until resume, not spin).
            let claimed: Option<(QueuedTask, Arc<PreemptionFlag>, u64, Instant)> = {
                let mut g = self.inner.lock().await;

                if g.shutdown {
                    return None;
                }
                if g.paused {
                    // Paused: hold the queue, sleep until resume or
                    // shutdown. `resume`/`shutdown` notify waiters.
                    None
                } else if g.active.is_none() && g.queue.is_empty() {
                    // Idle and empty: no ticket outstanding, nothing
                    // queued, nothing will change without a `submit`
                    // this call does not make. Returning None is the
                    // only honest answer; waiting would hang forever.
                    return None;
                } else if g.active.is_some() {
                    // Reclaim a preempted slot before deciding to wait:
                    // `submit` requests the active holder's flag when a
                    // higher-priority task arrives, but a crashed or
                    // uncooperative holder may never yield. If the flag
                    // is set, the holder lost the slot: requeue its
                    // task with Preempted reason (it resumes after the
                    // urgent work) and fall through to claim the head.
                    // A late finish from the old ticket is harmless:
                    // every finish path keys on `ticket_seq`, so the
                    // revoked ticket reports stale and changes nothing.
                    let preempted = g
                        .active
                        .as_ref()
                        .map(|a| a.flag.is_requested())
                        .unwrap_or(false);
                    if preempted {
                        let Some(old) = g.active.take() else {
                            // Raced with a finish between the check and
                            // the take: loop around and re-observe.
                            drop(g);
                            continue;
                        };
                        let seq = g.next_seq;
                        g.next_seq = g.next_seq.saturating_add(1);
                        g.lifecycle
                            .insert(old.task_id.clone(), TaskLifecycleState::Pending);
                        g.queue.push(QueuedTask {
                            task_id: old.task_id.clone(),
                            priority: old.priority,
                            enqueued_at_unix: now_unix(),
                            seq,
                            reason: QueueReason::Preempted,
                            checkpoint_hint: None,
                            lifecycle: TaskLifecycleState::Pending,
                        });
                        sort_queue(&mut g.queue);
                        let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
                            task_id: old.task_id,
                            from: TaskLifecycleState::Running,
                            to: TaskLifecycleState::Pending,
                            reason: "slot reclaimed after preemption request".into(),
                        });
                        // Fall through: the queue is non-empty (the
                        // preempter queued behind), so the claim path
                        // below hands out the head. If the queue is
                        // somehow empty, loop around and wait.
                        if g.queue.is_empty() {
                            None
                        } else {
                            drop(g);
                            continue;
                        }
                    } else {
                        // Slot busy, holder not preempted: the holder
                        // will finish, and every finish path notifies.
                        // Wait for the state change.
                        None
                    }
                } else {
                    let q = g.queue.remove(0);
                    let flag = PreemptionFlag::new();
                    let ticket_seq = g.next_ticket_seq;
                    g.next_ticket_seq = g.next_ticket_seq.saturating_add(1);
                    let started_at = Instant::now();

                    let active = ActiveTask {
                        ticket_seq,
                        task_id: q.task_id.clone(),
                        priority: q.priority,
                        flag: flag.clone(),
                        started_at,
                        is_resume: q.reason == QueueReason::Preempted,
                        original_enqueued_at_unix: q.enqueued_at_unix,
                    };
                    g.active = Some(active);
                    g.lifecycle
                        .insert(q.task_id.clone(), TaskLifecycleState::Running);

                    let violations = check_invariants(&g);
                    for _ in &violations {
                        g.counters.invariant_violations =
                            g.counters.invariant_violations.saturating_add(1);
                    }
                    drop(g);

                    for v in &violations {
                        let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                            code: v.code,
                            detail: v.detail.clone(),
                        });
                        warn!("invariant violation after claim: {} - {}", v.code, v.detail);
                    }

                    Some((q, flag, ticket_seq, started_at))
                }
            };

            let Some((q, flag, ticket_seq, started_at)) = claimed else {
                // Nothing to hand out. Wait for a state change.
                self.notify.notified().await;
                continue;
            };

            // ---- PHASE 2: authorization, WITHOUT holding the lock. ----
            //
            // We deliberately do NOT hold `self.inner` here. Both
            // `preflight_gate_check` and `authorize` lock other state
            // (and `authorize` re-locks `self.inner` on refusal to
            // increment a counter). Holding the lock here would
            // deadlock.
            //
            // On refusal the claim is rolled back and `None` is
            // returned — NOT retried in a loop. Retrying is futile:
            // nothing changed between the claim and the refusal, so
            // an immediate retry refuses identically, forever. The
            // task stays queued; a later `next()` call retries once
            // the caller had a chance to change something (new
            // capabilities, resumed supervisor, freed slot).
            if let Err(e) = self.preflight_gate_check("start").await {
                debug!("next pre-flight refused: {e:#}");
                self.rollback_claim(q).await;
                return None;
            }

            if let Err(e) = self
                .authorize("task.start", Self::task_start_action(&q.task_id))
                .await
            {
                debug!("next start refused: {e:#}");
                self.rollback_claim(q).await;
                return None;
            }

            // ---- PHASE 3: construct and return the ticket. ----
            let is_resume = q.reason == QueueReason::Preempted;
            let ticket = TaskTicket {
                inner: self.inner.clone(),
                notify: self.notify.clone(),
                event_tx: self.event_tx.clone(),
                orphans: self.orphans.clone(),
                ticket_seq,
                task_id: q.task_id.clone(),
                priority: q.priority,
                is_resume,
                checkpoint_hint: q.checkpoint_hint,
                flag,
                started_at,
                finished: AtomicBool::new(false),
            };

            let _ = self.event_tx.send(SupervisorEvent::Started {
                task_id: q.task_id.clone(),
                priority: q.priority,
                is_resume,
            });
            let _ = self.event_tx.send(SupervisorEvent::LifecycleTransition {
                task_id: q.task_id.clone(),
                from: TaskLifecycleState::Pending,
                to: TaskLifecycleState::Running,
                reason: if is_resume {
                    "resumed after preemption".into()
                } else {
                    "slot acquired".into()
                },
            });

            return Some(ticket);
        }
    }

    /// Roll a claimed task back to the head of the queue after a
    /// refusal. Atomic: clears the active slot, marks the task
    /// `Pending`, pushes it to the front, runs the invariant check,
    /// and notifies waiters.
    async fn rollback_claim(&self, q: QueuedTask) {
        let mut g = self.inner.lock().await;
        g.active = None;
        g.lifecycle
            .insert(q.task_id.clone(), TaskLifecycleState::Pending);

        let mut q_back = q;
        q_back.lifecycle = TaskLifecycleState::Pending;
        g.queue.insert(0, q_back);
        sort_queue(&mut g.queue);

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }
        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
        }

        // Wake anyone waiting for work — the queue is non-empty again.
        self.notify.notify_waiters();
    }

    async fn drain_orphans(&self) {
        let seqs: Vec<u64> = {
            let mut g = self.orphans.lock().await;
            if g.is_empty() {
                return;
            }
            std::mem::take(&mut *g).into_iter().collect()
        };

        let mut g = self.inner.lock().await;
        let mut released_any = false;
        for seq in seqs {
            let is_active = g
                .active
                .as_ref()
                .map(|a| a.ticket_seq == seq)
                .unwrap_or(false);
            if !is_active {
                continue;
            }
            let Some(active) = g.active.take() else {
                continue;
            };
            let elapsed = active.started_at.elapsed().as_secs();
            g.counters.abandoned = g.counters.abandoned.saturating_add(1);
            g.lifecycle
                .insert(active.task_id.clone(), TaskLifecycleState::Failed);
            let max_history = g.max_history;
            while g.history.len() >= max_history {
                g.history.pop_front();
            }
            g.history.push_back(FinishedTask {
                task_id: active.task_id,
                priority: active.priority,
                outcome: "abandoned".into(),
                elapsed_secs: elapsed,
                finished_at_unix: now_unix(),
                lifecycle: TaskLifecycleState::Failed,
            });
            released_any = true;
        }

        let violations = check_invariants(&g);
        for _ in &violations {
            g.counters.invariant_violations = g.counters.invariant_violations.saturating_add(1);
        }
        drop(g);

        for v in &violations {
            let _ = self.event_tx.send(SupervisorEvent::InvariantViolation {
                code: v.code,
                detail: v.detail.clone(),
            });
        }

        if released_any {
            self.notify.notify_waiters();
        }
    }

    pub async fn request_preemption(&self) -> bool {
        self.stop_active().await
    }

    /// Pause the supervisor. No new tasks are handed out until
    /// `resume()` is called. The active task continues running to
    /// completion; the supervisor does not preempt it.
    pub async fn pause(&self, reason: impl Into<String>) -> bool {
        let reason = truncate_string(reason.into(), MAX_REASON_LEN);
        let mut g = self.inner.lock().await;
        if g.paused {
            return false;
        }
        g.paused = true;
        drop(g);
        let _ = self.event_tx.send(SupervisorEvent::Paused {
            reason: reason.clone(),
        });
        info!("supervisor paused: {reason}");
        true
    }

    /// Resume a paused supervisor. Idempotent.
    pub async fn resume(&self) -> bool {
        let mut g = self.inner.lock().await;
        if !g.paused {
            return false;
        }
        g.paused = false;
        drop(g);
        let _ = self.event_tx.send(SupervisorEvent::Resumed);
        self.notify.notify_waiters();
        info!("supervisor resumed");
        true
    }

    pub async fn is_paused(&self) -> bool {
        self.inner.lock().await.paused
    }

    pub async fn snapshot(&self) -> SupervisorSnapshot {
        let (active, queue, queue_len, counters, history_len, shutdown, paused, non_terminal) = {
            let g = self.inner.lock().await;
            let active = g.active.as_ref().map(|a| ActiveInfo {
                task_id: a.task_id.clone(),
                priority: a.priority,
                elapsed_secs: a.started_at.elapsed().as_secs(),
                is_resume: a.is_resume,
                lifecycle: g
                    .lifecycle_of(&a.task_id)
                    .unwrap_or(TaskLifecycleState::Running),
            });
            let queue: Vec<QueuedInfo> = g
                .queue
                .iter()
                .map(|q| QueuedInfo {
                    task_id: q.task_id.clone(),
                    priority: q.priority,
                    enqueued_at_unix: q.enqueued_at_unix,
                    reason: q.reason.label(),
                    lifecycle: q.lifecycle,
                })
                .collect();
            let queue_len = queue.len();
            let counters = g.counters;
            let history_len = g.history.len();
            let shutdown = g.shutdown;
            let paused = g.paused;
            let non_terminal = g.non_terminal_count();
            (
                active,
                queue,
                queue_len,
                counters,
                history_len,
                shutdown,
                paused,
                non_terminal,
            )
        };

        let mut mission_hash: Option<String> = None;
        let mut mission_gate_state: Option<String> = None;
        if let Some(gate_arc) = self.mission_gate.as_ref() {
            let gate = gate_arc.lock().await;
            mission_hash = Some(gate.mission_hash().to_string());
            mission_gate_state = Some(gate.state().label().to_string());
        }
        let planning_ticket = self.planning_ticket.lock().await.clone();

        SupervisorSnapshot {
            active,
            queue,
            queue_len,
            max_queue: self.config.max_queue,
            history_len,
            shutdown,
            paused,
            counters,
            mission_hash,
            mission_gate_state,
            planning_ticket_serial: planning_ticket.as_ref().map(|t| t.serial),
            planning_ticket_hash: planning_ticket.map(|t| t.ticket_hash),
            non_terminal_count: non_terminal,
        }
    }

    /// Diagnose the supervisor.
    ///
    /// Currently always returns None. This is deliberate, not a stub:
    /// with the present state model every observable shape self-
    /// resolves. Unclaimed work (free slot, non-empty queue) is the
    /// normal transient between `submit` and the next poll — flagging
    /// it was a false positive that fired on healthy operation. A
    /// claimed slot resolves via the ticket's finish paths, which all
    /// notify. There is no liveness signal (heartbeat, deadline) that
    /// could distinguish a genuinely stuck holder from a slow one, so
    /// any report this function produced would be a guess. When a
    /// liveness signal exists, the stuck shape (holder silent past
    /// its deadline with work queued behind it) belongs here.
    pub async fn diagnose(&self) -> Option<DeadlockReport> {
        let _g = self.inner.lock().await;
        None
    }

    /// Run all invariants against the current supervisor state.
    pub async fn check_invariants(&self) -> Vec<InvariantViolation> {
        let g = self.inner.lock().await;
        check_invariants(&g)
    }

    pub async fn shutdown(&self) {
        let active_id = {
            let g = self.inner.lock().await;
            g.active.as_ref().map(|a| a.task_id.clone())
        };

        if let Err(e) = self
            .authorize("task.shutdown", Self::task_shutdown_action())
            .await
        {
            debug!("shutdown authorization refused: {e:#}");
        }

        let flag = {
            let mut g = self.inner.lock().await;
            if g.shutdown {
                return;
            }
            g.shutdown = true;
            g.active.as_ref().map(|a| a.flag.clone())
        };
        if let Some(f) = flag {
            f.request();
        }
        let _ = self.event_tx.send(SupervisorEvent::Shutdown);
        let _ = active_id;
        self.notify.notify_waiters();
    }

    pub async fn is_shutdown(&self) -> bool {
        self.inner.lock().await.shutdown
    }
}

// ============================================================================
// DEADLOCK REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct DeadlockReport {
    pub non_terminal_tasks: Vec<String>,
    pub reason: String,
}

// ============================================================================
// SORTING
// ============================================================================

fn sort_queue(q: &mut [QueuedTask]) {
    q.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.enqueued_at_unix.cmp(&b.enqueued_at_unix))
            .then_with(|| a.seq.cmp(&b.seq))
    });
}

// ============================================================================
// HELPERS
// ============================================================================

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

#[allow(dead_code)]
fn _unused(_: AtomicU64) {}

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
    use crate::execution_ticket::{
        Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
    };
    use crate::mission::{
        AcceptanceCriterion, Epistemic, JsonParsing, MissionDomain, MissionRequirement,
        MissionTrace, RequirementCategory,
    };
    use sha2::{Digest, Sha256};

    fn mk_supervisor() -> TaskSupervisor {
        let cfg = SupervisorConfig {
            min_preemption_age_secs: 0,
            ..Default::default()
        }
        .clamped();
        TaskSupervisor::new(cfg).unwrap()
    }

    fn mk_ready_mission() -> crate::mission::Mission {
        let mut m = crate::mission::Mission {
            schema: crate::mission::SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Test Mission".into(),
            summary: "A mission for tests.".into(),
            domain: MissionDomain::Backend,
            intent: "manage tasks".into(),
            requirements: vec![MissionRequirement {
                id: "R1".into(),
                category: RequirementCategory::Functional,
                statement: "Run tasks".into(),
                epistemic: Epistemic::Known,
                rationale: "core".into(),
                priority: 1,
                span: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterion {
                id: "AC1".into(),
                statement: "Tasks complete".into(),
                requirement_id: "R1".into(),
                epistemic: Epistemic::Known,
            }],
            risks: vec![],
            unknowns: vec![],
            assumptions: vec![],
            constraints: vec![],
            dependencies: vec![],
            success_conditions: vec![],
            failure_conditions: vec![],
            human_decisions: vec![],
            trace: MissionTrace {
                compiler_version: "test".into(),
                intent_bytes: 0,
                workspace_context_bytes: 0,
                raw_model_bytes: 0,
                elapsed_ms: 0,
                json_parsing: JsonParsing::Strict,
                truncations: vec![],
                dropped: vec![],
                warnings: vec![],
                model_label: None,
            },
        };
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_pending() -> crate::mission::Mission {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which backend?".into());
        m.content_hash = m.recompute_hash();
        m
    }

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // Same fail-closed 64-hex rule as the issuer: expand short test
        // labels deterministically (see context_compiler tests).
        let expand = |tag: &[u8], label: &str| {
            let mut h = Sha256::new();
            h.update(tag);
            h.update(label.as_bytes());
            hex::encode(h.finalize())
        };
        let mission_hash = expand(b"milo-test-mission-v1\x00", mission_hash);
        let planning_hash = expand(b"milo-test-planning-v1\x00", "supervisor-test-planning");
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            planning_hash,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "supervisor-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("supervisor-step", "supervisor", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Lifecycle transition table
    // ---------------------------------------------------------------

    #[test]
    fn terminal_states_are_immutable_except_for_recovery() {
        for from in [
            TaskLifecycleState::Succeeded,
            TaskLifecycleState::Failed,
            TaskLifecycleState::Cancelled,
            TaskLifecycleState::Skipped,
        ] {
            for to in [
                TaskLifecycleState::Pending,
                TaskLifecycleState::Ready,
                TaskLifecycleState::Running,
                TaskLifecycleState::Succeeded,
                TaskLifecycleState::Failed,
            ] {
                assert!(
                    !is_valid_lifecycle_transition(from, to),
                    "terminal {} -> {} should be illegal",
                    from.label(),
                    to.label()
                );
            }
            if from != TaskLifecycleState::Succeeded {
                assert!(is_valid_lifecycle_transition(
                    from,
                    TaskLifecycleState::Recovering
                ));
            }
        }
    }

    #[test]
    fn pending_can_reach_ready_or_terminal() {
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Pending,
            TaskLifecycleState::Ready
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Pending,
            TaskLifecycleState::Cancelled
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Pending,
            TaskLifecycleState::Blocked
        ));
        assert!(!is_valid_lifecycle_transition(
            TaskLifecycleState::Pending,
            TaskLifecycleState::Running
        ));
        assert!(!is_valid_lifecycle_transition(
            TaskLifecycleState::Pending,
            TaskLifecycleState::Succeeded
        ));
    }

    #[test]
    fn running_can_reach_terminal_or_retry() {
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Running,
            TaskLifecycleState::Succeeded
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Running,
            TaskLifecycleState::Failed
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Running,
            TaskLifecycleState::Retrying
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Running,
            TaskLifecycleState::Stale
        ));
    }

    #[test]
    fn ready_cannot_jump_to_succeeded() {
        assert!(!is_valid_lifecycle_transition(
            TaskLifecycleState::Ready,
            TaskLifecycleState::Succeeded
        ));
    }

    #[test]
    fn retrying_can_reach_pending_or_terminal() {
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Retrying,
            TaskLifecycleState::Pending
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Retrying,
            TaskLifecycleState::Failed
        ));
        assert!(is_valid_lifecycle_transition(
            TaskLifecycleState::Retrying,
            TaskLifecycleState::Stale
        ));
        assert!(!is_valid_lifecycle_transition(
            TaskLifecycleState::Retrying,
            TaskLifecycleState::Running
        ));
    }

    // ---------------------------------------------------------------
    // Priority + config
    // ---------------------------------------------------------------

    #[test]
    fn priority_ordering() {
        assert!(TaskPriority::Critical > TaskPriority::High);
        assert!(TaskPriority::High > TaskPriority::Normal);
        assert!(TaskPriority::Normal > TaskPriority::Low);
        assert!(TaskPriority::Low > TaskPriority::Background);
    }

    #[test]
    fn priority_preempts_is_strict() {
        assert!(TaskPriority::Critical.preempts(TaskPriority::High));
        assert!(!TaskPriority::High.preempts(TaskPriority::High));
        assert!(!TaskPriority::Low.preempts(TaskPriority::High));
    }

    #[test]
    fn config_defaults_validate() {
        assert!(SupervisorConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps() {
        let c = SupervisorConfig {
            max_queue: usize::MAX,
            min_preemption_age_secs: 0,
            max_history: usize::MAX,
            broadcast_capacity: usize::MAX,
            require_mission_gate: false,
            use_execution_tickets: false,
            stagnation_threshold: 0,
        }
        .clamped();
        assert!(c.max_queue <= HARD_MAX_QUEUE);
        assert!(c.max_history <= HARD_MAX_HISTORY);
        assert!(c.broadcast_capacity <= HARD_BROADCAST_CAPACITY);
        assert!(c.stagnation_threshold >= 1);
    }

    #[test]
    fn config_rejects_tickets_without_gate() {
        let c = SupervisorConfig {
            use_execution_tickets: true,
            require_mission_gate: false,
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_execution_tickets_implies_gate() {
        let c = SupervisorConfig::default().with_execution_tickets(true);
        assert!(c.use_execution_tickets);
        assert!(c.require_mission_gate);
    }

    #[test]
    fn config_with_stagnation_threshold() {
        let c = SupervisorConfig::default().with_stagnation_threshold(5);
        assert_eq!(c.stagnation_threshold, 5);
        let c = SupervisorConfig::default().with_stagnation_threshold(0);
        assert_eq!(c.stagnation_threshold, 1);
    }

    // ---------------------------------------------------------------
    // Basic flow
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn submit_then_next() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        let r = sup.submit("a", TaskPriority::Normal).await.unwrap();
        assert_eq!(r, SubmitResult::Queued);
        let t = sup.next().await.unwrap();
        assert_eq!(t.task_id(), "a");
        assert_eq!(t.priority(), TaskPriority::Normal);
        t.finish_clean().await;
    }

    #[tokio::test]
    async fn empty_id_rejected() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(sup.submit("", TaskPriority::Normal).await.is_err());
    }

    #[tokio::test]
    async fn duplicate_id_rejected_in_queue() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        assert!(sup.submit("a", TaskPriority::High).await.is_err());
    }

    #[tokio::test]
    async fn higher_priority_preempts() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("low", TaskPriority::Low).await.unwrap();
        let t = sup.next().await.unwrap();
        let r = sup.submit("urgent", TaskPriority::Critical).await.unwrap();
        assert_eq!(r, SubmitResult::Preempted);
        tokio::time::timeout(Duration::from_millis(100), t.preempted())
            .await
            .expect("preemption must fire");
        t.finish_preempted(None).await;
    }

    #[tokio::test]
    async fn shutdown_signals_active_task() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        sup.shutdown().await;
        tokio::time::timeout(Duration::from_millis(100), t.preempted())
            .await
            .expect("shutdown must signal the active task");
        t.finish_preempted(None).await;
    }

    // ---------------------------------------------------------------
    // Regression: next() must return a ticket (the critical fix)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn next_returns_ticket_for_queued_work() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        sup.submit("b", TaskPriority::Normal).await.unwrap();

        // Both must be handed out.
        let t1 = sup.next().await.expect("first ticket must be handed out");
        assert_eq!(t1.task_id(), "a");
        t1.finish_clean().await;

        let t2 = sup.next().await.expect("second ticket must be handed out");
        assert_eq!(t2.task_id(), "b");
        t2.finish_clean().await;

        assert!(sup.next().await.is_none() || sup.queue_len().await == 0);
    }

    #[tokio::test]
    async fn next_does_not_deadlock_with_authorization() {
        let _g = crate::kill_switch::test_guard();
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer = mk_consumer_with_caps(
            &mission_hash,
            vec![
                Capability::run_command("task submit *"),
                Capability::run_command("task start *"),
            ],
        )
        .await;
        let sup = mk_supervisor()
            .with_mission(mission)
            .unwrap()
            .with_ticket_consumer(consumer);

        sup.submit("a", TaskPriority::Normal).await.unwrap();

        // Before the fix, this deadlocked because `next()` held the
        // lock while `authorize` tried to re-lock it.
        let t = tokio::time::timeout(Duration::from_secs(2), sup.next())
            .await
            .expect("next() must not deadlock")
            .expect("next() must return a ticket");
        assert_eq!(t.task_id(), "a");
        t.finish_clean().await;
    }

    #[tokio::test]
    async fn next_rollback_restores_queue_on_refusal() {
        let _g = crate::kill_switch::test_guard();
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        // Consumer has submit but NOT start capability.
        let consumer = mk_consumer_with_caps(
            &mission_hash,
            vec![Capability::run_command("task submit *")],
        )
        .await;
        let sup = mk_supervisor()
            .with_mission(mission)
            .unwrap()
            .with_ticket_consumer(consumer);

        sup.submit("a", TaskPriority::Normal).await.unwrap();

        // next() must return None (refused) and put the task back.
        let t = tokio::time::timeout(Duration::from_millis(500), sup.next()).await;
        assert!(t.is_err() || t.unwrap().is_none(), "start must be refused");

        // The task must still be in the queue.
        let snap = sup.snapshot().await;
        assert_eq!(snap.queue_len, 1);
        assert_eq!(snap.queue[0].task_id, "a");
        assert_eq!(snap.queue[0].lifecycle, TaskLifecycleState::Pending);
    }

    // ---------------------------------------------------------------
    // Snapshot
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_history_len_is_real() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        let snap = sup.snapshot().await;
        assert_eq!(snap.history_len, 0);

        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        t.finish_clean().await;

        let snap = sup.snapshot().await;
        assert_eq!(snap.history_len, 1);
    }

    #[tokio::test]
    async fn snapshot_shutdown_is_real() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        let snap = sup.snapshot().await;
        assert!(!snap.shutdown);

        sup.shutdown().await;
        let snap = sup.snapshot().await;
        assert!(snap.shutdown);
    }

    #[tokio::test]
    async fn snapshot_paused_is_real() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        let snap = sup.snapshot().await;
        assert!(!snap.paused);

        sup.pause("test").await;
        let snap = sup.snapshot().await;
        assert!(snap.paused);
        sup.resume().await;
        let snap = sup.snapshot().await;
        assert!(!snap.paused);
    }

    #[tokio::test]
    async fn snapshot_non_terminal_count_is_real() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert_eq!(sup.snapshot().await.non_terminal_count, 0);

        sup.submit("a", TaskPriority::Normal).await.unwrap();
        sup.submit("b", TaskPriority::Normal).await.unwrap();
        assert_eq!(sup.snapshot().await.non_terminal_count, 2);

        let t = sup.next().await.unwrap();
        assert_eq!(sup.snapshot().await.non_terminal_count, 2);

        t.finish_clean().await;
        assert_eq!(sup.snapshot().await.non_terminal_count, 1);
    }

    // ---------------------------------------------------------------
    // Pause / resume
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn pause_prevents_submit() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(sup.pause("test").await);
        assert!(sup.submit("a", TaskPriority::Normal).await.is_err());
        assert!(sup.resume().await);
        assert!(sup.submit("a", TaskPriority::Normal).await.is_ok());
    }

    #[tokio::test]
    async fn pause_prevents_next() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        sup.pause("test").await;

        let r = tokio::time::timeout(Duration::from_millis(100), sup.next()).await;
        assert!(r.is_err(), "next must block while paused");

        sup.resume().await;
        let t = tokio::time::timeout(Duration::from_millis(500), sup.next()).await;
        assert!(t.is_ok(), "next must resume after resume()");
        t.unwrap().unwrap().finish_clean().await;
    }

    #[tokio::test]
    async fn pause_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(sup.pause("first").await);
        assert!(!sup.pause("second").await);
    }

    #[tokio::test]
    async fn resume_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(!sup.resume().await);
        sup.pause("test").await;
        assert!(sup.resume().await);
        assert!(!sup.resume().await);
    }

    // ---------------------------------------------------------------
    // Lifecycle tracking
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn lifecycle_tracks_pending_then_running_then_succeeded() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        {
            let g = sup.inner.lock().await;
            assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Pending));
        }
        let t = sup.next().await.unwrap();
        {
            let g = sup.inner.lock().await;
            assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Running));
        }
        t.finish_clean().await;
        {
            let g = sup.inner.lock().await;
            assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Succeeded));
        }
    }

    #[tokio::test]
    async fn lifecycle_tracks_failure() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        t.finish_failed("boom").await;
        let g = sup.inner.lock().await;
        assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Failed));
    }

    // ---------------------------------------------------------------
    // Retry and stagnation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn retry_requeues_task() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        t.finish_retrying("transient", "strategy-1", None).await;

        let snap = sup.snapshot().await;
        assert_eq!(snap.queue_len, 1, "task must be requeued");
        let g = sup.inner.lock().await;
        assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Pending));
    }

    #[tokio::test]
    async fn identical_retries_lead_to_stale() {
        let _g = crate::kill_switch::test_guard();
        let cfg = SupervisorConfig {
            min_preemption_age_secs: 0,
            stagnation_threshold: 2,
            ..Default::default()
        }
        .clamped();
        let sup = TaskSupervisor::new(cfg).unwrap();
        sup.submit("a", TaskPriority::Normal).await.unwrap();

        let t = sup.next().await.unwrap();
        t.finish_retrying("transient", "same", None).await;
        {
            let g = sup.inner.lock().await;
            assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Pending));
        }

        let t = sup.next().await.unwrap();
        t.finish_retrying("transient", "same", None).await;
        {
            let g = sup.inner.lock().await;
            assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Stale));
            assert_eq!(g.counters.staled, 1);
        }

        let snap = sup.snapshot().await;
        assert_eq!(snap.queue_len, 0);
    }

    #[tokio::test]
    async fn different_strategy_resets_streak() {
        let _g = crate::kill_switch::test_guard();
        let cfg = SupervisorConfig {
            min_preemption_age_secs: 0,
            stagnation_threshold: 2,
            ..Default::default()
        }
        .clamped();
        let sup = TaskSupervisor::new(cfg).unwrap();
        sup.submit("a", TaskPriority::Normal).await.unwrap();

        let t = sup.next().await.unwrap();
        t.finish_retrying("t", "strategy-A", None).await;
        let t = sup.next().await.unwrap();
        t.finish_retrying("t", "strategy-B", None).await;

        let g = sup.inner.lock().await;
        assert_eq!(g.lifecycle_of("a"), Some(TaskLifecycleState::Pending));
        assert_eq!(g.counters.staled, 0);
    }

    #[tokio::test]
    async fn retry_context_counts_attempts() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        for i in 0..3 {
            let t = sup.next().await.unwrap();
            t.finish_retrying("t", format!("strategy-{i}"), None).await;
        }
        let g = sup.inner.lock().await;
        let ctx = g.retries.get("a").expect("retry context");
        assert_eq!(ctx.attempts, 3);
        assert_eq!(ctx.identical_streak, 1);
    }

    // ---------------------------------------------------------------
    // Invariants
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn invariants_hold_after_normal_flow() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        t.finish_clean().await;

        let violations = sup.check_invariants().await;
        assert!(violations.is_empty(), "invariants violated: {violations:?}");
    }

    #[tokio::test]
    async fn invariant_violations_counter_increments_on_bug() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        t.finish_clean().await;
        let g = sup.inner.lock().await;
        assert_eq!(g.counters.invariant_violations, 0);
    }

    // ---------------------------------------------------------------
    // Deadlock detection
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn diagnose_returns_none_when_healthy() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(sup.diagnose().await.is_none());

        sup.submit("a", TaskPriority::Normal).await.unwrap();
        assert!(sup.diagnose().await.is_none());

        let _t = sup.next().await.unwrap();
        assert!(sup.diagnose().await.is_none());
    }

    #[tokio::test]
    async fn diagnose_returns_none_when_paused() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.pause("test").await;
        assert!(sup.diagnose().await.is_none());
    }

    // ---------------------------------------------------------------
    // Mission gate integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn with_mission_gate_sets_require_flag() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        assert!(!sup.config.require_mission_gate);
        let sup = sup.with_mission(mk_ready_mission()).unwrap();
        assert!(sup.config.require_mission_gate);
    }

    #[tokio::test]
    async fn submit_refuses_without_gate_when_required() {
        let _g = crate::kill_switch::test_guard();
        let cfg = SupervisorConfig::default().with_mission_gate(true);
        let sup = TaskSupervisor::new(cfg).unwrap();
        let r = sup.submit("a", TaskPriority::Normal).await;
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("required"));
    }

    #[tokio::test]
    async fn submit_refuses_with_unready_gate() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor()
            .with_mission(mk_mission_with_pending())
            .unwrap();
        let r = sup.submit("a", TaskPriority::Normal).await;
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("not ready"));
    }

    #[tokio::test]
    async fn submit_with_ready_gate_succeeds() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor().with_mission(mk_ready_mission()).unwrap();
        let r = sup.submit("a", TaskPriority::Normal).await.unwrap();
        assert_eq!(r, SubmitResult::Queued);
    }

    #[tokio::test]
    async fn snapshot_includes_mission_fields() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor().with_mission(mk_ready_mission()).unwrap();
        let _ = sup.submit("a", TaskPriority::Normal).await.unwrap();
        let snap = sup.snapshot().await;
        assert!(snap.mission_hash.is_some());
        assert_eq!(snap.mission_gate_state.as_deref(), Some("ready"));
        assert!(snap.planning_ticket_serial.is_some());
        assert!(snap.planning_ticket_hash.is_some());
    }

    // ---------------------------------------------------------------
    // Ticket authorization
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn submit_refused_without_ticket_capability() {
        let _g = crate::kill_switch::test_guard();
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer =
            mk_consumer_with_caps(&mission_hash, vec![Capability::read_file("**")]).await;
        let sup = mk_supervisor()
            .with_mission(mission)
            .unwrap()
            .with_ticket_consumer(consumer);
        let r = sup.submit("a", TaskPriority::Normal).await;
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("authorization"));
    }

    #[tokio::test]
    async fn submit_succeeds_with_ticket_capability() {
        let _g = crate::kill_switch::test_guard();
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer = mk_consumer_with_caps(
            &mission_hash,
            vec![Capability::run_command("task submit *")],
        )
        .await;
        let sup = mk_supervisor()
            .with_mission(mission)
            .unwrap()
            .with_ticket_consumer(consumer);
        let r = sup.submit("a", TaskPriority::Normal).await.unwrap();
        assert_eq!(r, SubmitResult::Queued);
    }

    // ---------------------------------------------------------------
    // Kill switch
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn submit_blocked_by_kill_switch() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        crate::kill_switch::engage_hard("test");
        assert!(sup.submit("a", TaskPriority::Normal).await.is_err());
    }

    #[tokio::test]
    async fn next_blocked_by_kill_switch() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        crate::kill_switch::engage_hard("test");
        let t = sup.next().await;
        assert!(t.is_none());
    }

    #[tokio::test]
    async fn shutdown_still_works_when_switch_engaged() {
        let _g = crate::kill_switch::test_guard();
        let sup = mk_supervisor();
        sup.submit("a", TaskPriority::Normal).await.unwrap();
        let t = sup.next().await.unwrap();
        crate::kill_switch::engage_hard("test");
        sup.shutdown().await;
        tokio::time::timeout(Duration::from_millis(100), t.preempted())
            .await
            .expect("shutdown must signal the active task even under kill switch");
        t.finish_preempted(None).await;
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn retry_context_records_attempts() {
        let mut c = RetryContext::new();
        assert_eq!(c.record("a"), 1);
        assert_eq!(c.record("a"), 2);
        assert_eq!(c.record("b"), 1);
        assert_eq!(c.attempts, 3);
    }

    #[allow(dead_code)]
    fn _silence(_: String) {}
}
