// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Agent Timeline.
//
// A structured, subscribable event stream that mirrors the lifecycle of
// an agent run. It is the UI-facing companion to the internal
// `AgentEvent` channel: where `AgentEvent` is a low-level tick,
// `TimelineEvent` is a milestone with phase, severity, and a details
// map a renderer can consume without further interpretation.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded (MAX_EVENTS).
//   4. All strings are byte-capped.
//   5. Event ids are monotonic within a timeline instance.
//   6. `snapshot()` returns a stable, sorted-by-id copy.
//   7. Subscribers use `tokio::sync::broadcast`; slow subscribers lose
//      old events rather than blocking producers.
//   8. Persistence is atomic (tmp + rename) and versioned.
//   9. Rendering is deterministic. The same event stream produces the
//      same text on every render.
//
// The timeline is the source of truth for what happened during a run.
// It is not a log: it is a curated stream of milestones.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

use crate::agent::AgentEvent;
use crate::task_state::TaskState;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum events retained in the ring buffer.
pub const MAX_EVENTS: usize = 8_192;

/// Maximum live subscribers. Beyond this, `subscribe()` returns an
/// error so a runaway caller cannot exhaust file descriptors.
pub const MAX_SUBSCRIBERS: usize = 64;

/// Broadcast channel capacity per subscriber. Slow subscribers lose
/// old events rather than blocking producers.
pub const BROADCAST_CAPACITY: usize = 512;

/// Maximum length of a summary string.
pub const MAX_SUMMARY_LEN: usize = 512;

/// Maximum length of a details value.
pub const MAX_DETAIL_VALUE_LEN: usize = 512;

/// Maximum number of details keys per event.
pub const MAX_DETAILS_KEYS: usize = 32;

/// Maximum number of tags per event.
pub const MAX_TAGS: usize = 16;

/// Maximum length of a tag string.
pub const MAX_TAG_LEN: usize = 64;

/// Maximum size of a rendered timeline for a single `render()` call.
pub const MAX_RENDER_BYTES: usize = 256 * 1024;

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Routine progress.
    Info,
    /// Notable but expected.
    Notice,
    /// Warning: the run is still proceeding.
    Warn,
    /// Error: something went wrong.
    Error,
    /// Critical: the run must stop or has failed hard.
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::Info => "·",
            Self::Notice => "▪",
            Self::Warn => "▲",
            Self::Error => "✖",
            Self::Critical => "⚠",
        }
    }

    pub fn is_problem(&self) -> bool {
        matches!(self, Self::Warn | Self::Error | Self::Critical)
    }
}

// ============================================================================
// PHASE (alias for TaskState to keep the timeline self-describing)
// ============================================================================

pub type Phase = TaskState;

// ============================================================================
// EVENT KIND
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimelineEventKind {
    // ---- Task lifecycle ----
    TaskCreated {
        task_id: String,
        goal: String,
    },
    TaskStarted {
        task_id: String,
    },
    TaskCompleted {
        task_id: String,
    },
    TaskFailed {
        task_id: String,
        reason: String,
    },
    TaskPaused {
        task_id: String,
        reason: String,
    },
    TaskResumed {
        task_id: String,
    },
    TaskRolledBack {
        task_id: String,
        reason: String,
    },
    TaskBudgetWarning {
        fraction: f32,
        dimension: String,
    },
    TaskBudgetExhausted {
        dimension: String,
    },

    // ---- Phase transitions ----
    PhaseEntered {
        phase: String,
    },
    PhaseExited {
        phase: String,
    },

    // ---- Plan ----
    PlanProposed {
        steps: usize,
        goal: String,
    },
    PlanAccepted,
    PlanRejected {
        reason: String,
    },
    PlanGraphProposed {
        tasks: usize,
        goal: String,
    },
    PlanGraphAccepted,

    // ---- Actions ----
    ActionStarted {
        tool: String,
        preview: String,
    },
    ActionCompleted {
        tool: String,
        ok: bool,
        output_preview: String,
    },
    CacheHit {
        tool: String,
        preview: String,
    },
    Prefetch {
        cached: usize,
    },
    MemoryInjected {
        user: usize,
        project: usize,
        session: usize,
    },
    ContextCompacted {
        tokens_before: usize,
        tokens_after: usize,
    },

    // ---- Filesystem / Diff ----
    DiffProduced {
        path: String,
        lines_added: usize,
        lines_removed: usize,
    },
    FileWritten {
        path: String,
    },
    FileDeleted {
        path: String,
    },

    // ---- Tests ----
    TestStarted {
        scope: Option<String>,
    },
    TestPassed {
        summary: String,
    },
    TestFailed {
        summary: String,
    },

    // ---- Diagnostics ----
    Diagnostics {
        file: String,
        count: usize,
    },

    // ---- Debug / Repair ----
    DebuggingStarted {
        failure_category: String,
    },
    RepairIteration {
        iteration: u32,
        score: f32,
        delta: f32,
    },
    RepairConverged,
    RepairStalled {
        iterations: u32,
    },

    // ---- Security ----
    SecurityReviewStarted {
        findings: usize,
    },
    SecurityReviewBlocked {
        summary: String,
        findings: usize,
    },
    SecurityReviewPassed,
    CapabilityDenied {
        tool: String,
        requirement: String,
    },
    ScopeBlocked {
        tool: String,
        reason: String,
    },
    InvariantViolated {
        violations: usize,
        rolled_back: usize,
    },

    // ---- Verification ----
    VerificationStarted,
    VerificationPassed,
    VerificationFailed {
        reason: String,
    },
    EvidenceClaim {
        claim: String,
        status: String,
        confidence: f32,
    },

    // ---- Graph mode ----
    GraphTaskStarted {
        id: String,
        index: usize,
        total: usize,
    },
    GraphTaskDone {
        id: String,
        ok: bool,
    },
    GraphComplete {
        completed: usize,
        total: usize,
    },

    // ---- Model routing ----
    ModelRouted {
        tier: String,
        provider: String,
    },
    ProviderHealth {
        healthy: bool,
        provider: String,
    },

    // ---- Roles / Orchestrator ----
    RoleStarted {
        role: String,
        index: usize,
        total: usize,
    },
    RoleFinished {
        role: String,
        index: usize,
        total: usize,
    },
    RoleRejected {
        role: String,
        reason: String,
    },

    // ---- Errors ----
    Error {
        message: String,
    },
    Warning {
        message: String,
    },

    // ---- Custom (for extensions / tests) ----
    Custom {
        label: String,
        note: String,
    },
}

impl TimelineEventKind {
    /// Short, stable category label used for filtering and grouping.
    pub fn category(&self) -> &'static str {
        use TimelineEventKind::*;
        match self {
            TaskCreated { .. }
            | TaskStarted { .. }
            | TaskCompleted { .. }
            | TaskFailed { .. }
            | TaskPaused { .. }
            | TaskResumed { .. }
            | TaskRolledBack { .. }
            | TaskBudgetWarning { .. }
            | TaskBudgetExhausted { .. } => "task",
            PhaseEntered { .. } | PhaseExited { .. } => "phase",
            PlanProposed { .. }
            | PlanAccepted
            | PlanRejected { .. }
            | PlanGraphProposed { .. }
            | PlanGraphAccepted => "plan",
            ActionStarted { .. }
            | ActionCompleted { .. }
            | CacheHit { .. }
            | Prefetch { .. }
            | MemoryInjected { .. }
            | ContextCompacted { .. } => "action",
            DiffProduced { .. } | FileWritten { .. } | FileDeleted { .. } => "filesystem",
            TestStarted { .. } | TestPassed { .. } | TestFailed { .. } => "test",
            Diagnostics { .. } => "diagnostics",
            DebuggingStarted { .. }
            | RepairIteration { .. }
            | RepairConverged
            | RepairStalled { .. } => "repair",
            SecurityReviewStarted { .. }
            | SecurityReviewBlocked { .. }
            | SecurityReviewPassed
            | CapabilityDenied { .. }
            | ScopeBlocked { .. }
            | InvariantViolated { .. } => "security",
            VerificationStarted
            | VerificationPassed
            | VerificationFailed { .. }
            | EvidenceClaim { .. } => "verification",
            GraphTaskStarted { .. } | GraphTaskDone { .. } | GraphComplete { .. } => "graph",
            ModelRouted { .. } | ProviderHealth { .. } => "routing",
            RoleStarted { .. } | RoleFinished { .. } | RoleRejected { .. } => "role",
            Error { .. } | Warning { .. } => "diagnostic",
            Custom { .. } => "custom",
        }
    }

    /// Default severity for this kind.
    pub fn default_severity(&self) -> Severity {
        use TimelineEventKind::*;
        match self {
            Error { .. } | TaskFailed { .. } => Severity::Error,
            TaskBudgetExhausted { .. }
            | SecurityReviewBlocked { .. }
            | InvariantViolated { .. }
            | VerificationFailed { .. }
            | RoleRejected { .. }
            | TaskRolledBack { .. } => Severity::Critical,
            Warning { .. }
            | TaskBudgetWarning { .. }
            | TestFailed { .. }
            | CapabilityDenied { .. }
            | ScopeBlocked { .. }
            | RepairStalled { .. } => Severity::Warn,
            PlanRejected { .. }
            | PlanAccepted
            | PlanProposed { .. }
            | PlanGraphProposed { .. }
            | SecurityReviewStarted { .. }
            | Diagnostics { .. } => Severity::Notice,
            TaskCreated { .. }
            | TaskStarted { .. }
            | TaskCompleted { .. }
            | TaskPaused { .. }
            | TaskResumed { .. }
            | PhaseEntered { .. }
            | PhaseExited { .. }
            | PlanGraphAccepted
            | ActionStarted { .. }
            | ActionCompleted { .. }
            | CacheHit { .. }
            | Prefetch { .. }
            | MemoryInjected { .. }
            | ContextCompacted { .. }
            | DiffProduced { .. }
            | FileWritten { .. }
            | FileDeleted { .. }
            | TestStarted { .. }
            | TestPassed { .. }
            | DebuggingStarted { .. }
            | RepairIteration { .. }
            | RepairConverged
            | SecurityReviewPassed
            | VerificationStarted
            | VerificationPassed
            | EvidenceClaim { .. }
            | GraphTaskStarted { .. }
            | GraphTaskDone { .. }
            | GraphComplete { .. }
            | ModelRouted { .. }
            | ProviderHealth { .. }
            | RoleStarted { .. }
            | RoleFinished { .. }
            | Custom { .. } => Severity::Info,
        }
    }

    /// A short one-line summary for the event.
    pub fn summarize(&self) -> String {
        use TimelineEventKind::*;
        match self {
            TaskCreated { task_id, goal } => {
                format!("task {task_id} created: {goal}")
            }
            TaskStarted { task_id } => format!("task {task_id} started"),
            TaskCompleted { task_id } => format!("task {task_id} completed"),
            TaskFailed { task_id, reason } => {
                format!("task {task_id} failed: {reason}")
            }
            TaskPaused { task_id, reason } => {
                format!("task {task_id} paused: {reason}")
            }
            TaskResumed { task_id } => format!("task {task_id} resumed"),
            TaskRolledBack { task_id, reason } => {
                format!("task {task_id} rolled back: {reason}")
            }
            TaskBudgetWarning {
                fraction,
                dimension,
            } => {
                format!("budget warning: {:.0}% on {dimension}", fraction * 100.0)
            }
            TaskBudgetExhausted { dimension } => {
                format!("budget exhausted on {dimension}")
            }
            PhaseEntered { phase } => format!("enter {phase}"),
            PhaseExited { phase } => format!("exit {phase}"),
            PlanProposed { steps, goal } => {
                format!("plan proposed: {steps} steps — {goal}")
            }
            PlanAccepted => "plan accepted".into(),
            PlanRejected { reason } => format!("plan rejected: {reason}"),
            PlanGraphProposed { tasks, goal } => {
                format!("task graph proposed: {tasks} tasks — {goal}")
            }
            PlanGraphAccepted => "task graph accepted".into(),
            ActionStarted { tool, preview } => {
                format!("{tool}: {preview}")
            }
            ActionCompleted {
                tool,
                ok,
                output_preview,
            } => {
                format!(
                    "{} {tool}: {output_preview}",
                    if *ok { "ok" } else { "fail" }
                )
            }
            CacheHit { tool, preview } => format!("cache hit {tool}: {preview}"),
            Prefetch { cached } => format!("prefetched {cached} file(s)"),
            MemoryInjected {
                user,
                project,
                session,
            } => {
                format!("memory injected: user={user} project={project} session={session}")
            }
            ContextCompacted {
                tokens_before,
                tokens_after,
            } => {
                format!("context compacted: {tokens_before} → {tokens_after} tokens")
            }
            DiffProduced {
                path,
                lines_added,
                lines_removed,
            } => {
                format!("diff {path}: +{lines_added} -{lines_removed}")
            }
            FileWritten { path } => format!("wrote {path}"),
            FileDeleted { path } => format!("deleted {path}"),
            TestStarted { scope } => match scope {
                Some(s) => format!("tests started ({s})"),
                None => "tests started".into(),
            },
            TestPassed { summary } => format!("tests passed: {summary}"),
            TestFailed { summary } => format!("tests failed: {summary}"),
            Diagnostics { file, count } => {
                format!("diagnostics {file}: {count} issue(s)")
            }
            DebuggingStarted { failure_category } => {
                format!("debugging started: {failure_category}")
            }
            RepairIteration {
                iteration,
                score,
                delta,
            } => {
                format!("repair iter {iteration}: score={score:.3} ({delta:+.3})")
            }
            RepairConverged => "repair converged".into(),
            RepairStalled { iterations } => {
                format!("repair stalled after {iterations} iteration(s)")
            }
            SecurityReviewStarted { findings } => {
                format!("security review: {findings} initial finding(s)")
            }
            SecurityReviewBlocked { summary, findings } => {
                format!("security review blocked ({findings}): {summary}")
            }
            SecurityReviewPassed => "security review passed".into(),
            CapabilityDenied { tool, requirement } => {
                format!("capability denied {tool}: need {requirement}")
            }
            ScopeBlocked { tool, reason } => {
                format!("scope blocked {tool}: {reason}")
            }
            InvariantViolated {
                violations,
                rolled_back,
            } => {
                format!("invariants violated: {violations} ({rolled_back} rolled back)")
            }
            VerificationStarted => "verification started".into(),
            VerificationPassed => "verification passed".into(),
            VerificationFailed { reason } => {
                format!("verification failed: {reason}")
            }
            EvidenceClaim {
                claim,
                status,
                confidence,
            } => {
                format!("claim {claim}: {status} ({confidence:.2})")
            }
            GraphTaskStarted { id, index, total } => {
                format!("graph {}/{}: {id}", index + 1, total)
            }
            GraphTaskDone { id, ok } => {
                format!("graph {id}: {}", if *ok { "ok" } else { "failed" })
            }
            GraphComplete { completed, total } => {
                format!("graph complete: {completed}/{total}")
            }
            ModelRouted { tier, provider } => {
                format!("route {tier} → {provider}")
            }
            ProviderHealth { healthy, provider } => {
                format!(
                    "provider {provider}: {}",
                    if *healthy { "healthy" } else { "unhealthy" }
                )
            }
            RoleStarted { role, index, total } => {
                format!("role {}/{}: {role}", index + 1, total)
            }
            RoleFinished { role, index, total } => {
                format!("role {}/{}: {role} done", index + 1, total)
            }
            RoleRejected { role, reason } => {
                format!("role {role} rejected: {reason}")
            }
            Error { message } => format!("error: {message}"),
            Warning { message } => format!("warning: {message}"),
            Custom { label, note } => format!("{label}: {note}"),
        }
    }
}

// ============================================================================
// EVENT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub id: u64,
    pub at_unix: i64,
    pub at_monotonic_ms: u64,
    pub phase: Phase,
    pub severity: Severity,
    pub kind: TimelineEventKind,
    pub summary: String,
    pub details: BTreeMap<String, String>,
    pub tags: Vec<String>,
}

impl TimelineEvent {
    pub fn new(id: u64, at_monotonic_ms: u64, phase: Phase, kind: TimelineEventKind) -> Self {
        let severity = kind.default_severity();
        let summary = truncate_string(kind.summarize(), MAX_SUMMARY_LEN);
        Self {
            id,
            at_unix: now_unix(),
            at_monotonic_ms,
            phase,
            severity,
            kind,
            summary,
            details: BTreeMap::new(),
            tags: Vec::new(),
        }
    }

    pub fn with_severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if self.details.len() < MAX_DETAILS_KEYS {
            let k = truncate_string(key.into(), MAX_SUMMARY_LEN);
            let v = truncate_string(value.into(), MAX_DETAIL_VALUE_LEN);
            self.details.insert(k, v);
        }
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        if self.tags.len() < MAX_TAGS {
            let t = truncate_string(tag.into(), MAX_TAG_LEN);
            if !self.tags.iter().any(|x| x == &t) {
                self.tags.push(t);
            }
        }
        self
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    pub fn is_problem(&self) -> bool {
        self.severity.is_problem()
    }

    /// A single-line render suitable for a CLI.
    pub fn render_line(&self) -> String {
        format!(
            "[{:>8}ms] {} {:<10} {}",
            self.at_monotonic_ms,
            self.severity.badge(),
            self.phase.label(),
            self.summary,
        )
    }

    /// A multi-line render with details indented.
    pub fn render_block(&self) -> String {
        let mut out = self.render_line();
        if !self.details.is_empty() {
            out.push('\n');
            for (k, v) in &self.details {
                out.push_str(&format!("    {k}: {v}\n"));
            }
        }
        if !self.tags.is_empty() {
            out.push_str(&format!("    tags: {}\n", self.tags.join(", ")));
        }
        out
    }
}

// ============================================================================
// FILTER
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct TimelineFilter {
    /// Only include events of these severities.
    pub severities: Option<Vec<Severity>>,
    /// Only include events in these phases.
    pub phases: Option<Vec<Phase>>,
    /// Only include events in these categories.
    pub categories: Option<Vec<String>>,
    /// Only include events with at least one of these tags.
    pub tags: Option<Vec<String>>,
    /// Case-insensitive substring match on the summary.
    pub text: Option<String>,
    /// Only problems (warn/error/critical).
    pub problems_only: bool,
    /// Skip the first N matching events.
    pub offset: usize,
    /// Max number of events to return.
    pub limit: Option<usize>,
}

impl TimelineFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn problems_only(mut self) -> Self {
        self.problems_only = true;
        self
    }

    pub fn with_severities(mut self, s: Vec<Severity>) -> Self {
        self.severities = Some(s);
        self
    }

    pub fn with_phases(mut self, p: Vec<Phase>) -> Self {
        self.phases = Some(p);
        self
    }

    pub fn with_text(mut self, t: impl Into<String>) -> Self {
        self.text = Some(t.into().to_lowercase());
        self
    }

    pub fn with_limit(mut self, n: usize) -> Self {
        self.limit = Some(n);
        self
    }

    pub fn with_offset(mut self, n: usize) -> Self {
        self.offset = n;
        self
    }

    fn matches(&self, ev: &TimelineEvent) -> bool {
        if self.problems_only && !ev.is_problem() {
            return false;
        }
        if let Some(sev) = &self.severities {
            if !sev.contains(&ev.severity) {
                return false;
            }
        }
        if let Some(ph) = &self.phases {
            if !ph.contains(&ev.phase) {
                return false;
            }
        }
        if let Some(cats) = &self.categories {
            if !cats.iter().any(|c| c == ev.kind.category()) {
                return false;
            }
        }
        if let Some(tags) = &self.tags {
            if !tags.iter().any(|t| ev.has_tag(t)) {
                return false;
            }
        }
        if let Some(text) = &self.text {
            if !ev.summary.to_lowercase().contains(text) {
                return false;
            }
        }
        true
    }
}

// ============================================================================
// TIMELINE
// ============================================================================

#[derive(Debug)]
pub struct AgentTimeline {
    events: VecDeque<TimelineEvent>,
    next_id: u64,
    started_at_unix: i64,
    started_monotonic_ms: u64,
    tx: broadcast::Sender<TimelineEvent>,
    subscriber_count: usize,
}

impl AgentTimeline {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            events: VecDeque::with_capacity(256),
            next_id: 1,
            started_at_unix: now_unix(),
            started_monotonic_ms: monotonic_ms(),
            tx,
            subscriber_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn started_at_unix(&self) -> i64 {
        self.started_at_unix
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscriber_count
    }

    // ------------------------------------------------------------------
    // PUSH
    // ------------------------------------------------------------------

    /// Push an event, assigning it an id and timestamp. Returns the
    /// assigned id.
    pub fn push(&mut self, kind: TimelineEventKind, phase: Phase) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let elapsed_ms = monotonic_ms().saturating_sub(self.started_monotonic_ms);
        let event = TimelineEvent::new(id, elapsed_ms, phase, kind);

        // Bounded ring buffer.
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event.clone());

        // Broadcast to subscribers. Slow subscribers lose old events
        // rather than blocking the producer.
        let _ = self.tx.send(event);

        id
    }

    /// Push a pre-built event. The id and elapsed_ms are overwritten.
    pub fn push_event(&mut self, mut event: TimelineEvent, phase: Phase) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        event.id = id;
        event.phase = phase;
        event.at_monotonic_ms = monotonic_ms().saturating_sub(self.started_monotonic_ms);
        if event.at_unix == 0 {
            event.at_unix = now_unix();
        }
        if event.summary.is_empty() {
            event.summary = truncate_string(event.kind.summarize(), MAX_SUMMARY_LEN);
        }

        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event.clone());

        let _ = self.tx.send(event);
        id
    }

    // ------------------------------------------------------------------
    // SUBSCRIBE
    // ------------------------------------------------------------------

    /// Subscribe to live events. Returns an error if the subscriber cap
    /// is reached.
    pub fn subscribe(&mut self) -> Result<broadcast::Receiver<TimelineEvent>> {
        if self.subscriber_count >= MAX_SUBSCRIBERS {
            return Err(anyhow!("too many subscribers: {MAX_SUBSCRIBERS}"));
        }
        self.subscriber_count = self.subscriber_count.saturating_add(1);
        Ok(self.tx.subscribe())
    }

    /// Called by a subscriber when it disconnects.
    pub fn unsubscribe(&mut self) {
        self.subscriber_count = self.subscriber_count.saturating_sub(1);
    }

    // ------------------------------------------------------------------
    // SNAPSHOT
    // ------------------------------------------------------------------

    /// A stable copy of the current buffer.
    pub fn snapshot(&self) -> Vec<TimelineEvent> {
        self.events.iter().cloned().collect()
    }

    /// The most recent `n` events, oldest first.
    pub fn last(&self, n: usize) -> Vec<TimelineEvent> {
        let len = self.events.len();
        let start = len.saturating_sub(n);
        self.events.iter().skip(start).cloned().collect()
    }

    /// Filter the current buffer.
    pub fn filter(&self, filter: &TimelineFilter) -> Vec<TimelineEvent> {
        let mut out: Vec<TimelineEvent> = Vec::new();
        let mut skipped = 0usize;
        for ev in &self.events {
            if !filter.matches(ev) {
                continue;
            }
            if skipped < filter.offset {
                skipped = skipped.saturating_add(1);
                continue;
            }
            if let Some(limit) = filter.limit {
                if out.len() >= limit {
                    break;
                }
            }
            out.push(ev.clone());
        }
        out
    }

    /// Find a specific event by id.
    pub fn get(&self, id: u64) -> Option<&TimelineEvent> {
        self.events.iter().find(|e| e.id == id)
    }

    /// The single most recent event.
    pub fn current(&self) -> Option<&TimelineEvent> {
        self.events.back()
    }

    /// All events that are problems.
    pub fn problems(&self) -> Vec<&TimelineEvent> {
        self.events.iter().filter(|e| e.is_problem()).collect()
    }

    /// Aggregate counts by severity.
    pub fn severity_counts(&self) -> BTreeMap<Severity, usize> {
        let mut m: BTreeMap<Severity, usize> = BTreeMap::new();
        for e in &self.events {
            *m.entry(e.severity).or_insert(0) += 1;
        }
        m
    }

    /// Aggregate counts by category.
    pub fn category_counts(&self) -> BTreeMap<String, usize> {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for e in &self.events {
            *m.entry(e.kind.category().to_string()).or_insert(0) += 1;
        }
        m
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    /// Render the whole timeline as a bounded string.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "timeline: {} event(s) over {}ms\n",
            self.events.len(),
            self.current().map(|e| e.at_monotonic_ms).unwrap_or(0)
        ));
        for ev in &self.events {
            if out.len() + ev.summary.len() + 64 > MAX_RENDER_BYTES {
                out.push_str("…[truncated]\n");
                break;
            }
            out.push_str(&ev.render_line());
            out.push('\n');
        }
        out
    }

    /// Render only the last `n` events.
    pub fn render_last(&self, n: usize) -> String {
        let mut out = String::new();
        let last = self.last(n);
        out.push_str(&format!(
            "timeline: last {} of {} event(s)\n",
            last.len(),
            self.events.len()
        ));
        for ev in &last {
            out.push_str(&ev.render_line());
            out.push('\n');
        }
        out
    }

    /// Render the given slice of events.
    pub fn render_events(events: &[TimelineEvent]) -> String {
        let mut out = String::new();
        for ev in events {
            out.push_str(&ev.render_line());
            out.push('\n');
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[truncated]\n");
                break;
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // EXPORT
    // ------------------------------------------------------------------

    pub fn export_json(&self) -> Result<String> {
        let events: Vec<&TimelineEvent> = self.events.iter().collect();
        Ok(serde_json::to_string_pretty(&events)?)
    }

    pub fn export_jsonl(&self) -> Result<String> {
        let mut out = String::new();
        for ev in &self.events {
            out.push_str(&serde_json::to_string(ev)?);
            out.push('\n');
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedTimeline {
            schema: SCHEMA_VERSION,
            started_at_unix: self.started_at_unix,
            saved_at_unix: now_unix(),
            events: self.events.iter().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize timeline")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedTimeline =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "timeline schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let mut events: VecDeque<TimelineEvent> = VecDeque::with_capacity(state.events.len());
        let mut max_id: u64 = 0;
        for ev in state.events.into_iter().take(MAX_EVENTS) {
            if ev.id > max_id {
                max_id = ev.id;
            }
            events.push_back(ev);
        }
        Ok(Some(Self {
            events,
            next_id: max_id.saturating_add(1),
            started_at_unix: state.started_at_unix,
            started_monotonic_ms: monotonic_ms(),
            tx,
            subscriber_count: 0,
        }))
    }
}

impl Default for AgentTimeline {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedTimeline {
    schema: u32,
    started_at_unix: i64,
    saved_at_unix: i64,
    events: Vec<TimelineEvent>,
}

// ============================================================================
// CONVERTER FROM AgentEvent
// ============================================================================

/// Translate a low-level `AgentEvent` into a `TimelineEventKind`, if it
/// represents a milestone. Returns `None` for events that are noise
/// (e.g. individual message deltas).
pub fn from_agent_event(ev: &AgentEvent) -> Option<TimelineEventKind> {
    match ev {
        AgentEvent::Action { tool, preview } => Some(TimelineEventKind::ActionStarted {
            tool: tool.clone(),
            preview: truncate_string(preview.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::Result { ok, output } => Some(TimelineEventKind::ActionCompleted {
            tool: "tool".into(),
            ok: *ok,
            output_preview: truncate_string(first_line(output), MAX_SUMMARY_LEN),
        }),
        AgentEvent::Diff { path, diff } => {
            let (added, removed) = count_diff_lines(diff);
            Some(TimelineEventKind::DiffProduced {
                path: path.clone(),
                lines_added: added,
                lines_removed: removed,
            })
        }
        AgentEvent::TestRun { ok, summary } => {
            if *ok {
                Some(TimelineEventKind::TestPassed {
                    summary: truncate_string(summary.clone(), MAX_SUMMARY_LEN),
                })
            } else {
                Some(TimelineEventKind::TestFailed {
                    summary: truncate_string(summary.clone(), MAX_SUMMARY_LEN),
                })
            }
        }
        AgentEvent::Diagnostics { file, count, .. } => Some(TimelineEventKind::Diagnostics {
            file: file.clone(),
            count: *count,
        }),
        AgentEvent::PlanProposed { plan_text } => Some(TimelineEventKind::PlanProposed {
            steps: plan_text.lines().filter(|l| l.contains(". ")).count(),
            goal: truncate_string(first_line(plan_text), MAX_SUMMARY_LEN),
        }),
        AgentEvent::PlanAccepted => Some(TimelineEventKind::PlanAccepted),
        AgentEvent::PlanRejected => Some(TimelineEventKind::PlanRejected {
            reason: "user rejected".into(),
        }),
        AgentEvent::GraphAccepted { checklist } => {
            Some(TimelineEventKind::PlanGraphAccepted).map(|_| {
                TimelineEventKind::PlanGraphProposed {
                    tasks: checklist.lines().count(),
                    goal: truncate_string(first_line(checklist), MAX_SUMMARY_LEN),
                }
            })
        }
        AgentEvent::GraphTaskStarted {
            id,
            title,
            index,
            total,
        } => Some(TimelineEventKind::GraphTaskStarted {
            id: format!("{id} — {title}"),
            index: *index,
            total: *total,
        }),
        AgentEvent::GraphTaskDone { id, result } => Some(TimelineEventKind::GraphTaskDone {
            id: id.clone(),
            ok: result != "failed",
        }),
        AgentEvent::GraphComplete { summary } => Some(TimelineEventKind::GraphComplete {
            completed: 0,
            total: 0,
        })
        .map(|_| TimelineEventKind::Custom {
            label: "graph_complete".into(),
            note: truncate_string(summary.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::ScopeBlocked { tool, reason } => Some(TimelineEventKind::ScopeBlocked {
            tool: tool.clone(),
            reason: truncate_string(reason.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::TasksUpdated { tasks } => Some(TimelineEventKind::Custom {
            label: "tasks_updated".into(),
            note: truncate_string(
                format!(
                    "{}/{} done",
                    tasks.iter().filter(|t| t.status == crate::tools::TaskStatus::Done).count(),
                    tasks.len()
                ),
                MAX_SUMMARY_LEN,
            ),
        }),
        AgentEvent::CapabilityDenied {
            tool, requirement, ..
        } => Some(TimelineEventKind::CapabilityDenied {
            tool: tool.clone(),
            requirement: requirement.clone(),
        }),
        AgentEvent::InvariantsViolated {
            violations,
            rolled_back,
            ..
        } => Some(TimelineEventKind::InvariantViolated {
            violations: violations.len(),
            rolled_back: *rolled_back,
        }),
        AgentEvent::GraphTaskRolledBack { id, restored } => Some(TimelineEventKind::Custom {
            label: "graph_task_rolled_back".into(),
            note: format!("task {id} rolled back; restored {restored}"),
        }),
        AgentEvent::AuthorizationRefused { .. } => Some(TimelineEventKind::Custom {
            label: "authorization_refused".into(),
            note: "authorization refused".into(),
        }),
        AgentEvent::Authorized { .. } => Some(TimelineEventKind::Custom {
            label: "authorized".into(),
            note: "authorization granted".into(),
        }),
        AgentEvent::CriticBlocked { summary, findings } => {
            Some(TimelineEventKind::SecurityReviewBlocked {
                summary: truncate_string(summary.clone(), MAX_SUMMARY_LEN),
                findings: *findings,
            })
        }
        AgentEvent::ModelRouted { tier, provider, .. } => Some(TimelineEventKind::ModelRouted {
            tier: tier.clone(),
            provider: provider.clone(),
        }),
        AgentEvent::MemoryInjected {
            user,
            project,
            session,
        } => Some(TimelineEventKind::MemoryInjected {
            user: *user,
            project: *project,
            session: *session,
        }),
        AgentEvent::ContextCompacted {
            tokens_before,
            tokens_after,
            ..
        } => Some(TimelineEventKind::ContextCompacted {
            tokens_before: *tokens_before,
            tokens_after: *tokens_after,
        }),
        AgentEvent::Prefetch { cached } => Some(TimelineEventKind::Prefetch { cached: *cached }),
        AgentEvent::CacheHit {
            tool,
            output_preview,
        } => Some(TimelineEventKind::CacheHit {
            tool: tool.clone(),
            preview: truncate_string(output_preview.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::RoleStarted { role, index, total } => Some(TimelineEventKind::RoleStarted {
            role: role.clone(),
            index: *index,
            total: *total,
        }),
        AgentEvent::RoleFinished {
            role, index, total, ..
        } => Some(TimelineEventKind::RoleFinished {
            role: role.clone(),
            index: *index,
            total: *total,
        }),
        AgentEvent::RoleRejected { role, reason } => Some(TimelineEventKind::RoleRejected {
            role: role.clone(),
            reason: truncate_string(reason.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::Error { message } => Some(TimelineEventKind::Error {
            message: truncate_string(message.clone(), MAX_SUMMARY_LEN),
        }),
        AgentEvent::Done { summary } => Some(TimelineEventKind::TaskCompleted {
            task_id: "current".into(),
        })
        .map(|_| TimelineEventKind::Custom {
            label: "done".into(),
            note: truncate_string(summary.clone(), MAX_SUMMARY_LEN),
        }),
        // `Usage` is a budget report, not a milestone. The timeline stays a
        // milestone list: a per-iteration budget line would fill it with
        // noise, and the run status bar already reads the cumulative
        // counters from the agent. Only the TERMINAL snapshot is worth a
        // line, because that is the number a run is finally judged by.
        AgentEvent::Usage {
            tool_calls,
            tokens,
            iterations,
            cost_micros,
            input_tokens,
            output_tokens,
            complete,
            ..
        } if *complete => Some(TimelineEventKind::Custom {
            label: "usage".into(),
            // Input/output split is shown because that is what the
            // price was computed from. Cost is printed only when
            // known: 0 means "no price table installed", never
            // "free".
            note: {
                let tokens = format!("{input_tokens} in / {output_tokens} out");
                if *cost_micros > 0 {
                    format!(
                        "{tool_calls} tool calls, {tokens} tokens, \
                         {iterations} iterations, {cost_micros} micro-USD"
                    )
                } else {
                    format!("{tool_calls} tool calls, {tokens} tokens, {iterations} iterations")
                }
            },
        }),
        AgentEvent::Thinking { .. }
        | AgentEvent::Message { .. }
        | AgentEvent::ConsentRequired { .. }
        | AgentEvent::ConsentAutoDenied { .. }
        | AgentEvent::Provider { .. }
        | AgentEvent::McpServers { .. }
        | AgentEvent::CacheStats { .. }
        | AgentEvent::IndexBuilt { .. }
        | AgentEvent::Audited { .. }
        | AgentEvent::SymbolGraphRebuilt { .. }
        | AgentEvent::ProvenanceRecorded { .. }
        | AgentEvent::InvariantsChecked { .. }
        | AgentEvent::Usage { .. }
        | AgentEvent::ImpactAnalysis { .. } => None,
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").trim().to_string()
}

/// Count added/removed lines in a unified diff.
fn count_diff_lines(diff: &str) -> (usize, usize) {
    let mut added = 0usize;
    let mut removed = 0usize;
    for line in diff.lines() {
        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@") {
            continue;
        }
        if line.starts_with('+') {
            added = added.saturating_add(1);
        } else if line.starts_with('-') {
            removed = removed.saturating_add(1);
        }
    }
    (added, removed)
}

// ============================================================================
// SHARED HANDLE
// ============================================================================

/// Thread-safe wrapper around `AgentTimeline`. The agent and any UI
/// subscriber share one of these.
pub type SharedTimeline = Arc<tokio::sync::Mutex<AgentTimeline>>;

pub fn shared() -> SharedTimeline {
    Arc::new(tokio::sync::Mutex::new(AgentTimeline::new()))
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

fn monotonic_ms() -> u64 {
    // Use a coarse counter based on SystemTime. This is not a true
    // monotonic clock but is stable enough for timeline ordering within
    // a single run and avoids the need for a global Instant.
    //
    // For strict monotonicity, callers can use the `id` field, which
    // is guaranteed to increase.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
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
    use tempfile::tempdir;

    // ---------------------------------------------------------------
    // Severity
    // ---------------------------------------------------------------

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::Error);
        assert!(Severity::Error > Severity::Warn);
        assert!(Severity::Warn > Severity::Notice);
        assert!(Severity::Notice > Severity::Info);
    }

    #[test]
    fn severity_problem_classification() {
        assert!(!Severity::Info.is_problem());
        assert!(!Severity::Notice.is_problem());
        assert!(Severity::Warn.is_problem());
        assert!(Severity::Error.is_problem());
        assert!(Severity::Critical.is_problem());
    }

    #[test]
    fn severity_badges() {
        assert_eq!(Severity::Warn.badge(), "▲");
        assert_eq!(Severity::Critical.badge(), "⚠");
    }

    // ---------------------------------------------------------------
    // Event kinds
    // ---------------------------------------------------------------

    #[test]
    fn kind_categories_are_stable() {
        assert_eq!(
            TimelineEventKind::ActionStarted {
                tool: "t".into(),
                preview: "p".into()
            }
            .category(),
            "action"
        );
        assert_eq!(
            TimelineEventKind::TestPassed {
                summary: "s".into()
            }
            .category(),
            "test"
        );
        assert_eq!(TimelineEventKind::PlanAccepted.category(), "plan");
    }

    #[test]
    fn kind_default_severity() {
        assert_eq!(
            TimelineEventKind::Error {
                message: "x".into()
            }
            .default_severity(),
            Severity::Error
        );
        assert_eq!(
            TimelineEventKind::SecurityReviewBlocked {
                summary: "x".into(),
                findings: 1
            }
            .default_severity(),
            Severity::Critical
        );
    }

    #[test]
    fn kind_summarize_is_nonempty() {
        let kinds = vec![
            TimelineEventKind::TaskStarted {
                task_id: "t".into(),
            },
            TimelineEventKind::PlanAccepted,
            TimelineEventKind::TestFailed {
                summary: "s".into(),
            },
        ];
        for k in kinds {
            assert!(!k.summarize().is_empty());
        }
    }

    // ---------------------------------------------------------------
    // Event
    // ---------------------------------------------------------------

    #[test]
    fn event_assigns_severity_from_kind() {
        let ev = TimelineEvent::new(
            1,
            0,
            TaskState::Executing,
            TimelineEventKind::Error {
                message: "boom".into(),
            },
        );
        assert_eq!(ev.severity, Severity::Error);
    }

    #[test]
    fn event_with_detail() {
        let ev = TimelineEvent::new(1, 0, TaskState::Executing, TimelineEventKind::PlanAccepted)
            .with_detail("key", "value");
        assert_eq!(ev.details.get("key"), Some(&"value".to_string()));
    }

    #[test]
    fn event_with_tag() {
        let ev = TimelineEvent::new(1, 0, TaskState::Executing, TimelineEventKind::PlanAccepted)
            .with_tag("important");
        assert!(ev.has_tag("important"));
    }

    #[test]
    fn event_details_bounded() {
        let mut ev =
            TimelineEvent::new(1, 0, TaskState::Executing, TimelineEventKind::PlanAccepted);
        for i in 0..(MAX_DETAILS_KEYS + 50) {
            ev = ev.with_detail(format!("k{i}"), "v");
        }
        assert!(ev.details.len() <= MAX_DETAILS_KEYS);
    }

    #[test]
    fn event_tags_bounded() {
        let mut ev =
            TimelineEvent::new(1, 0, TaskState::Executing, TimelineEventKind::PlanAccepted);
        for i in 0..(MAX_TAGS + 50) {
            ev = ev.with_tag(format!("t{i}"));
        }
        assert!(ev.tags.len() <= MAX_TAGS);
    }

    #[test]
    fn render_line_contains_phase_and_summary() {
        let ev = TimelineEvent::new(
            1,
            100,
            TaskState::Executing,
            TimelineEventKind::ActionStarted {
                tool: "read".into(),
                preview: "a.rs".into(),
            },
        );
        let s = ev.render_line();
        assert!(s.contains("executing"));
        assert!(s.contains("read"));
    }

    // ---------------------------------------------------------------
    // Timeline basic
    // ---------------------------------------------------------------

    #[test]
    fn new_timeline_is_empty() {
        let t = AgentTimeline::new();
        assert!(t.is_empty());
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn push_increments_id() {
        let mut t = AgentTimeline::new();
        let id1 = t.push(
            TimelineEventKind::TaskStarted {
                task_id: "t".into(),
            },
            TaskState::Discovering,
        );
        let id2 = t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
    }

    #[test]
    fn current_returns_last_event() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        let id = t.push(
            TimelineEventKind::Error {
                message: "x".into(),
            },
            TaskState::Executing,
        );
        assert_eq!(t.current().map(|e| e.id), Some(id));
    }

    #[test]
    fn last_returns_tail() {
        let mut t = AgentTimeline::new();
        for i in 0..10 {
            t.push(
                TimelineEventKind::Custom {
                    label: "x".into(),
                    note: format!("{i}"),
                },
                TaskState::Executing,
            );
        }
        let last = t.last(3);
        assert_eq!(last.len(), 3);
        assert!(last[0].summary.contains('7'));
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn buffer_is_bounded() {
        let mut t = AgentTimeline::new();
        for i in 0..(MAX_EVENTS + 500) {
            t.push(
                TimelineEventKind::Custom {
                    label: "x".into(),
                    note: format!("{i}"),
                },
                TaskState::Executing,
            );
        }
        assert!(t.len() <= MAX_EVENTS);
    }

    // ---------------------------------------------------------------
    // Subscribers
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn subscriber_receives_events() {
        let mut t = AgentTimeline::new();
        let mut rx = t.subscribe().unwrap();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        let ev = tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev.kind, TimelineEventKind::PlanAccepted));
    }

    #[test]
    fn subscribe_respects_cap() {
        let mut t = AgentTimeline::new();
        let mut handles = Vec::new();
        for _ in 0..MAX_SUBSCRIBERS {
            handles.push(t.subscribe().unwrap());
        }
        assert!(t.subscribe().is_err());
        // Unsubscribe one and retry.
        t.unsubscribe();
        assert!(t.subscribe().is_ok());
    }

    // ---------------------------------------------------------------
    // Filtering
    // ---------------------------------------------------------------

    #[test]
    fn filter_by_severity() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::Error {
                message: "x".into(),
            },
            TaskState::Executing,
        );
        t.push(
            TimelineEventKind::Warning {
                message: "y".into(),
            },
            TaskState::Executing,
        );
        let only_errors = t.filter(&TimelineFilter::new().with_severities(vec![Severity::Error]));
        assert_eq!(only_errors.len(), 1);
    }

    #[test]
    fn filter_problems_only() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::Error {
                message: "x".into(),
            },
            TaskState::Executing,
        );
        let probs = t.filter(&TimelineFilter::new().problems_only());
        assert_eq!(probs.len(), 1);
    }

    #[test]
    fn filter_by_text() {
        let mut t = AgentTimeline::new();
        t.push(
            TimelineEventKind::ActionStarted {
                tool: "read_file".into(),
                preview: "a.rs".into(),
            },
            TaskState::Executing,
        );
        t.push(
            TimelineEventKind::ActionStarted {
                tool: "write_file".into(),
                preview: "b.rs".into(),
            },
            TaskState::Executing,
        );
        let hits = t.filter(&TimelineFilter::new().with_text("read"));
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn filter_with_limit_and_offset() {
        let mut t = AgentTimeline::new();
        for i in 0..10 {
            t.push(
                TimelineEventKind::Custom {
                    label: "x".into(),
                    note: format!("{i}"),
                },
                TaskState::Executing,
            );
        }
        let page = t.filter(&TimelineFilter::new().with_offset(3).with_limit(4));
        assert_eq!(page.len(), 4);
    }

    // ---------------------------------------------------------------
    // Aggregation
    // ---------------------------------------------------------------

    #[test]
    fn severity_counts() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::Error {
                message: "x".into(),
            },
            TaskState::Executing,
        );
        let c = t.severity_counts();
        assert_eq!(c.get(&Severity::Notice), Some(&2));
        assert_eq!(c.get(&Severity::Error), Some(&1));
    }

    #[test]
    fn category_counts() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::ActionStarted {
                tool: "t".into(),
                preview: "p".into(),
            },
            TaskState::Executing,
        );
        let c = t.category_counts();
        assert_eq!(c.get("plan"), Some(&1));
        assert_eq!(c.get("action"), Some(&1));
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_events() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        let s = t.render();
        assert!(s.contains("timeline:"));
        assert!(s.contains("plan accepted"));
    }

    #[test]
    fn render_last_only_tail() {
        let mut t = AgentTimeline::new();
        for i in 0..10 {
            t.push(
                TimelineEventKind::Custom {
                    label: "x".into(),
                    note: format!("note{i}"),
                },
                TaskState::Executing,
            );
        }
        let s = t.render_last(3);
        assert!(s.contains("note9"));
        assert!(!s.contains("note0"));
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("timeline.json");

        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::Error {
                message: "boom".into(),
            },
            TaskState::Executing,
        );

        t.save(&path).await.unwrap();
        let loaded = AgentTimeline::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), 2);
        // IDs continue after load.
        let mut loaded = loaded;
        let new_id = loaded.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        assert!(new_id > 2);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(AgentTimeline::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"started_at_unix":0,"saved_at_unix":0,"events":[]}"#,
        )
        .await
        .unwrap();
        assert!(AgentTimeline::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Export
    // ---------------------------------------------------------------

    #[test]
    fn export_json_is_valid() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        let s = t.export_json().unwrap();
        let _: serde_json::Value = serde_json::from_str(&s).unwrap();
    }

    #[test]
    fn export_jsonl_one_per_line() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::Error {
                message: "x".into(),
            },
            TaskState::Executing,
        );
        let s = t.export_jsonl().unwrap();
        assert_eq!(s.lines().count(), 2);
        for line in s.lines() {
            let _: TimelineEvent = serde_json::from_str(line).unwrap();
        }
    }

    // ---------------------------------------------------------------
    // from_agent_event
    // ---------------------------------------------------------------

    #[test]
    fn convert_diff_counts_lines() {
        let diff = "--- a/x.rs\n+++ b/x.rs\n@@ -1 +1,3 @@\n-old\n+new\n+also new\n+third\n";
        let ev = AgentEvent::Diff {
            path: "x.rs".into(),
            diff: diff.into(),
        };
        let kind = from_agent_event(&ev).unwrap();
        match kind {
            TimelineEventKind::DiffProduced {
                lines_added,
                lines_removed,
                ..
            } => {
                assert_eq!(lines_added, 3);
                assert_eq!(lines_removed, 1);
            }
            _ => panic!("wrong kind"),
        }
    }

    #[test]
    fn convert_test_run_pass() {
        let ev = AgentEvent::TestRun {
            ok: true,
            summary: "5 passed".into(),
        };
        assert!(matches!(
            from_agent_event(&ev),
            Some(TimelineEventKind::TestPassed { .. })
        ));
    }

    #[test]
    fn convert_test_run_fail() {
        let ev = AgentEvent::TestRun {
            ok: false,
            summary: "2 failed".into(),
        };
        assert!(matches!(
            from_agent_event(&ev),
            Some(TimelineEventKind::TestFailed { .. })
        ));
    }

    #[test]
    fn convert_ignores_message() {
        let ev = AgentEvent::Message {
            delta: "hello".into(),
        };
        assert!(from_agent_event(&ev).is_none());
    }

    #[test]
    fn convert_ignores_thinking() {
        let ev = AgentEvent::Thinking {
            delta: "hmm".into(),
        };
        assert!(from_agent_event(&ev).is_none());
    }

    #[test]
    fn convert_error() {
        let ev = AgentEvent::Error {
            message: "boom".into(),
        };
        let kind = from_agent_event(&ev).unwrap();
        assert!(matches!(kind, TimelineEventKind::Error { .. }));
        assert_eq!(kind.default_severity(), Severity::Error);
    }

    // ---------------------------------------------------------------
    // Shared handle
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn shared_handle_works() {
        let t = shared();
        {
            let mut g = t.lock().await;
            g.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        }
        let g = t.lock().await;
        assert_eq!(g.len(), 1);
    }

    // ---------------------------------------------------------------
    // Helper correctness
    // ---------------------------------------------------------------

    #[test]
    fn first_line_trims() {
        assert_eq!(first_line("  hello  \nworld"), "hello");
        assert_eq!(first_line(""), "");
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich, Milo!";
        let t = truncate_string(s.to_string(), 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5 + 1);
    }

    // ---------------------------------------------------------------
    // Determinism of render
    // ---------------------------------------------------------------

    #[test]
    fn render_is_deterministic() {
        let mut t = AgentTimeline::new();
        t.push(TimelineEventKind::PlanAccepted, TaskState::Planning);
        t.push(
            TimelineEventKind::TestFailed {
                summary: "boom".into(),
            },
            TaskState::Testing,
        );
        let s1 = t.render();
        let s2 = t.render();
        assert_eq!(s1, s2);
    }
}
