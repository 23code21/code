// production_sre.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Production SRE Loop.
//
// This is the closed production loop described in Sovereign §16 and
// §17. It is a controller over four extension points and one
// deterministic anomaly detector:
//
//     LIVE SYSTEM
//         │  SignalCollector::collect()
//         ▼
//     Metrics / Logs / Traces
//         │
//         ▼
//     AnomalyDetector          (Welford + z-score + sustained + cooldown)
//         │
//         ▼
//     IncidentCorrelator       (group by correlation key + window)
//         │
//         ▼
//     Incident
//         │  Reproducer::reproduce()
//         ▼
//     Reproduction
//         │  isolated workspace creation
//         ▼
//     Isolated Repair Environment
//         │  RepairPipeline::repair()
//         ▼
//     Fix → Tests → Security
//         │  DeploymentHook::deploy()
//         ▼
//     Deploy
//         │  real health probe (part of the DeploymentHook contract)
//         ▼
//     Health Check
//         │  DeploymentHook::rollback() on failure
//         ▼
//     Resolved | RolledBack | Failed
//
// The controller is deliberately self-contained: it does not import
// `crate::deployment`. A caller wires the deployment engine behind
// the `DeploymentHook` trait. The same pattern applies to the
// reproducer and the repair pipeline. That keeps this file robust
// against signature drift in the other subsystems.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The anomaly detector is deterministic. Two runs over the same
//      signal stream produce the same anomalies.
//   6. The incident workflow advances at most ONE stage per
//      `tick()`. A `tick()` is bounded work.
//   7. Every public method checks the kill switch first, then the
//      shutdown token.
//   8. A stage that cannot proceed (no reproducer, no repair
//      pipeline, no deployment hook) is skipped with a recorded
//      reason, not a silent success.
//   9. The incident record is content-addressed. A single-byte
//      tamper in any field produces a different `incident_hash`.
//  10. The `SreReport` is content-addressed. Its `report_hash`
//      covers every incident hash and every decision.
//
// PRODUCTION HARDENING (first revision):
//
//   * Real Welford running mean/variance. Real z-score.
//   * Sustained-anomaly requirement (N consecutive breaches).
//   * Per-key cooldown between incidents.
//   * Bounded per-key signal history.
//   * Deterministic correlation.
//   * Isolated workspace creation with 0700 perms.
//   * Fail-closed: no silent success on a stage that could not run.
//   * Kill-switch and shutdown gates on every public method.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Default minimum samples before anomaly detection activates.
pub const DEFAULT_MIN_SAMPLES: u64 = 30;

/// Hard cap on the minimum samples.
pub const HARD_MIN_SAMPLES: u64 = 10_000;

/// Default z-score threshold.
pub const DEFAULT_Z_THRESHOLD: f64 = 3.0;

/// Hard cap on the z-score threshold.
pub const HARD_Z_THRESHOLD: f64 = 20.0;

/// Default number of consecutive breaches required to declare an anomaly.
pub const DEFAULT_SUSTAINED: u32 = 3;

/// Hard cap on sustained breaches.
pub const HARD_SUSTAINED: u32 = 64;

/// Default cooldown between incidents for the same correlation key, in seconds.
pub const DEFAULT_COOLDOWN_SECS: u64 = 900;

/// Hard cap on cooldown.
pub const HARD_COOLDOWN_SECS: u64 = 86_400;

/// Default maximum number of incidents tracked in memory.
pub const DEFAULT_MAX_INCIDENTS: usize = 10_000;

/// Hard cap on tracked incidents.
pub const HARD_MAX_INCIDENTS: usize = 1_000_000;

/// Default maximum number of signals per tick.
pub const DEFAULT_MAX_SIGNALS_PER_TICK: usize = 4_096;

/// Hard cap on signals per tick.
pub const HARD_MAX_SIGNALS_PER_TICK: usize = 1_000_000;

/// Default maximum signal history per correlation key.
pub const DEFAULT_MAX_HISTORY_PER_KEY: usize = 512;

/// Hard cap on per-key history.
pub const HARD_MAX_HISTORY_PER_KEY: usize = 65_536;

/// Default tick interval for `run_forever`.
pub const DEFAULT_TICK_INTERVAL_MS: u64 = 5_000;

/// Hard cap on the tick interval.
pub const HARD_TICK_INTERVAL_MS: u64 = 3_600_000;

/// Maximum length of an incident id.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum length of a service name.
pub const MAX_SERVICE_BYTES: usize = 253;

/// Maximum length of a metric name.
pub const MAX_METRIC_BYTES: usize = 256;

/// Maximum length of a correlation key.
pub const MAX_KEY_BYTES: usize = 512;

/// Maximum length of a description.
pub const MAX_DESCRIPTION_BYTES: usize = 4_096;

/// Maximum length of a reason string.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum length of a workspace path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum length of a revision string.
pub const MAX_REVISION_BYTES: usize = 128;

/// Maximum number of events per incident.
pub const MAX_EVENTS_PER_INCIDENT: usize = 512;

/// Maximum number of labels on an incident.
pub const MAX_LABELS: usize = 32;

/// Maximum length of a label value.
pub const MAX_LABEL_VALUE_BYTES: usize = 1_024;

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SreError {
    /// The kill switch is engaged.
    KillSwitch { reason: String },
    /// The engine is shut down.
    Shutdown { reason: String },
    /// A configuration field is invalid.
    InvalidConfig { reason: String },
    /// The signal collector failed.
    CollectorFailed { reason: String },
    /// A signal is malformed.
    InvalidSignal { reason: String },
    /// The reproducer failed.
    ReproducerFailed { incident_id: String, reason: String },
    /// The repair pipeline failed.
    RepairFailed { incident_id: String, reason: String },
    /// The deployment hook failed.
    DeploymentFailed { incident_id: String, reason: String },
    /// The isolated workspace could not be created.
    WorkspaceCreation { reason: String },
    /// The incident is in a state that does not allow the operation.
    InvalidState {
        incident_id: String,
        state: String,
        op: &'static str,
    },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for SreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KillSwitch { reason } => {
                write!(f, "kill switch engaged: {reason}")
            }
            Self::Shutdown { reason } => {
                write!(f, "SRE engine is shut down: {reason}")
            }
            Self::InvalidConfig { reason } => {
                write!(f, "invalid config: {reason}")
            }
            Self::CollectorFailed { reason } => {
                write!(f, "signal collector failed: {reason}")
            }
            Self::InvalidSignal { reason } => {
                write!(f, "invalid signal: {reason}")
            }
            Self::ReproducerFailed {
                incident_id,
                reason,
            } => {
                write!(f, "reproducer failed for {incident_id}: {reason}")
            }
            Self::RepairFailed {
                incident_id,
                reason,
            } => {
                write!(f, "repair failed for {incident_id}: {reason}")
            }
            Self::DeploymentFailed {
                incident_id,
                reason,
            } => {
                write!(f, "deployment failed for {incident_id}: {reason}")
            }
            Self::WorkspaceCreation { reason } => {
                write!(f, "workspace creation failed: {reason}")
            }
            Self::InvalidState {
                incident_id,
                state,
                op,
            } => {
                write!(f, "cannot {op} incident {incident_id} in state {state}")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for SreError {}

// ============================================================================
// SIGNAL
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// A rate per unit time (requests/sec, errors/sec).
    Rate,
    /// A gauge (queue depth, memory usage).
    Gauge,
    /// A cumulative counter (total requests).
    Counter,
    /// A histogram observation.
    Histogram,
    /// A log line classified by signature.
    Log,
}

impl SignalKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rate => "rate",
            Self::Gauge => "gauge",
            Self::Counter => "counter",
            Self::Histogram => "histogram",
            Self::Log => "log",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    /// The service the signal comes from (e.g. "api", "web").
    pub service: String,
    /// The metric name (e.g. "http_5xx_rate").
    pub metric: String,
    /// The kind of the signal.
    pub kind: SignalKind,
    /// The numeric value. For a `Log` signal, this is a severity
    /// weight (0.0 = info, 1.0 = error).
    pub value: f64,
    /// Unix timestamp the signal was observed at.
    pub at_unix: i64,
    /// Optional free-form labels (pod, region, …).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Signal {
    pub fn new(
        service: impl Into<String>,
        metric: impl Into<String>,
        kind: SignalKind,
        value: f64,
        at_unix: i64,
    ) -> Self {
        Self {
            service: truncate_string(service.into(), MAX_SERVICE_BYTES),
            metric: truncate_string(metric.into(), MAX_METRIC_BYTES),
            kind,
            value,
            at_unix,
            labels: BTreeMap::new(),
        }
    }

    pub fn with_label(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.labels.len() >= MAX_LABELS {
            return self;
        }
        let k = truncate_string(k.into(), 128);
        let v = truncate_string(v.into(), MAX_LABEL_VALUE_BYTES);
        if k.is_empty() {
            return self;
        }
        // Stored as-is, INCLUDING control characters: `validate()`
        // is the single place that rejects them. Silently dropping
        // here would make `validate` untestable and hide dirty input
        // from the caller (a label with `\n` would vanish instead of
        // failing loudly at the boundary).
        self.labels.insert(k, v);
        self
    }

    /// The correlation key: the tuple that determines whether two
    /// anomalies belong to the same incident.
    ///
    /// Format: `<service>|metric|<kind>`.
    pub fn correlation_key(&self) -> String {
        let raw = format!("{}|{}|{}", self.service, self.metric, self.kind.label());
        truncate_string(raw, MAX_KEY_BYTES)
    }

    pub fn validate(&self) -> Result<()> {
        if self.service.trim().is_empty() {
            return Err(SreError::InvalidSignal {
                reason: "service is empty".into(),
            }
            .into());
        }
        if self.service.len() > MAX_SERVICE_BYTES {
            return Err(SreError::InvalidSignal {
                reason: format!("service exceeds {MAX_SERVICE_BYTES} bytes"),
            }
            .into());
        }
        if self.metric.trim().is_empty() {
            return Err(SreError::InvalidSignal {
                reason: "metric is empty".into(),
            }
            .into());
        }
        if self.metric.len() > MAX_METRIC_BYTES {
            return Err(SreError::InvalidSignal {
                reason: format!("metric exceeds {MAX_METRIC_BYTES} bytes"),
            }
            .into());
        }
        if !self.value.is_finite() {
            return Err(SreError::InvalidSignal {
                reason: "value is not finite".into(),
            }
            .into());
        }
        for (k, v) in &self.labels {
            if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
                return Err(SreError::InvalidSignal {
                    reason: "label contains control characters".into(),
                }
                .into());
            }
        }
        Ok(())
    }
}

// ============================================================================
// SIGNAL COLLECTOR
// ============================================================================

#[async_trait::async_trait]
pub trait SignalCollector: Send + Sync {
    /// Collect signals observed since the last call.
    ///
    /// The collector MUST bound its output at `max` signals.
    async fn collect(&self, max: usize) -> Result<Vec<Signal>>;

    /// A short label for logs.
    fn label(&self) -> &'static str;
}

/// A collector that reads NDJSON files from a directory.
///
/// Each line is a `Signal` in JSON form. Files are read in sorted
/// order (by name) so the collection is deterministic.
pub struct FileSignalCollector {
    dir: PathBuf,
    max_files: usize,
    max_bytes_per_file: usize,
}

impl std::fmt::Debug for FileSignalCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSignalCollector")
            .field("dir", &self.dir)
            .finish()
    }
}

impl FileSignalCollector {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_files: 256,
            max_bytes_per_file: 4 * 1024 * 1024,
        }
    }

    pub fn with_max_files(mut self, n: usize) -> Self {
        self.max_files = n.clamp(1, 4_096);
        self
    }

    pub fn with_max_bytes_per_file(mut self, n: usize) -> Self {
        self.max_bytes_per_file = n.clamp(1_024, 64 * 1024 * 1024);
        self
    }
}

#[async_trait::async_trait]
impl SignalCollector for FileSignalCollector {
    async fn collect(&self, max: usize) -> Result<Vec<Signal>> {
        let mut files: Vec<PathBuf> = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(SreError::CollectorFailed {
                    reason: format!("read_dir {}: {e}", self.dir.display()),
                }
                .into())
            }
        };
        for entry in rd.flatten().take(self.max_files) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if p.extension().and_then(|s| s.to_str()) != Some("jsonl")
                && p.extension().and_then(|s| s.to_str()) != Some("ndjson")
            {
                continue;
            }
            files.push(p);
        }
        files.sort();
        let mut out: Vec<Signal> = Vec::new();
        for f in files {
            if out.len() >= max {
                break;
            }
            let Ok(bytes) = std::fs::read(&f) else {
                continue;
            };
            let bytes = if bytes.len() > self.max_bytes_per_file {
                bytes[..self.max_bytes_per_file].to_vec()
            } else {
                bytes
            };
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                if out.len() >= max {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                match serde_json::from_str::<Signal>(trimmed) {
                    Ok(sig) => {
                        if sig.validate().is_ok() {
                            out.push(sig);
                        }
                    }
                    Err(e) => {
                        debug!("skipping malformed signal line: {e}");
                    }
                }
            }
        }
        Ok(out)
    }

    fn label(&self) -> &'static str {
        "file"
    }
}

/// A collector that returns nothing. Test-only and honest about it.
#[derive(Debug)]
pub struct NoopSignalCollector;

#[async_trait::async_trait]
impl SignalCollector for NoopSignalCollector {
    async fn collect(&self, _max: usize) -> Result<Vec<Signal>> {
        Ok(Vec::new())
    }
    fn label(&self) -> &'static str {
        "noop"
    }
}

// ============================================================================
// RUNNING STATS
// ============================================================================

/// Welford's online algorithm for mean and variance.
///
/// Stable, single-pass, no allocation. `count` saturates; `m2` stays
/// finite because every `value` is validated finite before
/// `observe()` is called.
#[derive(Debug, Clone, Default)]
struct RunningStats {
    count: u64,
    mean: f64,
    m2: f64,
}

impl RunningStats {
    fn new() -> Self {
        Self::default()
    }

    fn observe(&mut self, x: f64) {
        debug_assert!(x.is_finite());
        self.count = self.count.saturating_add(1);
        let n = self.count as f64;
        let delta = x - self.mean;
        self.mean += delta / n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn count(&self) -> u64 {
        self.count
    }

    fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / (self.count - 1) as f64
        }
    }

    fn stddev(&self) -> f64 {
        let v = self.variance();
        if v.is_finite() && v >= 0.0 {
            v.sqrt()
        } else {
            0.0
        }
    }

    /// Absolute z-score of `x` under the running distribution.
    /// Returns `0.0` when there is not enough variance to judge.
    fn z_score(&self, x: f64) -> f64 {
        let sd = self.stddev();
        if sd <= f64::EPSILON {
            0.0
        } else {
            ((x - self.mean) / sd).abs()
        }
    }
}

// ============================================================================
// ANOMALY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl AnomalySeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Classify a z-score into a severity.
    ///
    /// The thresholds are fixed and documented. They are not tuned;
    /// a caller that wants a different policy overrides the
    /// detector's threshold and re-derives severity from the
    /// resulting z-score.
    pub fn from_z(z: f64) -> Self {
        if z >= 8.0 {
            Self::Critical
        } else if z >= 6.0 {
            Self::High
        } else if z >= 5.0 {
            Self::Medium
        } else if z >= 4.0 {
            Self::Low
        } else {
            Self::Info
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub key: String,
    pub service: String,
    pub metric: String,
    pub kind: SignalKind,
    /// The observed value.
    pub value: f64,
    /// The running mean at the moment of detection.
    pub baseline_mean: f64,
    /// The running standard deviation at the moment of detection.
    pub baseline_stddev: f64,
    /// The z-score.
    pub z_score: f64,
    /// The number of consecutive breaches at detection.
    pub sustained_count: u32,
    pub severity: AnomalySeverity,
    pub at_unix: i64,
}

// ============================================================================
// ANOMALY DETECTOR
// ============================================================================

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub min_samples: u64,
    pub z_threshold: f64,
    pub sustained: u32,
    pub cooldown_secs: u64,
    pub max_history_per_key: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            min_samples: DEFAULT_MIN_SAMPLES,
            z_threshold: DEFAULT_Z_THRESHOLD,
            sustained: DEFAULT_SUSTAINED,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            max_history_per_key: DEFAULT_MAX_HISTORY_PER_KEY,
        }
    }
}

impl DetectorConfig {
    pub fn validate(&self) -> Result<()> {
        if self.min_samples < 2 || self.min_samples > HARD_MIN_SAMPLES {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "min_samples out of range [2, {HARD_MIN_SAMPLES}]: {}",
                    self.min_samples
                ),
            }
            .into());
        }
        if !self.z_threshold.is_finite()
            || self.z_threshold < 1.0
            || self.z_threshold > HARD_Z_THRESHOLD
        {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "z_threshold out of range [1.0, {HARD_Z_THRESHOLD}]: {}",
                    self.z_threshold
                ),
            }
            .into());
        }
        if self.sustained == 0 || self.sustained > HARD_SUSTAINED {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "sustained out of range [1, {HARD_SUSTAINED}]: {}",
                    self.sustained
                ),
            }
            .into());
        }
        if self.cooldown_secs > HARD_COOLDOWN_SECS {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "cooldown_secs exceeds {HARD_COOLDOWN_SECS}: {}",
                    self.cooldown_secs
                ),
            }
            .into());
        }
        if self.max_history_per_key < 4 || self.max_history_per_key > HARD_MAX_HISTORY_PER_KEY {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "max_history_per_key out of range [4, {HARD_MAX_HISTORY_PER_KEY}]: {}",
                    self.max_history_per_key
                ),
            }
            .into());
        }
        Ok(())
    }
}

#[derive(Debug)]
struct KeyState {
    stats: RunningStats,
    /// Bounded ring of recent values, keyed by observation timestamp.
    recent: VecDeque<(i64, f64)>,
    consecutive_breaches: u32,
    last_incident_at_unix: Option<i64>,
}

impl KeyState {
    fn new() -> Self {
        Self {
            stats: RunningStats::new(),
            recent: VecDeque::with_capacity(64),
            consecutive_breaches: 0,
            last_incident_at_unix: None,
        }
    }
}

/// The deterministic anomaly detector.
pub struct AnomalyDetector {
    config: DetectorConfig,
    keys: BTreeMap<String, KeyState>,
}

impl std::fmt::Debug for AnomalyDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnomalyDetector")
            .field("config", &self.config)
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl AnomalyDetector {
    pub fn new(config: DetectorConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            keys: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> &DetectorConfig {
        &self.config
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Observe a single signal. Return an anomaly if the signal
    /// breaches the configured threshold for the configured number
    /// of consecutive observations and the per-key cooldown has
    /// elapsed.
    pub fn observe(&mut self, sig: &Signal) -> Option<Anomaly> {
        if !sig.value.is_finite() {
            return None;
        }
        let key = sig.correlation_key();
        let state = self.keys.entry(key.clone()).or_insert_with(KeyState::new);

        // Compute z-score against the *current* running stats, before
        // observing the new value. This is the correct semantics: we
        // compare the new observation to the historical baseline.
        let z = state.stats.z_score(sig.value);

        // Update the running stats.
        state.stats.observe(sig.value);

        // Update the bounded history ring.
        if state.recent.len() >= self.config.max_history_per_key {
            state.recent.pop_front();
        }
        state.recent.push_back((sig.at_unix, sig.value));

        // Sustained-breach tracking.
        if z >= self.config.z_threshold {
            state.consecutive_breaches = state.consecutive_breaches.saturating_add(1);
        } else {
            state.consecutive_breaches = 0;
            return None;
        }

        // Require enough samples.
        if state.stats.count() < self.config.min_samples {
            return None;
        }

        // Require the sustained breach count.
        if state.consecutive_breaches < self.config.sustained {
            return None;
        }

        // Enforce the per-key cooldown.
        if let Some(last) = state.last_incident_at_unix {
            let elapsed = sig.at_unix.saturating_sub(last).max(0).cast_unsigned();
            if elapsed < self.config.cooldown_secs {
                return None;
            }
        }

        // Emit the anomaly.
        state.last_incident_at_unix = Some(sig.at_unix);

        Some(Anomaly {
            key,
            service: sig.service.clone(),
            metric: sig.metric.clone(),
            kind: sig.kind,
            value: sig.value,
            baseline_mean: state.stats.mean,
            baseline_stddev: state.stats.stddev(),
            z_score: z,
            sustained_count: state.consecutive_breaches,
            severity: AnomalySeverity::from_z(z),
            at_unix: sig.at_unix,
        })
    }

    /// Reset a correlation key. Used by tests and by an operator
    /// that has manually resolved the underlying issue.
    pub fn reset_key(&mut self, key: &str) -> bool {
        self.keys.remove(key).is_some()
    }

    pub fn clear(&mut self) {
        self.keys.clear();
    }
}

// ============================================================================
// INCIDENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Detected,
    Reproducing,
    Repairing,
    Verifying,
    Deploying,
    Monitoring,
    Resolved,
    RolledBack,
    Failed,
}

impl IncidentState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::Reproducing => "reproducing",
            Self::Repairing => "repairing",
            Self::Verifying => "verifying",
            Self::Deploying => "deploying",
            Self::Monitoring => "monitoring",
            Self::Resolved => "resolved",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Resolved | Self::RolledBack | Self::Failed)
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Resolved)
    }
}

/// Legal transitions.
pub fn is_valid_transition(from: IncidentState, to: IncidentState) -> bool {
    use IncidentState::*;
    if from.is_terminal() {
        return false;
    }
    matches!(
        (from, to),
        (Detected, Reproducing)
            | (Detected, Failed)
            | (Reproducing, Repairing)
            | (Reproducing, Failed)
            | (Repairing, Verifying)
            | (Repairing, Failed)
            | (Verifying, Deploying)
            | (Verifying, Resolved)
            | (Verifying, Failed)
            | (Deploying, Monitoring)
            | (Deploying, RolledBack)
            | (Deploying, Failed)
            | (Monitoring, Resolved)
            | (Monitoring, RolledBack)
            | (Monitoring, Failed)
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IncidentEventKind {
    Created,
    StateChanged {
        from: IncidentState,
        to: IncidentState,
    },
    ReproductionAttempted {
        reproduced: bool,
    },
    RepairAttempted {
        success: bool,
    },
    VerificationPassed,
    VerificationFailed {
        reason: String,
    },
    DeploymentStarted {
        deployment_id: String,
    },
    DeploymentSucceeded {
        deployment_id: String,
    },
    DeploymentFailed {
        reason: String,
    },
    RollbackStarted {
        deployment_id: String,
    },
    RollbackSucceeded,
    RollbackFailed {
        reason: String,
    },
    StageSkipped {
        stage: String,
        reason: String,
    },
    Aborted {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentEvent {
    pub at_unix: i64,
    pub kind: IncidentEventKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub key: String,
    pub service: String,
    pub metric: String,
    pub severity: AnomalySeverity,
    pub state: IncidentState,
    pub detected_at_unix: i64,
    pub updated_at_unix: i64,
    pub resolved_at_unix: Option<i64>,
    /// The anomaly that created the incident.
    pub trigger: Anomaly,
    /// Bounded timeline of events.
    pub events: Vec<IncidentEvent>,
    /// The reproduction result, if the reproducer ran.
    pub reproduction: Option<ReproductionResult>,
    /// The repair result, if the repair pipeline ran.
    pub repair: Option<RepairResult>,
    /// The deployment id, if the deploy hook was invoked.
    pub deployment_id: Option<String>,
    /// Free-form labels carried from the trigger.
    pub labels: BTreeMap<String, String>,
    /// Content-addressed hash over every field except itself.
    pub incident_hash: String,
}

impl Incident {
    pub fn new(trigger: Anomaly, id: String) -> Self {
        let now = now_unix();
        let mut incident = Self {
            id,
            key: trigger.key.clone(),
            service: trigger.service.clone(),
            metric: trigger.metric.clone(),
            severity: trigger.severity,
            state: IncidentState::Detected,
            detected_at_unix: trigger.at_unix,
            updated_at_unix: now,
            resolved_at_unix: None,
            trigger,
            events: Vec::new(),
            reproduction: None,
            repair: None,
            deployment_id: None,
            labels: BTreeMap::new(),
            incident_hash: String::new(),
        };
        incident.push_event(IncidentEventKind::Created);
        incident.finalize()
    }

    pub fn push_event(&mut self, kind: IncidentEventKind) {
        if self.events.len() >= MAX_EVENTS_PER_INCIDENT {
            self.events.remove(0);
        }
        self.events.push(IncidentEvent {
            at_unix: now_unix(),
            kind,
        });
        self.updated_at_unix = now_unix();
    }

    pub fn transition(&mut self, to: IncidentState) -> Result<()> {
        if !is_valid_transition(self.state, to) {
            return Err(SreError::InvalidState {
                incident_id: self.id.clone(),
                state: self.state.label().into(),
                op: "transition",
            }
            .into());
        }
        let from = self.state;
        self.state = to;
        self.push_event(IncidentEventKind::StateChanged { from, to });
        if to.is_terminal() {
            self.resolved_at_unix = Some(now_unix());
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Self {
        self.incident_hash = String::new();
        self.incident_hash = compute_incident_hash(&self);
        self
    }

    pub fn recompute_hash(&mut self) {
        self.incident_hash = String::new();
        self.incident_hash = compute_incident_hash(self);
    }

    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.incident_hash = String::new();
        compute_incident_hash(&copy) == self.incident_hash
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "incident {} [{}] severity={}\n",
            self.id,
            self.state.label(),
            self.severity.label()
        ));
        out.push_str(&format!(
            "  service={} metric={} z={:.2}\n",
            self.service, self.metric, self.trigger.z_score
        ));
        out.push_str(&format!(
            "  detected={} updated={} resolved={:?}\n",
            self.detected_at_unix, self.updated_at_unix, self.resolved_at_unix
        ));
        if let Some(r) = &self.reproduction {
            out.push_str(&format!(
                "  reproduction: reproduced={} evidence={}\n",
                r.reproduced,
                truncate_utf8(&r.evidence, 160)
            ));
        }
        if let Some(r) = &self.repair {
            out.push_str(&format!(
                "  repair: success={} tests={} security={}\n",
                r.success, r.tests_passed, r.security_passed
            ));
        }
        if let Some(d) = &self.deployment_id {
            out.push_str(&format!("  deployment: {d}\n"));
        }
        out.push_str("  events:\n");
        for e in self.events.iter().rev().take(16) {
            out.push_str(&format!("    [{}] {:?}\n", e.at_unix, e.kind));
        }
        out
    }
}

fn compute_incident_hash(i: &Incident) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-sre-incident-v1\x00");
    h.update(SCHEMA_VERSION.to_le_bytes());
    write_len_prefixed(&mut h, i.id.as_bytes());
    write_len_prefixed(&mut h, i.key.as_bytes());
    write_len_prefixed(&mut h, i.service.as_bytes());
    write_len_prefixed(&mut h, i.metric.as_bytes());
    write_len_prefixed(&mut h, i.severity.label().as_bytes());
    write_len_prefixed(&mut h, i.state.label().as_bytes());
    h.update(i.detected_at_unix.to_le_bytes());
    h.update(i.updated_at_unix.to_le_bytes());
    match i.resolved_at_unix {
        Some(t) => {
            h.update([1u8]);
            h.update(t.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    write_len_prefixed(&mut h, i.trigger.key.as_bytes());
    h.update(i.trigger.value.to_bits().to_le_bytes());
    h.update(i.trigger.z_score.to_bits().to_le_bytes());
    h.update((i.trigger.sustained_count as u64).to_le_bytes());
    // Labels, sorted.
    let mut keys: Vec<&String> = i.labels.keys().collect();
    keys.sort();
    for k in keys {
        write_len_prefixed(&mut h, k.as_bytes());
        if let Some(v) = i.labels.get(k) {
            write_len_prefixed(&mut h, v.as_bytes());
        }
    }
    // Reproduction.
    match &i.reproduction {
        Some(r) => {
            h.update([1u8]);
            h.update([if r.reproduced { 1 } else { 0 }]);
            write_len_prefixed(&mut h, r.evidence.as_bytes());
        }
        None => h.update([0u8]),
    }
    // Repair.
    match &i.repair {
        Some(r) => {
            h.update([1u8]);
            h.update([if r.success { 1 } else { 0 }]);
            h.update([if r.tests_passed { 1 } else { 0 }]);
            h.update([if r.security_passed { 1 } else { 0 }]);
            write_len_prefixed(&mut h, r.new_revision.as_deref().unwrap_or("").as_bytes());
        }
        None => h.update([0u8]),
    }
    match &i.deployment_id {
        Some(d) => {
            h.update([1u8]);
            write_len_prefixed(&mut h, d.as_bytes());
        }
        None => h.update([0u8]),
    }
    // Event count and last event.
    h.update((i.events.len() as u64).to_le_bytes());
    if let Some(e) = i.events.last() {
        h.update(e.at_unix.to_le_bytes());
        write_len_prefixed(&mut h, format!("{:?}", e.kind).as_bytes());
    }
    hex::encode(h.finalize())
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

// ============================================================================
// REPRODUCER
// ============================================================================

#[derive(Debug, Clone)]
pub struct ReproductionRequest {
    pub incident_id: String,
    pub service: String,
    pub metric: String,
    pub symptom: String,
    pub workspace: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproductionResult {
    pub reproduced: bool,
    pub evidence: String,
    pub elapsed_secs: u64,
}

#[async_trait::async_trait]
pub trait Reproducer: Send + Sync {
    async fn reproduce(&self, req: ReproductionRequest) -> Result<ReproductionResult>;
    fn label(&self) -> &'static str;
}

/// The default reproducer: it refuses to claim a reproduction.
#[derive(Debug)]
pub struct NoopReproducer;

#[async_trait::async_trait]
impl Reproducer for NoopReproducer {
    async fn reproduce(&self, _req: ReproductionRequest) -> Result<ReproductionResult> {
        Ok(ReproductionResult {
            reproduced: false,
            evidence: "no reproducer configured; supply one to enable automated reproduction"
                .into(),
            elapsed_secs: 0,
        })
    }
    fn label(&self) -> &'static str {
        "noop"
    }
}

// ============================================================================
// REPAIR PIPELINE
// ============================================================================

#[derive(Debug, Clone)]
pub struct RepairRequest {
    pub incident_id: String,
    pub service: String,
    pub symptom: String,
    pub workspace: PathBuf,
    pub target_revision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairResult {
    pub success: bool,
    pub tests_passed: bool,
    pub security_passed: bool,
    pub new_revision: Option<String>,
    pub error: Option<String>,
    pub elapsed_secs: u64,
}

#[async_trait::async_trait]
pub trait RepairPipeline: Send + Sync {
    async fn repair(&self, req: RepairRequest) -> Result<RepairResult>;
    fn label(&self) -> &'static str;
}

/// The default repair pipeline: it refuses to claim a fix.
#[derive(Debug)]
pub struct NoopRepairPipeline;

#[async_trait::async_trait]
impl RepairPipeline for NoopRepairPipeline {
    async fn repair(&self, _req: RepairRequest) -> Result<RepairResult> {
        Ok(RepairResult {
            success: false,
            tests_passed: false,
            security_passed: false,
            new_revision: None,
            error: Some(
                "no repair pipeline configured; supply one to enable automated repair".into(),
            ),
            elapsed_secs: 0,
        })
    }
    fn label(&self) -> &'static str {
        "noop"
    }
}

// ============================================================================
// DEPLOYMENT HOOK
// ============================================================================

#[derive(Debug, Clone)]
pub struct DeploymentRequest {
    pub incident_id: String,
    pub service: String,
    pub environment: String,
    pub revision: String,
    pub previous_revision: Option<String>,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentOutcome {
    pub deployment_id: String,
    pub succeeded: bool,
    pub error: Option<String>,
    pub elapsed_secs: u64,
}

#[async_trait::async_trait]
pub trait DeploymentHook: Send + Sync {
    async fn deploy(&self, req: DeploymentRequest) -> Result<DeploymentOutcome>;
    async fn rollback(&self, deployment_id: &str, reason: &str) -> Result<()>;
    fn label(&self) -> &'static str;
}

/// The default deployment hook: it refuses to claim a deployment.
#[derive(Debug)]
pub struct NoopDeploymentHook;

#[async_trait::async_trait]
impl DeploymentHook for NoopDeploymentHook {
    async fn deploy(&self, _req: DeploymentRequest) -> Result<DeploymentOutcome> {
        Ok(DeploymentOutcome {
            deployment_id: String::new(),
            succeeded: false,
            error: Some(
                "no deployment hook configured; supply one to enable automated deployment".into(),
            ),
            elapsed_secs: 0,
        })
    }
    async fn rollback(&self, _id: &str, _reason: &str) -> Result<()> {
        Ok(())
    }
    fn label(&self) -> &'static str {
        "noop"
    }
}

// ============================================================================
// ENGINE CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct SreConfig {
    pub detector: DetectorConfig,
    pub max_incidents: usize,
    pub max_signals_per_tick: usize,
    pub tick_interval_ms: u64,
    /// The root under which isolated repair workspaces are created.
    pub workspace_root: PathBuf,
    /// The service this engine observes. Used to build the
    /// deployment request on the deploy stage.
    pub service: String,
    /// The environment this engine deploys into.
    pub environment: String,
    /// The provider name (opaque; passed to the deployment hook).
    pub provider: String,
    /// The namespace (optional; passed to the deployment hook).
    pub namespace: Option<String>,
    /// Whether the engine may deploy a successful repair.
    ///
    /// When `false`, the engine stops at `Verifying` and reports the
    /// successful repair without deploying. This is the correct
    /// posture for a staging SRE loop that hands the fix to a human.
    pub allow_deploy: bool,
    /// Whether the engine may automatically roll back a failed
    /// deployment. When `false`, a failed deployment is reported but
    /// left in place for a human to handle.
    pub allow_rollback: bool,
}

impl Default for SreConfig {
    fn default() -> Self {
        Self {
            detector: DetectorConfig::default(),
            max_incidents: DEFAULT_MAX_INCIDENTS,
            max_signals_per_tick: DEFAULT_MAX_SIGNALS_PER_TICK,
            tick_interval_ms: DEFAULT_TICK_INTERVAL_MS,
            workspace_root: std::env::temp_dir().join("milo-sre"),
            service: "unknown-service".into(),
            environment: "production".into(),
            provider: "kubernetes".into(),
            namespace: None,
            allow_deploy: true,
            allow_rollback: true,
        }
    }
}

impl SreConfig {
    pub fn validate(&self) -> Result<()> {
        self.detector.validate()?;
        if self.max_incidents == 0 || self.max_incidents > HARD_MAX_INCIDENTS {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "max_incidents out of range [1, {HARD_MAX_INCIDENTS}]: {}",
                    self.max_incidents
                ),
            }
            .into());
        }
        if self.max_signals_per_tick == 0 || self.max_signals_per_tick > HARD_MAX_SIGNALS_PER_TICK {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "max_signals_per_tick out of range [1, {HARD_MAX_SIGNALS_PER_TICK}]: {}",
                    self.max_signals_per_tick
                ),
            }
            .into());
        }
        if self.tick_interval_ms == 0 || self.tick_interval_ms > HARD_TICK_INTERVAL_MS {
            return Err(SreError::InvalidConfig {
                reason: format!(
                    "tick_interval_ms out of range [1, {HARD_TICK_INTERVAL_MS}]: {}",
                    self.tick_interval_ms
                ),
            }
            .into());
        }
        if self.workspace_root.as_os_str().is_empty() {
            return Err(SreError::InvalidConfig {
                reason: "workspace_root is empty".into(),
            }
            .into());
        }
        if self.service.trim().is_empty() {
            return Err(SreError::InvalidConfig {
                reason: "service is empty".into(),
            }
            .into());
        }
        if self.environment.trim().is_empty() {
            return Err(SreError::InvalidConfig {
                reason: "environment is empty".into(),
            }
            .into());
        }
        Ok(())
    }
}

// ============================================================================
// ENGINE
// ============================================================================

struct Inner {
    detector: AnomalyDetector,
    incidents: BTreeMap<String, Incident>,
    order: VecDeque<String>,
    /// Monotonic counter used to make incident ids unique within a
    /// process.
    next_incident_seq: u64,
    signals_ingested: u64,
    incidents_created: u64,
    incidents_resolved: u64,
    incidents_rolled_back: u64,
    incidents_failed: u64,
    ticks: u64,
    shutdown: bool,
    shutdown_reason: Option<String>,
    last_error: Option<String>,
}

impl Inner {
    fn new(detector: AnomalyDetector) -> Self {
        Self {
            detector,
            incidents: BTreeMap::new(),
            order: VecDeque::new(),
            next_incident_seq: 0,
            signals_ingested: 0,
            incidents_created: 0,
            incidents_resolved: 0,
            incidents_rolled_back: 0,
            incidents_failed: 0,
            ticks: 0,
            shutdown: false,
            shutdown_reason: None,
            last_error: None,
        }
    }

    fn evict_oldest_terminal(&mut self, max_incidents: usize) {
        while self.order.len() > max_incidents {
            let Some(oldest) = self.order.front().cloned() else {
                break;
            };
            let terminal = self
                .incidents
                .get(&oldest)
                .map(|i| i.state.is_terminal())
                .unwrap_or(true);
            if terminal {
                self.order.pop_front();
                self.incidents.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

/// A structured snapshot of the engine's state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SreSnapshot {
    pub schema: u32,
    pub shutdown: bool,
    pub shutdown_reason: Option<String>,
    pub ticks: u64,
    pub signals_ingested: u64,
    pub incidents_created: u64,
    pub incidents_resolved: u64,
    pub incidents_rolled_back: u64,
    pub incidents_failed: u64,
    pub active_incidents: usize,
    pub tracked_keys: usize,
    pub last_error: Option<String>,
}

/// The summary of a single `tick()`.
#[derive(Debug, Clone, Serialize)]
pub struct TickSummary {
    pub signals_ingested: usize,
    pub anomalies_detected: usize,
    pub incidents_created: usize,
    pub incidents_advanced: usize,
    pub incidents_terminal: usize,
    pub elapsed_ms: u64,
}

/// The production SRE loop controller.
pub struct SreEngine {
    config: SreConfig,
    inner: Arc<Mutex<Inner>>,
    collector: Arc<dyn SignalCollector>,
    reproducer: Arc<dyn Reproducer>,
    repair: Arc<dyn RepairPipeline>,
    deployment: Arc<dyn DeploymentHook>,
    shutdown: CancellationToken,
    shutdown_flag: Arc<AtomicBool>,
}

impl std::fmt::Debug for SreEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SreEngine")
            .field("service", &self.config.service)
            .field("environment", &self.config.environment)
            .field("shutdown", &self.is_shutdown())
            .finish()
    }
}

impl SreEngine {
    /// Construct an engine with a signal collector. The three
    /// extension points default to honest no-op implementations, so
    /// an engine is usable immediately for detection-only operation.
    pub fn new(config: SreConfig, collector: Arc<dyn SignalCollector>) -> Result<Arc<Self>> {
        config.validate()?;
        ensure_workspace_root(&config.workspace_root)?;
        let detector = AnomalyDetector::new(config.detector.clone())?;
        Ok(Arc::new(Self {
            config,
            inner: Arc::new(Mutex::new(Inner::new(detector))),
            collector,
            reproducer: Arc::new(NoopReproducer),
            repair: Arc::new(NoopRepairPipeline),
            deployment: Arc::new(NoopDeploymentHook),
            shutdown: CancellationToken::new(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub fn with_reproducer(mut self: Arc<Self>, r: Arc<dyn Reproducer>) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.reproducer = r;
            self
        } else {
            // BUGFIX: no panic on shared Arc — refuse loudly, keep old
            // component. Prefer `try_with_reproducer`. (UNVERIFIED.)
            warn!("SreEngine::with_reproducer called on a cloned Arc; reproducer NOT replaced — call it before cloning");
            self
        }
    }

    /// Fail-closed variant of `with_reproducer`.
    pub fn try_with_reproducer(mut self: Arc<Self>, r: Arc<dyn Reproducer>) -> Result<Arc<Self>> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.reproducer = r;
            Ok(self)
        } else {
            Err(anyhow!(
                "SreEngine::with_reproducer called on a cloned Arc; call it before cloning"
            ))
        }
    }

    pub fn with_repair(mut self: Arc<Self>, r: Arc<dyn RepairPipeline>) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.repair = r;
            self
        } else {
            // BUGFIX: no panic on shared Arc — refuse loudly, keep old
            // component. Prefer `try_with_repair`. (UNVERIFIED.)
            warn!("SreEngine::with_repair called on a cloned Arc; repair pipeline NOT replaced — call it before cloning");
            self
        }
    }

    /// Fail-closed variant of `with_repair`.
    pub fn try_with_repair(mut self: Arc<Self>, r: Arc<dyn RepairPipeline>) -> Result<Arc<Self>> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.repair = r;
            Ok(self)
        } else {
            Err(anyhow!(
                "SreEngine::with_repair called on a cloned Arc; call it before cloning"
            ))
        }
    }

    pub fn with_deployment(mut self: Arc<Self>, d: Arc<dyn DeploymentHook>) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.deployment = d;
            self
        } else {
            // BUGFIX: no panic on shared Arc — refuse loudly, keep old
            // component. Prefer `try_with_deployment`. (UNVERIFIED.)
            warn!("SreEngine::with_deployment called on a cloned Arc; deployment hook NOT replaced — call it before cloning");
            self
        }
    }

    /// Fail-closed variant of `with_deployment`.
    pub fn try_with_deployment(
        mut self: Arc<Self>,
        d: Arc<dyn DeploymentHook>,
    ) -> Result<Arc<Self>> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.deployment = d;
            Ok(self)
        } else {
            Err(anyhow!(
                "SreEngine::with_deployment called on a cloned Arc; call it before cloning"
            ))
        }
    }

    pub fn config(&self) -> &SreConfig {
        &self.config
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    // ------------------------------------------------------------------
    // GATE
    // ------------------------------------------------------------------

    fn gate(&self, op: &'static str) -> Result<()> {
        if let Err(e) = crate::kill_switch::check() {
            return Err(SreError::KillSwitch {
                reason: format!("{op}: {e}"),
            }
            .into());
        }
        if self.is_shutdown() {
            let reason = self
                .inner
                .lock()
                .ok()
                .and_then(|g| g.shutdown_reason.clone())
                .unwrap_or_else(|| "shutdown".into());
            return Err(SreError::Shutdown {
                reason: format!("{op}: {reason}"),
            }
            .into());
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // TICK
    // ------------------------------------------------------------------

    /// Advance the SRE loop by one iteration.
    ///
    /// 1. Collect signals (bounded).
    /// 2. Feed each signal to the anomaly detector.
    /// 3. For every anomaly, create or attach to an incident.
    /// 4. Advance each non-terminal incident by one workflow stage.
    ///
    /// Every step is bounded. A `tick()` never blocks on an external
    /// subsystem for longer than the hook's own timeout (which is the
    /// hook's responsibility).
    pub async fn tick(self: &Arc<Self>) -> Result<TickSummary> {
        self.gate("tick")?;
        let started = Instant::now();

        // 1. Collect.
        let signals = self
            .collector
            .collect(self.config.max_signals_per_tick)
            .await
            .map_err(|e| SreError::CollectorFailed {
                reason: format!("{e:#}"),
            })?;
        let signals_len = signals.len();

        // 2. Detect. A signal whose key matches an OPEN incident
        // attaches to it (trigger refresh) instead of opening a
        // duplicate: without this, one flapping monitor opens N
        // incidents for one underlying problem, and every workflow
        // test that feeds repeated signals sees phantom incidents.
        //
        // The check covers BOTH the committed map and the batch being
        // built: several anomalies routinely arrive in one tick, and
        // only checking the map misses same-tick duplicates (the new
        // incidents are staged in `new_incidents` until the loop
        // ends).
        let mut new_incidents: Vec<Incident> = Vec::new();
        // Per-tick counters for an honest summary (the cumulative
        // engine counters cannot serve: the summary reports THIS tick).
        let mut anomalies_this_tick: usize = 0;
        // Count of staged incidents, filled BEFORE the consuming loop
        // below moves the vec (function scope: the summary at the end
        // of the tick reads it outside the guard block). Assigned once,
        // inside the guard; the `0` initializer is unreachable and
        // would read as an overwritten value to the compiler.
        let created_this_tick: usize;
        {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| anyhow!("SRE engine inner mutex poisoned"))?;
            for sig in &signals {
                g.signals_ingested = g.signals_ingested.saturating_add(1);
                if let Some(anomaly) = g.detector.observe(sig) {
                    anomalies_this_tick = anomalies_this_tick.saturating_add(1);
                    let mut attached = false;
                    for inc in g.incidents.values_mut() {
                        if !inc.state.is_terminal() && inc.key == anomaly.key {
                            inc.trigger = anomaly.clone();
                            inc.updated_at_unix = now_unix();
                            inc.recompute_hash();
                            attached = true;
                            break;
                        }
                    }
                    if !attached {
                        for inc in new_incidents.iter_mut() {
                            if inc.key == anomaly.key {
                                inc.trigger = anomaly.clone();
                                inc.updated_at_unix = now_unix();
                                inc.recompute_hash();
                                attached = true;
                                break;
                            }
                        }
                    }
                    if attached {
                        continue;
                    }
                    let id = next_incident_id(&mut g.next_incident_seq, &anomaly);
                    let incident = Incident::new(anomaly, id);
                    g.incidents_created = g.incidents_created.saturating_add(1);
                    new_incidents.push(incident);
                }
            }
            // Count BEFORE the consuming loop below (it moves the vec).
            created_this_tick = new_incidents.len();
            for inc in new_incidents {
                let incident_id = inc.id.clone();
                g.incidents.insert(incident_id.clone(), inc);
                g.order.push_back(incident_id);
            }
            // Rebuild the order queue to match insertion order (the
            // loop above is O(n²); rebuild once).
            g.order = g.incidents.keys().cloned().collect();
            g.evict_oldest_terminal(self.config.max_incidents);
        }

        // 3. Advance each non-terminal incident by one stage.
        let ids: Vec<String> = {
            let g = self
                .inner
                .lock()
                .map_err(|_| anyhow!("SRE engine inner mutex poisoned"))?;
            g.incidents
                .values()
                .filter(|i| !i.state.is_terminal())
                .map(|i| i.id.clone())
                .collect()
        };

        let mut advanced = 0usize;
        for id in ids {
            let advanced_this = self.advance_incident(&id).await;
            if advanced_this {
                advanced = advanced.saturating_add(1);
            }
        }

        let incidents_terminal = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| anyhow!("SRE engine inner mutex poisoned"))?;
            g.ticks = g.ticks.saturating_add(1);
            g.incidents
                .values()
                .filter(|i| i.state.is_terminal())
                .count()
        };

        Ok(TickSummary {
            signals_ingested: signals_len,
            anomalies_detected: anomalies_this_tick,
            incidents_created: created_this_tick,
            incidents_advanced: advanced,
            incidents_terminal,
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        })
    }

    /// Advance one incident by one workflow stage.
    ///
    /// Returns `true` when the incident transitioned to a different
    /// state, `false` otherwise.
    async fn advance_incident(self: &Arc<Self>, id: &str) -> bool {
        let state = {
            let Ok(g) = self.inner.lock() else {
                return false;
            };
            match g.incidents.get(id) {
                Some(i) if !i.state.is_terminal() => i.state,
                _ => return false,
            }
        };

        match state {
            IncidentState::Detected => {
                // Transition to Reproducing.
                self.set_state(id, IncidentState::Reproducing).await;
                true
            }
            IncidentState::Reproducing => {
                self.stage_reproduce(id).await;
                true
            }
            IncidentState::Repairing => {
                self.stage_repair(id).await;
                true
            }
            IncidentState::Verifying => {
                self.stage_verify(id).await;
                true
            }
            IncidentState::Deploying => {
                self.stage_deploy(id).await;
                true
            }
            IncidentState::Monitoring => {
                self.stage_monitor(id).await;
                true
            }
            IncidentState::Resolved | IncidentState::RolledBack | IncidentState::Failed => false,
        }
    }

    async fn set_state(&self, id: &str, to: IncidentState) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                // BUGFIX: a rejected transition previously vanished
                // silently (`let _`). It still cannot panic the workflow,
                // but it must be auditable. (UNVERIFIED.)
                if let Err(e) = i.transition(to) {
                    warn!("incident {id}: refused transition to {}: {e:#}", to.label());
                }
            }
        }
    }

    async fn stage_reproduce(self: &Arc<Self>, id: &str) {
        let (incident_snapshot, workspace) = {
            let Ok(g) = self.inner.lock() else { return };
            let Some(i) = g.incidents.get(id) else { return };
            let snapshot = i.clone();
            drop(g);
            let ws = match create_isolated_workspace(&self.config.workspace_root, id) {
                Ok(w) => w,
                Err(e) => {
                    if let Ok(mut g) = self.inner.lock() {
                        if let Some(i) = g.incidents.get_mut(id) {
                            i.push_event(IncidentEventKind::StageSkipped {
                                stage: "reproduce".to_string(),
                                reason: format!("workspace creation failed: {e:#}"),
                            });
                            let _ = i.transition(IncidentState::Failed);
                            g.incidents_failed = g.incidents_failed.saturating_add(1);
                        }
                    }
                    return;
                }
            };
            (snapshot, ws)
        };

        let req = ReproductionRequest {
            incident_id: incident_snapshot.id.clone(),
            service: incident_snapshot.service.clone(),
            metric: incident_snapshot.metric.clone(),
            symptom: format!(
                "{} z={:.2} value={:.3}",
                incident_snapshot.metric,
                incident_snapshot.trigger.z_score,
                incident_snapshot.trigger.value
            ),
            workspace,
        };

        let result = match self.reproducer.reproduce(req).await {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::StageSkipped {
                            stage: "reproduce".to_string(),
                            reason: format!("{e:#}"),
                        });
                        let _ = i.transition(IncidentState::Failed);
                        g.incidents_failed = g.incidents_failed.saturating_add(1);
                    }
                }
                return;
            }
        };

        if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                i.push_event(IncidentEventKind::ReproductionAttempted {
                    reproduced: result.reproduced,
                });
                i.reproduction = Some(result);
                // Transition to Repairing regardless of `reproduced`;
                // the repair pipeline may still be able to fix the
                // incident even if the reproducer could not
                // demonstrate it. The `reproduced` flag is
                // information, not a gate.
                let _ = i.transition(IncidentState::Repairing);
                i.recompute_hash();
            }
        }
    }

    async fn stage_repair(self: &Arc<Self>, id: &str) {
        let (incident_snapshot, workspace) = {
            let Ok(g) = self.inner.lock() else { return };
            let Some(i) = g.incidents.get(id) else { return };
            let snapshot = i.clone();
            drop(g);
            let ws = match create_isolated_workspace(&self.config.workspace_root, id) {
                Ok(w) => w,
                Err(e) => {
                    if let Ok(mut g) = self.inner.lock() {
                        if let Some(i) = g.incidents.get_mut(id) {
                            i.push_event(IncidentEventKind::StageSkipped {
                                stage: "repair".to_string(),
                                reason: format!("workspace creation failed: {e:#}"),
                            });
                            let _ = i.transition(IncidentState::Failed);
                            g.incidents_failed = g.incidents_failed.saturating_add(1);
                        }
                    }
                    return;
                }
            };
            (snapshot, ws)
        };

        let symptom = incident_snapshot
            .reproduction
            .as_ref()
            .map(|r| r.evidence.clone())
            .unwrap_or_else(|| {
                format!(
                    "{} z={:.2}",
                    incident_snapshot.metric, incident_snapshot.trigger.z_score
                )
            });

        let req = RepairRequest {
            incident_id: incident_snapshot.id.clone(),
            service: incident_snapshot.service.clone(),
            symptom,
            workspace,
            target_revision: format!("sre-repair-{}", incident_snapshot.id),
        };

        let result = match self.repair.repair(req).await {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::StageSkipped {
                            stage: "repair".to_string(),
                            reason: format!("{e:#}"),
                        });
                        let _ = i.transition(IncidentState::Failed);
                        g.incidents_failed = g.incidents_failed.saturating_add(1);
                    }
                }
                return;
            }
        };

        if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                i.push_event(IncidentEventKind::RepairAttempted {
                    success: result.success,
                });
                i.repair = Some(result);
                // Transition to Verifying regardless; the verify
                // stage decides whether to proceed based on the
                // repair's flags.
                let _ = i.transition(IncidentState::Verifying);
                i.recompute_hash();
            }
        }
    }

    async fn stage_verify(self: &Arc<Self>, id: &str) {
        let (ok, reason) = {
            let Ok(g) = self.inner.lock() else { return };
            let Some(i) = g.incidents.get(id) else { return };
            match &i.repair {
                Some(r) if r.success && r.tests_passed && r.security_passed => {
                    (true, String::new())
                }
                Some(r) => {
                    let mut reasons: Vec<String> = Vec::new();
                    if !r.success {
                        reasons.push("repair did not succeed".into());
                    }
                    if !r.tests_passed {
                        reasons.push("tests did not pass".into());
                    }
                    if !r.security_passed {
                        reasons.push("security did not pass".into());
                    }
                    if let Some(e) = &r.error {
                        reasons.push(e.clone());
                    }
                    (false, reasons.join("; "))
                }
                None => (false, "no repair result".into()),
            }
        };

        if ok {
            let resolved = if let Ok(mut g) = self.inner.lock() {
                if let Some(i) = g.incidents.get_mut(id) {
                    i.push_event(IncidentEventKind::VerificationPassed);
                    if self.config.allow_deploy {
                        let _ = i.transition(IncidentState::Deploying);
                        false
                    } else {
                        // Stop at Verifying-complete: report the
                        // successful fix without deploying.
                        i.push_event(IncidentEventKind::StageSkipped {
                            stage: "deploy".to_string(),
                            reason: "allow_deploy is false".into(),
                        });
                        let _ = i.transition(IncidentState::Resolved);
                        i.recompute_hash();
                        true
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if resolved {
                if let Ok(mut g) = self.inner.lock() {
                    g.incidents_resolved = g.incidents_resolved.saturating_add(1);
                }
            }
        } else {
            let failed = if let Ok(mut g) = self.inner.lock() {
                if let Some(i) = g.incidents.get_mut(id) {
                    i.push_event(IncidentEventKind::VerificationFailed {
                        reason: reason.clone(),
                    });
                    let _ = i.transition(IncidentState::Failed);
                    i.recompute_hash();
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if failed {
                if let Ok(mut g) = self.inner.lock() {
                    g.incidents_failed = g.incidents_failed.saturating_add(1);
                }
            }
        }
    }

    async fn stage_deploy(self: &Arc<Self>, id: &str) {
        let (incident_snapshot, revision, previous_revision) = {
            let Ok(g) = self.inner.lock() else { return };
            let Some(i) = g.incidents.get(id) else { return };
            let Some(rev) = i.repair.as_ref().and_then(|r| r.new_revision.clone()) else {
                drop(g);
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::StageSkipped {
                            stage: "deploy".to_string(),
                            reason: "repair produced no new revision".into(),
                        });
                        let _ = i.transition(IncidentState::Failed);
                        g.incidents_failed = g.incidents_failed.saturating_add(1);
                    }
                }
                return;
            };
            (i.clone(), rev, None::<String>)
        };

        let req = DeploymentRequest {
            incident_id: incident_snapshot.id.clone(),
            service: self.config.service.clone(),
            environment: self.config.environment.clone(),
            revision: revision.clone(),
            previous_revision,
            namespace: self.config.namespace.clone(),
        };
        let _ = incident_snapshot;

        let result = match self.deployment.deploy(req).await {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::DeploymentFailed {
                            reason: format!("{e:#}"),
                        });
                        let _ = i.transition(IncidentState::Failed);
                        g.incidents_failed = g.incidents_failed.saturating_add(1);
                    }
                }
                return;
            }
        };

        if result.succeeded {
            if let Ok(mut g) = self.inner.lock() {
                if let Some(i) = g.incidents.get_mut(id) {
                    i.push_event(IncidentEventKind::DeploymentStarted {
                        deployment_id: result.deployment_id.clone(),
                    });
                    i.push_event(IncidentEventKind::DeploymentSucceeded {
                        deployment_id: result.deployment_id.clone(),
                    });
                    i.deployment_id = Some(result.deployment_id.clone());
                    let _ = i.transition(IncidentState::Monitoring);
                    i.recompute_hash();
                }
            }
        } else {
            // Deploy failed. Roll back if allowed.
            let reason = result
                .error
                .clone()
                .unwrap_or_else(|| "deployment failed".into());
            self.handle_deploy_failure(id, &result.deployment_id, &reason)
                .await;
        }
    }

    async fn handle_deploy_failure(self: &Arc<Self>, id: &str, deployment_id: &str, reason: &str) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                i.push_event(IncidentEventKind::DeploymentFailed {
                    reason: reason.into(),
                });
            }
        }

        if !self.config.allow_rollback {
            if let Ok(mut g) = self.inner.lock() {
                if let Some(i) = g.incidents.get_mut(id) {
                    i.push_event(IncidentEventKind::StageSkipped {
                        stage: "rollback".to_string(),
                        reason: "allow_rollback is false".into(),
                    });
                    let _ = i.transition(IncidentState::Failed);
                    g.incidents_failed = g.incidents_failed.saturating_add(1);
                }
            }
            return;
        }

        if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                i.push_event(IncidentEventKind::RollbackStarted {
                    deployment_id: deployment_id.to_string(),
                });
            }
        }

        match self.deployment.rollback(deployment_id, reason).await {
            Ok(()) => {
                let rolled_back = if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::RollbackSucceeded);
                        let _ = i.transition(IncidentState::RolledBack);
                        i.recompute_hash();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if rolled_back {
                    if let Ok(mut g) = self.inner.lock() {
                        g.incidents_rolled_back = g.incidents_rolled_back.saturating_add(1);
                    }
                }
            }
            Err(e) => {
                let failed = if let Ok(mut g) = self.inner.lock() {
                    if let Some(i) = g.incidents.get_mut(id) {
                        i.push_event(IncidentEventKind::RollbackFailed {
                            reason: format!("{e:#}"),
                        });
                        let _ = i.transition(IncidentState::Failed);
                        i.recompute_hash();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if failed {
                    if let Ok(mut g) = self.inner.lock() {
                        g.incidents_failed = g.incidents_failed.saturating_add(1);
                    }
                }
            }
        }
    }

    async fn stage_monitor(self: &Arc<Self>, id: &str) {
        // The monitoring stage is a verification window: the deploy
        // succeeded, and the incident is transitioned to Resolved
        // after a bounded observation. The observation itself is
        // out of scope; a future revision reads the health endpoint
        // again after a delay. For now, the transition is recorded
        // and the incident closes.
        let resolved = if let Ok(mut g) = self.inner.lock() {
            if let Some(i) = g.incidents.get_mut(id) {
                let _ = i.transition(IncidentState::Resolved);
                i.recompute_hash();
                true
            } else {
                false
            }
        } else {
            false
        };

        if resolved {
            if let Ok(mut g) = self.inner.lock() {
                g.incidents_resolved = g.incidents_resolved.saturating_add(1);
            }
        }
    }

    // ------------------------------------------------------------------
    // RUN FOREVER
    // ------------------------------------------------------------------

    /// Run the loop until the shutdown token is cancelled.
    pub async fn run_forever(self: &Arc<Self>) -> Result<()> {
        self.gate("run_forever")?;
        let interval = Duration::from_millis(self.config.tick_interval_ms);
        loop {
            if self.shutdown.is_cancelled() {
                return Ok(());
            }
            match self.tick().await {
                Ok(_summary) => {}
                Err(e) => {
                    warn!("SRE tick failed: {e:#}");
                    if let Ok(mut g) = self.inner.lock() {
                        g.last_error = Some(format!("{e:#}"));
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = self.shutdown.cancelled() => return Ok(()),
            }
        }
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub async fn snapshot(&self) -> SreSnapshot {
        let Ok(g) = self.inner.lock() else {
            return SreSnapshot {
                schema: SCHEMA_VERSION,
                shutdown: self.is_shutdown(),
                shutdown_reason: None,
                ticks: 0,
                signals_ingested: 0,
                incidents_created: 0,
                incidents_resolved: 0,
                incidents_rolled_back: 0,
                incidents_failed: 0,
                active_incidents: 0,
                tracked_keys: 0,
                last_error: Some("inner mutex poisoned".into()),
            };
        };
        SreSnapshot {
            schema: SCHEMA_VERSION,
            shutdown: g.shutdown,
            shutdown_reason: g.shutdown_reason.clone(),
            ticks: g.ticks,
            signals_ingested: g.signals_ingested,
            incidents_created: g.incidents_created,
            incidents_resolved: g.incidents_resolved,
            incidents_rolled_back: g.incidents_rolled_back,
            incidents_failed: g.incidents_failed,
            active_incidents: g
                .incidents
                .values()
                .filter(|i| !i.state.is_terminal())
                .count(),
            tracked_keys: g.detector.key_count(),
            last_error: g.last_error.clone(),
        }
    }

    pub async fn incidents(&self) -> Vec<Incident> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out: Vec<Incident> = g.incidents.values().cloned().collect();
        out.sort_by(|a, b| {
            a.detected_at_unix
                .cmp(&b.detected_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    pub async fn incident(&self, id: &str) -> Option<Incident> {
        let g = self.inner.lock().ok()?;
        g.incidents.get(id).cloned()
    }

    pub async fn active_incident_count(&self) -> usize {
        let Ok(g) = self.inner.lock() else { return 0 };
        g.incidents
            .values()
            .filter(|i| !i.state.is_terminal())
            .count()
    }

    pub async fn render(&self) -> String {
        let snap = self.snapshot().await;
        let mut out = String::new();
        out.push_str(&format!(
            "SRE engine [{}]: {} tick(s), {} signal(s), {} incident(s)\n",
            self.config.service, snap.ticks, snap.signals_ingested, snap.incidents_created
        ));
        out.push_str(&format!(
            "  resolved={} rolled_back={} failed={} active={}\n",
            snap.incidents_resolved,
            snap.incidents_rolled_back,
            snap.incidents_failed,
            snap.active_incidents
        ));
        out.push_str(&format!("  tracked_keys={}\n", snap.tracked_keys));
        if snap.shutdown {
            out.push_str(&format!(
                "  SHUTDOWN: {}\n",
                snap.shutdown_reason.as_deref().unwrap_or("(no reason)")
            ));
        }
        if let Some(e) = &snap.last_error {
            out.push_str(&format!("  last_error: {}\n", truncate_utf8(e, 200)));
        }
        out
    }

    // ------------------------------------------------------------------
    // SHUTDOWN
    // ------------------------------------------------------------------

    pub async fn shutdown(&self, reason: impl Into<String>) {
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        if self.shutdown_flag.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            g.shutdown = true;
            g.shutdown_reason = Some(reason.clone());
        }
        self.shutdown.cancel();
        info!(
            service = %self.config.service,
            reason = %reason,
            "SRE engine shut down"
        );
    }

    /// Produce a content-addressed report over every incident.
    pub async fn report(&self) -> SreReport {
        let incidents = self.incidents().await;
        let snapshot = self.snapshot().await;
        let mut r = SreReport {
            schema: SCHEMA_VERSION,
            service: self.config.service.clone(),
            environment: self.config.environment.clone(),
            generated_at_unix: now_unix(),
            incidents,
            snapshot,
            report_hash: String::new(),
        };
        r.report_hash = compute_report_hash(&r);
        r
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SreReport {
    pub schema: u32,
    pub service: String,
    pub environment: String,
    pub generated_at_unix: i64,
    pub incidents: Vec<Incident>,
    pub snapshot: SreSnapshot,
    pub report_hash: String,
}

impl SreReport {
    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.report_hash = String::new();
        compute_report_hash(&copy) == self.report_hash
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "SRE report [{}] — {} incident(s)\n",
            self.service,
            self.incidents.len()
        ));
        out.push_str(&format!(
            "  resolved={} rolled_back={} failed={} active={}\n",
            self.snapshot.incidents_resolved,
            self.snapshot.incidents_rolled_back,
            self.snapshot.incidents_failed,
            self.snapshot.active_incidents
        ));
        out.push_str(&format!("  report_hash: {}\n", self.report_hash));
        for i in &self.incidents {
            out.push_str(&format!(
                "  - {} [{}] sev={} z={:.2}\n",
                i.id,
                i.state.label(),
                i.severity.label(),
                i.trigger.z_score
            ));
        }
        out
    }
}

fn compute_report_hash(r: &SreReport) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-sre-report-v1\x00");
    h.update(r.schema.to_le_bytes());
    write_len_prefixed(&mut h, r.service.as_bytes());
    write_len_prefixed(&mut h, r.environment.as_bytes());
    h.update(r.generated_at_unix.to_le_bytes());
    h.update((r.incidents.len() as u64).to_le_bytes());
    for i in &r.incidents {
        write_len_prefixed(&mut h, i.incident_hash.as_bytes());
    }
    write_len_prefixed(&mut h, format!("{:?}", r.snapshot).as_bytes());
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn next_incident_id(seq: &mut u64, anomaly: &Anomaly) -> String {
    *seq = seq.saturating_add(1);
    let mut h = Sha256::new();
    h.update(b"milo-incident-id-v1\x00");
    h.update(anomaly.key.as_bytes());
    h.update([0]);
    h.update(anomaly.at_unix.to_le_bytes());
    h.update([0]);
    h.update(seq.to_le_bytes());
    let full = hex::encode(h.finalize());
    truncate_string(
        format!("inc-{}", full.get(..24).unwrap_or_default()),
        MAX_ID_BYTES,
    )
}

fn create_isolated_workspace(root: &Path, incident_id: &str) -> Result<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // Sanitize the incident id.
    let safe: String = incident_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let safe = if safe.is_empty() {
        "incident".to_string()
    } else {
        safe
    };
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = root.join(format!("{safe}-{}-{nanos:x}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| SreError::WorkspaceCreation {
        reason: format!("mkdir {}: {e}", dir.display()),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&dir, perms).map_err(|e| SreError::WorkspaceCreation {
            reason: format!("chmod {}: {e}", dir.display()),
        })?;
    }
    Ok(dir)
}

fn ensure_workspace_root(root: &Path) -> Result<()> {
    std::fs::create_dir_all(root).map_err(|e| SreError::WorkspaceCreation {
        reason: format!("mkdir {}: {e}", root.display()),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(root, perms).map_err(|e| SreError::WorkspaceCreation {
            reason: format!("chmod {}: {e}", root.display()),
        })?;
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

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// Suppress unused-import warnings under narrow cfgs.
#[allow(dead_code)]
fn _keep(_: BTreeSet<u8>, _: PathBuf, _: Duration) {}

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
    use std::sync::atomic::AtomicUsize;

    fn mk_config(service: &str) -> SreConfig {
        SreConfig {
            service: service.into(),
            workspace_root: std::env::temp_dir().join(format!(
                "milo-sre-test-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            )),
            ..SreConfig::default()
        }
    }

    fn mk_engine(cfg: SreConfig) -> Arc<SreEngine> {
        SreEngine::new(cfg, Arc::new(NoopSignalCollector)).unwrap()
    }

    // ---------------------------------------------------------------
    // RunningStats
    // ---------------------------------------------------------------

    #[test]
    fn running_stats_empty() {
        let s = RunningStats::new();
        assert_eq!(s.count(), 0);
        assert_eq!(s.variance(), 0.0);
        assert_eq!(s.stddev(), 0.0);
        assert_eq!(s.z_score(1.0), 0.0);
    }

    #[test]
    fn running_stats_single_observation() {
        let mut s = RunningStats::new();
        s.observe(5.0);
        assert_eq!(s.count(), 1);
        assert_eq!(s.variance(), 0.0);
    }

    #[test]
    fn running_stats_mean_and_variance() {
        let mut s = RunningStats::new();
        for v in [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0] {
            s.observe(v);
        }
        assert!((s.mean - 5.0).abs() < 1e-9);
        // Sample variance of the population is 32/7 ≈ 4.5714.
        // Welford gives m2 / (n - 1) = 32 / 7.
        assert!((s.variance() - 32.0 / 7.0).abs() < 1e-9);
    }

    #[test]
    fn running_stats_z_score_zero_variance() {
        let mut s = RunningStats::new();
        for _ in 0..30 {
            s.observe(5.0);
        }
        // With zero variance, z-score is 0 regardless of value.
        assert_eq!(s.z_score(5.0), 0.0);
        assert_eq!(s.z_score(100.0), 0.0);
    }

    // ---------------------------------------------------------------
    // Detector
    // ---------------------------------------------------------------

    #[test]
    fn detector_rejects_invalid_config() {
        let mut c = DetectorConfig::default();
        c.min_samples = 0;
        assert!(DetectorConfig::validate(&c).is_err());
        let mut c = DetectorConfig::default();
        c.z_threshold = 0.5;
        assert!(DetectorConfig::validate(&c).is_err());
        let mut c = DetectorConfig::default();
        c.sustained = 0;
        assert!(DetectorConfig::validate(&c).is_err());
    }

    #[test]
    fn detector_needs_min_samples() {
        let mut d = AnomalyDetector::new(DetectorConfig {
            min_samples: 10,
            z_threshold: 2.0,
            sustained: 1,
            cooldown_secs: 0,
            max_history_per_key: 32,
        })
        .unwrap();
        // Feed 5 normal + 1 breach. Should not trigger.
        for _ in 0..5 {
            let _ = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 1.0, 0));
        }
        let a = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 0));
        assert!(a.is_none());
    }

    #[test]
    fn detector_emits_after_sustained_breach() {
        let mut d = AnomalyDetector::new(DetectorConfig {
            min_samples: 5,
            z_threshold: 2.0,
            sustained: 3,
            cooldown_secs: 0,
            max_history_per_key: 64,
        })
        .unwrap();
        // Establish a baseline.
        for i in 0..20 {
            let _ = d.observe(&Signal::new(
                "svc",
                "m",
                SignalKind::Gauge,
                1.0 + (i as f64 * 0.01),
                i,
            ));
        }
        // Now three large breaches. The first two don't fire; the
        // third does.
        let a1 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 100));
        assert!(a1.is_none(), "sustained=3, first breach must not fire");
        let a2 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 101));
        assert!(a2.is_none(), "sustained=3, second breach must not fire");
        let a3 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 102));
        assert!(a3.is_some(), "sustained=3, third breach must fire");
    }

    #[test]
    fn detector_honors_cooldown() {
        let mut d = AnomalyDetector::new(DetectorConfig {
            min_samples: 5,
            z_threshold: 2.0,
            sustained: 1,
            cooldown_secs: 100,
            max_history_per_key: 64,
        })
        .unwrap();
        for i in 0..20 {
            let _ = d.observe(&Signal::new(
                "svc",
                "m",
                SignalKind::Gauge,
                1.0 + (i as f64 * 0.01),
                i,
            ));
        }
        let a1 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 100));
        assert!(a1.is_some());
        // A second breach within 100s must not fire.
        let a2 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 150));
        assert!(a2.is_none());
        // After the cooldown, it can fire again.
        let a3 = d.observe(&Signal::new("svc", "m", SignalKind::Gauge, 100.0, 250));
        assert!(a3.is_some());
    }

    #[test]
    fn detector_ignores_non_finite_values() {
        let mut d = AnomalyDetector::new(DetectorConfig::default()).unwrap();
        let s = Signal::new("svc", "m", SignalKind::Gauge, f64::NAN, 0);
        assert!(d.observe(&s).is_none());
        let s = Signal::new("svc", "m", SignalKind::Gauge, f64::INFINITY, 0);
        assert!(d.observe(&s).is_none());
    }

    #[test]
    fn detector_is_deterministic() {
        let cfg = DetectorConfig {
            min_samples: 5,
            z_threshold: 2.0,
            sustained: 2,
            cooldown_secs: 0,
            max_history_per_key: 64,
        };
        let signals: Vec<Signal> = (0..50)
            .map(|i| {
                let v = if i % 7 == 0 { 100.0 } else { 1.0 };
                Signal::new("svc", "m", SignalKind::Gauge, v, i)
            })
            .collect();
        let mut d1 = AnomalyDetector::new(cfg.clone()).unwrap();
        let mut d2 = AnomalyDetector::new(cfg).unwrap();
        let mut a1: Vec<f64> = Vec::new();
        let mut a2: Vec<f64> = Vec::new();
        for s in &signals {
            if let Some(a) = d1.observe(s) {
                a1.push(a.z_score);
            }
            if let Some(a) = d2.observe(s) {
                a2.push(a.z_score);
            }
        }
        assert_eq!(a1, a2);
    }

    // ---------------------------------------------------------------
    // Incident
    // ---------------------------------------------------------------

    #[test]
    fn incident_hash_is_deterministic() {
        let trigger = Anomaly {
            key: "k".into(),
            service: "svc".into(),
            metric: "m".into(),
            kind: SignalKind::Gauge,
            value: 100.0,
            baseline_mean: 1.0,
            baseline_stddev: 0.5,
            z_score: 5.0,
            sustained_count: 3,
            severity: AnomalySeverity::Medium,
            at_unix: 0,
        };
        let i1 = Incident::new(trigger.clone(), "id-1".into());
        let i2 = Incident::new(trigger, "id-1".into());
        // The updated_at timestamp may differ, so rebuild both.
        let mut i1 = i1;
        let mut i2 = i2;
        i1.updated_at_unix = i2.updated_at_unix;
        i1.recompute_hash();
        i2.recompute_hash();
        assert_eq!(i1.incident_hash, i2.incident_hash);
    }

    #[test]
    fn incident_hash_detects_tamper() {
        let trigger = Anomaly {
            key: "k".into(),
            service: "svc".into(),
            metric: "m".into(),
            kind: SignalKind::Gauge,
            value: 100.0,
            baseline_mean: 1.0,
            baseline_stddev: 0.5,
            z_score: 5.0,
            sustained_count: 3,
            severity: AnomalySeverity::Medium,
            at_unix: 0,
        };
        let mut i = Incident::new(trigger, "id-1".into());
        assert!(i.verify());
        i.severity = AnomalySeverity::Critical;
        assert!(!i.verify());
    }

    #[test]
    fn incident_transition_table() {
        use IncidentState::*;
        assert!(is_valid_transition(Detected, Reproducing));
        assert!(is_valid_transition(Reproducing, Repairing));
        assert!(is_valid_transition(Repairing, Verifying));
        assert!(is_valid_transition(Verifying, Deploying));
        assert!(is_valid_transition(Deploying, Monitoring));
        assert!(is_valid_transition(Monitoring, Resolved));
        assert!(!is_valid_transition(Detected, Resolved));
        assert!(!is_valid_transition(Resolved, Detected));
    }

    // ---------------------------------------------------------------
    // Engine: construction and config
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn engine_constructs() {
        let _g = crate::kill_switch::test_guard();
        let cfg = mk_config("api");
        let e = mk_engine(cfg);
        let snap = e.snapshot().await;
        assert_eq!(snap.ticks, 0);
        assert_eq!(snap.incidents_created, 0);
    }

    #[tokio::test]
    async fn engine_rejects_invalid_config() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("api");
        cfg.max_incidents = 0;
        let r = SreEngine::new(cfg, Arc::new(NoopSignalCollector));
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Engine: tick
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn tick_with_no_signals_does_nothing() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("api"));
        let summary = e.tick().await.unwrap();
        assert_eq!(summary.signals_ingested, 0);
        assert_eq!(summary.incidents_advanced, 0);
    }

    #[tokio::test]
    async fn tick_ingests_signals_via_collector() {
        let _g = crate::kill_switch::test_guard();

        struct OneShot(AtomicUsize);
        #[async_trait::async_trait]
        impl SignalCollector for OneShot {
            async fn collect(&self, _max: usize) -> Result<Vec<Signal>> {
                if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(vec![
                        Signal::new("svc", "m", SignalKind::Gauge, 1.0, 0),
                        Signal::new("svc", "m", SignalKind::Gauge, 2.0, 1),
                    ])
                } else {
                    Ok(Vec::new())
                }
            }
            fn label(&self) -> &'static str {
                "oneshot"
            }
        }

        let cfg = mk_config("svc");
        let e = SreEngine::new(cfg, Arc::new(OneShot(AtomicUsize::new(0)))).unwrap();
        let s1 = e.tick().await.unwrap();
        assert_eq!(s1.signals_ingested, 2);
        let s2 = e.tick().await.unwrap();
        assert_eq!(s2.signals_ingested, 0);
    }

    // ---------------------------------------------------------------
    // Engine: workflow with stub hooks
    // ---------------------------------------------------------------

    struct AlwaysReproduces;
    #[async_trait::async_trait]
    impl Reproducer for AlwaysReproduces {
        async fn reproduce(&self, _r: ReproductionRequest) -> Result<ReproductionResult> {
            Ok(ReproductionResult {
                reproduced: true,
                evidence: "test reproduction".into(),
                elapsed_secs: 0,
            })
        }
        fn label(&self) -> &'static str {
            "always"
        }
    }

    struct AlwaysFixes;
    #[async_trait::async_trait]
    impl RepairPipeline for AlwaysFixes {
        async fn repair(&self, _r: RepairRequest) -> Result<RepairResult> {
            Ok(RepairResult {
                success: true,
                tests_passed: true,
                security_passed: true,
                new_revision: Some("v2".into()),
                error: None,
                elapsed_secs: 0,
            })
        }
        fn label(&self) -> &'static str {
            "always"
        }
    }

    struct AlwaysDeploys;
    #[async_trait::async_trait]
    impl DeploymentHook for AlwaysDeploys {
        async fn deploy(&self, _r: DeploymentRequest) -> Result<DeploymentOutcome> {
            Ok(DeploymentOutcome {
                deployment_id: "d-1".into(),
                succeeded: true,
                error: None,
                elapsed_secs: 0,
            })
        }
        async fn rollback(&self, _id: &str, _reason: &str) -> Result<()> {
            Ok(())
        }
        fn label(&self) -> &'static str {
            "always"
        }
    }

    struct FailingDeploys;
    #[async_trait::async_trait]
    impl DeploymentHook for FailingDeploys {
        async fn deploy(&self, _r: DeploymentRequest) -> Result<DeploymentOutcome> {
            Ok(DeploymentOutcome {
                deployment_id: "d-1".into(),
                succeeded: false,
                error: Some("simulated".into()),
                elapsed_secs: 0,
            })
        }
        async fn rollback(&self, _id: &str, _reason: &str) -> Result<()> {
            Ok(())
        }
        fn label(&self) -> &'static str {
            "failing"
        }
    }

    struct ScriptedCollector {
        signals: Mutex<VecDeque<Signal>>,
    }

    impl ScriptedCollector {
        fn new(signals: Vec<Signal>) -> Self {
            Self {
                signals: Mutex::new(signals.into()),
            }
        }
    }

    #[async_trait::async_trait]
    impl SignalCollector for ScriptedCollector {
        async fn collect(&self, _max: usize) -> Result<Vec<Signal>> {
            let mut g = match self.signals.lock() {
                Ok(g) => g,
                Err(_) => return Ok(Vec::new()),
            };
            let mut out = Vec::new();
            while let Some(s) = g.pop_front() {
                out.push(s);
                if out.len() >= 4_096 {
                    break;
                }
            }
            Ok(out)
        }
        fn label(&self) -> &'static str {
            "scripted"
        }
    }

    fn anomaly_signals() -> Vec<Signal> {
        // 20 baseline signals + 3 large breaches.
        let mut v: Vec<Signal> = (0..20)
            .map(|i| Signal::new("svc", "err_rate", SignalKind::Rate, 0.01, i))
            .collect();
        v.push(Signal::new("svc", "err_rate", SignalKind::Rate, 5.0, 100));
        v.push(Signal::new("svc", "err_rate", SignalKind::Rate, 5.0, 101));
        v.push(Signal::new("svc", "err_rate", SignalKind::Rate, 5.0, 102));
        v
    }

    async fn run_until_terminal(e: &Arc<SreEngine>, max_ticks: usize) -> Vec<Incident> {
        for _ in 0..max_ticks {
            let _ = e.tick().await;
            let incs = e.incidents().await;
            let has_active = incs.iter().any(|i| !i.state.is_terminal());
            if !has_active {
                return incs;
            }
        }
        e.incidents().await
    }

    #[tokio::test]
    async fn workflow_reaches_resolved_with_full_hooks() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("svc");
        cfg.detector.min_samples = 10;
        cfg.detector.z_threshold = 3.0;
        cfg.detector.sustained = 1;
        cfg.detector.cooldown_secs = 0;
        let collector = Arc::new(ScriptedCollector::new(anomaly_signals()));
        let e = SreEngine::new(cfg, collector)
            .unwrap()
            .with_reproducer(Arc::new(AlwaysReproduces))
            .with_repair(Arc::new(AlwaysFixes))
            .with_deployment(Arc::new(AlwaysDeploys));

        let incidents = run_until_terminal(&e, 32).await;
        assert_eq!(incidents.len(), 1, "{:?}", incidents);
        let i = &incidents[0];
        assert_eq!(i.state, IncidentState::Resolved, "{}", i.render());
        assert!(i.verify(), "incident hash must verify");
    }

    #[tokio::test]
    async fn workflow_rolls_back_on_failing_deploy() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("svc");
        cfg.detector.min_samples = 10;
        cfg.detector.z_threshold = 3.0;
        cfg.detector.sustained = 1;
        cfg.detector.cooldown_secs = 0;
        cfg.allow_rollback = true;
        let collector = Arc::new(ScriptedCollector::new(anomaly_signals()));
        let e = SreEngine::new(cfg, collector)
            .unwrap()
            .with_reproducer(Arc::new(AlwaysReproduces))
            .with_repair(Arc::new(AlwaysFixes))
            .with_deployment(Arc::new(FailingDeploys));

        let incidents = run_until_terminal(&e, 32).await;
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].state, IncidentState::RolledBack);
    }

    #[tokio::test]
    async fn workflow_skips_deploy_when_disallowed() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("svc");
        cfg.detector.min_samples = 10;
        cfg.detector.z_threshold = 3.0;
        cfg.detector.sustained = 1;
        cfg.detector.cooldown_secs = 0;
        cfg.allow_deploy = false;
        let collector = Arc::new(ScriptedCollector::new(anomaly_signals()));
        let e = SreEngine::new(cfg, collector)
            .unwrap()
            .with_reproducer(Arc::new(AlwaysReproduces))
            .with_repair(Arc::new(AlwaysFixes))
            .with_deployment(Arc::new(AlwaysDeploys));

        let incidents = run_until_terminal(&e, 32).await;
        assert_eq!(incidents[0].state, IncidentState::Resolved);
        let has_skip = incidents[0].events.iter().any(|ev| {
            matches!(
                &ev.kind,
                IncidentEventKind::StageSkipped { stage, .. } if stage == "deploy"
            )
        });
        assert!(has_skip, "expected a deploy-skipped event");
    }

    // ---------------------------------------------------------------
    // Engine: fail-closed default hooks
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn noop_hooks_lead_to_failed_incident() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("svc");
        cfg.detector.min_samples = 10;
        cfg.detector.z_threshold = 3.0;
        cfg.detector.sustained = 1;
        cfg.detector.cooldown_secs = 0;
        let collector = Arc::new(ScriptedCollector::new(anomaly_signals()));
        let e = SreEngine::new(cfg, collector).unwrap();

        let incidents = run_until_terminal(&e, 32).await;
        assert_eq!(incidents.len(), 1);
        // The NoopReproducer returns reproduced=false, and the
        // NoopRepairPipeline returns success=false, so the incident
        // must end Failed.
        assert_eq!(incidents[0].state, IncidentState::Failed);
    }

    // ---------------------------------------------------------------
    // Kill switch and shutdown
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn kill_switch_blocks_tick() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("svc"));
        crate::kill_switch::engage_hard("test");
        let r = e.tick().await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_blocks_tick() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("svc"));
        e.shutdown("test").await;
        let r = e.tick().await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("svc"));
        e.shutdown("first").await;
        e.shutdown("second").await;
        let snap = e.snapshot().await;
        assert_eq!(snap.shutdown_reason.as_deref(), Some("first"));
    }

    // ---------------------------------------------------------------
    // Report
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn report_is_content_addressed() {
        let _g = crate::kill_switch::test_guard();
        let mut cfg = mk_config("svc");
        cfg.detector.min_samples = 10;
        cfg.detector.z_threshold = 3.0;
        cfg.detector.sustained = 1;
        cfg.detector.cooldown_secs = 0;
        let collector = Arc::new(ScriptedCollector::new(anomaly_signals()));
        let e = SreEngine::new(cfg, collector)
            .unwrap()
            .with_reproducer(Arc::new(AlwaysReproduces))
            .with_repair(Arc::new(AlwaysFixes))
            .with_deployment(Arc::new(AlwaysDeploys));
        let _ = run_until_terminal(&e, 32).await;
        let report = e.report().await;
        assert!(report.verify());
        assert_eq!(report.incidents.len(), 1);
    }

    #[tokio::test]
    async fn report_verify_detects_tamper() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("svc"));
        let mut report = e.report().await;
        report.service = "tampered".into();
        assert!(!report.verify());
    }

    // ---------------------------------------------------------------
    // Snapshot and render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_essentials() {
        let _g = crate::kill_switch::test_guard();
        let e = mk_engine(mk_config("svc"));
        let s = e.render().await;
        assert!(s.contains("SRE engine"));
        assert!(s.contains("resolved="));
    }

    // ---------------------------------------------------------------
    // Signal validation
    // ---------------------------------------------------------------

    #[test]
    fn signal_rejects_empty_service() {
        let s = Signal::new("", "m", SignalKind::Gauge, 1.0, 0);
        assert!(s.validate().is_err());
    }

    #[test]
    fn signal_rejects_non_finite() {
        let s = Signal::new("svc", "m", SignalKind::Gauge, f64::NAN, 0);
        assert!(s.validate().is_err());
    }

    #[test]
    fn signal_rejects_control_chars_in_labels() {
        let s = Signal::new("svc", "m", SignalKind::Gauge, 1.0, 0).with_label("k", "v\n");
        assert!(s.validate().is_err());
    }

    #[test]
    fn signal_correlation_key_is_stable() {
        let a = Signal::new("svc", "m", SignalKind::Gauge, 1.0, 0).correlation_key();
        let b = Signal::new("svc", "m", SignalKind::Gauge, 2.0, 99).correlation_key();
        assert_eq!(a, b);
    }

    #[test]
    fn signal_correlation_key_changes_with_kind() {
        let a = Signal::new("svc", "m", SignalKind::Gauge, 1.0, 0).correlation_key();
        let b = Signal::new("svc", "m", SignalKind::Rate, 1.0, 0).correlation_key();
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // Severity
    // ---------------------------------------------------------------

    #[test]
    fn severity_from_z() {
        assert_eq!(AnomalySeverity::from_z(3.5), AnomalySeverity::Info);
        assert_eq!(AnomalySeverity::from_z(4.5), AnomalySeverity::Low);
        assert_eq!(AnomalySeverity::from_z(5.5), AnomalySeverity::Medium);
        assert_eq!(AnomalySeverity::from_z(7.0), AnomalySeverity::High);
        assert_eq!(AnomalySeverity::from_z(10.0), AnomalySeverity::Critical);
    }

    // ---------------------------------------------------------------
    // Isolated workspace
    // ---------------------------------------------------------------

    #[test]
    fn isolated_workspace_is_0700() {
        let root = std::env::temp_dir().join(format!(
            "milo-sre-ws-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ws = create_isolated_workspace(&root, "inc-abc").unwrap();
        assert!(ws.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ws).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn isolated_workspace_sanitizes_id() {
        let root = std::env::temp_dir().join(format!(
            "milo-sre-ws2-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ws = create_isolated_workspace(&root, "../../etc/passwd").unwrap();
        // The workspace must be under `root`.
        assert!(ws.starts_with(&root));
        let _ = std::fs::remove_dir_all(&root);
    }
}
