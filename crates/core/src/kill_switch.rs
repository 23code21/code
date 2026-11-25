// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Kill Switch — the process-wide, one-way emergency stop.
//
// The kill switch is the innermost ring of the Phase-1 security
// boundary. Every enforcement point in the crate — the authorized
// executor, the ticket consumer, the task supervisor, the
// bootstrap sequence, the command surface, and the MCP manager —
// calls `check()` before it takes an effect. If the switch is
// engaged at any level above `Run`, the call is refused before it
// runs.
//
// Four levels, in escalation order:
//
//     Run         — normal operation. Nothing is blocked.
//     SoftStop    — no new work is accepted. In-flight work is
//                   allowed to finish. Callers that would enqueue
//                   a new task must refuse.
//     HardStop    — in-flight work is aborted. Callers that would
//                   start, resume, or continue a task must refuse.
//                   Cleanup paths are still allowed.
//     Emergency   — everything is aborted immediately. Even
//                   cleanup paths may be refused. This is the
//                   "pull the plug" level.
//
// The switch is **one-way**: `engage` can only escalate. A lower
// level is refused with `EngageError::AlreadyEngaged`. The only
// way to return to `Run` is via `reset_for_test`, which is
// compiled only under `cfg(test)` or the non-default
// `test-support` feature and therefore cannot be reached from a
// production build. This is the fail-closed design: an operator
// who engages `HardStop` cannot accidentally de-escalate to
// `SoftStop` by sending a second command.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All strings are byte-capped (`MAX_REASON_BYTES`).
//   4. `check()` is lock-free on the fast path: a single
//      `AtomicU8::load(Acquire)`.
//   5. `check()` returns a structured error on the slow path; the
//      caller's `?` propagates it via `anyhow::Error`.
//   6. Escalation is serialized through a mutex, so `level` and
//      `reason` are always published consistently.
//   7. A poisoned mutex is recovered, not propagated. A panic in
//      one engagement must not disable the switch for the rest of
//      the process.
//   8. `TestGuard` serializes every test that touches the switch.
//      The guard resets the state on both construction and drop.
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **Initial release.** This module did not exist in the
//     revision that was under review; two test modules in the
//     crate (`agent_wiring_v2.rs`, `phase1_e2e_proof.rs`) called
//     `crate::kill_switch::test_guard()` and `TestGuard`, so the
//     test build did not compile.
//
//   * **Fast-path is lock-free.** The `check()` and
//     `current_level()` functions read a single `AtomicU8` with
//     `Acquire`. There is no mutex on the hot path, so a caller
//     that checks the switch on every tool call pays one atomic
//     load.
//
//   * **Publish ordering is correct.** `engage()` takes the
//     mutex, writes the reason, then `store`s the level with
//     `Release`. A concurrent `check()` that observes the new
//     level will, when it reads the reason under the mutex,
//     observe the matching reason. A concurrent `check()` that
//     observes the old level never reads the reason (the fast
//     path returns `Ok`).
//
//   * **Poisoning is handled.** Both `engage()` and the
//     reason-read path use `LockResult::into_inner()` on
//     `PoisonError`. A panic in one caller does not disable the
//     switch for the rest of the process.
//
//   * **`TestGuard` serializes tests.** The switch is process-
//     global, so two tests that engage it concurrently would
//     interfere. `TestGuard` acquires a process-wide mutex and
//     holds it for the test's duration. The mutex is recovered
//     from poisoning on both construction and drop, so a panicking
//     test does not deadlock its successors.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard};
// `OnceLock` is only reached from the test guard, which is compiled both
// under `cfg(test)` and under the `test-support` feature. Gating the
// import on `cfg(test)` alone would make a `--features test-support`
// build fail on an unresolved import.
#[cfg(any(test, feature = "test-support"))]
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum length of a reason string, in bytes.
///
/// A reason that exceeds this bound is truncated at a UTF-8
/// character boundary. The bound prevents a hostile or buggy
/// caller from forcing an unbounded allocation.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Numeric encoding of `KillLevel::Run`.
const LEVEL_RUN: u8 = 0;

/// Numeric encoding of `KillLevel::SoftStop`.
const LEVEL_SOFT_STOP: u8 = 1;

/// Numeric encoding of `KillLevel::HardStop`.
const LEVEL_HARD_STOP: u8 = 2;

/// Numeric encoding of `KillLevel::Emergency`.
const LEVEL_EMERGENCY: u8 = 3;

// ============================================================================
// GLOBAL STATE
// ============================================================================

/// The current kill level. This is the only variable on the hot
/// path. It is read with `Acquire` and written with `Release`.
static LEVEL: AtomicU8 = AtomicU8::new(LEVEL_RUN);

/// The engagement record (level, reason, timestamp).
///
/// Only the slow path — `engage()` and the reason-read inside
/// `check()`'s error branch — touches this. The mutex serializes
/// concurrent escalations and guarantees that the reason matches
/// the level.
static ENGAGEMENT: Mutex<Option<KillSwitchEngaged>> = Mutex::new(None);

// ============================================================================
// KILL LEVEL
// ============================================================================

/// The four kill levels, in escalation order.
///
/// The `Ord` implementation follows the escalation order: `Run` is
/// the lowest, `Emergency` is the highest. This makes
/// `current >= requested` comparisons correct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KillLevel {
    /// Normal operation. Nothing is blocked.
    Run,
    /// No new work is accepted. In-flight work finishes.
    SoftStop,
    /// In-flight work is aborted. Cleanup is still allowed.
    HardStop,
    /// Everything is aborted immediately. Even cleanup may be
    /// refused.
    Emergency,
}

impl KillLevel {
    /// The stable string label for this level.
    pub fn label(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::SoftStop => "soft_stop",
            Self::HardStop => "hard_stop",
            Self::Emergency => "emergency",
        }
    }

    /// The numeric encoding, matching the atomic's layout.
    pub fn numeric(self) -> u8 {
        match self {
            Self::Run => LEVEL_RUN,
            Self::SoftStop => LEVEL_SOFT_STOP,
            Self::HardStop => LEVEL_HARD_STOP,
            Self::Emergency => LEVEL_EMERGENCY,
        }
    }

    /// Whether this level blocks any operation.
    pub fn is_engaged(self) -> bool {
        !matches!(self, Self::Run)
    }

    /// Decode a numeric level. An out-of-range value is clamped to
    /// `Emergency` (fail-closed: an unknown encoding is the most
    /// restrictive level, never the least).
    pub(crate) fn from_numeric(n: u8) -> Self {
        match n {
            LEVEL_RUN => Self::Run,
            LEVEL_SOFT_STOP => Self::SoftStop,
            LEVEL_HARD_STOP => Self::HardStop,
            _ => Self::Emergency,
        }
    }

    /// Parse a level from a string. Case-insensitive. Accepts the
    /// label returned by [`KillLevel::label`] as well as the
    /// natural-language spellings an operator is likely to type.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("run")
            || s.eq_ignore_ascii_case("ok")
            || s.eq_ignore_ascii_case("normal")
        {
            return Some(Self::Run);
        }
        if s.eq_ignore_ascii_case("soft_stop")
            || s.eq_ignore_ascii_case("soft")
            || s.eq_ignore_ascii_case("softstop")
        {
            return Some(Self::SoftStop);
        }
        if s.eq_ignore_ascii_case("hard_stop")
            || s.eq_ignore_ascii_case("hard")
            || s.eq_ignore_ascii_case("hardstop")
        {
            return Some(Self::HardStop);
        }
        if s.eq_ignore_ascii_case("emergency") || s.eq_ignore_ascii_case("stop") {
            return Some(Self::Emergency);
        }
        None
    }
}

impl fmt::Display for KillLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// ENGAGEMENT RECORD
// ============================================================================

/// The record of the most recent engagement.
///
/// `reason` is bounded to [`MAX_REASON_BYTES`]. `engaged_at_unix`
/// is a wall-clock timestamp; it is metadata, not a correctness-
/// critical value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchEngaged {
    /// The level that was engaged.
    pub level: KillLevel,
    /// The human-readable reason. Bounded.
    pub reason: String,
    /// The wall-clock time at which the level was engaged.
    pub engaged_at_unix: i64,
}

impl KillSwitchEngaged {
    /// Construct a new record. The reason is truncated to
    /// [`MAX_REASON_BYTES`] at a UTF-8 boundary.
    pub fn new(level: KillLevel, reason: impl Into<String>) -> Self {
        Self {
            level,
            reason: truncate(reason.into(), MAX_REASON_BYTES),
            engaged_at_unix: now_unix(),
        }
    }

    /// A single-line human-readable render.
    pub fn render(&self) -> String {
        format!(
            "kill switch: {} engaged at {} — {}",
            self.level.label(),
            self.engaged_at_unix,
            self.reason,
        )
    }
}

impl fmt::Display for KillSwitchEngaged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for KillSwitchEngaged {}

// ============================================================================
// ENGAGE ERROR
// ============================================================================

/// The error returned by [`engage`] when the request would not
/// escalate the switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngageError {
    /// The switch is already at the requested level or higher.
    /// One-way escalation refuses the downgrade.
    AlreadyEngaged { current: KillLevel },
}

impl fmt::Display for EngageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyEngaged { current } => write!(
                f,
                "kill switch is already at level '{}' (or higher); \
                 one-way escalation refuses the downgrade",
                current.label(),
            ),
        }
    }
}

impl std::error::Error for EngageError {}

// ============================================================================
// PUBLIC API — PRODUCTION
// ============================================================================

/// The current kill level.
///
/// Lock-free: a single `AtomicU8::load(Acquire)`.
pub fn current_level() -> KillLevel {
    KillLevel::from_numeric(LEVEL.load(Ordering::Acquire))
}

/// Whether any level above `Run` is engaged.
///
/// Lock-free.
pub fn is_engaged() -> bool {
    current_level().is_engaged()
}

/// Check the kill switch.
///
/// On the fast path (level is `Run`) this is a single atomic load
/// and returns `Ok(())`.
///
/// On the slow path (level is engaged) it reads the engagement
/// record under the mutex and returns a structured
/// [`KillSwitchEngaged`] error. The caller's `?` propagates it as
/// an `anyhow::Error` (the type implements `std::error::Error`).
///
/// Every enforcement point in the crate calls this before it
/// takes an effect.
pub fn check() -> Result<(), KillSwitchEngaged> {
    let level = current_level();
    if !level.is_engaged() {
        return Ok(());
    }
    Err(snapshot().unwrap_or_else(|| KillSwitchEngaged::new(level, "<no reason recorded>")))
}

/// Engage the kill switch at `level`, with a human-readable
/// `reason`.
///
/// One-way: `level` must be strictly higher than the current level.
/// A request at or below the current level is refused with
/// [`EngageError::AlreadyEngaged`].
///
/// The reason is truncated to [`MAX_REASON_BYTES`] at a UTF-8
/// boundary.
/// Convenience helper for tests and legacy callers that need a hard stop.
/// Convenience helper for tests and legacy callers that need a soft stop.
pub fn engage_soft(reason: &str) {
    let _ = engage(KillLevel::SoftStop, reason);
}
pub fn engage_hard(reason: &str) {
    let _ = engage(KillLevel::HardStop, reason);
}
pub fn engage(level: KillLevel, reason: &str) -> Result<(), EngageError> {
    if matches!(level, KillLevel::Run) {
        // Engaging `Run` is a no-op by definition; it would be a
        // downgrade. Reject it explicitly with the current level,
        // so the caller learns the actual state.
        return Err(EngageError::AlreadyEngaged {
            current: current_level(),
        });
    }

    // Serialize escalations through the mutex. This guarantees
    // that the reason and the level are published together.
    let mut guard = lock_engagement();

    let current = KillLevel::from_numeric(LEVEL.load(Ordering::Acquire));
    if current.numeric() >= level.numeric() {
        return Err(EngageError::AlreadyEngaged { current });
    }

    // Write the reason first, then publish the level with
    // `Release`. A concurrent `check()` that observes the new
    // level will, when it reads the reason under the mutex,
    // observe the matching reason.
    *guard = Some(KillSwitchEngaged {
        level,
        reason: truncate(reason.to_string(), MAX_REASON_BYTES),
        engaged_at_unix: now_unix(),
    });
    LEVEL.store(level.numeric(), Ordering::Release);

    Ok(())
}

/// A read-only snapshot of the current engagement, if any.
///
/// Returns `None` when the switch is at `Run`.
pub fn snapshot() -> Option<KillSwitchEngaged> {
    if !is_engaged() {
        return None;
    }
    let guard = lock_engagement();
    guard.clone()
}

/// A single-line human-readable render of the current state.
///
/// Suitable for `milo status` and `milo doctor`.
pub fn render() -> String {
    match snapshot() {
        Some(record) => record.render(),
        None => "kill switch: run (normal operation)".to_string(),
    }
}

// ============================================================================
// INTERNAL HELPERS
// ============================================================================

/// Acquire the engagement mutex, recovering from poisoning.
///
/// A poisoned mutex means a previous caller panicked while
/// holding the lock. The engagement record itself is still
/// consistent — a panic during `*guard = Some(..)` cannot leave a
/// partially-written value, and a panic during the atomic store
/// cannot occur. Propagating the poison would disable the switch
/// for the rest of the process; recovering is the correct
/// fail-closed behavior.
fn lock_engagement() -> MutexGuard<'static, Option<KillSwitchEngaged>> {
    match ENGAGEMENT.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Truncate a string to `max` bytes at a UTF-8 boundary.
fn truncate(mut s: String, max: usize) -> String {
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

/// The current wall-clock time, in seconds since the Unix epoch.
///
/// A clock that is set before the Unix epoch is extraordinarily
/// unusual; if it happens, `0` is returned rather than panicking.
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// ============================================================================
// TEST SUPPORT
// ============================================================================

/// A guard that serializes tests that touch the kill switch.
///
/// The kill switch is process-global, so two tests that engage it
/// concurrently would interfere. `test_guard()` acquires a
/// process-wide mutex and holds it for the test's duration. The
/// mutex is recovered from poisoning, so a panicking test does
/// not deadlock its successors.
///
/// The guard **resets** the kill switch to `Run` on both
/// construction and drop:
///
///   * **On construction** — a previous test may have left the
///     switch engaged if it panicked before dropping its guard.
///     Resetting before handing control to the test gives it a
///     clean slate.
///   * **On drop** — the next test in the queue sees a clean
///     state, whether or not the current test cleaned up after
///     itself.
///
/// Both `test_guard` and `TestGuard` are compiled only under
/// `cfg(test)` or the `test-support` feature. They cannot be reached
/// from a production build: the feature is off by default, and
/// `publish = false` means no downstream crate can turn it on.
///
/// **Why the feature exists.** An integration test in `tests/` compiles
/// `milo-core` as an external dependency, where `cfg(test)` is false —
/// a `#[cfg(test)]`-only helper is unreachable there. `tests/
/// phase1_smoke.rs` needs the guard because the kill switch is
/// process-global. The feature is the standard way to publish test
/// scaffolding to an integration target; the alternative (moving the
/// file back into `src/`) is what produced the silent lost coverage
/// this replaces.
///
/// `required-features` on the `[[test]]` entry means a plain `cargo
/// test` skips the target instead of failing, so the fast suite keeps
/// its current shape and `cargo test --all-features` picks it up.
#[cfg(any(test, feature = "test-support"))]
pub fn test_guard() -> TestGuard {
    TestGuard::new()
}

/// The RAII guard returned by [`test_guard`].
///
/// See [`test_guard`] for the semantics. Do not construct this
/// type directly; always go through [`test_guard`].
#[cfg(any(test, feature = "test-support"))]
pub struct TestGuard {
    /// The held mutex guard. Dropping it releases the process-wide
    /// test lock. The field is never read; its sole purpose is to
    /// keep the lock alive for the guard's lifetime.
    _lock: MutexGuard<'static, ()>,
}

/// `MutexGuard` is not `Debug`, and a public type without `Debug` is a
/// warning the workspace denies in CI. The guard carries no state worth
/// printing, so the implementation prints the type name and nothing else.
#[cfg(any(test, feature = "test-support"))]
impl fmt::Debug for TestGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestGuard")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl TestGuard {
    fn new() -> Self {
        static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let m = TEST_LOCK.get_or_init(|| Mutex::new(()));
        let lock = match m.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Reset before handing control to the test.
        reset_for_test();
        Self { _lock: lock }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestGuard {
    fn drop(&mut self) {
        // Reset before releasing the lock, so the next test sees a
        // clean slate.
        reset_for_test();
        // `self._lock` is dropped here, releasing the process-wide
        // test lock.
    }
}

/// Reset the kill switch to `Run` and clear the engagement record.
///
/// Test-only. Gated behind `cfg(test)` or the `test-support` feature so
/// it cannot be reached from a production build. The one-way escalation
/// invariant is a production property; this function exists only so
/// tests can start from a known state.
#[cfg(any(test, feature = "test-support"))]
fn reset_for_test() {
    LEVEL.store(LEVEL_RUN, Ordering::Release);
    let mut guard = lock_engagement();
    *guard = None;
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

    fn _g() -> TestGuard {
        test_guard()
    }

    // ---------------------------------------------------------------
    // KillLevel
    // ---------------------------------------------------------------

    #[test]
    fn kill_level_labels_are_stable() {
        assert_eq!(KillLevel::Run.label(), "run");
        assert_eq!(KillLevel::SoftStop.label(), "soft_stop");
        assert_eq!(KillLevel::HardStop.label(), "hard_stop");
        assert_eq!(KillLevel::Emergency.label(), "emergency");
    }

    #[test]
    fn kill_level_numeric_ordering_is_escalation_order() {
        assert_eq!(KillLevel::Run.numeric(), 0);
        assert_eq!(KillLevel::SoftStop.numeric(), 1);
        assert_eq!(KillLevel::HardStop.numeric(), 2);
        assert_eq!(KillLevel::Emergency.numeric(), 3);
        assert!(KillLevel::Emergency > KillLevel::HardStop);
        assert!(KillLevel::HardStop > KillLevel::SoftStop);
        assert!(KillLevel::SoftStop > KillLevel::Run);
    }

    #[test]
    fn kill_level_is_engaged() {
        assert!(!KillLevel::Run.is_engaged());
        assert!(KillLevel::SoftStop.is_engaged());
        assert!(KillLevel::HardStop.is_engaged());
        assert!(KillLevel::Emergency.is_engaged());
    }

    #[test]
    fn kill_level_from_numeric_clamps_unknown_to_emergency() {
        // Fail-closed: an unknown encoding is the most restrictive
        // level, never the least.
        assert_eq!(KillLevel::from_numeric(0), KillLevel::Run);
        assert_eq!(KillLevel::from_numeric(1), KillLevel::SoftStop);
        assert_eq!(KillLevel::from_numeric(2), KillLevel::HardStop);
        assert_eq!(KillLevel::from_numeric(3), KillLevel::Emergency);
        assert_eq!(KillLevel::from_numeric(4), KillLevel::Emergency);
        assert_eq!(KillLevel::from_numeric(255), KillLevel::Emergency);
    }

    #[test]
    fn kill_level_parse_accepts_canonical_and_colloquial() {
        assert_eq!(KillLevel::parse("run"), Some(KillLevel::Run));
        assert_eq!(KillLevel::parse("RUN"), Some(KillLevel::Run));
        assert_eq!(KillLevel::parse("normal"), Some(KillLevel::Run));
        assert_eq!(KillLevel::parse("ok"), Some(KillLevel::Run));
        assert_eq!(KillLevel::parse(" soft_stop "), Some(KillLevel::SoftStop));
        assert_eq!(KillLevel::parse("soft"), Some(KillLevel::SoftStop));
        assert_eq!(KillLevel::parse("hard_stop"), Some(KillLevel::HardStop));
        assert_eq!(KillLevel::parse("hard"), Some(KillLevel::HardStop));
        assert_eq!(KillLevel::parse("EMERGENCY"), Some(KillLevel::Emergency));
        assert_eq!(KillLevel::parse("stop"), Some(KillLevel::Emergency));
        assert_eq!(KillLevel::parse("nonsense"), None);
        assert_eq!(KillLevel::parse(""), None);
    }

    // ---------------------------------------------------------------
    // Fresh state
    // ---------------------------------------------------------------

    #[test]
    fn fresh_state_is_run() {
        let _guard = _g();
        assert_eq!(current_level(), KillLevel::Run);
        assert!(!is_engaged());
        assert!(check().is_ok());
        assert!(snapshot().is_none());
        assert!(render().contains("run"));
    }

    // ---------------------------------------------------------------
    // Escalation
    // ---------------------------------------------------------------

    #[test]
    fn engage_soft_stop_escalates() {
        let _guard = _g();
        engage(KillLevel::SoftStop, "operator request").unwrap();
        assert_eq!(current_level(), KillLevel::SoftStop);
        assert!(is_engaged());
        assert!(check().is_err());
        let s = snapshot().unwrap();
        assert_eq!(s.level, KillLevel::SoftStop);
        assert_eq!(s.reason, "operator request");
    }

    #[test]
    fn engage_hard_stop_escalates_from_soft() {
        let _guard = _g();
        engage(KillLevel::SoftStop, "phase 1").unwrap();
        engage(KillLevel::HardStop, "phase 2").unwrap();
        assert_eq!(current_level(), KillLevel::HardStop);
        let s = snapshot().unwrap();
        assert_eq!(s.reason, "phase 2");
    }

    #[test]
    fn engage_emergency_escalates_from_hard() {
        let _guard = _g();
        engage(KillLevel::HardStop, "phase 1").unwrap();
        engage(KillLevel::Emergency, "phase 2").unwrap();
        assert_eq!(current_level(), KillLevel::Emergency);
    }

    #[test]
    fn engage_same_level_is_refused() {
        let _guard = _g();
        engage(KillLevel::SoftStop, "first").unwrap();
        let r = engage(KillLevel::SoftStop, "second");
        assert!(r.is_err());
        match r.unwrap_err() {
            EngageError::AlreadyEngaged { current } => {
                assert_eq!(current, KillLevel::SoftStop);
            }
        }
        // The reason from the first engagement is preserved.
        assert_eq!(snapshot().unwrap().reason, "first");
    }

    #[test]
    fn engage_downgrade_is_refused() {
        let _guard = _g();
        engage(KillLevel::HardStop, "hard").unwrap();
        let r = engage(KillLevel::SoftStop, "attempted downgrade");
        assert!(r.is_err());
        // Level is still HardStop.
        assert_eq!(current_level(), KillLevel::HardStop);
    }

    #[test]
    fn engage_run_is_refused() {
        let _guard = _g();
        let r = engage(KillLevel::Run, "reset attempt");
        assert!(r.is_err());
        match r.unwrap_err() {
            EngageError::AlreadyEngaged { current } => {
                assert_eq!(current, KillLevel::Run);
            }
        }
    }

    // ---------------------------------------------------------------
    // check() semantics
    // ---------------------------------------------------------------

    #[test]
    fn check_returns_structured_error_when_engaged() {
        let _guard = _g();
        engage(KillLevel::HardStop, "test reason").unwrap();
        let e = check().unwrap_err();
        assert_eq!(e.level, KillLevel::HardStop);
        assert_eq!(e.reason, "test reason");
        assert!(e.engaged_at_unix > 0);
    }

    #[test]
    fn check_error_renders() {
        let _guard = _g();
        engage(KillLevel::Emergency, "test").unwrap();
        let e = check().unwrap_err();
        let s = e.render();
        assert!(s.contains("kill switch"));
        assert!(s.contains("emergency"));
        assert!(s.contains("test"));
    }

    // ---------------------------------------------------------------
    // Reason truncation
    // ---------------------------------------------------------------

    #[test]
    fn reason_is_truncated_to_the_bound() {
        let _guard = _g();
        let huge = "x".repeat(MAX_REASON_BYTES * 4);
        engage(KillLevel::SoftStop, &huge).unwrap();
        let s = snapshot().unwrap();
        assert!(s.reason.len() <= MAX_REASON_BYTES);
    }

    #[test]
    fn reason_truncation_respects_utf8_boundary() {
        let _guard = _g();
        // A string of multi-byte characters. Truncation at a
        // mid-character boundary must back up to the previous
        // boundary; the result must be valid UTF-8.
        let reason: String = "ä".repeat(MAX_REASON_BYTES);
        engage(KillLevel::SoftStop, &reason).unwrap();
        let s = snapshot().unwrap();
        assert!(s.reason.len() <= MAX_REASON_BYTES);
        // The important property: `s.reason` is a valid `String`.
        // Rust's `String` type guarantees this at the type level,
        // but the truncation loop must not have panicked.
        assert!(!s.reason.is_empty());
    }

    // ---------------------------------------------------------------
    // TestGuard semantics
    // ---------------------------------------------------------------

    #[test]
    fn test_guard_resets_on_construction() {
        // Engage via a first guard, drop it, then acquire a second
        // guard and verify the state is clean.
        {
            let _guard = _g();
            engage(KillLevel::HardStop, "leftover").unwrap();
            assert!(is_engaged());
            // The guard is dropped here, which resets.
        }
        let _guard = _g();
        assert!(!is_engaged());
        assert_eq!(current_level(), KillLevel::Run);
    }

    #[test]
    fn test_guard_resets_on_drop() {
        let _guard = _g();
        engage(KillLevel::Emergency, "engulf").unwrap();
        assert_eq!(current_level(), KillLevel::Emergency);
        // Drop and immediately re-acquire. NOTE: `drop(_guard)`
        // drops the held guard and releases the process-wide test
        // lock. `drop(_g)` would drop the constructor function
        // itself (a no-op on the lock) and deadlock every later
        // test that acquires the guard.
        drop(_guard);
        let _g2 = _g();
        assert_eq!(current_level(), KillLevel::Run);
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[test]
    fn render_shows_run_when_disengaged() {
        let _guard = _g();
        let s = render();
        assert!(s.contains("run"));
        assert!(s.contains("normal"));
    }

    #[test]
    fn render_shows_engagement_when_engaged() {
        let _guard = _g();
        engage(KillLevel::HardStop, "for tests").unwrap();
        let s = render();
        assert!(s.contains("hard_stop"));
        assert!(s.contains("for tests"));
    }

    // ---------------------------------------------------------------
    // KillSwitchEngaged record
    // ---------------------------------------------------------------

    #[test]
    fn engaged_record_truncates_reason() {
        let huge = "y".repeat(MAX_REASON_BYTES * 3);
        let r = KillSwitchEngaged::new(KillLevel::SoftStop, huge);
        assert!(r.reason.len() <= MAX_REASON_BYTES);
    }

    #[test]
    fn engaged_record_display_matches_render() {
        let r = KillSwitchEngaged::new(KillLevel::HardStop, "x");
        assert_eq!(format!("{r}"), r.render());
    }

    // ---------------------------------------------------------------
    // Error types
    // ---------------------------------------------------------------

    #[test]
    fn engage_error_display_is_informative() {
        let e = EngageError::AlreadyEngaged {
            current: KillLevel::HardStop,
        };
        let s = format!("{e}");
        assert!(s.contains("already"));
        assert!(s.contains("hard_stop"));
    }

    #[test]
    fn engage_error_is_std_error() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<EngageError>();
        assert_error::<KillSwitchEngaged>();
    }
}
