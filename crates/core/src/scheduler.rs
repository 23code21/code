// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Scheduler — local-first time triggers (I2 scheduler slice, MVP).
//
// Time-based schedules that feed the review queue: when a schedule is
// due, `run_once` submits a run-record into `ReviewQueue::submit`
// (branch = schedule id, evidence = scheduler fingerprint). Task
// execution itself stays behind the existing consent-gated agent
// paths; the queue record is the handoff, never a silent run.
//
// MVP scope (binding): TIME triggers only. Webhook/chat-intake
// needs a network surface plus auth and is an explicit follow-up —
// no fiction here. No new dependency: the 5-field matcher is local
// code with a boundary table (`cron`-crate alternative only via a
// `deny.toml` audit, never silently).
//
// Persistence reuses the atomic-JSON pattern proven by `review.rs`:
// tmp file + rename, 1 MiB cap, fail-closed on corruption, sequence
// consistency (`sch-<next_seq>` ids never overwrite).
//
// Design contract:
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops; all strings byte-capped.
//   3. Cron grammar: `*`, `*/n`, `a,b`, `a-b`, `a-b/n` per field.
//      Anything else is rejected with the field name and position.
//   4. Sunday is both 0 and 7 (normalized to 0 at parse).
//   5. Disabled schedules are never due. Removing an unknown id is
//      an error, never a silent no-op.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::bounded::safe_truncate_string;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of schedules and scheduler files.
pub const SCHED_SCHEMA_VERSION: u32 = 1;

/// Maximum schedules per file.
pub const MAX_SCHEDULES: usize = 128;

/// Maximum bytes of a schedule id.
pub const MAX_SCHED_ID_BYTES: usize = 64;

/// Maximum bytes of a cron expression.
pub const MAX_CRON_BYTES: usize = 64;

/// Maximum bytes of a task reference.
pub const MAX_TASK_REF_BYTES: usize = 512;

/// Maximum bytes of a workspace reference.
pub const MAX_SCHED_WS_BYTES: usize = 512;

/// Maximum bytes of a persisted scheduler file.
pub const MAX_SCHED_FILE_BYTES: u64 = 1024 * 1024;

/// Default file name of the scheduler state inside `.milo/`.
pub const SCHED_FILE_NAME: &str = "schedules.json";

/// Field bounds: (minute, hour, day-of-month, month, day-of-week).
/// Day-of-week accepts 0–7 at parse (7 normalizes to Sunday = 0).
const FIELD_BOUNDS: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
const FIELD_NAMES: [&str; 5] = ["minute", "hour", "day-of-month", "month", "day-of-week"];

// ============================================================================
// CRON SPEC
// ============================================================================

/// A parsed 5-field cron expression (UTC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSpec {
    fields: [BTreeSet<u32>; 5],
}

impl CronSpec {
    /// Parse `minute hour dom month dow`. Rejects empty input,
    /// wrong arity, unknown tokens, and out-of-range values with
    /// the field name.
    pub fn parse(expr: &str) -> Result<Self> {
        if expr.len() > MAX_CRON_BYTES {
            return Err(anyhow!("cron expression exceeds {MAX_CRON_BYTES} bytes"));
        }
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(anyhow!(
                "cron needs exactly 5 fields (minute hour dom month dow), got {}",
                parts.len()
            ));
        }
        let mut fields: [BTreeSet<u32>; 5] = Default::default();
        for (i, part) in parts.iter().enumerate() {
            fields[i] = parse_field(part, FIELD_BOUNDS[i].0, FIELD_BOUNDS[i].1, FIELD_NAMES[i])?;
        }
        // Sunday normalization: 7 and 0 are the same day.
        if fields[4].remove(&7) {
            fields[4].insert(0);
        }
        Ok(Self { fields })
    }

    /// Render back to canonical form (sorted value lists).
    pub fn render(&self) -> String {
        self.fields
            .iter()
            .map(|s| {
                s.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Match explicit UTC fields. Pure function of its inputs (no
    /// clock) so the boundary table is unit-testable.
    pub fn matches_fields(
        &self,
        minute: u32,
        hour: u32,
        dom: u32,
        month: u32,
        dow_sunday0: u32,
    ) -> bool {
        let values = [minute, hour, dom, month, dow_sunday0];
        self.fields
            .iter()
            .zip(values.iter())
            .all(|(set, v)| set.contains(v))
    }

    /// Match a timestamp (seconds since Unix epoch, UTC).
    pub fn matches_unix(&self, ts: i64) -> bool {
        let (minute, hour, dom, month, dow) = utc_fields(ts);
        self.matches_fields(minute, hour, dom, month, dow)
    }
}

fn parse_field(text: &str, lo: u32, hi: u32, name: &str) -> Result<BTreeSet<u32>> {
    if text.is_empty() || text.len() > 24 {
        return Err(anyhow!("cron {name}: bad token"));
    }
    let mut out = BTreeSet::new();
    for atom in text.split(',') {
        if atom.is_empty() {
            return Err(anyhow!("cron {name}: empty list element"));
        }
        // Split optional step: `base/n`.
        let (base, step) = match atom.split_once('/') {
            Some((b, s)) => {
                if b.is_empty() {
                    return Err(anyhow!("cron {name}: empty step base"));
                }
                let n: u32 = s
                    .parse()
                    .map_err(|_| anyhow!("cron {name}: bad step '{s}'"))?;
                if n == 0 || n > (hi.saturating_sub(lo).saturating_add(1)) {
                    return Err(anyhow!("cron {name}: step out of range"));
                }
                (b, n)
            }
            None => (atom, 1),
        };
        // Base is `*`, `a-b`, or a single value.
        let (start, end) = if base == "*" {
            (lo, hi)
        } else if let Some((a, b)) = base.split_once('-') {
            let s: u32 = a
                .parse()
                .map_err(|_| anyhow!("cron {name}: bad range start '{a}'"))?;
            let e: u32 = b
                .parse()
                .map_err(|_| anyhow!("cron {name}: bad range end '{b}'"))?;
            if s > e {
                return Err(anyhow!("cron {name}: inverted range"));
            }
            (s, e)
        } else {
            let v: u32 = base
                .parse()
                .map_err(|_| anyhow!("cron {name}: bad value '{base}'"))?;
            (v, v)
        };
        if start < lo || end > hi {
            return Err(anyhow!("cron {name}: value out of range {lo}-{hi}"));
        }
        let mut v = start;
        loop {
            out.insert(v);
            if v >= end {
                break;
            }
            v = v.saturating_add(step);
            // Overshoot past `end` ends the run; `saturating_add`
            // keeps the loop total (no wrap into an infinite loop).
            if v > end {
                break;
            }
        }
        if out.len() > 256 {
            return Err(anyhow!("cron {name}: expansion too large"));
        }
    }
    if out.is_empty() {
        return Err(anyhow!("cron {name}: no values selected"));
    }
    Ok(out)
}

/// Civil UTC fields for a Unix timestamp. Proleptic Gregorian,
/// Howard Hinnant's days-from-civil algorithm (no dependency, no
/// clock, saturating on extremes).
///
/// Integer math is the algorithm, not a shortcut: every division is
/// truncating by design (calendar decomposition), every divisor is a
/// nonzero constant, and every narrowed value is bounded before the
/// cast (`sod < 86_400`, day/month parts < 2^16). Hence the targeted
/// allows below — same class as the `select!`-expansion allows
/// elsewhere in the tree.
#[allow(
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    clippy::cast_possible_truncation
)]
fn utc_fields(ts: i64) -> (u32, u32, u32, u32, u32) {
    let secs: u64 = u64::try_from(ts).unwrap_or(0);
    let days = secs / 86_400;
    let sod = (secs % 86_400) as u32;
    let minute = (sod / 60) % 60;
    let hour = sod / 3_600;
    // 1970-01-01 was a Thursday (Sunday = 0 base: +4).
    let dow = ((days.saturating_add(4)) % 7) as u32;
    // Days to civil date.
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (minute, hour, dom, month, dow)
}

// ============================================================================
// SCHEDULE
// ============================================================================

/// One time trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub schema: u32,
    pub id: String,
    /// Original cron expression (re-parsed on load; never trusted
    /// blindly from disk).
    pub cron: String,
    /// What to run: opaque reference handed to the agent path
    /// (prompt file, mission id, command line — resolved by the
    /// caller, never executed here).
    pub task_ref: String,
    /// Workspace the run-record belongs to (informational; the
    /// queue file location is the caller's decision).
    pub workspace: String,
    pub enabled: bool,
    pub created_at_unix: i64,
    pub last_fire_unix: Option<i64>,
}

impl Schedule {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHED_SCHEMA_VERSION {
            return Err(anyhow!("schedule schema mismatch: {}", self.schema));
        }
        if self.id.trim().is_empty() || self.id.len() > MAX_SCHED_ID_BYTES {
            return Err(anyhow!("schedule id length out of range"));
        }
        if self.id.trim() != self.id || self.id.contains(char::is_whitespace) {
            return Err(anyhow!("schedule id must be a single token"));
        }
        if self.cron.len() > MAX_CRON_BYTES {
            return Err(anyhow!("schedule cron exceeds cap"));
        }
        CronSpec::parse(&self.cron)?;
        if self.task_ref.trim().is_empty() || self.task_ref.len() > MAX_TASK_REF_BYTES {
            return Err(anyhow!("schedule task_ref length out of range"));
        }
        if self.workspace.trim().is_empty() || self.workspace.len() > MAX_SCHED_WS_BYTES {
            return Err(anyhow!("schedule workspace length out of range"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} — '{}' task='{}' ws='{}'{}",
            if self.enabled { "on" } else { "off" },
            self.id,
            self.cron,
            safe_truncate_string(self.task_ref.clone(), 80),
            safe_truncate_string(self.workspace.clone(), 80),
            match self.last_fire_unix {
                Some(t) => format!(" last={t}"),
                None => String::new(),
            }
        )
    }
}

// ============================================================================
// SCHEDULER
// ============================================================================

/// The persisted trigger set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scheduler {
    pub schema: u32,
    pub schedules: BTreeMap<String, Schedule>,
    pub next_seq: u64,
}

impl Scheduler {
    pub fn new() -> Self {
        Self {
            schema: SCHED_SCHEMA_VERSION,
            schedules: BTreeMap::new(),
            next_seq: 1,
        }
    }

    pub fn len(&self) -> usize {
        self.schedules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&Schedule> {
        self.schedules.get(id)
    }

    /// Add a schedule. The cron expression is validated now (a bad
    /// trigger must never reach the file).
    pub fn add(
        &mut self,
        cron: impl Into<String>,
        task_ref: impl Into<String>,
        workspace: impl Into<String>,
    ) -> Result<String> {
        if self.schedules.len() >= MAX_SCHEDULES {
            return Err(anyhow!("scheduler full at {MAX_SCHEDULES}"));
        }
        let cron = safe_truncate_string(cron.into(), MAX_CRON_BYTES);
        let task_ref = safe_truncate_string(task_ref.into(), MAX_TASK_REF_BYTES);
        let workspace = safe_truncate_string(workspace.into(), MAX_SCHED_WS_BYTES);
        let sched = Schedule {
            schema: SCHED_SCHEMA_VERSION,
            id: format!("sch-{}", self.next_seq),
            cron,
            task_ref,
            workspace,
            enabled: true,
            created_at_unix: now_unix(),
            last_fire_unix: None,
        };
        sched.validate()?;
        self.next_seq = self.next_seq.saturating_add(1);
        let id = sched.id.clone();
        self.schedules.insert(id.clone(), sched);
        Ok(id)
    }

    /// Remove a schedule. Unknown ids are errors, never silent no-ops.
    pub fn remove(&mut self, id: &str) -> Result<Schedule> {
        self.schedules
            .remove(id)
            .ok_or_else(|| anyhow!("unknown schedule '{id}'"))
    }

    /// Enable or disable a schedule. Disabled schedules are never due.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<()> {
        let sched = self
            .schedules
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown schedule '{id}'"))?;
        sched.enabled = enabled;
        sched.validate()?;
        Ok(())
    }

    /// Schedules due at Unix timestamp `ts` (UTC), name-ordered.
    pub fn due(&self, ts: i64) -> Vec<&Schedule> {
        let mut out: Vec<&Schedule> = self
            .schedules
            .values()
            .filter(|s| s.enabled)
            .filter(|s| {
                CronSpec::parse(&s.cron)
                    .map(|c| c.matches_unix(ts))
                    .unwrap_or(false)
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Record a firing. Unknown ids are errors.
    pub fn mark_fired(&mut self, id: &str, ts: i64) -> Result<()> {
        let sched = self
            .schedules
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown schedule '{id}'"))?;
        sched.last_fire_unix = Some(ts);
        sched.validate()?;
        Ok(())
    }

    /// Deterministic fingerprint over id + cron + task + enabled.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-sched-v1\x00");
        for (id, s) in &self.schedules {
            h.update(id.as_bytes());
            h.update(b"\x00");
            h.update(s.cron.as_bytes());
            h.update(b"\x00");
            h.update(s.task_ref.as_bytes());
            h.update(b"\x00");
            h.update([u8::from(s.enabled)]);
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let fp = self.fingerprint();
        let short: String = fp.chars().take(16).collect();
        out.push_str(&format!(
            "schedules: {} total, fingerprint {}\n",
            self.schedules.len(),
            short
        ));
        for s in self.schedules.values() {
            out.push_str(&s.render());
            out.push('\n');
        }
        safe_truncate_string(out, 8192)
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    /// Load from `path`. A missing file is an empty scheduler (first
    /// use), not an error — every other failure is fail-closed.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let meta =
            std::fs::metadata(path).with_context(|| format!("sched stat {}", path.display()))?;
        if !meta.is_file() {
            return Err(anyhow!("sched path is not a file: {}", path.display()));
        }
        if meta.len() > MAX_SCHED_FILE_BYTES {
            return Err(anyhow!(
                "sched file {} exceeds {} bytes",
                path.display(),
                MAX_SCHED_FILE_BYTES
            ));
        }
        let raw = std::fs::read(path).with_context(|| format!("sched read {}", path.display()))?;
        let sched: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("sched parse {}", path.display()))?;
        if sched.schema != SCHED_SCHEMA_VERSION {
            return Err(anyhow!("sched schema mismatch: {}", sched.schema));
        }
        if sched.schedules.len() > MAX_SCHEDULES {
            return Err(anyhow!("sched file holds too many schedules"));
        }
        for item in sched.schedules.values() {
            item.validate()?;
        }
        // Sequence consistency: `add` mints `sch-<next_seq>`.
        let mut max_seq: u64 = 0;
        for id in sched.schedules.keys() {
            if let Some(n) = id.strip_prefix("sch-").and_then(|s| s.parse::<u64>().ok()) {
                max_seq = max_seq.max(n);
            }
        }
        if sched.next_seq <= max_seq {
            return Err(anyhow!("sched file has inconsistent sequence"));
        }
        Ok(sched)
    }

    /// Persist atomically (tmp file + rename). Creates parent
    /// directories. Validates before writing.
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.schema != SCHED_SCHEMA_VERSION {
            return Err(anyhow!("sched schema mismatch: {}", self.schema));
        }
        if self.schedules.len() > MAX_SCHEDULES {
            return Err(anyhow!("scheduler full at {MAX_SCHEDULES}"));
        }
        for item in self.schedules.values() {
            item.validate()?;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("sched mkdir {}", parent.display()))?;
            }
        }
        let raw = serde_json::to_vec_pretty(self).context("sched serialize")?;
        if raw.len() as u64 > MAX_SCHED_FILE_BYTES {
            return Err(anyhow!("sched state exceeds file cap"));
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &raw).with_context(|| format!("sched write {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("sched commit {}", path.display()))?;
        Ok(())
    }
}

/// Default state file inside a workspace.
pub fn sched_path_for(workspace: &Path) -> std::path::PathBuf {
    workspace.join(".milo").join(SCHED_FILE_NAME)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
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

    // 2026-01-05 00:00:00 UTC was a Monday. ts = 1767571200.
    // minute=0 hour=0 dom=5 month=1 dow=1.
    const MON_0000: i64 = 1_767_571_200;

    #[test]
    fn cron_every_minute_matches() {
        let c = CronSpec::parse("* * * * *").unwrap();
        assert!(c.matches_unix(MON_0000));
        assert!(c.matches_unix(MON_0000 + 61));
    }

    #[test]
    fn cron_midnight_daily_matches_only_midnight() {
        let c = CronSpec::parse("0 0 * * *").unwrap();
        assert!(c.matches_unix(MON_0000));
        assert!(!c.matches_unix(MON_0000 + 60));
        assert!(!c.matches_unix(MON_0000 + 3_600));
    }

    #[test]
    fn cron_weekday_and_step_forms() {
        // Monday 09:30.
        let ts = MON_0000 + 9 * 3_600 + 30 * 60;
        assert!(CronSpec::parse("30 9 * * 1").unwrap().matches_unix(ts));
        assert!(!CronSpec::parse("30 9 * * 2").unwrap().matches_unix(ts));
        // */15 minutes at :30.
        assert!(CronSpec::parse("*/15 9 * * *").unwrap().matches_unix(ts));
        assert!(!CronSpec::parse("*/15 9 * * *")
            .unwrap()
            .matches_unix(ts + 60));
        // Lists and ranges.
        assert!(CronSpec::parse("0,30 9-17 * * *").unwrap().matches_unix(ts));
        assert!(!CronSpec::parse("0,15 9-17 * * *").unwrap().matches_unix(ts));
        assert!(CronSpec::parse("25-35 9 * * *").unwrap().matches_unix(ts));
    }

    #[test]
    fn cron_sunday_zero_and_seven_agree() {
        // 2026-01-04 12:00 UTC was a Sunday. ts = 1767528000.
        let sun = 1_767_528_000;
        assert!(CronSpec::parse("0 12 * * 0").unwrap().matches_unix(sun));
        assert!(CronSpec::parse("0 12 * * 7").unwrap().matches_unix(sun));
        assert!(!CronSpec::parse("0 12 * * 1").unwrap().matches_unix(sun));
    }

    #[test]
    fn cron_rejects_bad_input_with_field() {
        assert!(CronSpec::parse("").is_err());
        assert!(CronSpec::parse("* * * *").is_err());
        assert!(CronSpec::parse("* * * * * *").is_err());
        assert!(CronSpec::parse("60 * * * *").is_err());
        assert!(CronSpec::parse("*/0 * * * *").is_err());
        assert!(CronSpec::parse("5-2 * * * *").is_err());
        assert!(CronSpec::parse("x * * * *").is_err());
        assert!(CronSpec::parse("* 24 * * *").is_err());
        assert!(CronSpec::parse("* * 0 * *").is_err());
        assert!(CronSpec::parse("* * * 13 *").is_err());
        assert!(CronSpec::parse("* * * * 8").is_err());
        let err = CronSpec::parse("61 * * * *").unwrap_err();
        assert!(format!("{err:#}").contains("minute"));
    }

    #[test]
    fn utc_fields_anchor_monday_midnight() {
        assert_eq!(utc_fields(MON_0000), (0, 0, 5, 1, 1));
        assert_eq!(utc_fields(0), (0, 0, 1, 1, 4));
    }

    #[test]
    fn disabled_is_never_due() {
        let mut s = Scheduler::new();
        let id = s.add("* * * * *", "nightly", "ws").unwrap();
        assert_eq!(s.due(MON_0000).len(), 1);
        s.set_enabled(&id, false).unwrap();
        assert!(s.due(MON_0000).is_empty());
        assert!(s.set_enabled("sch-9999", true).is_err());
    }

    #[test]
    fn add_validates_and_remove_is_strict() {
        let mut s = Scheduler::new();
        assert!(s.add("not a cron", "t", "w").is_err());
        assert!(s.add("* * * * *", "", "w").is_err());
        let id = s.add("0 2 * * *", "nightly", "ws").unwrap();
        assert_eq!(id, "sch-1");
        assert!(s.remove("sch-9999").is_err());
        let back = s.remove(&id).unwrap();
        assert_eq!(back.id, id);
        assert!(s.is_empty());
    }

    #[test]
    fn save_load_round_trip_and_corrupt_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SCHED_FILE_NAME);
        let mut s = Scheduler::new();
        let id = s.add("*/15 * * * *", "poll", "ws").unwrap();
        s.mark_fired(&id, MON_0000).unwrap();
        s.save(&path).unwrap();
        let back = Scheduler::load(&path).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back.get(&id).unwrap().last_fire_unix, Some(MON_0000));
        assert_eq!(back.fingerprint(), s.fingerprint());
        std::fs::write(&path, b"{not json").unwrap();
        assert!(Scheduler::load(&path).is_err());
    }

    #[test]
    fn missing_file_loads_empty() {
        let dir = tempfile::tempdir().unwrap();
        let s = Scheduler::load(&dir.path().join(SCHED_FILE_NAME)).unwrap();
        assert!(s.is_empty());
    }

    #[test]
    fn fingerprint_stable_and_state_sensitive() {
        let mut a = Scheduler::new();
        let mut b = Scheduler::new();
        a.add("* * * * *", "t", "w").unwrap();
        b.add("* * * * *", "t", "w").unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
        let id = a.due(MON_0000)[0].id.clone();
        a.set_enabled(&id, false).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn render_bounded() {
        let mut s = Scheduler::new();
        for _ in 0..5 {
            s.add("* * * * *", "x".repeat(10_000), "w").unwrap();
        }
        assert!(s.render().len() <= 8192);
    }
}
