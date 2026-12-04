// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// METERING — the one enforcement path between a run and the credit ledger
// ============================================================================
//
// WHY THIS MODULE EXISTS
//
// `billing::consume` — the function that would meter a run — had zero
// call sites in the workspace. A user could buy credits, watch the
// balance appear in the desktop footer, and watch it never move. Run
// cost WAS measured (`counters.cost_micros`, priced from the model
// fabric registry) but was never connected to the balance. That is not
// a missing feature; it is a false capability claim on the money
// surface.
//
// This module is the single path that connects them. Every mutating
// run, on every surface, goes through `MeteringGate::open` before the first
// billable call and `MeterLease::settle` / `::release` after the last.
// There is no second implementation and no per-surface shortcut.
//
// ============================================================================
// THE TWO-PHASE CONTRACT
// ============================================================================
//
//   open()   -> resolves the target, fails closed on an unpriced model
//               or an insufficient balance, and HOLDS the run's worst
//               case for its duration.
//   settle() -> debits the measured amount and releases the difference.
//
// The hold exists because a settlement-time balance check is not a
// budget. If the check only ran at settlement, a run would discover
// at minute 40 that it has no credits, having already spent the
// provider's money. The correct response to that fact is to finish
// and record the debt — aborting would leave the user with neither the
// work nor the money. So the guarantee has to come BEFORE the spend.
//
// ============================================================================
// CURRENCY: WHY TWO RATES EXIST, AND WHAT THEY ARE NOT
// ============================================================================
//
// Two different numbers with two different currencies meet here:
//
//   * `counters.cost_micros` is micro-**USD**, produced by the model
//     fabric's `CostProfile` (per-million-token rates in micro-USD).
//   * `BillingState::credits_micros` is micro-**EUR**. Stripe charges
//     EUR, the plans are priced in EUR, the packs are priced in EUR.
//
// Converting between them without stating a rate would be inventing
// one. So the rate is an explicit, named, operator-visible policy:
//
//   * `fx_eur_per_usd_ppm` — EUR per USD in parts per million
//     (1_000_000 ppm = 1.00 EUR per USD). Default 900_000 (0.90).
//     Overridable with `CODE_FX_EUR_PER_USD_PPM`.
//   * `markup_bps` — the platform margin on metered usage, in basis
//     points (10_000 bps = 100%). Default 2_000 (20%). Overridable
//     with `CODE_CREDIT_MARKUP_BPS`.
//
// Neither is a market quote and neither is fetched from the network:
// this product does not claim to hold an FX feed, so it does not
// pretend to. Both are part of `MeterPolicy::fingerprint`, which is
// recorded in every settlement, so a run's charge can always be
// recomputed from the evidence bundle alone.
//
// The existing 5% `CREDIT_FEE_BPS` on top-ups is a DIFFERENT number
// and stays where it is: that is the fee on a purchase, this is the
// margin on usage. They are not folded together, because a customer
// comparing the two deserves to see both.
//
// ============================================================================
// THE FREE TIER IS A FACT ABOUT THE PROVIDER, NOT A PROMOTION
// ============================================================================
//
// A run is unmetered when its traffic does not leave the machine:
// `Provider::Ollama`, the scripted mock, and any OpenAI-compatible
// gateway on a loopback host. No third party bills us for those, so
// charging credits for them would be inventing a cost.
//
// A run against a REMOTE host is metered. That includes a "free model"
// gateway the operator pointed at a public host: the label says free,
// the packet leaves the machine, and the bill can arrive from someone
// other than us. Refusing to price it (rather than assuming it is
// free) is the fail-closed direction, and `MeterError::UnpricedModel`
// names exactly what to do about it.
//
// ============================================================================
// MODE: THE ONLY WAY METERING CAN BE RELAXED
// ============================================================================
//
// `MeterMode::Enforce` (the default, and what every test pins) blocks
// a run it cannot price or pay for. `Warn` measures and records but
// never blocks and never holds; `Off` skips metering entirely. Both
// non-default modes are recorded in the settlement and in the
// attestation, so a run that was not charged cannot produce a proof
// that implies it was. An escape hatch that leaves no trace is not an
// escape hatch, it is a hole — this one is a switch with an audit
// record.
//
// `Off` exists because a deployment that legitimately pays for its
// own inference must not be forced to buy credits from us. It is not
// a development convenience and is not the default anywhere.
//
// ============================================================================
// DESIGN CONTRACT
// ============================================================================
//
//  1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//  2. All money arithmetic is integer. `u128` intermediates on the
//     conversion path, so no product of three u64s can wrap.
//  3. Every input is validated before it reaches the ledger. A
//     malformed policy is an error, never a silent default.
//  4. Fail-closed: an unpriced model, an insufficient balance, a
//     broken kill switch, and an invalid policy all REFUSE the run.
//  5. Idempotent settlement: settling twice charges once.
//  6. Every settlement carries the policy fingerprint, the quote
//     inputs, and the ledger read-back, so it is independently
//     checkable from the evidence bundle.
//  7. The kill switch is the FIRST thing `open` checks. Nothing is
//     reserved, nothing is written, nothing is dialed.
//  8. Strings are byte-capped. No allocation is driven by a
//     caller-supplied length.
//  9. A settlement's balance figures are read back from the ledger,
//     never derived from the number the caller hoped for.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::billing::{self, BillingError, ChainVerdict};
use crate::kill_switch;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of the metering policy record embedded in
/// evidence bundles.
pub const POLICY_SCHEMA: u32 = 1;

/// Default platform margin on metered usage: 5_000 bps = 50.00% markup (33.33% revenue share).
pub const DEFAULT_MARKUP_BPS: u64 = 5_000;

/// Hard ceiling on the markup: 10_000 bps = 100%. A policy above this
/// is refused rather than clamped, because silently halving an
/// operator's configured price is worse than telling them it is out of
/// range.
pub const MAX_MARKUP_BPS: u64 = 10_000;

/// Default FX policy: 900_000 ppm = 0.90 EUR per USD.
pub const DEFAULT_FX_EUR_PER_USD_PPM: u64 = 900_000;

/// Lower bound on the FX policy. Zero is refused: a zero rate would
/// price every run at zero credits, which is an unmetered product with
/// a meter attached.
pub const MIN_FX_EUR_PER_USD_PPM: u64 = 1_000;

/// Upper bound on the FX policy: 5_000_000 ppm = 5.00 EUR per USD.
/// Far above any plausible rate; it exists to bound the `u128`
/// intermediate and to catch a misplaced decimal point.
pub const MAX_FX_EUR_PER_USD_PPM: u64 = 5_000_000;

/// Default per-run cost cap in micro-USD: 5_000_000 = $5.00.
///
/// This is the worst case a run may reach before it is stopped. It is
/// also what a metered run reserves up front, which is why it must be
/// a number a user can reason about rather than "unlimited".
pub const DEFAULT_RUN_CAP_MICROS_USD: u64 = 5_000_000;

/// Hard ceiling on any configured run cap: 1_000_000_000 = $1,000.
/// `u64::MAX` is never accepted as "no cap": a metered run with no cap
/// reserves the entire balance and blocks every other run, which is a
/// denial of service the user could cause by accident.
pub const MAX_RUN_CAP_MICROS_USD: u64 = 1_000_000_000;

/// Default lifetime of a reservation before the crash reaper treats it
/// as abandoned: 3_600 s = one hour.
pub const DEFAULT_RESERVATION_TTL_SECS: i64 = 3_600;

/// Floor on the reservation TTL. Below this, a run that is still
/// working gets its hold reaped out from under it.
pub const MIN_RESERVATION_TTL_SECS: i64 = 60;

/// Ceiling on the reservation TTL. Above this a crashed hold can keep
/// a balance frozen for longer than any run may take.
pub const MAX_RESERVATION_TTL_SECS: i64 = 86_400;

/// Maximum bytes of a run id accepted into a settlement reason.
pub const MAX_RUN_ID_BYTES: usize = 128;

/// Denominator of `fx_eur_per_usd_ppm`: parts per million per whole
/// unit. `900_000` therefore means "0.90 EUR per 1.00 USD".
///
/// Named because it participates in a money conversion that once lost a
/// factor of a thousand when only one of its two scales was applied.
pub const FX_PPM_PER_UNIT: u128 = 1_000_000;

/// Denominator of `markup_bps`: basis points per whole unit. `2_000`
/// therefore means "20%".
pub const BPS_PER_UNIT: u128 = 10_000;

/// Maximum bytes of a provider or model label accepted.
pub const MAX_LABEL_BYTES: usize = 256;

/// The application directory name inside the platform data directory.
pub const APP_DIR_NAME: &str = "code";

/// Where the credit ledger lives.
///
/// ONE resolver for the money surface, in the core, so the CLI, the
/// desktop shell and the kernel's `doctor` cannot disagree about which
/// ledger they are talking about. A `status` that reports one balance
/// while a run spends another is the exact failure this subsystem
/// exists to make impossible, and that is what two copies of this rule
/// eventually produce.
///
/// Precedence: `CODE_CREDITS_DIR` (the ledger somewhere else — an
/// air-gapped deployment keeps it off the app data dir), then
/// `CODE_DATA_DIR`, then the platform's data directory. The
/// application directory is appended in the last two cases only: a
/// `CODE_CREDITS_DIR` is taken literally, because the operator named
/// the directory they meant.
pub fn ledger_dir() -> Result<PathBuf, MeterError> {
    if let Some(v) = env_non_empty("CODE_CREDITS_DIR") {
        return Ok(PathBuf::from(v));
    }
    let base = env_non_empty("CODE_DATA_DIR")
        .map(PathBuf::from)
        .or_else(platform_data_dir)
        .ok_or(MeterError::Policy {
            key: "CODE_DATA_DIR".into(),
            detail: "cannot resolve the data directory".into(),
        })?;
    Ok(base.join(APP_DIR_NAME))
}

/// The platform's per-user data directory, without the application
/// subdirectory.
///
/// Deliberately the same rule the CLI's own data-dir resolver uses
/// (APPDATA on Windows, ~/Library/Application Support on macOS,
/// $XDG_DATA_HOME or ~/.local/share elsewhere), so the two cannot
/// disagree about where the app keeps its state.
pub fn platform_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA").ok().map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("Library/Application Support"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            if !x.is_empty() {
                return Some(PathBuf::from(x));
            }
        }
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".local/share"))
    }
}

/// Format a micro-USD amount for display. `$1.234567`.
///
/// Display only — the 6-decimal suffix is the micro-USD precision, so a
/// rendering can never silently lose a unit by rounding to cents.
pub fn format_usd(micros: u64) -> String {
    let v = micros as u128;
    format!("${}.{:06}", v / 1_000_000, v % 1_000_000)
}

/// Format a unix timestamp as a UTC date-time, for operator-facing logs.
///
/// A raw epoch is unambiguous but unreadable, and a money log nobody can
/// read is a log nobody reads. UTC always: a local-time rendering would
/// make two machines disagree about the same entry, and a dispute about
/// when a charge happened is exactly the dispute this record exists to
/// settle.
///
/// A timestamp outside the representable range is not a time, so it is
/// rendered as the number it is rather than as a plausible-looking but
/// wrong date.
pub fn format_unix_utc(at_unix: i64) -> String {
    match chrono::DateTime::from_timestamp(at_unix, 0) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        None => format!("{at_unix} (unrepresentable timestamp)"),
    }
}

// ============================================================================
// MODE
// ============================================================================

/// How hard metering pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum MeterMode {
    /// Refuse a run that cannot be priced or paid for. The default.
    #[default]
    Enforce,
    /// Measure and record, never block, never hold. Every settlement
    /// carries `mode=warn`, so an uncharged run is visible afterwards.
    Warn,
    /// Skip metering. Only for deployments that pay for their own
    /// inference.
    Off,
}

impl MeterMode {
    /// Stable label, also the accepted value of `CODE_METERING`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }

    /// Whether this mode can refuse a run.
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Enforce)
    }

    /// Whether remote runs are measured at all.
    pub fn is_measuring(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Parse an `CODE_METERING` value. Case-insensitive.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "enforce" | "on" | "strict" | "1" | "true" => Some(Self::Enforce),
            "warn" | "audit" | "dry" => Some(Self::Warn),
            "off" | "none" | "disabled" | "0" | "false" => Some(Self::Off),
            _ => None,
        }
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// The metering policy: mode, margin, FX, per-run cap, hold lifetime.
///
/// Every field is validated. There is no partially-applied policy: a
/// `MeterPolicy` value either passed [`MeterPolicy::validate`] or was
/// constructed by a test that did not need to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterPolicy {
    pub schema: u32,
    pub mode: MeterMode,
    /// Platform margin on usage, basis points.
    pub markup_bps: u64,
    /// EUR per USD, parts per million.
    pub fx_eur_per_usd_ppm: u64,
    /// Per-run cost cap in micro-USD.
    pub run_cap_micros_usd: u64,
    /// Reservation lifetime before the crash reaper treats it as dead.
    pub reservation_ttl_secs: i64,
}

impl Default for MeterPolicy {
    fn default() -> Self {
        Self {
            schema: POLICY_SCHEMA,
            mode: MeterMode::default(),
            markup_bps: DEFAULT_MARKUP_BPS,
            fx_eur_per_usd_ppm: DEFAULT_FX_EUR_PER_USD_PPM,
            run_cap_micros_usd: DEFAULT_RUN_CAP_MICROS_USD,
            reservation_ttl_secs: DEFAULT_RESERVATION_TTL_SECS,
        }
    }
}

impl MeterPolicy {
    /// Read the policy from the environment, falling back to
    /// [`MeterPolicy::default`] per field.
    ///
    /// A malformed value is an ERROR, not a fallback. Falling back on
    /// `CODE_CREDIT_MARKUP_BPS=20000` would quietly charge double;
    /// falling back on a malformed FX rate would quietly charge
    /// nothing. Both are worse than refusing to start.
    pub fn from_env() -> Result<Self, MeterError> {
        let mut p = Self::default();
        if let Some(raw) = env_non_empty("CODE_METERING") {
            p.mode = MeterMode::parse(&raw).ok_or_else(|| MeterError::Policy {
                key: "CODE_METERING".into(),
                detail: format!("'{raw}' is not one of enforce|warn|off"),
            })?;
        }
        if let Some(raw) = env_non_empty("CODE_CREDIT_MARKUP_BPS") {
            p.markup_bps = parse_bounded("CODE_CREDIT_MARKUP_BPS", &raw, 0, MAX_MARKUP_BPS)?;
        }
        if let Some(raw) = env_non_empty("CODE_FX_EUR_PER_USD_PPM") {
            p.fx_eur_per_usd_ppm = parse_bounded(
                "CODE_FX_EUR_PER_USD_PPM",
                &raw,
                MIN_FX_EUR_PER_USD_PPM,
                MAX_FX_EUR_PER_USD_PPM,
            )?;
        }
        if let Some(raw) = env_non_empty("CODE_MAX_COST_MICROS_PER_RUN") {
            p.run_cap_micros_usd = parse_bounded(
                "CODE_MAX_COST_MICROS_PER_RUN",
                &raw,
                1,
                MAX_RUN_CAP_MICROS_USD,
            )?;
        }
        if let Some(raw) = env_non_empty("CODE_RESERVATION_TTL_SECS") {
            p.reservation_ttl_secs = parse_bounded(
                "CODE_RESERVATION_TTL_SECS",
                &raw,
                MIN_RESERVATION_TTL_SECS as u64,
                MAX_RESERVATION_TTL_SECS as u64,
            )?
            .cast_signed();
        }
        p.validate()?;
        Ok(p)
    }

    /// Range-check every field. Called by `from_env` and by every
    /// constructor that takes a caller-supplied cap.
    pub fn validate(&self) -> Result<(), MeterError> {
        if self.schema != POLICY_SCHEMA {
            return Err(MeterError::Policy {
                key: "schema".into(),
                detail: format!("expected {POLICY_SCHEMA}, got {}", self.schema),
            });
        }
        if self.markup_bps > MAX_MARKUP_BPS {
            return Err(MeterError::Policy {
                key: "CODE_CREDIT_MARKUP_BPS".into(),
                detail: format!(
                    "{} exceeds the {MAX_MARKUP_BPS} bps ceiling",
                    self.markup_bps
                ),
            });
        }
        if !(MIN_FX_EUR_PER_USD_PPM..=MAX_FX_EUR_PER_USD_PPM).contains(&self.fx_eur_per_usd_ppm) {
            return Err(MeterError::Policy {
                key: "CODE_FX_EUR_PER_USD_PPM".into(),
                detail: format!(
                    "{} is outside [{}, {}]",
                    self.fx_eur_per_usd_ppm, MIN_FX_EUR_PER_USD_PPM, MAX_FX_EUR_PER_USD_PPM
                ),
            });
        }
        if self.run_cap_micros_usd == 0 || self.run_cap_micros_usd > MAX_RUN_CAP_MICROS_USD {
            return Err(MeterError::Policy {
                key: "CODE_MAX_COST_MICROS_PER_RUN".into(),
                detail: format!(
                    "{} is outside [1, {}]",
                    self.run_cap_micros_usd, MAX_RUN_CAP_MICROS_USD
                ),
            });
        }
        if self.reservation_ttl_secs < MIN_RESERVATION_TTL_SECS
            || self.reservation_ttl_secs > MAX_RESERVATION_TTL_SECS
        {
            return Err(MeterError::Policy {
                key: "CODE_RESERVATION_TTL_SECS".into(),
                detail: format!(
                    "{} is outside [{}, {}]",
                    self.reservation_ttl_secs, MIN_RESERVATION_TTL_SECS, MAX_RESERVATION_TTL_SECS
                ),
            });
        }
        Ok(())
    }

    /// Domain-separated fingerprint of the whole policy.
    ///
    /// Recorded in every settlement and in the attestation, so the
    /// charge can be recomputed from the evidence alone. This is what
    /// turns "we charged you 0.42 credits" into a checkable statement.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-meter-policy-v1\x00");
        h.update(self.schema.to_le_bytes());
        h.update([u8::try_from(self.mode.label().len()).unwrap_or(u8::MAX)]);
        h.update(self.mode.label().as_bytes());
        h.update(self.markup_bps.to_le_bytes());
        h.update(self.fx_eur_per_usd_ppm.to_le_bytes());
        h.update(self.run_cap_micros_usd.to_le_bytes());
        h.update(self.reservation_ttl_secs.to_le_bytes());
        hex_lower(&h.finalize())
    }

    /// Compact, human-readable policy description for CLI and UI.
    /// Every number a user could be charged by is in this line, so it
    /// can be shown before a run rather than discovered after one.
    pub fn render(&self) -> String {
        format!(
            "metering: mode={} markup={:.2}% fx={:.6} EUR/USD run_cap={} hold_ttl={}s [{}]",
            self.mode.label(),
            self.markup_bps as f64 / 100.0,
            self.fx_eur_per_usd_ppm as f64 / 1_000_000.0,
            format_usd(self.run_cap_micros_usd),
            self.reservation_ttl_secs,
            self.fingerprint().get(..16).unwrap_or_default(),
        )
    }
}

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, thiserror::Error)]
pub enum MeterError {
    /// The kill switch is engaged. Checked first, before any state is
    /// read or written.
    #[error("kill switch: {0}")]
    KillSwitch(String),
    /// The model has no price in the fabric registry. Refused rather
    /// than assumed free.
    #[error("no price for '{provider}/{model}': refusing to run an unpriced metered call (register the model, use a local provider, or set CODE_METERING=warn to accept an unmeasured charge)")]
    UnpricedModel { provider: String, model: String },
    /// The balance cannot cover the run's worst case.
    ///
    /// Both figures are micro-EUR of *credit*, not micro-USD of cost:
    /// `need` is [`quote`]'s `gross_micros_eur` for the policy's run
    /// cap, i.e. the worst case already converted and marked up. The
    /// renderer goes through [`crate::billing::format_credits`] so a
    /// reader never has to know the unit.
    #[error(
        "insufficient credits for run '{run_id}': have {}, need {}",
        crate::billing::format_credits(*have),
        crate::billing::format_credits(*need)
    )]
    Insufficient {
        run_id: String,
        have: i64,
        need: i64,
    },
    /// A caller-supplied run cap is out of range.
    #[error("run cap {requested} is outside [1, {cap}] micro-USD per run")]
    RunCapOutOfRange { requested: u64, cap: u64 },
    /// A policy field is out of range or malformed.
    #[error("metering policy {key}: {detail}")]
    Policy { key: String, detail: String },
    /// The ledger refused or could not complete the operation.
    #[error("credit ledger: {0}")]
    Ledger(String),
    /// The ledger's hash chain is broken. Refused: settling into a
    /// tampered ledger would launder the tamper.
    #[error("credit ledger integrity: {0}")]
    Chain(ChainVerdict),
    /// Filesystem failure.
    #[error("metering storage: {0}")]
    Storage(String),
}

impl MeterError {
    /// Whether this error means "the run was refused and nothing was
    /// charged". Every fail-closed refusal satisfies this, and every
    /// successful-but-uncharged run does NOT — which is exactly the
    /// distinction a caller needs before it reports a chargeable run
    /// as blocked or vice versa.
    pub fn is_refusal(&self) -> bool {
        !matches!(self, Self::Storage(_))
    }

    /// The credits actually taken. Always 0 on an error path: the
    /// only function in this module that debits is
    /// `billing::settle_reservation`, and a settlement is not an
    /// error.
    pub fn charged_micros(&self) -> i64 {
        0
    }
}

impl From<BillingError> for MeterError {
    fn from(e: BillingError) -> Self {
        Self::Ledger(e.to_string())
    }
}

// ============================================================================
// QUOTE — pure money arithmetic
// ============================================================================

/// The priced, checked conversion of a measured cost into a credit
/// charge.
///
/// Every field is recorded in the settlement so a charge is
/// reproducible without trusting the machine that made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quote {
    /// Input: measured cost in micro-USD.
    pub cost_micros_usd: u64,
    /// Cost converted to EUR at the policy rate, floored.
    pub net_micros_eur: u64,
    /// Platform margin on top of the converted cost, floored.
    pub markup_micros_eur: u64,
    /// The charge: `net + markup`.
    pub gross_micros_eur: u64,
    /// The rate used, so a verifier does not have to look it up.
    pub fx_eur_per_usd_ppm: u64,
    pub markup_bps: u64,
}

impl Quote {
    /// Whether this quote charges anything.
    pub fn is_free(&self) -> bool {
        self.gross_micros_eur == 0
    }

    /// One-line render, e.g. `$0.012345 -> 0.01 cr (net 0.01, margin 0.00)`.
    pub fn render(&self) -> String {
        format!(
            "{} -> {} (net {}, margin {} at {:.2}%)",
            format_usd(self.cost_micros_usd),
            billing::format_credits(self.gross_micros_eur.cast_signed()),
            billing::format_credits(self.net_micros_eur.cast_signed()),
            billing::format_credits(self.markup_micros_eur.cast_signed()),
            self.markup_bps as f64 / 100.0,
        )
    }
}

/// Convert a measured cost into a credit charge. Pure.
///
/// Rounding is floor at each step, with one deliberate exception: a
/// non-zero cost always yields at least one credit micro. Without that
/// floor, a $0.000001 call converts to 0.9 micro-EUR, floors to 0, and
/// the run is free — an unbounded number of sub-cent calls would then
/// cost nothing at all. The floor is one micro-EUR (EUR 0.000001),
/// far below any charge a user could notice and the smallest unit that
/// is not free.
///
/// `u128` throughout: `cost` is u64 and two multipliers are applied,
/// which does not fit in u64 for large inputs. The result is clamped to
/// `i64::MAX`, the largest amount the ledger can represent, so the
/// conversion can never produce a value that would corrupt the
/// balance.
pub fn quote(policy: &MeterPolicy, cost_micros_usd: u64) -> Quote {
    if cost_micros_usd == 0 {
        return Quote {
            cost_micros_usd: 0,
            net_micros_eur: 0,
            markup_micros_eur: 0,
            gross_micros_eur: 0,
            fx_eur_per_usd_ppm: policy.fx_eur_per_usd_ppm,
            markup_bps: policy.markup_bps,
        };
    }
    let cost = cost_micros_usd as u128;
    let fx = policy.fx_eur_per_usd_ppm as u128;
    // EUR micros, floored.
    let net = (cost * fx) / FX_PPM_PER_UNIT;
    // Margin on the converted cost, floored.
    //
    // The divisor carries BOTH conversions: `* fx / FX_PPM_PER_UNIT`
    // turns micro-USD into micro-EUR, and `/ BPS_PER_UNIT` applies the
    // basis points. Dividing by the basis-point scale alone — which is
    // what this line used to do — bills the margin a THOUSAND TIMES
    // over: at the default 20% / 0.90 rate a $5.00 run priced out at
    // EUR 904.50 instead of EUR 5.40. The two scales are written as
    // named constants and multiplied so the omission cannot recur
    // silently, and `quote_applies_fx_then_markup_exactly` pins the
    // result.
    let markup = (cost * fx * policy.markup_bps as u128) / (FX_PPM_PER_UNIT * BPS_PER_UNIT);
    // A metered call is never free.
    let gross = (net + markup).max(1);
    let cap = i64::MAX as u128;
    Quote {
        cost_micros_usd,
        net_micros_eur: u64::try_from(net.min(cap)).unwrap_or(u64::MAX),
        markup_micros_eur: u64::try_from(markup.min(cap)).unwrap_or(u64::MAX),
        gross_micros_eur: u64::try_from(gross.min(cap)).unwrap_or(u64::MAX),
        fx_eur_per_usd_ppm: policy.fx_eur_per_usd_ppm,
        markup_bps: policy.markup_bps,
    }
}

// ============================================================================
// TARGET — what is being metered
// ============================================================================

/// Where a run's traffic goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Locality {
    /// Stays on this machine (Ollama, scripted mock, a loopback
    /// gateway). Unmetered: no third party bills us.
    Loopback,
    /// Leaves this machine. Metered.
    Remote,
}

/// The identity of the billable thing: provider, model, locality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterTarget {
    pub provider: String,
    pub model: String,
    pub locality: Locality,
}

impl MeterTarget {
    /// Construct and bound both labels.
    ///
    /// The caps matter because these strings come from configuration
    /// and end up in a ledger reason, a transaction line, and an
    /// attestation artifact. An uncapped provider name is an
    /// unbounded allocation driven by an env var.
    pub fn new(provider: impl Into<String>, model: impl Into<String>, locality: Locality) -> Self {
        Self {
            provider: cap(provider.into(), MAX_LABEL_BYTES),
            model: cap(model.into(), MAX_LABEL_BYTES),
            locality,
        }
    }

    /// `provider/model` for logs and reasons.
    pub fn qualified(&self) -> String {
        format!("{}/{}", self.provider, self.model)
    }

    /// Whether this run leaves the machine, and is therefore billed.
    pub fn is_metered(&self) -> bool {
        self.locality == Locality::Remote
    }

    /// Whether the fabric registry can price this target.
    ///
    /// UNKNOWN is reported as unpriced, never as free. A model id the
    /// registry does not know and a model the registry knows to be
    /// free are different facts, and only the second one is free.
    pub fn is_priced(&self) -> bool {
        resolve_descriptor(self).is_some()
    }

    /// Whether the registry prices this target at zero.
    ///
    /// Deliberately does NOT make the run free. "The price table says
    /// zero" and "the table has no entry" are different facts, and
    /// collapsing them is how an unmetered product ships by accident —
    /// so the distinction is surfaced here as a query rather than
    /// acted on. Turning it into a billing exemption is a product
    /// decision (who absorbs the provider's bill for a free tier), and
    /// making it silently inside the enforcement path is exactly the
    /// kind of unearned claim this module exists to remove. A caller
    /// that wants to reason about it can; a caller that does not is
    /// still metered exactly as before.
    pub fn is_free_priced(&self) -> bool {
        resolve_descriptor(self).is_some_and(|f| f.free)
    }

    /// Fingerprint of the descriptor this target will be priced by.
    /// `None` when unpriced. Recorded in the evidence so a charge can
    /// be traced to an exact price table version.
    pub fn descriptor_fingerprint(&self) -> Option<String> {
        resolve_descriptor(self).map(|f| f.fingerprint)
    }
}

/// What the registry knows about a target's price.
struct PriceFacts {
    fingerprint: String,
    /// The registry says this model is genuinely free.
    free: bool,
}

/// Resolve the descriptor a target will be priced by.
///
/// Resolution mirrors `model_cost::descriptor_cost_fn` exactly: exact
/// model id first, else the provider's first descriptor as the
/// registry's documented default. Two resolvers that disagreed would
/// mean the run is CHARGED for one model and METERED as another, so
/// this is the single definition and `descriptor_cost_fn` is the other
/// half of the same pair. The test `resolution_matches_the_charge_path`
/// pins that they still agree.
fn resolve_descriptor(target: &MeterTarget) -> Option<PriceFacts> {
    use crate::model_fabric::descriptor::ProviderId;
    use crate::model_fabric::ModelRegistry;

    let registry = ModelRegistry::builtin();
    let descriptors = registry.by_provider(&ProviderId::new(target.provider.clone()));
    let found = descriptors
        .iter()
        .find(|d| d.id.as_str() == target.model)
        .or_else(|| descriptors.first())
        .copied()?;
    Some(PriceFacts {
        fingerprint: found.fingerprint(),
        free: found.cost.is_free(),
    })
}

// ============================================================================
// WHY A RUN IS NOT METERED
// ============================================================================

/// Why a run produces no charge.
///
/// Recorded on the settlement in every case, because "we did not
/// charge you, and here is why" is a claim that has to be evidenced
/// rather than implied by silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoChargeReason {
    /// Inference stays on this machine. No third party bills us.
    LocalInference,
    /// The run was covered by the daily free tier (DeepSeek Flash v4.1).
    FreeTier,
    /// `CODE_METERING=off`. The operator pays their own inference.
    MeteringOff,
    /// `CODE_METERING=warn`. Measured and recorded, deliberately not
    /// charged and not blocked.
    WarnMode,
}

impl NoChargeReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::LocalInference => "local_inference",
            Self::FreeTier => "free_tier",
            Self::MeteringOff => "metering_off",
            Self::WarnMode => "warn_mode",
        }
    }
}

// ============================================================================
// SETTLEMENT
// ============================================================================

/// The result of closing out a run.
///
/// This is the record a customer disputes against. It carries the
/// inputs, the rate, the arithmetic, the ledger read-back, and the
/// policy fingerprint — everything needed to recompute the charge and
/// to prove the balance moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settlement {
    pub run_id: String,
    pub target: MeterTarget,
    pub quote: Quote,
    /// `None` when the run was not charged, with the reason why.
    pub no_charge: Option<NoChargeReason>,
    /// Credits actually debited. 0 whenever `no_charge` is `Some`.
    pub charged_micros: i64,
    /// Hold released back to the balance.
    pub released_micros: i64,
    /// Balance after the debit, read back from the ledger.
    pub balance_after_micros: i64,
    /// Balance that was spendable before the run started.
    pub available_before_micros: i64,
    /// The measured cost exceeded the hold and was clamped to it.
    pub capped: bool,
    pub mode: MeterMode,
    pub policy_fingerprint: String,
    /// Fingerprint of the price table entry used, when one exists.
    pub descriptor_fingerprint: Option<String>,
    pub at_unix: i64,
}

impl Settlement {
    /// Whether credits were taken for this run.
    pub fn was_charged(&self) -> bool {
        self.charged_micros > 0
    }

    /// The credits a customer is refunded if this run is disputed.
    pub fn refundable_micros(&self) -> i64 {
        self.charged_micros
    }

    /// One-line render for CLI stderr and the desktop footer.
    pub fn render(&self) -> String {
        match self.no_charge {
            Some(reason) => format!(
                "run {}: not charged ({}) — balance {}",
                self.run_id,
                reason.label(),
                billing::format_credits(self.balance_after_micros)
            ),
            None => format!(
                "run {}: charged {} ({} measured, {} released) — balance {}",
                self.run_id,
                billing::format_credits(self.charged_micros),
                format_usd(self.quote.cost_micros_usd),
                billing::format_credits(self.released_micros),
                billing::format_credits(self.balance_after_micros),
            ),
        }
    }
}

// ============================================================================
// LEASE — a run in flight
// ============================================================================

/// A run that metering is tracking.
///
/// Owns the hold. `Drop` cannot release it (that is an `async`
/// operation), so the lifecycle is explicit: every exit path must
/// settle or release. The safety net for the path a panic can take is
/// [`MeteringGate::open`]'s crash reaper, which releases holds abandoned by a
/// previous dead process — and, across process restarts, this one.
///
/// A lease with `held_micros == 0` is a real lease that simply holds
/// nothing (`MeterMode::Warn`). That shape is deliberate: it keeps one
/// settle path instead of two, so the uncharged case is the same code
/// with a zero hold rather than a branch someone can forget.
#[derive(Debug)]
pub struct MeterLease {
    dir: PathBuf,
    run_id: String,
    target: MeterTarget,
    policy: MeterPolicy,
    no_charge: Option<NoChargeReason>,
    held_micros: i64,
    available_before_micros: i64,
    closed: bool,
}

/// What [`MeteringGate::open`] decided.
///
/// `Debug` is derived deliberately: this is a public result type that
/// every caller must be able to unwrap with `?`/`expect_err` and log on
/// a failure path, and a type that cannot be printed is a type whose
/// errors get flattened into a bare "refused".
#[derive(Debug)]
pub enum Meter {
    /// Not billed at all, and here is the fact that says why. No
    /// settlement record is produced for this branch.
    NotBilled {
        reason: NoChargeReason,
        target: MeterTarget,
    },
    /// Tracked: a remote run, holding its worst case (or holding
    /// nothing under `MeterMode::Warn`).
    Tracked(MeterLease),
}

impl Meter {
    /// Whether this decision bills the run.
    pub fn is_billed(&self) -> bool {
        matches!(self, Self::Tracked(_))
    }

    /// The lease, when tracked.
    pub fn lease(&self) -> Option<&MeterLease> {
        match self {
            Self::Tracked(l) => Some(l),
            Self::NotBilled { .. } => None,
        }
    }

    /// Consume the lease, refusing to hand out a second one.
    pub fn into_lease(self) -> Result<MeterLease, MeterError> {
        match self {
            Self::Tracked(l) => Ok(l),
            Self::NotBilled { reason, .. } => Err(MeterError::Ledger(format!(
                "run is not billed ({}) and holds no reservation",
                reason.label()
            ))),
        }
    }

    /// Compact render of the decision, for a pre-run log line.
    pub fn render(&self) -> String {
        match self {
            Self::NotBilled { reason, target } => format!(
                "metering: {} not billed ({})",
                target.qualified(),
                reason.label()
            ),
            Self::Tracked(l) if l.held_micros > 0 => format!(
                "metering: {} billed, holding {} against a worst case of {}",
                l.target.qualified(),
                billing::format_credits(l.held_micros),
                format_usd(l.policy.run_cap_micros_usd),
            ),
            Self::Tracked(l) => format!(
                "metering: {} tracked but not charged ({} mode)",
                l.target.qualified(),
                l.policy.mode.label(),
            ),
        }
    }
}

/// The metering gate. One function, called by every run path.
///
/// A unit struct on purpose: it holds no state, because the gate's only
/// job is an ordered decision. All the mutable state lives in the
/// [`MeterLease`] it may hand back, which is what makes the gate safe
/// to call from any task.
#[derive(Debug)]
pub struct MeteringGate;

impl MeteringGate {
    /// Decide whether `target` may start, and take the hold if it is
    /// billed.
    ///
    /// Order of operations is the security-relevant part:
    ///
    ///   1. **kill switch** — before any state is read or written.
    ///      Nothing is reserved, nothing is dialed.
    ///   2. **locality** — a loopback run is never billed, so it is
    ///      never blocked. Checked before pricing so a local model the
    ///      registry has never heard of still works, which is the
    ///      entire point of local-first.
    ///   3. **mode off** — skip metering entirely.
    ///   4. **pricing** — a remote model the registry cannot price is
    ///      refused. Assumed-free is how a company accidentally ships
    ///      an unmetered product.
    ///   5. **crash reaper** — holds abandoned by a dead client are
    ///      released BEFORE the balance is read, so a stale hold from
    ///      a killed process cannot mask available credit. A reaper
    ///      failure is a warning, not a refusal: refusing to run
    ///      because a cleanup pass failed would turn a housekeeping
    ///      problem into an outage, and the balance check below is
    ///      still correct with stale holds present (it can only make
    ///      the check stricter).
    ///   6. **hold** — reserve the worst case, fail-closed if it does
    ///      not fit.
    pub async fn open(
        dir: &Path,
        policy: &MeterPolicy,
        run_id: &str,
        target: MeterTarget,
    ) -> Result<Meter, MeterError> {
        // 1. Kill switch, first, always.
        if let Err(e) = kill_switch::check() {
            return Err(MeterError::KillSwitch(e.render()));
        }
        // Bounds-check the run id before it can reach a reason string.
        let run_id = cap(run_id.trim().to_string(), MAX_RUN_ID_BYTES);
        if run_id.is_empty() {
            return Err(MeterError::Policy {
                key: "run_id".into(),
                detail: "run id is required".into(),
            });
        }

        // 2. Locality: a fact about where the bytes go, not a
        // promotional decision.
        if !target.is_metered() {
            return Ok(Meter::NotBilled {
                reason: NoChargeReason::LocalInference,
                target,
            });
        }

        // 3. Metering off.
        if !policy.mode.is_measuring() {
            return Ok(Meter::NotBilled {
                reason: NoChargeReason::MeteringOff,
                target,
            });
        }

        // 4. Pricing. Unknown is not free.
        let priced = resolve_descriptor(&target);
        if priced.is_none() {
            if policy.mode.is_blocking() {
                return Err(MeterError::UnpricedModel {
                    provider: target.provider.clone(),
                    model: target.model.clone(),
                });
            }
            tracing::warn!(
                "metering: no price for '{}'; recording an uncharged run because CODE_METERING=warn",
                target.qualified()
            );
        }

        // 5. Crash reaper, before the balance read.
        if let Err(e) = billing::reap_stale_reservations(dir, policy.reservation_ttl_secs).await {
            tracing::warn!("metering: stale-hold reaper failed: {e}");
        }

        let summary = billing::ledger_summary(dir).await;
        let available_before = summary.available_micros;

        // 6. Hold the worst case.
        //
        // `warn` tracks without holding, so the balance check is
        // skipped there — measuring must never become a new way to be
        // blocked. The settlement records `mode=warn` and a zero
        // charge, so the uncharged run is visible in the evidence.
        if !policy.mode.is_blocking() {
            return Ok(Meter::Tracked(MeterLease {
                dir: dir.to_path_buf(),
                run_id,
                target,
                policy: *policy,
                no_charge: Some(NoChargeReason::WarnMode),
                held_micros: 0,
                available_before_micros: available_before,
                closed: false,
            }));
        }

        let need = quote(policy, policy.run_cap_micros_usd)
            .gross_micros_eur
            .cast_signed();
        if available_before < need {
            return Err(MeterError::Insufficient {
                run_id,
                have: available_before,
                need,
            });
        }

        billing::reserve(dir, &run_id, need).await?;
        Ok(Meter::Tracked(MeterLease {
            dir: dir.to_path_buf(),
            run_id,
            target,
            policy: *policy,
            no_charge: None,
            held_micros: need,
            available_before_micros: available_before,
            closed: false,
        }))
    }
}

impl MeterLease {
    /// The hold this lease is protecting. 0 under `MeterMode::Warn`.
    pub fn held_micros(&self) -> i64 {
        self.held_micros
    }

    /// The run id.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Short render of the hold, for a UI banner shown WHILE the run
    /// is in flight.
    ///
    /// Phrased as what the user is about to be able to spend, not as
    /// what they are being charged: the charge does not exist yet, and
    /// a banner implying otherwise would be a second unearned claim.
    pub fn render_claim(&self) -> String {
        format!(
            "{} held against a worst case of {}",
            billing::format_credits(self.held_micros),
            format_usd(self.policy.run_cap_micros_usd)
        )
    }

    /// Settle the measured cost and release the difference.
    ///
    /// Idempotent: a second call is refused rather than charging
    /// again, and the ledger's own reason-keyed check is what makes a
    /// retried settlement safe if the first attempt landed before the
    /// process died.
    ///
    /// `cost_micros_usd == 0` means "no price was resolved". Charging
    /// 0 for it is correct, and `charged_micros == 0` is the visible
    /// proof that the run was not paid for — which is exactly the
    /// distinction the attestation is required to preserve.
    pub async fn settle(&mut self, cost_micros_usd: u64) -> Result<Settlement, MeterError> {
        if self.closed {
            return Err(MeterError::Ledger(format!(
                "lease for run '{}' is already closed",
                self.run_id
            )));
        }
        let q = quote(&self.policy, cost_micros_usd);
        let capped = q.gross_micros_eur.cast_signed() > self.held_micros;

        // The one debit in the module, and only when a hold exists.
        let state = if self.held_micros > 0 {
            let reason = self.settlement_reason();
            billing::settle_reservation(
                &self.dir,
                &self.run_id,
                q.gross_micros_eur.cast_signed(),
                &reason,
            )
            .await?
        } else {
            billing::read_state(&self.dir).await
        };
        self.closed = true;

        // The hold is a reservation, so it is never negative; the
        // conversion says so instead of assuming it. The ledger wants
        // a signed figure, and `cast_signed` is that conversion with
        // the intent written down.
        let charged = q
            .gross_micros_eur
            .min(u64::try_from(self.held_micros).unwrap_or(0))
            .cast_signed();
        let released = self.held_micros.saturating_sub(charged);
        if capped {
            tracing::warn!(
                "metering: run '{}' measured {} which exceeds its {} hold; charged the hold (raise CODE_MAX_COST_MICROS_PER_RUN or the run cap)",
                self.run_id,
                format_usd(cost_micros_usd),
                format_usd(self.policy.run_cap_micros_usd),
            );
        }
        Ok(Settlement {
            run_id: self.run_id.clone(),
            descriptor_fingerprint: self.target.descriptor_fingerprint(),
            target: self.target.clone(),
            quote: q,
            no_charge: self.no_charge,
            charged_micros: charged,
            released_micros: released,
            // Read back from the ledger, never assumed. If the ledger
            // says something else, the ledger is authoritative.
            balance_after_micros: state.credits_micros,
            available_before_micros: self.available_before_micros,
            capped,
            mode: self.policy.mode,
            policy_fingerprint: self.policy.fingerprint(),
            at_unix: now_unix(),
        })
    }

    /// Release the hold in full without charging. The abort path.
    ///
    /// Idempotent: releasing an already-closed lease returns the hold
    /// figure and touches nothing, because a retry after a crash is
    /// the expected case rather than an error.
    pub async fn release(&mut self) -> Result<i64, MeterError> {
        if self.closed {
            return Ok(self.held_micros);
        }
        if self.held_micros > 0 {
            billing::release_reservation(&self.dir, &self.run_id).await?;
        }
        self.closed = true;
        Ok(self.held_micros)
    }

    /// Deterministic reason string. The run id is embedded so a
    /// settlement is idempotent on it, exactly as `consume` is.
    fn settlement_reason(&self) -> String {
        format!("meter:settle:{}", self.run_id)
    }
}

// ============================================================================
// UNBILLED RUNS
// ============================================================================

/// The settlement for a run that is not billed at all.
///
/// Exists so a caller has ONE type to attach to its attestation
/// regardless of which branch it took. A free-tier run still produces
/// a record — with `charged_micros: 0` and the reason — because "we
/// did not charge you, and here is why" is a claim that has to be
/// evidenced rather than implied by silence.
pub fn unbilled_settlement(
    policy: &MeterPolicy,
    run_id: &str,
    target: &MeterTarget,
    reason: NoChargeReason,
    balance_after_micros: i64,
) -> Settlement {
    Settlement {
        run_id: cap(run_id.to_string(), MAX_RUN_ID_BYTES),
        target: target.clone(),
        quote: quote(policy, 0),
        no_charge: Some(reason),
        charged_micros: 0,
        released_micros: 0,
        balance_after_micros,
        available_before_micros: balance_after_micros,
        capped: false,
        mode: policy.mode,
        policy_fingerprint: policy.fingerprint(),
        descriptor_fingerprint: target.descriptor_fingerprint(),
        at_unix: now_unix(),
    }
}

// ============================================================================
// CONVENIENCE FOR RUN PATHS
// ============================================================================

/// Operator view: the reconciliation summary plus the active policy.
///
/// The two are joined here because an operator asking "why was I
/// charged this" needs the rate AND the integrity verdict; showing
/// one without the other is how a correct charge becomes an
/// unanswerable complaint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterStatus {
    pub policy: MeterPolicy,
    pub summary: billing::LedgerSummary,
}

impl MeterStatus {
    pub fn render(&self) -> String {
        format!("{}\n{}", self.policy.render(), self.summary.render())
    }
}

/// Read the current metering status. Never mutates.
pub async fn status(dir: &Path) -> Result<MeterStatus, MeterError> {
    Ok(MeterStatus {
        policy: MeterPolicy::from_env()?,
        summary: billing::ledger_summary(dir).await,
    })
}

// ============================================================================
// EVIDENCE — the settlement as a signed, checkable artifact
// ============================================================================
//
// WHY THIS EXISTS
//
// `MeterLease::settle` returns a `Settlement` that carries everything
// needed to recompute a charge — the quote inputs, the rate, the policy
// fingerprint, and the balance read back from the ledger. Before this,
// both run surfaces took that value, printed one line of it to stderr,
// and dropped it. A customer disputing a charge was left with terminal
// scrollback and no record: the design contract above says every
// settlement "is independently checkable from the evidence bundle", and
// no bundle contained one.
//
// This is the serialization contract for that bundle. It lives here,
// beside the arithmetic it describes, because the artifact's meaning is
// the money module's to define — a caller cannot add a field or reorder
// one without silently changing what a signature commits to.
//
// DETERMINISM IS THE POINT
//
// The bytes are hashed into the attestation, so the same settlement must
// always produce the same artifact. `serde_json` writes struct fields in
// declaration order, and every field here is a scalar or an already-
// ordered value, so there is no map iteration to make it unstable. A
// test pins that two renderings of one settlement are byte-identical.

/// Artifact name used in the attestation bundle.
pub const SETTLEMENT_ARTIFACT: &str = "credit_settlement";

/// Artifact name for the policy fingerprint that binds a charge to a
/// rate.
///
/// Separate from the settlement itself so a verifier can check "which
/// rate was in force" without re-parsing the money.
pub const SETTLEMENT_ARTIFACT_POLICY: &str = "credit_policy";

/// Schema version of the settlement artifact.
pub const SETTLEMENT_SCHEMA: u32 = 1;

/// The exact projection of a settlement that goes into an evidence
/// bundle.
///
/// Every field here is something a dispute needs. `no_charge` is the
/// load-bearing one: an uncharged run must be evidenced *as* uncharged,
/// because "we did not charge you" is a claim, and silence is not a
/// record of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementArtifact {
    pub schema: u32,
    pub run_id: String,
    pub target: MeterTarget,
    pub mode: MeterMode,
    /// Stable reason label, or `None` when the run was charged.
    ///
    /// Owned, not `&'static str`: a verifier reading this artifact back
    /// out of a file cannot manufacture a `'static` borrow from runtime
    /// bytes, so a borrowed field here would make the whole record
    /// unreadable by deserialization. That is precisely the property the
    /// round-trip test exists to pin, and it failed the first time it
    /// was written.
    pub no_charge: Option<String>,
    pub quote: Quote,
    pub charged_micros: i64,
    pub released_micros: i64,
    pub balance_after_micros: i64,
    pub available_before_micros: i64,
    pub capped: bool,
    pub policy_fingerprint: String,
    pub descriptor_fingerprint: Option<String>,
    pub at_unix: i64,
}

impl SettlementArtifact {
    /// Project a settlement. Lossless with respect to every money field.
    pub fn from_settlement(s: &Settlement) -> Self {
        Self {
            schema: SETTLEMENT_SCHEMA,
            run_id: s.run_id.clone(),
            target: s.target.clone(),
            mode: s.mode,
            no_charge: s.no_charge.map(|r| r.label().to_string()),
            quote: s.quote,
            charged_micros: s.charged_micros,
            released_micros: s.released_micros,
            balance_after_micros: s.balance_after_micros,
            available_before_micros: s.available_before_micros,
            capped: s.capped,
            policy_fingerprint: s.policy_fingerprint.clone(),
            descriptor_fingerprint: s.descriptor_fingerprint.clone(),
            at_unix: s.at_unix,
        }
    }

    /// Canonical bytes for hashing into an attestation.
    ///
    /// Infallible: every field is a bounded scalar or an owned string,
    /// so serialization cannot fail on a value a caller could supply.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| {
            // Unreachable for this type. A fallback of `null` beats a
            // panic: an artifact that says "unknown" is honest, a
            // process that aborts on the audit path is not.
            b"null".to_vec()
        })
    }

    /// Whether this artifact records an actual charge.
    pub fn was_charged(&self) -> bool {
        self.charged_micros > 0
    }
}

/// Convenience: canonical bytes for a settlement, ready for
/// `Artifact::from_bytes`.
pub fn settlement_bytes(s: &Settlement) -> Vec<u8> {
    SettlementArtifact::from_settlement(s).to_canonical_bytes()
}

// ============================================================================
// HELPERS
// ============================================================================

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_bounded(key: &str, raw: &str, min: u64, max: u64) -> Result<u64, MeterError> {
    let n: u64 = raw.trim().parse().map_err(|_| MeterError::Policy {
        key: key.to_string(),
        detail: format!("'{raw}' is not an unsigned integer"),
    })?;
    if n < min || n > max {
        return Err(MeterError::Policy {
            key: key.to_string(),
            detail: format!("{n} is outside [{min}, {max}]"),
        });
    }
    Ok(n)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0xf)] as char);
    }
    out
}

/// Truncate at a UTF-8 boundary. Never panics on multi-byte input.
fn cap(mut s: String, max: usize) -> String {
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
    chrono::Utc::now().timestamp()
}

// ============================================================================
// TESTS
// ============================================================================
//
// The coverage contract, and the reason each group earns its place:
//
//   * `quote` — pure money arithmetic. Pinned to exact integers,
//     because an off-by-one here is a systematically wrong invoice, not
//     a cosmetic defect. The overflow and monotonicity tests exist
//     because the intermediate product is `u64 * u64 * u64`.
//   * `MeterPolicy` — every field is range-checked, and the fingerprint
//     is what makes a past charge recomputable. A policy that fails to
//     fingerprint a changed rate cannot be audited.
//   * `MeteringGate::open` — the enforcement point. Every step of the
//     documented order of operations gets a test, including the three a
//     happy-path test would skip entirely: kill switch, unpriced model,
//     insufficient balance.
//   * `MeterLease` — the money lifecycle: double settle, abort release,
//     and the cap clamp.
//   * Integrity — a metered run must leave the chain verifiable, and a
//     tampered ledger must be REFUSED, never settled into.
//
// What these tests deliberately do not do: they never assert on a
// number they did not also pin in the pure-arithmetic group. A test
// that re-derives its expectation with the same formula as the code
// proves nothing.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    // ------------------------------------------------------------------------
    // Process-global state
    // ------------------------------------------------------------------------

    /// Every environment variable `MeterPolicy::from_env` reads.
    const ENV_KEYS: &[&str] = &[
        "CODE_METERING",
        "CODE_CREDIT_MARKUP_BPS",
        "CODE_FX_EUR_PER_USD_PPM",
        "CODE_MAX_COST_MICROS_PER_RUN",
        "CODE_RESERVATION_TTL_SECS",
    ];

    fn env_lock() -> MutexGuard<'static, ()> {
        static L: OnceLock<Mutex<()>> = OnceLock::new();
        let m = L.get_or_init(|| Mutex::new(()));
        match m.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Clears every metering env var for one test, then restores them.
    ///
    /// This is not defensive tidiness. An operator running the suite
    /// with a real `CODE_METERING=off` in their shell would otherwise
    /// have every enforcement test silently degrade into a no-op that
    /// still reports green — the precise failure mode this repository
    /// treats as a defect, reached from the test harness.
    struct CleanEnv {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(String, Option<String>)>,
    }

    impl CleanEnv {
        fn new() -> Self {
            let lock = env_lock();
            let saved = ENV_KEYS
                .iter()
                .map(|k| ((*k).to_string(), std::env::var(k).ok()))
                .collect();
            for k in ENV_KEYS {
                std::env::remove_var(k);
            }
            Self { _lock: lock, saved }
        }
    }

    impl Drop for CleanEnv {
        fn drop(&mut self) {
            for (key, value) in &self.saved {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------------

    /// A remote target the builtin registry can price.
    fn remote() -> MeterTarget {
        MeterTarget::new("deepseek", "deepseek-v4-flash", Locality::Remote)
    }

    /// Local inference. Unmetered in every mode.
    fn loopback() -> MeterTarget {
        MeterTarget::new("ollama", "qwen3.6:27b", Locality::Loopback)
    }

    /// A remote target the registry has never heard of. NOT free.
    fn unpriced() -> MeterTarget {
        MeterTarget::new("no-such-provider", "no-such-model", Locality::Remote)
    }

    fn policy() -> MeterPolicy {
        MeterPolicy::default()
    }

    async fn fund(dir: &Path, amount: i64) {
        billing::grant(dir, amount, "test:fund")
            .await
            .expect("grant");
    }

    /// A scratch ledger directory.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    // ------------------------------------------------------------------------
    // quote() — pure arithmetic, pinned to exact integers
    // ------------------------------------------------------------------------

    #[test]
    fn the_margin_is_applied_to_the_converted_cost_exactly_once() {
        // REGRESSION, money-critical. The margin divisor once carried
        // only the basis-point scale and omitted the FX scale, billing
        // the margin 1000x over: a $5.00 run priced at EUR 904.50.
        //
        // This states the relationship rather than the constants, so it
        // fails if EITHER scale is dropped again — including if a
        // future edit multiplies one and forgets the other.
        let p = policy();
        for cost in [1u64, 1_000, 1_000_000, 5_000_000, 123_456_789] {
            let q = quote(&p, cost);
            let expected_markup =
                (q.net_micros_eur as u128 * DEFAULT_MARKUP_BPS as u128 / BPS_PER_UNIT) as u64;
            assert_eq!(
                q.markup_micros_eur, expected_markup,
                "margin is not net * {DEFAULT_MARKUP_BPS}bps at cost {cost}"
            );
            // `gross` is `net + margin` with one deliberate exception: a
            // non-zero cost is floored at a single credit micro so that
            // sub-cent calls cannot be free. The floor is part of the
            // contract, so it is asserted here rather than papered over.
            assert_eq!(
                q.gross_micros_eur,
                (q.net_micros_eur + q.markup_micros_eur).max(1),
                "gross is not max(net + margin, 1) at cost {cost}"
            );
            // Currency-consistent sanity check: the TOTAL must equal the net
            // uplifted by the margin in one step. (Comparing the gross
            // in micro-EUR against the cost in micro-USD would be a
            // unit error, not a bound — EUR is worth less than USD, so
            // a correct charge legitimately exceeds the cost figure.)
            let expected_total = (q.net_micros_eur as u128
                * (BPS_PER_UNIT + DEFAULT_MARKUP_BPS as u128)
                / BPS_PER_UNIT) as u64;
            assert_eq!(
                q.gross_micros_eur,
                expected_total.max(1),
                "total is not net uplifted by the margin at cost {cost}"
            );
        }
    }

    #[test]
    fn the_default_run_cap_prices_as_its_face_value() {
        // The number a customer is actually held and charged. At the
        // default 0.90 EUR/USD plus 50% margin, a $5.00 cap is EUR 6.75.
        let p = policy();
        let q = quote(&p, p.run_cap_micros_usd);
        assert_eq!(p.run_cap_micros_usd, 5_000_000);
        assert_eq!(q.net_micros_eur, 4_500_000, "EUR 4.50 at 0.90");
        assert_eq!(q.markup_micros_eur, 2_250_000, "50% of EUR 4.50");
        assert_eq!(q.gross_micros_eur, 6_750_000, "EUR 6.75 held");
    }

    #[test]
    fn zero_cost_is_free_and_carries_no_margin() {
        let q = quote(&policy(), 0);
        assert_eq!(q.cost_micros_usd, 0);
        assert_eq!(q.net_micros_eur, 0);
        assert_eq!(q.markup_micros_eur, 0);
        assert_eq!(q.gross_micros_eur, 0);
        assert!(q.is_free());
    }

    #[test]
    fn quote_applies_fx_then_markup_exactly() {
        // $1.00 at 0.90 EUR/USD is 900_000 micro-EUR; 50% margin on that
        // is 450_000; the charge is 1_350_000.
        let q = quote(&policy(), 1_000_000);
        assert_eq!(q.net_micros_eur, 900_000, "net = cost * fx");
        assert_eq!(q.markup_micros_eur, 450_000, "margin = net * 50%");
        assert_eq!(q.gross_micros_eur, 1_350_000, "gross = net + margin");
        assert_eq!(q.fx_eur_per_usd_ppm, DEFAULT_FX_EUR_PER_USD_PPM);
        assert_eq!(q.markup_bps, DEFAULT_MARKUP_BPS);
        assert!(!q.is_free());
    }

    #[test]
    fn a_nonzero_call_is_never_free() {
        // The sub-cent floor. $0.000001 floors to 0 after conversion; if
        // it were allowed to stay 0, an unbounded number of sub-cent
        // calls would cost the customer nothing at all.
        let q = quote(&policy(), 1);
        assert_eq!(
            q.net_micros_eur, 0,
            "1 micro-USD floors below a credit micro"
        );
        assert_eq!(q.markup_micros_eur, 0);
        assert_eq!(q.gross_micros_eur, 1, "but the charge is floored at 1");
        assert!(!q.is_free());
    }

    #[test]
    fn zero_markup_charges_exactly_the_converted_cost() {
        let p = MeterPolicy {
            markup_bps: 0,
            ..MeterPolicy::default()
        };
        let q = quote(&p, 1_000_000);
        assert_eq!(q.markup_micros_eur, 0);
        assert_eq!(q.gross_micros_eur, q.net_micros_eur);
    }

    #[test]
    fn quote_cannot_overflow_on_the_largest_cost() {
        // u64::MAX micro-USD times a 5.0 FX rate times 100% margin does
        // not fit in u64. The contract is a clamp to i64::MAX — the
        // largest amount the ledger can represent — and no panic.
        let p = MeterPolicy {
            fx_eur_per_usd_ppm: MAX_FX_EUR_PER_USD_PPM,
            markup_bps: MAX_MARKUP_BPS,
            ..MeterPolicy::default()
        };
        let q = quote(&p, u64::MAX);
        assert_eq!(q.gross_micros_eur, i64::MAX as u64);
        assert_eq!(q.net_micros_eur, i64::MAX as u64);
    }

    #[test]
    fn quote_is_monotonic_in_cost() {
        // A charge that went down as usage went up would be a billing
        // bug that only shows up on a real invoice.
        let p = policy();
        let mut previous = 0u64;
        for cost in [
            0u64,
            1,
            1_000,
            1_000_000,
            12_345_678,
            1_000_000_000,
            u64::MAX / 2,
        ] {
            let q = quote(&p, cost);
            assert!(
                q.gross_micros_eur >= previous,
                "charge fell at cost {cost}: {} < {previous}",
                q.gross_micros_eur
            );
            previous = q.gross_micros_eur;
        }
    }

    #[test]
    fn quote_render_states_both_currencies() {
        // A customer comparing this line must not have to guess which
        // figure is dollars and which is credits.
        let line = quote(&policy(), 1_000_000).render();
        assert!(line.contains('$'), "must show the measured cost: {line}");
        assert!(line.contains("cr"), "must show the credit charge: {line}");
    }

    // ------------------------------------------------------------------------
    // MeterPolicy
    // ------------------------------------------------------------------------

    #[test]
    fn the_default_policy_enforces_and_validates() {
        let p = MeterPolicy::default();
        assert_eq!(p.mode, MeterMode::Enforce, "the default must fail closed");
        assert!(p.mode.is_blocking());
        assert!(p.validate().is_ok());
        assert_eq!(p.schema, POLICY_SCHEMA);
    }

    #[test]
    fn the_fingerprint_covers_every_charging_field() {
        let base = MeterPolicy::default();
        let baseline = base.fingerprint();
        assert_eq!(baseline, base.fingerprint(), "must be stable");

        // Each field that can change an invoice must change the
        // fingerprint, or a charge cannot be tied to a price table.
        for mutated in [
            MeterPolicy {
                mode: MeterMode::Warn,
                ..base
            },
            MeterPolicy {
                markup_bps: 2_001,
                ..base
            },
            MeterPolicy {
                fx_eur_per_usd_ppm: 900_001,
                ..base
            },
            MeterPolicy {
                run_cap_micros_usd: base.run_cap_micros_usd + 1,
                ..base
            },
            MeterPolicy {
                reservation_ttl_secs: base.reservation_ttl_secs + 1,
                ..base
            },
        ] {
            assert_ne!(
                mutated.fingerprint(),
                baseline,
                "field change did not alter the fingerprint"
            );
        }
    }

    #[test]
    fn out_of_range_policy_fields_are_refused_not_clamped() {
        let base = MeterPolicy::default();
        for bad in [
            MeterPolicy {
                markup_bps: MAX_MARKUP_BPS + 1,
                ..base
            },
            MeterPolicy {
                fx_eur_per_usd_ppm: MAX_FX_EUR_PER_USD_PPM + 1,
                ..base
            },
            MeterPolicy {
                fx_eur_per_usd_ppm: MIN_FX_EUR_PER_USD_PPM - 1,
                ..base
            },
            MeterPolicy {
                run_cap_micros_usd: 0,
                ..base
            },
            MeterPolicy {
                run_cap_micros_usd: MAX_RUN_CAP_MICROS_USD + 1,
                ..base
            },
            MeterPolicy {
                reservation_ttl_secs: MIN_RESERVATION_TTL_SECS - 1,
                ..base
            },
            MeterPolicy {
                reservation_ttl_secs: MAX_RESERVATION_TTL_SECS + 1,
                ..base
            },
            MeterPolicy {
                schema: POLICY_SCHEMA + 1,
                ..base
            },
        ] {
            let err = bad.validate().expect_err("must refuse an invalid policy");
            assert!(matches!(err, MeterError::Policy { .. }));
            assert!(err.is_refusal(), "an invalid policy must refuse, not warn");
        }
    }

    #[test]
    fn a_malformed_env_value_is_an_error_not_a_silent_fallback() {
        // Falling back on a bad markup would quietly charge double;
        // falling back on a bad FX rate would quietly charge nothing.
        let _env = CleanEnv::new();
        std::env::set_var("CODE_CREDIT_MARKUP_BPS", "not-a-number");
        assert!(MeterPolicy::from_env().is_err());

        std::env::set_var("CODE_CREDIT_MARKUP_BPS", "99999");
        assert!(MeterPolicy::from_env().is_err(), "out of range must refuse");

        std::env::set_var("CODE_CREDIT_MARKUP_BPS", "1500");
        std::env::set_var("CODE_FX_EUR_PER_USD_PPM", "0");
        assert!(MeterPolicy::from_env().is_err(), "zero FX must refuse");

        std::env::set_var("CODE_FX_EUR_PER_USD_PPM", "950000");
        std::env::set_var("CODE_METERING", "off");
        let p = MeterPolicy::from_env().expect("a fully specified policy loads");
        assert_eq!(p.markup_bps, 1_500);
        assert_eq!(p.fx_eur_per_usd_ppm, 950_000);
        assert_eq!(p.mode, MeterMode::Off);
    }

    #[test]
    fn a_blank_env_value_falls_back_to_the_default() {
        // An empty string is "not set", not "set to nonsense". This is
        // the one leniency, and it is the same one every other config
        // reader in the tree uses.
        let _env = CleanEnv::new();
        std::env::set_var("CODE_CREDIT_MARKUP_BPS", "   ");
        assert_eq!(
            MeterPolicy::from_env().expect("defaults").markup_bps,
            DEFAULT_MARKUP_BPS
        );
    }

    #[test]
    fn an_unknown_mode_is_refused() {
        assert_eq!(MeterMode::parse("enforce"), Some(MeterMode::Enforce));
        assert_eq!(MeterMode::parse(" STRICT "), Some(MeterMode::Enforce));
        assert_eq!(MeterMode::parse("warn"), Some(MeterMode::Warn));
        assert_eq!(MeterMode::parse("off"), Some(MeterMode::Off));
        assert_eq!(MeterMode::parse("maybe"), None);
        assert_eq!(MeterMode::parse(""), None);
    }

    // ------------------------------------------------------------------------
    // MeterTarget — locality and label bounds
    // ------------------------------------------------------------------------

    #[test]
    fn locality_decides_billing_not_the_model_name() {
        assert!(!loopback().is_metered(), "local inference is never billed");
        assert!(remote().is_metered(), "a remote host is always metered");
    }

    #[test]
    fn an_unknown_model_is_unpriced_not_free() {
        // The distinction that stops an unmetered product from shipping
        // by accident: "we do not know the price" is not "it is free".
        assert!(!unpriced().is_priced());
        assert!(
            !unpriced().is_free_priced(),
            "unknown must not read as free"
        );
        assert!(unpriced().descriptor_fingerprint().is_none());
        assert!(remote().is_priced());
        assert!(remote().descriptor_fingerprint().is_some());
    }

    #[test]
    fn priced_and_priced_free_are_distinct_facts() {
        // The invariant that actually matters: whatever the registry
        // says about its own entries, a model it has never heard of
        // must never report as free. That single conflation is the bug
        // this whole distinction exists to prevent, so it is asserted
        // against a provider id that cannot exist.
        assert!(!unpriced().is_priced());
        assert!(
            !unpriced().is_free_priced(),
            "an unknown model must never report as free"
        );

        // A registry entry that exists must be fully identified, so a
        // charge can be traced to an exact price-table row.
        let free_gateway = MeterTarget::new("free", "local-gateway", Locality::Remote);
        if free_gateway.is_priced() {
            assert!(
                free_gateway.descriptor_fingerprint().is_some(),
                "a priced target must carry a price-table fingerprint"
            );
        } else {
            assert!(free_gateway.descriptor_fingerprint().is_none());
        }
    }

    #[test]
    fn labels_are_capped_at_a_character_boundary() {
        // These strings reach a ledger reason, a transaction line and
        // an attestation artifact. An uncapped one is an unbounded
        // allocation driven by a config value.
        let huge = "é".repeat(4_000);
        let t = MeterTarget::new(huge.clone(), huge.clone(), Locality::Remote);
        assert!(t.provider.len() <= MAX_LABEL_BYTES);
        assert!(t.model.len() <= MAX_LABEL_BYTES);
        // Truncation must not leave a partial code point, which would
        // make the whole record unserializable.
        assert!(t.provider.is_char_boundary(t.provider.len()));
        assert!(std::str::from_utf8(t.provider.as_bytes()).is_ok());
        assert!(std::str::from_utf8(t.model.as_bytes()).is_ok());
    }

    #[test]
    fn short_labels_survive_untouched() {
        let t = MeterTarget::new("openai", "gpt-5.6", Locality::Remote);
        assert_eq!(t.provider, "openai");
        assert_eq!(t.model, "gpt-5.6");
        assert_eq!(t.qualified(), "openai/gpt-5.6");
    }

    // ------------------------------------------------------------------------
    // MeteringGate::open — the enforcement point
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn an_enforced_run_holds_its_worst_case_before_it_spends() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need * 4).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-hold", remote())
            .await
            .expect("a funded run may start");

        let lease = meter.into_lease().expect("remote inference is tracked");
        assert_eq!(lease.held_micros(), need, "the hold is the worst case");
        assert_eq!(lease.run_id(), "run-hold");

        // The hold must exist BEFORE the spend, or the two-phase
        // contract is theatre.
        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.reserved_micros(), need);
        assert_eq!(state.credits_micros, need * 4, "opening must not debit");
        assert!(state.reservation_for("run-hold").is_some());
    }

    #[tokio::test]
    async fn the_whole_worst_case_is_reserved_not_merely_the_current_cost() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        // Enough for the cap, but only just.
        fund(
            dir.path(),
            quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64,
        )
        .await;

        let meter = MeteringGate::open(dir.path(), &p, "run-tight", remote())
            .await
            .expect("exactly enough is enough");
        assert!(meter.is_billed());
        assert!(meter.lease().is_some());
    }

    #[tokio::test]
    async fn an_unaffordable_run_is_refused_and_writes_nothing() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need - 1).await;

        let err = MeteringGate::open(dir.path(), &p, "run-broke", remote())
            .await
            .expect_err("one credit short must refuse");

        match &err {
            MeterError::Insufficient {
                have,
                need: n,
                run_id,
            } => {
                assert_eq!(*have, need - 1);
                assert_eq!(*n, need);
                assert_eq!(run_id, "run-broke");
            }
            other => panic!("expected Insufficient, got {other}"),
        }
        assert!(err.is_refusal());
        assert_eq!(err.charged_micros(), 0, "a refusal charges nothing");

        // Fail-closed means nothing was reserved on the way out.
        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.reserved_micros(), 0, "a refusal must leave no hold");
        assert!(state.reservation_for("run-broke").is_none());
        assert_eq!(state.credits_micros, need - 1, "and must not debit");
    }

    #[tokio::test]
    async fn an_unpriced_remote_model_is_refused_under_enforce() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        fund(dir.path(), 100_000_000).await;

        let err = MeteringGate::open(dir.path(), &policy(), "run-unknown", unpriced())
            .await
            .expect_err("an unpriced remote model must refuse");

        match &err {
            MeterError::UnpricedModel { provider, model } => {
                assert_eq!(provider, "no-such-provider");
                assert_eq!(model, "no-such-model");
            }
            other => panic!("expected UnpricedModel, got {other}"),
        }
        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.reserved_micros(), 0);
    }

    #[tokio::test]
    async fn warn_mode_measures_an_unpriced_model_instead_of_refusing_it() {
        // `warn` is the documented relaxation. It must still produce a
        // full, honest settlement — an uncharged run that leaves no
        // record is not a relaxation, it is a hole.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = MeterPolicy {
            mode: MeterMode::Warn,
            ..MeterPolicy::default()
        };
        // Zero balance: measuring must never become a new way to be
        // blocked.
        let meter = MeteringGate::open(dir.path(), &p, "run-warn", unpriced())
            .await
            .expect("warn mode does not block");

        let mut lease = meter.into_lease().expect("warn still tracks the run");
        assert_eq!(lease.held_micros(), 0, "warn mode holds nothing");
        let s = lease.settle(500_000).await.expect("settle");
        assert_eq!(s.no_charge, Some(NoChargeReason::WarnMode));
        assert_eq!(s.charged_micros, 0);
        assert!(!s.was_charged());
        assert_eq!(s.mode, MeterMode::Warn, "the mode must stay on the record");
        assert!(s.render().contains("warn_mode"), "{}", s.render());
    }

    #[tokio::test]
    async fn warn_mode_does_not_block_an_unaffordable_run() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = MeterPolicy {
            mode: MeterMode::Warn,
            ..MeterPolicy::default()
        };
        let meter = MeteringGate::open(dir.path(), &p, "run-warn-broke", remote())
            .await
            .expect("a zero balance must not block in warn mode");
        let mut lease = meter.into_lease().expect("tracked");
        let s = lease.settle(1_000_000).await.expect("settle");
        assert_eq!(s.charged_micros, 0);
        assert_eq!(s.no_charge, Some(NoChargeReason::WarnMode));
    }

    #[tokio::test]
    async fn off_mode_skips_metering_entirely() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = MeterPolicy {
            mode: MeterMode::Off,
            ..MeterPolicy::default()
        };
        fund(dir.path(), 1_000).await; // deliberately short

        let meter = MeteringGate::open(dir.path(), &p, "run-off", remote())
            .await
            .expect("off mode never refuses");
        match &meter {
            Meter::NotBilled { reason, .. } => assert_eq!(*reason, NoChargeReason::MeteringOff),
            other => panic!("expected NotBilled, got {}", other.render()),
        }
        assert!(!meter.is_billed());
        assert!(meter.lease().is_none());
        assert_eq!(billing::read_state(dir.path()).await.reserved_micros(), 0);
    }

    #[tokio::test]
    async fn local_inference_is_never_billed_even_in_enforce_mode() {
        // The free tier is a fact about where the bytes go, not a
        // promotion. A local model the registry has never heard of
        // still has to work.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let unknown_local = MeterTarget::new("brand-new-local", "mystery:70b", Locality::Loopback);

        for target in [loopback(), unknown_local] {
            let meter = MeteringGate::open(dir.path(), &policy(), "run-local", target)
                .await
                .expect("local inference may always start");
            match &meter {
                Meter::NotBilled { reason, .. } => {
                    assert_eq!(*reason, NoChargeReason::LocalInference)
                }
                other => panic!("expected NotBilled, got {}", other.render()),
            }
        }
    }

    #[tokio::test]
    async fn the_kill_switch_refuses_before_anything_is_written() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        fund(dir.path(), 100_000_000).await;
        kill_switch::engage_hard("metering test");

        let err = MeteringGate::open(dir.path(), &p, "run-killed", remote())
            .await
            .expect_err("an engaged kill switch must refuse every run");
        assert!(matches!(err, MeterError::KillSwitch(_)));
        assert!(err.is_refusal());

        // The ledger must be byte-identical to before the attempt.
        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.reserved_micros(), 0, "nothing may be reserved");
        assert_eq!(state.credits_micros, 100_000_000);
        assert_eq!(state.transactions.len(), 1, "only the funding grant");
    }

    #[tokio::test]
    async fn a_blank_run_id_is_refused() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        fund(dir.path(), 100_000_000).await;
        for bad in ["", "   ", "\t\n"] {
            let err = MeteringGate::open(dir.path(), &policy(), bad, remote())
                .await
                .expect_err("an empty run id must refuse");
            assert!(matches!(err, MeterError::Policy { .. }), "got {err}");
        }
    }

    #[tokio::test]
    async fn an_oversized_run_id_is_capped_not_rejected() {
        // A long id is capped rather than refused: refusing would make
        // the caller's own id generation policy a hard dependency.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        fund(dir.path(), 100_000_000).await;
        let long = "r".repeat(MAX_RUN_ID_BYTES * 4);

        let meter = MeteringGate::open(dir.path(), &p, &long, remote())
            .await
            .expect("an oversized id is capped");
        let lease = meter.into_lease().expect("tracked");
        assert!(lease.run_id().len() <= MAX_RUN_ID_BYTES);
    }

    // ------------------------------------------------------------------------
    // MeterLease — the money lifecycle
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn settling_debits_the_measured_cost_and_releases_the_rest() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        let start = need * 3;
        fund(dir.path(), start).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-settle", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");

        let cost = 250_000u64; // $0.25, well under the cap
        let expected_charge = quote(&p, cost).gross_micros_eur as i64;
        let s = lease.settle(cost).await.expect("settle");

        assert!(s.was_charged());
        assert_eq!(s.charged_micros, expected_charge);
        assert_eq!(
            s.released_micros,
            need - expected_charge,
            "the rest comes back"
        );
        assert!(!s.capped);
        assert_eq!(s.quote.cost_micros_usd, cost);
        assert_eq!(s.available_before_micros, start);
        assert_eq!(s.refundable_micros(), expected_charge);

        // The ledger is the authority, and it must agree with the
        // settlement the customer is shown.
        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.credits_micros, start - expected_charge);
        assert_eq!(state.reserved_micros(), 0, "the hold is fully consumed");
        assert_eq!(s.balance_after_micros, state.credits_micros);
    }

    #[tokio::test]
    async fn a_cost_above_the_cap_is_clamped_to_the_hold_and_flagged() {
        // A measured cost beyond the reserved worst case is an
        // operator-visible misconfiguration. The honest handling is to
        // charge the agreed worst case and say so — never to mint an
        // unbacked negative balance.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-over", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");

        let s = lease
            .settle(p.run_cap_micros_usd * 100)
            .await
            .expect("settle");
        assert!(s.capped, "exceeding the hold must be reported");
        assert_eq!(s.charged_micros, need, "charged exactly the hold");
        assert_eq!(s.released_micros, 0);

        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.credits_micros, 0, "the balance stops at zero");
        assert!(state.credits_micros >= 0, "the balance never goes negative");
    }

    #[tokio::test]
    async fn settling_twice_charges_once() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-double", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");

        let first = lease.settle(1_000_000).await.expect("first settle");
        let charged = first.charged_micros;
        assert!(charged > 0);

        let err = lease
            .settle(1_000_000)
            .await
            .expect_err("a closed lease must not settle again");
        assert!(matches!(err, MeterError::Ledger(_)));

        let state = billing::read_state(dir.path()).await;
        assert_eq!(
            state.credits_micros,
            need - charged,
            "the retry must not debit again"
        );
    }

    #[tokio::test]
    async fn release_returns_the_whole_hold_without_charging() {
        // The abort path: a cancelled or crashed run must give every
        // credit back.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-abort", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");

        assert_eq!(lease.release().await.expect("release"), need);

        let state = billing::read_state(dir.path()).await;
        assert_eq!(state.credits_micros, need, "nothing was charged");
        assert_eq!(state.reserved_micros(), 0, "the hold is gone");
        assert!(
            !state.transactions.iter().any(|t| t.delta_micros < 0),
            "an aborted run must leave no debit on the ledger"
        );
    }

    #[tokio::test]
    async fn releasing_a_closed_lease_is_a_safe_no_op() {
        // A retry after a crash is the expected case, not an error.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        fund(dir.path(), 100_000_000).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-retry", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");
        let held = lease.held_micros();

        assert_eq!(lease.release().await.expect("first"), held);
        assert_eq!(lease.release().await.expect("second"), held);
        assert_eq!(billing::read_state(dir.path()).await.reserved_micros(), 0);
    }

    #[tokio::test]
    async fn two_runs_cannot_double_spend_the_same_balance() {
        // The whole point of holding at open time. Sequentially here
        // because the ledger serializes mutations; the assertion that
        // matters is that the second run is refused rather than
        // over-committing the balance.
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        let need = quote(&p, p.run_cap_micros_usd).gross_micros_eur as i64;
        fund(dir.path(), need).await; // enough for exactly one run

        let first = MeteringGate::open(dir.path(), &p, "run-a", remote())
            .await
            .expect("the first run is funded");
        let mut first = first.into_lease().expect("tracked");

        let err = MeteringGate::open(dir.path(), &p, "run-b", remote())
            .await
            .expect_err("the balance is already committed to run A");
        assert!(matches!(err, MeterError::Insufficient { .. }), "got {err}");

        assert_eq!(
            billing::read_state(dir.path()).await.reserved_micros(),
            need
        );
        first.release().await.expect("release A");
        assert_eq!(billing::read_state(dir.path()).await.reserved_micros(), 0);
    }

    // ------------------------------------------------------------------------
    // The unbilled settlement record
    // ------------------------------------------------------------------------

    #[test]
    fn an_unbilled_run_still_produces_an_evidenced_record() {
        // "We did not charge you, and here is why" is a claim that has
        // to be evidenced, not implied by silence.
        let p = policy();
        let s = unbilled_settlement(
            &p,
            "run-free",
            &loopback(),
            NoChargeReason::LocalInference,
            4_200,
        );
        assert_eq!(s.run_id, "run-free");
        assert_eq!(s.no_charge, Some(NoChargeReason::LocalInference));
        assert_eq!(s.charged_micros, 0);
        assert_eq!(s.refundable_micros(), 0);
        assert!(!s.was_charged());
        assert_eq!(s.balance_after_micros, 4_200);
        assert!(!s.policy_fingerprint.is_empty());
        assert!(s.render().contains("local_inference"), "{}", s.render());
        assert!(s.render().contains("not charged"), "{}", s.render());
    }

    #[test]
    fn a_billed_settlement_render_states_the_release() {
        let p = policy();
        let s = Settlement {
            run_id: "run-x".into(),
            target: remote(),
            quote: quote(&p, 250_000),
            no_charge: None,
            charged_micros: 225_000,
            released_micros: 4_000_000,
            balance_after_micros: 9_000_000,
            available_before_micros: 9_225_000,
            capped: false,
            mode: p.mode,
            policy_fingerprint: p.fingerprint(),
            descriptor_fingerprint: None,
            at_unix: 1,
        };
        let line = s.render();
        assert!(line.contains("charged"), "{line}");
        assert!(line.contains("released"), "{line}");
        assert!(line.contains("balance"), "{line}");
        assert!(s.was_charged());
    }

    #[test]
    fn an_in_flight_lease_does_not_claim_to_be_charged() {
        // The hold banner must not read as a charge: the charge does
        // not exist yet, and implying it would be a second unearned
        // claim stacked on the first.
        let lease = MeterLease {
            dir: PathBuf::from("/nonexistent"),
            run_id: "run-pending".into(),
            target: remote(),
            policy: policy(),
            no_charge: None,
            held_micros: 1_080_000,
            available_before_micros: 5_000_000,
            closed: false,
        };
        let banner = lease.render_claim();
        assert!(banner.contains("held"), "{banner}");
        assert!(!banner.contains("charged"), "{banner}");
    }

    // ------------------------------------------------------------------------
    // Ledger integrity across a metered run
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn a_metered_run_leaves_the_chain_verifiable() {
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        fund(dir.path(), 50_000_000).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-chain", remote())
            .await
            .expect("funded");
        let mut lease = meter.into_lease().expect("tracked");
        lease.settle(1_000_000).await.expect("settle");

        let verdict = billing::verify_chain_file(dir.path())
            .await
            .expect("verify");
        assert!(verdict.is_verified(), "{}", verdict.render());
    }

    #[tokio::test]
    async fn a_tampered_ledger_is_reported_as_broken_not_as_balanced() {
        // The four-valued verdict exists so a tampered ledger can never
        // read as "fine". This forges the balance while leaving every
        // stored hash intact — the forgery that a naive
        // "does the head hash match?" check would miss.
        let dir = scratch();
        fund(dir.path(), 10_000_000).await;

        let path = dir.path().join(billing::BILLING_FILE_NAME);
        let mut raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        raw["credits_micros"] = serde_json::json!(99_999_999);
        std::fs::write(&path, serde_json::to_string(&raw).expect("serialize")).expect("write");

        let verdict = billing::verify_chain_file(dir.path())
            .await
            .expect("verify");
        assert!(
            !verdict.is_verified(),
            "a hand-edited balance must not verify: {}",
            verdict.render()
        );
        assert!(verdict.is_broken(), "{}", verdict.render());
    }

    #[tokio::test]
    async fn the_status_view_reconciles_balance_holds_and_policy() {
        let _env = CleanEnv::new();
        let _ks = kill_switch::test_guard();
        let dir = scratch();
        let p = policy();
        fund(dir.path(), 50_000_000).await;

        let meter = MeteringGate::open(dir.path(), &p, "run-status", remote())
            .await
            .expect("funded");
        let held = meter.lease().expect("tracked").held_micros();

        let st = status(dir.path()).await.expect("status");
        assert_eq!(st.policy, MeterPolicy::default());
        assert_eq!(st.summary.credits_micros, 50_000_000);
        assert_eq!(st.summary.reserved_micros, held);
        assert_eq!(st.summary.open_reservations, 1);
        assert_eq!(st.summary.available_micros, 50_000_000 - held);
        assert_eq!(st.summary.granted_micros, 50_000_000);
        assert_eq!(st.summary.spent_micros, 0);

        let rendered = st.render();
        assert!(rendered.contains("balance"), "{rendered}");
        assert!(rendered.contains("held by 1"), "{rendered}");
        assert!(rendered.contains("chain"), "{rendered}");
    }

    // ------------------------------------------------------------------------
    // Formatting helpers
    // ------------------------------------------------------------------------

    #[test]
    fn the_settlement_artifact_is_byte_for_byte_deterministic() {
        // The artifact is hashed into a signature. If two renderings of
        // one settlement could differ, the signature would commit to
        // something the verifier cannot reproduce, and the bundle would
        // be unfalsifiable rather than merely unverified.
        let p = policy();
        let s = Settlement {
            run_id: "run-det".into(),
            target: remote(),
            quote: quote(&p, 250_000),
            no_charge: None,
            charged_micros: 270_000,
            released_micros: 5_130_000,
            balance_after_micros: 4_730_000,
            available_before_micros: 5_000_000,
            capped: false,
            mode: p.mode,
            policy_fingerprint: p.fingerprint(),
            descriptor_fingerprint: Some("abc123".into()),
            at_unix: 1_700_000_000,
        };
        let a = SettlementArtifact::from_settlement(&s).to_canonical_bytes();
        let b = SettlementArtifact::from_settlement(&s).to_canonical_bytes();
        assert_eq!(a, b, "the same settlement must serialize identically");
        assert_eq!(a, settlement_bytes(&s), "the shortcut must agree");
        assert!(!a.is_empty());
    }

    #[test]
    fn the_artifact_carries_every_field_a_dispute_needs() {
        // Round-trip it: whatever a verifier reads back must be the
        // money, not a summary of it.
        let p = policy();
        let s = Settlement {
            run_id: "run-x".into(),
            target: remote(),
            quote: quote(&p, 1_000_000),
            no_charge: None,
            charged_micros: 1_080_000,
            released_micros: 0,
            balance_after_micros: 8_920_000,
            available_before_micros: 10_000_000,
            capped: false,
            mode: MeterMode::Enforce,
            policy_fingerprint: p.fingerprint(),
            descriptor_fingerprint: None,
            at_unix: 42,
        };
        let art = SettlementArtifact::from_settlement(&s);
        let bytes = art.to_canonical_bytes();
        let back: SettlementArtifact =
            serde_json::from_slice(&bytes).expect("artifact must round-trip");

        assert_eq!(back.run_id, "run-x");
        assert_eq!(back.charged_micros, s.charged_micros);
        assert_eq!(back.balance_after_micros, s.balance_after_micros);
        assert_eq!(back.quote.gross_micros_eur, s.quote.gross_micros_eur);
        assert_eq!(back.policy_fingerprint, s.policy_fingerprint);
        assert_eq!(back.schema, SETTLEMENT_SCHEMA);
        assert!(back.was_charged());
        assert!(back.no_charge.is_none());
    }

    #[test]
    fn an_uncharged_run_is_evidenced_as_uncharged() {
        // The distinction the whole artifact exists to preserve: a run
        // that cost nothing still gets a record, naming why.
        let p = policy();
        let s = unbilled_settlement(
            &p,
            "run-free",
            &loopback(),
            NoChargeReason::LocalInference,
            7_000,
        );
        let art = SettlementArtifact::from_settlement(&s);
        let back: SettlementArtifact =
            serde_json::from_slice(&art.to_canonical_bytes()).expect("round-trip");

        assert!(!back.was_charged());
        assert_eq!(back.no_charge, Some("local_inference".to_string()));
        assert_eq!(back.charged_micros, 0);
        assert_eq!(back.balance_after_micros, 7_000);
    }

    #[test]
    fn a_tampered_charge_changes_the_artifact_bytes() {
        // The property that makes the artifact worth signing: editing
        // the amount changes what a verifier would hash.
        let p = policy();
        let s = unbilled_settlement(
            &p,
            "run-t",
            &loopback(),
            NoChargeReason::LocalInference,
            1_000,
        );
        let honest = settlement_bytes(&s);

        let forged = SettlementArtifact {
            charged_micros: 1,
            balance_after_micros: 999,
            ..SettlementArtifact::from_settlement(&s)
        };
        let tampered = forged.to_canonical_bytes();
        assert_ne!(honest, tampered, "a forged charge must not hash the same");
    }

    #[test]
    fn micro_usd_is_rendered_at_full_precision() {
        // Six decimals is the micro-USD precision. Rounding to cents
        // here would silently lose a unit before the money even
        // reaches the FX conversion.
        assert_eq!(format_usd(0), "$0.000000");
        assert_eq!(format_usd(1), "$0.000001");
        assert_eq!(format_usd(1_000_000), "$1.000000");
        assert_eq!(format_usd(12_345_678), "$12.345678");
    }

    #[test]
    fn cap_never_splits_a_code_point() {
        // `String::truncate` panics on a non-boundary index. The whole
        // reason this helper walks backwards instead of trusting the
        // caller's length arithmetic.
        assert_eq!(cap("hello".into(), 100), "hello");
        assert_eq!(cap("hello".into(), 5), "hello");
        assert_eq!(cap("hello".into(), 0), "");
        let emoji = "🙂🙂🙂"; // 4 bytes each
        let cut = cap(emoji.to_string(), 6);
        assert_eq!(cut, "🙂");
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
    }

    #[test]
    fn a_timestamp_is_rendered_as_a_readable_utc_time() {
        // The epoch itself, so a reader can check the arithmetic by hand.
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        // A leap day, which a naive implementation gets wrong.
        assert_eq!(format_unix_utc(1_709_164_800), "2024-02-29 00:00:00 UTC");
        // Always UTC: the same entry must not read differently on two
        // machines in two time zones.
        assert!(format_unix_utc(1_792_449_427).ends_with(" UTC"));
    }

    #[test]
    fn an_unrepresentable_timestamp_is_not_rendered_as_a_date() {
        // Far outside the range chrono can format. A plausible-looking
        // but wrong date would be worse than the number itself.
        let out = format_unix_utc(i64::MAX);
        assert!(out.contains("unrepresentable"), "{out}");
    }
}
