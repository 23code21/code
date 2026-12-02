// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — pricing policy and credit quotes.
//
// THE COMMERCIAL RULE
// ------------------
//   customer price = MULTIPLIER × provider cost
//
// with a configurable multiplier defaulting to 2.00. Under that rule the
// provider's direct charge is ~50% of the generation revenue and the
// remaining ~50% is GROSS CONTRIBUTION BEFORE payment fees, taxes,
// refunds, chargebacks, support, storage and every other operating
// expense. This file never calls that figure "profit" and never reports
// it as net; there is no cost centre here it could account for.
//
// WHY A POLICY OBJECT AND NOT A CONSTANT
// ---------------------------------------
// A bare `* 2` written at the call site is three call sites after someone
// changes their mind. [`PricingPolicy`] is the single place the rule
// lives, it is what the ledger entries record, and an operator reading a
// settled job can see WHICH rule produced the number.
//
// MONEY IS INTEGER, ALWAYS
// ------------------------
// Every amount in this module is an integer count of micro-units. There
// is no `f64` in a pricing path: `0.1 + 0.2 != 0.3` in binary floating
// point, and a credit economy that is off by a cent on some generations
// and not others is not auditable. `f64` appears exactly once, in
// `format_micros`, which is display-only and is documented as such.
//
// UNITS — READ THIS BEFORE CHANGING A NUMBER
// -------------------------------------------
//   provider cost   micro-USD   (1 USD   = 1_000_000)
//   customer price  micro-EUR   (1 EUR   = 1_000_000)
//   ledger balance  micro-EUR   (1 credit = 1 micro-EUR)
//
// The ledger's unit is micro-EUR because `billing.rs` already stores
// balances in micro-EUR and one credit is one micro-EUR there. Changing
// that would mean migrating a money file for a video feature, so the
// conversion happens here, in one place, and is written into every quote.
//
// ROUNDING — stated once, applied everywhere
// ------------------------------------------
//   provider → EUR   floor      (never books revenue we did not get)
//   EUR → customer   ceil       (never sells below cost on rounding)
//   display           2 decimals (rounded, display only)
//
// The two directions round in OPPOSITE directions on purpose: the
// company absorbs the FX truncation, the customer never absorbs the
// pricing truncation. Rounding both the same way would either leak a
// fraction of a cent per generation or overcharge on a large one.

use crate::metering::FX_PPM_PER_UNIT;
use serde::{Deserialize, Serialize};
use std::fmt;

// ============================================================================
// UNITS AND POLICY
// ============================================================================

/// Micro-units per major currency unit.
pub const MICROS_PER_UNIT: u128 = 1_000_000;

/// The pricing rule, in basis points. 20 000 bps = 2.00×.
pub const DEFAULT_MULTIPLIER_BPS: u64 = 20_000;

/// Refuse a multiplier at or above this. At 10.00× the "contribution" is
/// an order of magnitude larger than the cost, which is not a pricing
/// policy but a configuration error, and it would be applied to real
/// customer charges.
pub const MAX_MULTIPLIER_BPS: u64 = 1_000_000;

/// Floor: below 1.00× the company pays the provider out of its own
/// pocket on every generation.
pub const MIN_MULTIPLIER_BPS: u64 = 10_000;

/// EUR per USD, in parts per million. Reuses `metering`'s convention and
/// its default so a Milo that meters runs and a Milo that renders videos
/// agree about what a dollar is worth.
pub const DEFAULT_FX_EUR_PER_USD_PPM: u64 = 900_000;

/// A provider price older than this is shown with a staleness warning in
/// the admin report. 30 days matches how often rate cards move; a price
/// that has not been re-confirmed in a month is a fact worth flagging,
/// not a reason to block a customer.
pub const PRICE_STALE_AFTER_SECS: i64 = 30 * 24 * 3_600;

/// Hard ceiling on a single generation's customer charge, in micro-EUR.
/// This is the runaway-spend guard: even a correct quote for a 30-second
/// 720p clip is ~EUR 20, so this cap is about a decimal-place bug, not
/// about expensive videos.
pub const MAX_CHARGE_MICROS_EUR: u64 = 500_000_000; // EUR 500.00

/// The commercial rule, resolved and validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricingPolicy {
    /// Customer price = provider cost × `multiplier_bps / 10_000`.
    pub multiplier_bps: u64,
    /// EUR per USD in parts per million.
    pub fx_eur_per_usd_ppm: u64,
    /// Per-generation customer charge ceiling, micro-EUR.
    pub max_charge_micros_eur: u64,
}

impl Default for PricingPolicy {
    fn default() -> Self {
        Self {
            multiplier_bps: DEFAULT_MULTIPLIER_BPS,
            fx_eur_per_usd_ppm: DEFAULT_FX_EUR_PER_USD_PPM,
            max_charge_micros_eur: MAX_CHARGE_MICROS_EUR,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PricingError {
    #[error("multiplier {0} bps is outside [{MIN_MULTIPLIER_BPS}, {MAX_MULTIPLIER_BPS}]")]
    MultiplierOutOfRange(u64),
    #[error("fx rate {0} ppm is not a usable EUR-per-USD rate")]
    FxOutOfRange(u64),
    #[error("no provider price for model '{model}' variant '{variant}' effective at {at_unix}")]
    NoPrice {
        model: String,
        variant: String,
        at_unix: i64,
    },
    #[error("price table is stale: recorded {age_secs}s ago (limit {PRICE_STALE_AFTER_SECS}s)")]
    PriceStale { age_secs: i64 },
    #[error("computed charge {charge} exceeds the per-generation cap {cap}")]
    ChargeExceedsCap { charge: u64, cap: u64 },
    #[error("arithmetic overflow while pricing")]
    Overflow,
}

impl PricingPolicy {
    /// Build a policy from environment, rejecting anything out of range.
    ///
    /// A bad value is an ERROR, not a fallback to the default. Silently
    /// substituting the default after an operator typed
    /// `CODE_VIDEO_PRICE_MULTIPLIER_BPS=2` would charge real customers at
    /// 2.00× while the config file says something else — the exact class
    /// of bug this repository keeps refusing to ship.
    pub fn from_env() -> Result<Self, PricingError> {
        let mut p = Self::default();
        if let Some(raw) = non_empty_env("CODE_VIDEO_PRICE_MULTIPLIER_BPS") {
            p.multiplier_bps = raw
                .parse::<u64>()
                .map_err(|_| PricingError::MultiplierOutOfRange(0))?;
        }
        if let Some(raw) = non_empty_env("CODE_VIDEO_FX_EUR_PER_USD_PPM") {
            p.fx_eur_per_usd_ppm = raw
                .parse::<u64>()
                .map_err(|_| PricingError::FxOutOfRange(0))?;
        }
        if let Some(raw) = non_empty_env("CODE_VIDEO_MAX_CHARGE_MICROS") {
            p.max_charge_micros_eur =
                raw.parse::<u64>()
                    .map_err(|_| PricingError::ChargeExceedsCap {
                        charge: 0,
                        cap: p.max_charge_micros_eur,
                    })?;
        }
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), PricingError> {
        if self.multiplier_bps < MIN_MULTIPLIER_BPS || self.multiplier_bps >= MAX_MULTIPLIER_BPS {
            return Err(PricingError::MultiplierOutOfRange(self.multiplier_bps));
        }
        // 0 would mean a dollar buys nothing; the existing metering bound
        // is the same order of magnitude, so the same rule applies.
        if self.fx_eur_per_usd_ppm == 0 || self.fx_eur_per_usd_ppm > 5_000_000 {
            return Err(PricingError::FxOutOfRange(self.fx_eur_per_usd_ppm));
        }
        if self.max_charge_micros_eur == 0 {
            return Err(PricingError::ChargeExceedsCap { charge: 0, cap: 0 });
        }
        Ok(())
    }

    /// The multiplier as a human-readable factor, e.g. `2.00`.
    pub fn multiplier_label(&self) -> String {
        format!(
            "{}.{:02}",
            self.multiplier_bps / 10_000,
            (self.multiplier_bps % 10_000) / 100
        )
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    let v = std::env::var(key).ok()?;
    let t = v.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

// ============================================================================
// PROVIDER PRICE
// ============================================================================

/// One row of the admin-maintained provider price table.
///
/// The provider publishes a rate in its OWN credit unit, not in currency.
/// A reseller credit has no universal value, so this table stores the
/// currency cost the operator has verified — with the source they
/// verified it from and the date it took effect. A lookup that finds no
/// row is an error: the alternative, falling back to a remembered number,
/// is how a company ends up selling at a loss without noticing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPrice {
    pub provider: String,
    pub model: String,
    /// `"480p"`, `"720p"`, `"480p-refvid"`, …
    pub variant: String,
    /// Cost per second of output, micro-USD.
    pub price_micros_usd_per_second: u64,
    /// Unix seconds this row became effective.
    pub effective_from_unix: i64,
    /// Unix seconds this row stops being effective, if superseded.
    pub effective_to_unix: Option<i64>,
    /// Where the number was read. Free text on purpose: a URL, a
    /// contract reference, a support ticket.
    pub source: String,
    /// Unix seconds the row was recorded locally.
    pub recorded_at_unix: i64,
}

impl ProviderPrice {
    /// Cost of `seconds` of output, micro-USD.
    ///
    /// The provider bills per SECOND of finished video. A request for
    /// 4 seconds costs 4 seconds; there is no rounding to apply because
    /// the request is already an integer. Saturating, not wrapping: an
    /// overflow here would become a free generation.
    pub fn cost_micros_usd(&self, seconds: u32) -> Result<u64, PricingError> {
        self.price_micros_usd_per_second
            .checked_mul(u64::from(seconds))
            .ok_or(PricingError::Overflow)
    }

    /// Age of the row in seconds, saturating at 0 for a row dated in the
    /// future (a clock skew must not produce a negative age that reads as
    /// "not stale").
    pub fn age_secs(&self, now_unix: i64) -> i64 {
        (now_unix - self.recorded_at_unix).max(0)
    }

    pub fn is_stale(&self, now_unix: i64) -> bool {
        self.age_secs(now_unix) > PRICE_STALE_AFTER_SECS
    }

    /// Select the row in effect at `at_unix` from an unordered list.
    ///
    /// "Most recent `effective_from` that is not in the future and has
    /// not expired" — the standard bitemporal lookup, written once here
    /// rather than as a `WHERE` clause three call sites could word
    /// differently.
    ///
    /// `recorded_at_unix` breaks a tie. Two rows can share an
    /// `effective_from` - an operator sets a price twice in the same
    /// second - and `max_by_key` returns the LAST of the equals, so
    /// without the second key the price depended on the order the rows
    /// happened to arrive in. The row recorded later is the correction,
    /// so it wins.
    pub fn select_effective<'a>(
        rows: &'a [Self],
        provider: &str,
        model: &str,
        variant: &str,
        at_unix: i64,
    ) -> Option<&'a Self> {
        rows.iter()
            .filter(|r| r.provider == provider && r.model == model && r.variant == variant)
            .filter(|r| r.effective_from_unix <= at_unix)
            .filter(|r| r.effective_to_unix.map(|end| at_unix < end).unwrap_or(true))
            .max_by_key(|r| (r.effective_from_unix, r.recorded_at_unix))
    }
}

// ============================================================================
// SEED RATE CARD
// ============================================================================

/// Where the seed rows below were read.
pub const REAPI_RATE_CARD_SOURCE: &str = "https://reapi.ai/models/seedance-2-5/llms.txt";

/// One row of reAPI's published Seedance 2.5 rate card.
///
/// Micro-USD per second. The provider bills in credits at
/// `1 credit = $0.001`, so a micro-USD figure is exactly
/// `credits × 1000`.
const REAPI_SEEDANCE_2_5: &[(&str, &str, u64, &str)] = &[
    // (tier, variant, micros-USD per second, note)
    (
        crate::video_studio::capabilities::MODEL_ID_ECO,
        "720p_text",
        200_118,
        "eco 720p text",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_ECO,
        "720p_ref",
        120_071,
        "eco 720p reference video",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_ECO,
        "1080p_text",
        346_392,
        "eco 1080p text",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_ECO,
        "1080p_ref",
        206_928,
        "eco 1080p reference video",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "480p_text",
        118_589,
        "face 480p text",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "480p_ref",
        71_153,
        "face 480p reference video",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "720p_text",
        266_824,
        "face 720p text",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "720p_ref",
        160_094,
        "face 720p reference video",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "1080p_text",
        642_750,
        "face 1080p text",
    ),
    (
        crate::video_studio::capabilities::MODEL_ID_FACE,
        "1080p_ref",
        383_966,
        "face 1080p reference video",
    ),
];

/// The published rate card, as rows ready to insert.
///
/// WHY A SEED EXISTS AT ALL
/// -----------------------
///
/// This module's rule is that a lookup which finds no row is an ERROR,
/// never a zero and never a remembered number. That rule is right, and it
/// has a consequence: a fresh installation cannot price anything until an
/// operator runs `milo video set-price` for every variant. A workspace
/// that says "no price" on its first open is correct and useless.
///
/// So the published card is inserted ONCE, on first run, from a named
/// source, and is thereafter an ordinary dated row like any other. It can
/// be superseded (`set-price` closes the previous row) and it goes STALE
/// on the same schedule as a hand-entered one — so it is a starting
/// point an operator is told to confirm, not a permanent truth.
pub fn reapi_seed_prices(recorded_at_unix: i64) -> Vec<ProviderPrice> {
    let adapter = crate::video_studio::capabilities::ProviderIdentity::current().adapter;
    REAPI_SEEDANCE_2_5
        .iter()
        .map(|(model, variant, micros, note)| ProviderPrice {
            provider: adapter.clone(),
            model: (*model).to_string(),
            variant: (*variant).to_string(),
            price_micros_usd_per_second: *micros,
            // Backdated one day so `effective_from <= now` holds even with
            // a clock that is a few hours fast.
            effective_from_unix: recorded_at_unix - 86_400,
            effective_to_unix: None,
            source: format!("{REAPI_RATE_CARD_SOURCE} ({note})"),
            recorded_at_unix,
        })
        .collect()
}

// ============================================================================
// QUOTE
// ============================================================================

/// An exact, immutable statement of what a generation will cost.
///
/// Every field the customer is shown lives here, and every field the
/// settlement is measured against lives here. The quote is stored with
/// the job, so a later price-table change cannot retroactively alter what
/// was agreed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quote {
    pub provider: String,
    pub model: String,
    pub variant: String,
    pub duration_secs: u32,

    // --- provider side ---
    /// Verified provider cost, micro-USD.
    pub provider_micros_usd: u64,
    /// Rate the provider cost was computed from, micro-USD/second.
    pub provider_micros_usd_per_second: u64,
    /// Where that rate came from.
    pub price_source: String,
    /// Age of the price row at quote time, seconds.
    pub price_age_secs: i64,
    /// Whether the operator should re-confirm the rate card.
    pub price_stale: bool,

    // --- customer side ---
    /// Provider cost converted to EUR and floored, micro-EUR.
    pub provider_micros_eur: u64,
    /// What the customer is charged, micro-EUR. Equal to
    /// `ceil(provider_micros_eur × multiplier_bps / 10_000)`, except that
    /// a NON-ZERO provider cost floors this up to 1 so a paid generation
    /// can never be quoted at zero.
    pub customer_micros_eur: u64,
    /// The rule that produced `customer_micros_eur`.
    pub multiplier_bps: u64,
    /// The FX assumption, EUR per USD in ppm.
    pub fx_eur_per_usd_ppm: u64,

    // --- reporting ---
    /// `customer − provider`, micro-EUR. GROSS CONTRIBUTION before
    /// payment fees, taxes, refunds, chargebacks, support and storage.
    /// Never net profit; the expenses it excludes are not tracked here.
    pub gross_contribution_micros_eur: i64,
    /// Provider-reported cost in the provider's own credit unit, when the
    /// provider reports one. Recorded for reconciliation, never used to
    /// charge the customer.
    pub provider_credit_cost: Option<i64>,
}

/// Convert micro-USD to micro-EUR, rounding DOWN.
///
/// Flooring here means the company never books revenue the FX
/// conversion did not actually produce. The remainder is a rounding
/// gain the company keeps, and it is bounded by one micro-EUR per
/// generation.
pub fn usd_micros_to_eur_micros_floor(usd_micros: u64, fx_ppm: u64) -> u64 {
    let num = u128::from(usd_micros) * u128::from(fx_ppm);
    u64::try_from(num / FX_PPM_PER_UNIT).unwrap_or(u64::MAX)
}

/// Apply the multiplier in basis points, rounding UP.
///
/// Rounding up is the direction that protects the company: a customer
/// charge that rounds down is a sale below the stated rule, and the
/// shortfall accumulates across every generation. One micro-EUR per
/// generation at most.
pub fn apply_multiplier_ceil(eur_micros: u64, multiplier_bps: u64) -> Result<u64, PricingError> {
    let num = u128::from(eur_micros) * u128::from(multiplier_bps);
    let den = 10_000u128;
    // Ceil-div without an addition that could overflow: divide, then add
    // one if there was a remainder.
    let q = num / den;
    let r = num - q * den;
    let out = if r > 0 { q + 1 } else { q };
    u64::try_from(out).map_err(|_| PricingError::Overflow)
}

/// Build the quote for a request.
///
/// `provider_credit_cost` is what the provider reported after the fact;
/// it is recorded for reconciliation and never changes what the customer
/// was quoted.
pub fn quote(
    req: &crate::video_studio::capabilities::GenerationRequest,
    price: &ProviderPrice,
    policy: &PricingPolicy,
    now_unix: i64,
    provider_credit_cost: Option<i64>,
) -> Result<Quote, PricingError> {
    policy.validate()?;

    let provider_micros_usd = price.cost_micros_usd(req.duration_secs)?;
    let provider_micros_eur =
        usd_micros_to_eur_micros_floor(provider_micros_usd, policy.fx_eur_per_usd_ppm);
    let mut customer_micros_eur =
        apply_multiplier_ceil(provider_micros_eur, policy.multiplier_bps)?;

    // A NON-ZERO COST NEVER CHARGES ZERO.
    //
    // The FX conversion floors. With a pathological rate row — below about
    // two micro-USD per second — a paid generation floors to zero
    // micro-EUR, the multiplier then ceils zero to zero, and the customer
    // is quoted EUR 0.00 for work the provider has already been paid for.
    //
    // `metering::quote` carries the same guard for the same reason (see its
    // "a non-zero cost never charges zero" comment), and video pricing
    // inherited the arithmetic without inheriting the rule. The floor is
    // correct on its own — it stops the company booking revenue the FX
    // conversion did not produce — so the guard belongs here, not there:
    // one micro-EUR is a rounding residue rather than a price change, and
    // it is bounded at one unit per generation exactly like the floor
    // residue it replaces.
    if provider_micros_usd > 0 && customer_micros_eur == 0 {
        customer_micros_eur = 1;
    }

    if customer_micros_eur > policy.max_charge_micros_eur {
        return Err(PricingError::ChargeExceedsCap {
            charge: customer_micros_eur,
            cap: policy.max_charge_micros_eur,
        });
    }

    let gross = i64::try_from(customer_micros_eur)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(provider_micros_eur).unwrap_or(i64::MAX));

    Ok(Quote {
        provider: price.provider.clone(),
        model: price.model.clone(),
        variant: req.price_variant().to_string(),
        duration_secs: req.duration_secs,
        provider_micros_usd,
        provider_micros_usd_per_second: price.price_micros_usd_per_second,
        price_source: price.source.clone(),
        price_age_secs: price.age_secs(now_unix),
        price_stale: price.is_stale(now_unix),
        provider_micros_eur,
        customer_micros_eur,
        multiplier_bps: policy.multiplier_bps,
        fx_eur_per_usd_ppm: policy.fx_eur_per_usd_ppm,
        gross_contribution_micros_eur: gross,
        provider_credit_cost,
    })
}

// ============================================================================
// DISPLAY
// ============================================================================

/// Format micro-EUR for display. The only float in the pricing path, and
/// display-only: it never feeds a balance, a charge or a ledger entry.
pub fn format_eur_micros(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let frac = (micros % 1_000_000) / 10_000;
    format!("{whole}.{frac:02} €")
}

/// Format micro-USD for display.
pub fn format_usd_micros(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let frac = (micros % 1_000_000) / 10_000;
    format!("${whole}.{frac:02}")
}

/// Format a signed micro-EUR amount, for a ledger line where the sign is
/// the whole point.
pub fn format_signed_eur_micros(micros: i64) -> String {
    let neg = micros < 0;
    let abs = micros.unsigned_abs();
    format!("{}{}", if neg { "-" } else { "" }, format_eur_micros(abs))
}

/// A one-line, user-facing rendering of the whole quote.
///
/// Written so a customer can check the arithmetic by eye: provider cost,
/// the multiplier, the resulting price. A quote the user cannot verify is
/// a quote they have to trust, and this product would rather be auditable
/// than persuasive.
pub fn render_quote(q: &Quote) -> String {
    let mut s = format!(
        "{} × {} s · Anbieterkosten {} · Preis {}",
        q.variant,
        q.duration_secs,
        format_usd_micros(q.provider_micros_usd),
        format_eur_micros(q.customer_micros_eur)
    );
    if q.price_stale {
        s.push_str(" (price table älter als 30 Tage — bitte prüfen)");
    }
    s
}

/// Machine-readable form for the UI, which needs the fields separately
/// and must not parse the sentence above.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteView {
    pub variant: String,
    pub duration_secs: u32,
    pub provider_micros_usd: u64,
    pub provider_micros_usd_label: String,
    pub customer_micros_eur: u64,
    pub customer_micros_eur_label: String,
    pub multiplier_label: String,
    pub price_source: String,
    pub price_stale: bool,
    pub price_age_days: i64,
    /// One sentence naming the reseller. The customer sees WHO is being
    /// paid before they see the number.
    pub provider_disclosure: String,
    /// True when this is an estimate rather than a provider-confirmed
    /// charge. Always true before completion; the UI must not present an
    /// estimate as a settled invoice.
    pub is_estimate: bool,
}

impl QuoteView {
    pub fn new(q: &Quote, disclosure: &str) -> Self {
        Self {
            variant: q.variant.clone(),
            duration_secs: q.duration_secs,
            provider_micros_usd: q.provider_micros_usd,
            provider_micros_usd_label: format_usd_micros(q.provider_micros_usd),
            customer_micros_eur: q.customer_micros_eur,
            customer_micros_eur_label: format_eur_micros(q.customer_micros_eur),
            multiplier_label: format!(
                "{}.{:02}×",
                q.multiplier_bps / 10_000,
                (q.multiplier_bps % 10_000) / 100
            ),
            price_source: q.price_source.clone(),
            price_stale: q.price_stale,
            price_age_days: q.price_age_secs / 86_400,
            provider_disclosure: disclosure.to_string(),
            is_estimate: true,
        }
    }
}

impl fmt::Display for QuoteView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format!(
            "{} · {} ({})",
            self.variant, self.customer_micros_eur_label, self.multiplier_label
        ))
    }
}

// ============================================================================
// FINANCIAL REPORTING
// ============================================================================

/// Internal financial aggregates over settled video jobs.
///
/// Nothing here is shown to an ordinary customer. The customer-facing
/// surface shows a balance, a charge and a history; this shows revenue,
/// direct cost, refunds and contribution, and it is reachable only
/// through an administrative path.
///
/// The field names are deliberately blunt about what is NOT here: there
/// is no `net_profit`, because nothing in this repository accounts for
/// payment fees, taxes, storage or support. Reporting a net figure from
/// this data would be a fabricated number.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialReport {
    pub jobs_completed: u64,
    pub jobs_failed: u64,
    pub jobs_cancelled: u64,
    pub jobs_open: u64,

    /// Sum of settled customer charges, micro-EUR.
    pub revenue_micros_eur: u64,
    /// Sum of provider costs for the same jobs, micro-EUR.
    pub provider_cost_micros_eur: u64,
    /// Sum of refunded reservations, micro-EUR.
    pub refunded_micros_eur: u64,
    /// `revenue − provider_cost − refunded`, micro-EUR.
    ///
    /// GROSS CONTRIBUTION before payment processing fees, taxes,
    /// chargebacks, support, storage and every other operating expense.
    /// This is not a profit figure and must not be presented as one.
    pub gross_contribution_micros_eur: i64,

    /// Provider-reported credit cost summed across jobs, in the
    /// provider's own unit. Recorded for reconciliation against
    /// invoices; it is NOT money and is never subtracted from revenue.
    pub provider_credit_cost_total: i64,

    /// Provider-reported cost summed across jobs, micro-USD. Populated
    /// only for providers that report in currency. Kept separate from
    /// `provider_cost_micros_eur` because the table's estimate and the
    /// provider's own figure are different facts, and the delta between
    /// them is the signal an operator needs when a rate card moves.
    pub provider_reported_micros_usd: u64,

    /// Jobs whose provider-reported cost disagrees with the price table
    /// by more than `RECONCILE_TOLERANCE_PCT`. A non-zero value means the
    /// rate card has moved and nobody has updated the table.
    pub reconciliation_discrepancies: u64,

    /// The FX assumption the report was computed with, ppm. Recorded so a
    /// reader can reproduce the EUR figures without trusting them.
    pub fx_eur_per_usd_ppm: u64,

    /// The pricing rule the report was computed with, bps. Same reason.
    pub multiplier_bps: u64,

    /// Reserved but unsettled, micro-EUR. Money the company has already
    /// committed to a running job.
    pub outstanding_reservations_micros_eur: u64,
}

impl FinancialReport {
    /// Stamp the report with the policy it was computed under.
    ///
    /// Without this, a report carries EUR figures with no record of the
    /// FX rate or the multiplier that produced them, and every later
    /// reader has to guess. Two reports computed under different rules
    /// are also not summable, which is why the rule travels WITH the
    /// numbers rather than living only in the environment.
    pub fn with_policy(mut self, policy: &PricingPolicy) -> Self {
        self.fx_eur_per_usd_ppm = policy.fx_eur_per_usd_ppm;
        self.multiplier_bps = policy.multiplier_bps;
        self
    }
}

/// Percentage difference between a price-table estimate and a
/// provider-reported cost that counts as a discrepancy.
pub const RECONCILE_TOLERANCE_PCT: u64 = 5;

impl FinancialReport {
    /// Fold one settled job into the aggregate.
    ///
    /// Called once per job on the settlement path, so the report is
    /// derived from the same rows the customer balance comes from rather
    /// than from a second tally that could drift.
    ///
    /// `provider_reported_micros_usd` is the provider's OWN currency
    /// figure when it reports one, and `None` when it reports only its
    /// internal credit unit. Those are different facts and this keeps
    /// them apart: `None` is an ABSENCE, not a zero, and folding an
    /// absence in as zero would understate provider cost and inflate the
    /// contribution figure — which is the one number an operator is most
    /// likely to act on.
    pub fn observe_settled(
        &mut self,
        customer_charge_micros_eur: u64,
        provider_cost_micros_eur: u64,
        provider_reported_micros_usd: Option<u64>,
        provider_credit_cost: Option<i64>,
        refunded_micros_eur: u64,
    ) {
        self.jobs_completed = self.jobs_completed.saturating_add(1);
        self.revenue_micros_eur = self
            .revenue_micros_eur
            .saturating_add(customer_charge_micros_eur);
        self.provider_cost_micros_eur = self
            .provider_cost_micros_eur
            .saturating_add(provider_cost_micros_eur);
        self.refunded_micros_eur = self.refunded_micros_eur.saturating_add(refunded_micros_eur);
        if let Some(credits) = provider_credit_cost {
            self.provider_credit_cost_total =
                self.provider_credit_cost_total.saturating_add(credits);
        }
        if let Some(reported_usd) = provider_reported_micros_usd {
            self.provider_reported_micros_usd = self
                .provider_reported_micros_usd
                .saturating_add(reported_usd);
            if self.estimate_discrepancy(customer_charge_micros_eur, reported_usd) {
                self.reconciliation_discrepancies =
                    self.reconciliation_discrepancies.saturating_add(1);
            }
        }
        self.recompute_contribution();
    }

    /// Fold one failed or cancelled job in. Only the refund moves: a
    /// failed job never becomes revenue and never becomes provider cost,
    /// because its reservation was released in full.
    pub fn observe_refund(&mut self, refunded_micros_eur: u64) {
        self.refunded_micros_eur = self.refunded_micros_eur.saturating_add(refunded_micros_eur);
        self.recompute_contribution();
    }

    pub fn observe_failure(&mut self) {
        self.jobs_failed = self.jobs_failed.saturating_add(1);
    }

    pub fn observe_cancellation(&mut self) {
        self.jobs_cancelled = self.jobs_cancelled.saturating_add(1);
    }

    pub fn observe_open(&mut self, reserved_micros_eur: u64) {
        self.jobs_open = self.jobs_open.saturating_add(1);
        self.outstanding_reservations_micros_eur = self
            .outstanding_reservations_micros_eur
            .saturating_add(reserved_micros_eur);
    }

    /// Outstanding reservations shrink when a job settles, because the
    /// held amount became a charge rather than a hold.
    pub fn observe_reservation_settled(&mut self, reserved_micros_eur: u64) {
        self.outstanding_reservations_micros_eur = self
            .outstanding_reservations_micros_eur
            .saturating_sub(reserved_micros_eur);
    }

    fn recompute_contribution(&mut self) {
        let revenue = i64::try_from(self.revenue_micros_eur).unwrap_or(i64::MAX);
        let cost = i64::try_from(self.provider_cost_micros_eur).unwrap_or(i64::MAX);
        let refunds = i64::try_from(self.refunded_micros_eur).unwrap_or(i64::MAX);
        self.gross_contribution_micros_eur = revenue.saturating_sub(cost).saturating_sub(refunds);
    }

    /// Whether the price table disagrees with what the provider actually
    /// charged, by more than [`RECONCILE_TOLERANCE_PCT`].
    ///
    /// Both sides are brought to the same unit first. The provider's
    /// figure is micro-USD; the customer's charge is micro-EUR; comparing
    /// them directly would report a discrepancy on every single job and
    /// make the counter meaningless.
    fn estimate_discrepancy(
        &self,
        customer_charge_micros_eur: u64,
        provider_reported_micros_usd: u64,
    ) -> bool {
        let reported_eur =
            usd_micros_to_eur_micros_floor(provider_reported_micros_usd, self.fx_eur_per_usd_ppm);
        if reported_eur == 0 {
            return false;
        }
        // The rule predicts a charge of `reported_cost × multiplier`. A
        // discrepancy is the ACTUAL charge departing from that
        // prediction by more than the tolerance.
        let Ok(predicted) = apply_multiplier_ceil(reported_eur, self.multiplier_bps) else {
            return true;
        };
        if predicted == 0 {
            return false;
        }
        let diff = customer_charge_micros_eur.abs_diff(predicted);
        let pct = u128::from(diff) * 100 / u128::from(predicted);
        pct > u128::from(RECONCILE_TOLERANCE_PCT)
    }

    /// Build a report by folding a job history. Used by the admin
    /// endpoint, which reads rows rather than accumulating live.
    pub fn from_jobs(rows: &[JobFinancialRow]) -> Self {
        let mut r = Self::default();
        for row in rows {
            match row.settled_micros_eur {
                Some(charge) if charge > 0 => {
                    r.observe_settled(
                        u64::try_from(charge).unwrap_or(0),
                        u64::try_from(row.provider_cost_micros_eur.max(0)).unwrap_or(0),
                        row.provider_reported_micros_usd
                            .filter(|v| *v > 0)
                            .and_then(|v| u64::try_from(v).ok()),
                        row.provider_credit_cost,
                        u64::try_from(row.refunded_micros_eur.max(0)).unwrap_or(0),
                    );
                }
                _ => {
                    if row.refunded_micros_eur > 0 {
                        r.observe_refund(u64::try_from(row.refunded_micros_eur).unwrap_or(0));
                    }
                    if row.is_failed {
                        r.observe_failure();
                    }
                    if row.is_cancelled {
                        r.observe_cancellation();
                    }
                }
            }
        }
        r
    }

    /// The one sentence an operator is allowed to say about these
    /// numbers, and the sentence it forbids.
    pub fn render(&self) -> String {
        format!(
            "{} abgeschlossene Generationen · Umsatz {} · direkte Anbieterkosten {} \
             · Erstattungen {} · Bruttobeitrag {} (vor Zahlungsgebühren, Steuern, \
             Support und Speicher — KEIN Nettogewinn)",
            self.jobs_completed,
            format_eur_micros(self.revenue_micros_eur),
            format_eur_micros(self.provider_cost_micros_eur),
            format_eur_micros(self.refunded_micros_eur),
            format_signed_eur_micros(self.gross_contribution_micros_eur),
        )
    }
}

/// One job's financial row, as the admin endpoint reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobFinancialRow {
    /// What the customer was actually charged, micro-EUR. `None` while
    /// the job is open or was released without a charge.
    pub settled_micros_eur: Option<i64>,
    /// The price-table provider cost for this job, micro-EUR.
    pub provider_cost_micros_eur: i64,
    /// What the provider itself reported, micro-USD, when it reports in
    /// currency. `None` when it reports only its internal credit unit.
    pub provider_reported_micros_usd: Option<i64>,
    /// The provider's own credit figure.
    pub provider_credit_cost: Option<i64>,
    /// Micro-EUR returned to the customer.
    pub refunded_micros_eur: i64,
    pub is_failed: bool,
    pub is_cancelled: bool,
}

// ============================================================================
// TESTS
// ============================================================================
//
// The money path, pinned.
//
// WHY THESE EXIST AND WHY THEY ARE PURE
// ------------------------------------
// `jobs.rs` and `mod.rs` hold the reservation protocol and the dialog that
// shows a price; both need a pool, a vault or a provider. Everything that
// makes a number WRONG - the multiplier, the two rounding directions, the
// cap, the rate-row lookup - is pure and is tested here, so the arithmetic
// is pinned without standing up any of that.
//
// The rules under test, in the order the product states them:
//   1. customer price = multiplier x provider cost   (2.00x by default)
//   2. the multiplier is configurable and BOUNDED
//   3. FX conversion floors, the multiplier ceils
//   4. a non-zero provider cost never charges zero
//   5. no price row is an ERROR, never a zero and never a guess
//   6. the effective row is a bitemporal lookup, not "the latest one"
//   7. a quote is deterministic - no float touches it
//   8. gross contribution is customer - provider, and under the 2x rule
//      that is exactly the provider's own cost

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::video_studio::capabilities::{GenerationRequest, Resolution};

    /// A policy with the shipped defaults.
    fn policy() -> PricingPolicy {
        PricingPolicy::default()
    }

    /// A rate row that is effective and not stale at `now`.
    fn row(per_second: u64, now: i64) -> ProviderPrice {
        ProviderPrice {
            provider: "apiframe".into(),
            model: crate::video_studio::capabilities::MODEL_ID_ECO.into(),
            variant: "720p_text".into(),
            price_micros_usd_per_second: per_second,
            effective_from_unix: now - 86_400,
            effective_to_unix: None,
            source: "test".into(),
            recorded_at_unix: now - 86_400,
        }
    }

    /// A request of `secs` at the given resolution.
    fn req(secs: u32, res: Resolution) -> GenerationRequest {
        let mut r = GenerationRequest::defaults();
        r.duration_secs = secs;
        r.resolution = res;
        r
    }

    const NOW: i64 = 1_800_000_000;

    // -- rule 1: the 2x rule --------------------------------------------

    /// The headline rule: at the default multiplier the customer pays
    /// exactly twice the provider cost, and the gross contribution is
    /// exactly the provider's cost.
    ///
    /// Numbers chosen so both sides land on whole units and the assertion
    /// is about the RULE, not about floating-point luck:
    ///   $1.00/s x 10 s = $10.00 = 10_000_000 micro-USD
    ///   x 0.90 EUR/USD = EUR 9.00 = 9_000_000 micro-EUR (exact, floor is a
    ///                        no-op on a whole number)
    ///   x 2.00        = EUR 18.00
    #[test]
    fn the_default_multiplier_charges_exactly_twice_the_provider_cost() {
        let p = policy();
        assert_eq!(p.multiplier_bps, 20_000, "the shipped rule is 2x");
        let q = quote(
            &req(10, Resolution::P720),
            &row(1_000_000, NOW),
            &p,
            NOW,
            None,
        )
        .expect("quote");

        assert_eq!(q.provider_micros_usd, 10_000_000);
        assert_eq!(q.provider_micros_eur, 9_000_000);
        assert_eq!(q.customer_micros_eur, 18_000_000);
        assert_eq!(p.multiplier_label(), "2.00");
    }

    /// The gross contribution under the 2x rule is the provider cost.
    ///
    /// This is the claim the business rests on, stated as arithmetic: 50%
    /// of revenue is the provider's charge, BEFORE payment fees, taxes,
    /// refunds, chargebacks, support and storage. It is never net profit.
    #[test]
    fn gross_contribution_under_the_two_x_rule_is_the_provider_cost() {
        let p = policy();
        let q = quote(
            &req(30, Resolution::P720),
            &row(200_118, NOW),
            &p,
            NOW,
            None,
        )
        .expect("quote");

        assert_eq!(
            q.gross_contribution_micros_eur,
            i64::try_from(q.customer_micros_eur).unwrap()
                - i64::try_from(q.provider_micros_eur).unwrap()
        );
        // 200_118 x 30 = 6_003_540 micro-USD; x0.90 = 5_403_186 micro-EUR;
        // x2.00 = 10_806_372; gross = 10_806_372 - 5_403_186 = 5_403_186,
        // which is the provider cost in EUR.
        assert_eq!(q.gross_contribution_micros_eur, 5_403_186);
    }

    /// The multiplier is a policy field, not a constant: the same request
    /// at 3x costs three halves of what it costs at 2x.
    #[test]
    fn the_multiplier_is_configurable_and_moves_the_price() {
        let base = row(1_000_000, NOW);
        let r = req(10, Resolution::P720);
        let two = quote(&r, &base, &policy(), NOW, None).expect("2x");
        let three = {
            let mut p = policy();
            p.multiplier_bps = 30_000;
            quote(&r, &base, &p, NOW, None).expect("3x")
        };
        assert_eq!(three.customer_micros_eur, two.customer_micros_eur * 3 / 2);
    }

    // -- rule 2: bounds --------------------------------------------------

    /// A multiplier below 1x, or at/above 100x, is refused. Below 1x the
    /// company would be paying the provider out of its own margin.
    #[test]
    fn an_out_of_range_multiplier_is_refused_not_clamped() {
        for bps in [0u64, 1, MIN_MULTIPLIER_BPS - 1, MAX_MULTIPLIER_BPS] {
            let mut p = policy();
            p.multiplier_bps = bps;
            assert!(
                matches!(p.validate(), Err(PricingError::MultiplierOutOfRange(_))),
                "{bps} bps must be refused, not silently clamped"
            );
            assert!(
                quote(
                    &req(5, Resolution::P720),
                    &row(1_000_000, NOW),
                    &p,
                    NOW,
                    None
                )
                .is_err(),
                "quote must refuse an out-of-range policy too"
            );
        }
    }

    /// The bounds are INCLUSIVE at the bottom: exactly 1x is legal (it
    /// costs the provider rate with no margin, which is a real business
    /// choice) and exactly 100x is legal (100.00x is an intentional, if
    /// absurd, price).
    #[test]
    fn the_multiplier_bounds_themselves_are_accepted() {
        for bps in [MIN_MULTIPLIER_BPS, MAX_MULTIPLIER_BPS - 1] {
            let mut p = policy();
            p.multiplier_bps = bps;
            assert!(p.validate().is_ok(), "{bps} bps is inside the bounds");
        }
    }

    /// A zero or absurd FX rate is refused. 0 would mean a dollar buys
    /// nothing; the ceiling is far above any real rate and exists to catch
    /// a typo that would silently price in the wrong currency.
    #[test]
    fn an_out_of_range_fx_rate_is_refused() {
        for ppm in [0u64, 5_000_001] {
            let mut p = policy();
            p.fx_eur_per_usd_ppm = ppm;
            assert!(
                matches!(p.validate(), Err(PricingError::FxOutOfRange(_))),
                "{ppm} ppm must be refused"
            );
        }
    }

    // -- rule 3: the two rounding directions ---------------------------

    /// FX conversion FLOORS. A company must never book revenue the
    /// conversion did not produce.
    #[test]
    fn the_fx_conversion_rounds_down() {
        // 1 micro-USD at 0.999999 EUR/USD is 0.999999 micro-EUR -> 0.
        assert_eq!(usd_micros_to_eur_micros_floor(1, 999_999), 0);
        // 3 micro-USD at 0.9 is 2.7 -> 2, never 3.
        assert_eq!(usd_micros_to_eur_micros_floor(3, 900_000), 2);
        // An exact rate is exact.
        assert_eq!(usd_micros_to_eur_micros_floor(10, 900_000), 9);
    }

    /// The multiplier CEILS. A charge that rounds down is a sale below the
    /// stated rule, and the shortfall accumulates across every generation.
    #[test]
    fn the_multiplier_rounds_up() {
        assert_eq!(apply_multiplier_ceil(1, 20_000).unwrap(), 2);
        assert_eq!(apply_multiplier_ceil(3, 20_000).unwrap(), 6);
        // Exact multiples must not gain a unit.
        assert_eq!(
            apply_multiplier_ceil(9_000_000, 20_000).unwrap(),
            18_000_000
        );
        // Zero stays zero - the caller decides what a zero cost means.
        assert_eq!(apply_multiplier_ceil(0, 20_000).unwrap(), 0);
    }

    // -- rule 4: a paid generation is never free -----------------------

    /// A non-zero provider cost can never produce a zero charge.
    ///
    /// This is the defect this test was written for. The FX floor can take
    /// a sub-cent rate row to zero micro-EUR, and the multiplier ceiling
    /// then keeps it there - so a generation the provider HAS been paid for
    /// would be quoted at EUR 0.00. `jobs::accept_job` refuses a zero
    /// reservation, which stops the render but shows the user a wrong
    /// price; the guard belongs in the quote.
    #[test]
    fn a_non_zero_provider_cost_never_quotes_as_free() {
        // One micro-USD per second at 0.999999 floors to zero.
        let pathological = row(1, NOW);
        let mut p = policy();
        p.fx_eur_per_usd_ppm = 999_999;
        let q = quote(&req(1, Resolution::P720), &pathological, &p, NOW, None)
            .expect("a real rate row must still quote");
        assert_eq!(q.provider_micros_usd, 1, "the provider did charge");
        assert_eq!(
            q.customer_micros_eur, 1,
            "a paid generation must never be quoted at zero"
        );
    }

    /// The guard must not invent a charge for a genuinely free request.
    /// A zero-cost row still quotes at zero.
    #[test]
    fn a_genuinely_zero_cost_still_quotes_as_zero() {
        let q = quote(
            &req(8, Resolution::P720),
            &row(0, NOW),
            &policy(),
            NOW,
            None,
        )
        .expect("quote");
        assert_eq!(q.provider_micros_usd, 0);
        assert_eq!(q.customer_micros_eur, 0);
    }

    // -- the cap ---------------------------------------------------------

    /// The per-generation ceiling is enforced, and the error names both
    /// numbers so an operator can see what tripped it.
    #[test]
    fn a_charge_above_the_cap_is_refused() {
        let mut p = policy();
        p.max_charge_micros_eur = 1_000_000; // EUR 1.00
        match quote(
            &req(30, Resolution::P720),
            &row(200_118, NOW),
            &p,
            NOW,
            None,
        ) {
            Err(PricingError::ChargeExceedsCap { charge, cap }) => {
                assert_eq!(cap, 1_000_000);
                assert!(charge > cap, "the reported charge is the one computed");
            }
            other => panic!("expected ChargeExceedsCap, got {other:?}"),
        }
    }

    /// A charge exactly AT the cap is allowed. `>` not `>=`: a ceiling is a
    /// ceiling, not a limit one below it.
    #[test]
    fn a_charge_exactly_at_the_cap_is_allowed() {
        let mut p = policy();
        let base = row(1_000, NOW);
        let exact = quote(&req(10, Resolution::P720), &base, &p, NOW, None).expect("quote");
        p.max_charge_micros_eur = exact.customer_micros_eur;
        assert!(
            quote(&req(10, Resolution::P720), &base, &p, NOW, None).is_ok(),
            "a charge equal to the cap must pass"
        );
    }

    // -- rule 5: no invented prices -------------------------------------

    /// A lookup that finds nothing returns `None`. The caller turns that
    /// into an error; what must not happen is a zero or a remembered
    /// number, and this pins the half of that contract that lives here.
    #[test]
    fn an_absent_price_row_is_none_rather_than_a_number() {
        let rows = vec![row(200_118, NOW)];
        assert!(ProviderPrice::select_effective(
            &rows,
            "apiframe",
            "other-model",
            "720p_text",
            NOW
        )
        .is_none());
        assert!(ProviderPrice::select_effective(
            &rows,
            "apiframe",
            crate::video_studio::capabilities::MODEL_ID_ECO,
            "480p",
            NOW
        )
        .is_none());
        assert!(ProviderPrice::select_effective(
            &rows,
            "someone-else",
            crate::video_studio::capabilities::MODEL_ID_ECO,
            "720p_text",
            NOW
        )
        .is_none());
        let no_rows: &[ProviderPrice] = &[];
        assert!(ProviderPrice::select_effective(no_rows, "apiframe", "m", "v", NOW).is_none());
    }

    /// An overflowing duration is an error, never a wrapped number. A wrap
    /// here would be a free generation.
    #[test]
    fn an_overflowing_cost_is_an_error_not_a_wrapped_number() {
        let r = row(u64::MAX, NOW);
        match r.cost_micros_usd(4) {
            Err(PricingError::Overflow) => {}
            other => panic!("expected Overflow, got {other:?}"),
        }
    }

    // -- rule 6: bitemporal selection ------------------------------------

    /// The effective row is the newest one that is not in the future and
    /// has not expired - not simply the newest.
    #[test]
    fn the_effective_row_is_the_newest_one_in_force_at_that_instant() {
        let model = crate::video_studio::capabilities::MODEL_ID_ECO;
        let mk = |from: i64, to: Option<i64>, rate: u64| ProviderPrice {
            provider: "apiframe".into(),
            model: model.into(),
            variant: "720p_text".into(),
            price_micros_usd_per_second: rate,
            effective_from_unix: from,
            effective_to_unix: to,
            source: "test".into(),
            recorded_at_unix: from,
        };
        let rows = vec![
            mk(NOW - 200_000, Some(NOW - 100_000), 100), // expired
            mk(NOW - 100_000, None, 200),                // in force
            mk(NOW - 50_000, None, 300),                 // superseded, but not closed
            mk(NOW + 50_000, None, 400),                 // future
        ];
        let picked = ProviderPrice::select_effective(&rows, "apiframe", model, "720p_text", NOW)
            .expect("a row is in force");
        assert_eq!(
            picked.price_micros_usd_per_second, 300,
            "the newest row whose effective_from is not in the future wins"
        );

        // Before that row took effect, the previous one applies.
        let earlier =
            ProviderPrice::select_effective(&rows, "apiframe", model, "720p_text", NOW - 60_000)
                .expect("a row is in force");
        assert_eq!(earlier.price_micros_usd_per_second, 200);

        // Before ANY row took effect, there is no price - not the oldest.
        assert!(ProviderPrice::select_effective(
            &rows,
            "apiframe",
            model,
            "720p_text",
            NOW - 300_000
        )
        .is_none());
    }

    /// A row dated in the future has age zero, not a negative age that
    /// would read as "not stale".
    #[test]
    fn a_future_dated_row_has_age_zero_not_a_negative_one() {
        let mut r = row(100, NOW);
        r.recorded_at_unix = NOW + 10_000;
        assert_eq!(r.age_secs(NOW), 0);
        assert!(!r.is_stale(NOW), "a zero-age row is not stale");
    }

    /// Staleness is a function of age alone, and the boundary is exactly
    /// the limit.
    #[test]
    fn staleness_is_driven_by_age_and_honours_its_boundary() {
        let mut r = row(100, NOW);
        r.recorded_at_unix = NOW - (PRICE_STALE_AFTER_SECS - 1);
        assert!(!r.is_stale(NOW), "one second short of the limit is fresh");
        r.recorded_at_unix = NOW - (PRICE_STALE_AFTER_SECS + 1);
        assert!(r.is_stale(NOW), "one second past the limit is stale");
    }

    // -- rule 7: determinism ---------------------------------------------

    /// The same inputs produce byte-identical numbers. There is no float
    /// in this path, and this is the test that would notice one.
    #[test]
    fn a_quote_is_deterministic() {
        let a = quote(
            &req(17, Resolution::P480),
            &row(200_118, NOW),
            &policy(),
            NOW,
            None,
        )
        .expect("quote");
        let b = quote(
            &req(17, Resolution::P480),
            &row(200_118, NOW),
            &policy(),
            NOW,
            None,
        )
        .expect("quote");
        assert_eq!(a, b, "two quotes from one rate card must be identical");
    }

    /// What the provider reported after the fact is recorded and never
    /// changes what the customer was quoted.
    #[test]
    fn the_provider_reported_cost_is_recorded_but_never_charged() {
        let r = row(1_000_000, NOW);
        let before = quote(&req(10, Resolution::P720), &r, &policy(), NOW, None).expect("quote");
        let after = quote(
            &req(10, Resolution::P720),
            &r,
            &policy(),
            NOW,
            Some(9_999_999),
        )
        .expect("quote");
        assert_eq!(before.customer_micros_eur, after.customer_micros_eur);
        assert_eq!(after.provider_credit_cost, Some(9_999_999));
    }

    // -- the price variant the customer is quoted against ---------------

    /// The quote carries the variant the price was looked up by, so an
    /// invoice can be reconciled against the rate row without re-deriving
    /// it.
    #[test]
    fn the_quote_records_the_variant_it_priced_from() {
        let q = quote(
            &req(8, Resolution::P480),
            &row(118_589, NOW),
            &policy(),
            NOW,
            None,
        )
        .expect("quote");
        assert_eq!(q.variant, "480p_text");
        assert_eq!(q.duration_secs, 8);
        assert_eq!(q.multiplier_bps, policy().multiplier_bps);
        assert_eq!(q.fx_eur_per_usd_ppm, policy().fx_eur_per_usd_ppm);
    }

    /// Longer video costs proportionally more - the provider bills per
    /// SECOND of finished video, with no minimum and no tiering.
    #[test]
    fn cost_is_linear_in_duration() {
        let r = row(200_118, NOW);
        let short = quote(&req(4, Resolution::P720), &r, &policy(), NOW, None).expect("quote");
        let long = quote(&req(8, Resolution::P720), &r, &policy(), NOW, None).expect("quote");
        assert_eq!(long.provider_micros_usd, short.provider_micros_usd * 2);
    }

    // -- the seed rate card ----------------------------------------------

    /// The seeded card is usable on a fresh install: every row is already
    /// effective, and each is attributable to a named source.
    ///
    /// The seed is a starting point an operator is told to confirm, not a
    /// permanent truth - so it also goes STALE on the same schedule as a
    /// hand-entered row, which this pins.
    #[test]
    fn the_seeded_rate_card_is_effective_immediately_and_goes_stale_like_any_row() {
        let rows = reapi_seed_prices(NOW);
        assert!(
            !rows.is_empty(),
            "a fresh install must be able to price something"
        );
        for r in &rows {
            assert!(
                r.effective_from_unix <= NOW,
                "seed rows are backdated so a fast clock still finds them"
            );
            assert!(r.effective_to_unix.is_none());
            assert!(
                r.source.starts_with(REAPI_RATE_CARD_SOURCE),
                "every seeded row names where the number came from"
            );
            assert!(
                r.price_micros_usd_per_second > 0,
                "a seeded row is never free"
            );
        }
        assert!(
            rows.iter().all(|r| !r.is_stale(NOW)),
            "a freshly seeded card is not stale"
        );
        let mut aged = rows[0].clone();
        aged.recorded_at_unix = NOW - (PRICE_STALE_AFTER_SECS + 1);
        assert!(
            aged.is_stale(NOW),
            "an old seed row must be flagged for review"
        );
    }

    /// The seeded card is reachable through the same lookup as any other
    /// row - the seed is a starting point, not a special code path.
    #[test]
    fn the_seeded_card_is_reachable_through_the_normal_lookup() {
        let rows = reapi_seed_prices(NOW);
        let model = crate::video_studio::capabilities::MODEL_ID_ECO;
        // The seed is written against whichever adapter is configured, so
        // the lookup must use that same identity rather than a literal.
        let adapter = crate::video_studio::capabilities::ProviderIdentity::current().adapter;
        let found = ProviderPrice::select_effective(&rows, &adapter, model, "720p_text", NOW)
            .expect("the seed must contain the default variant");
        assert!(found.source.contains("720p text"));
    }

    // -- display ---------------------------------------------------------

    /// The labels are display-only and never feed a balance. The formats
    /// are pinned because the wallet, the quote dialog and the job card
    /// all render the same number and must not disagree.
    #[test]
    fn the_money_labels_are_stable() {
        assert_eq!(format_eur_micros(0), "0.00 €");
        assert_eq!(format_eur_micros(1), "0.00 €");
        assert_eq!(format_eur_micros(18_000_000), "18.00 €");
        assert_eq!(format_usd_micros(10_000_000), "$10.00");
        assert_eq!(format_signed_eur_micros(-1), "-0.00 €");
        assert_eq!(
            render_quote(
                &quote(
                    &req(8, Resolution::P720),
                    &row(200_118, NOW),
                    &policy(),
                    NOW,
                    None
                )
                .expect("quote")
            ),
            "720p_text × 8 s · Anbieterkosten $1.60 · Preis 2.88 €"
        );
    }
}

