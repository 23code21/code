// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Credit ledger + Stripe wiring (honest, fail-closed).
//
// Contract:
// — The credit ledger is local-first: `billing.json` in the
//   caller-provided directory holds `{ plan, credits_micros,
//   transactions[] }`. Balances only change through `grant` (Stripe
//   webhook / operator) or `consume` (metered run). There is no
//   silent minting: `consume` refuses when the balance is
//   insufficient, and `grant` requires a non-empty reason.
// — Stripe is configuration-gated. `stripe_config()` returns `None`
//   unless `MILO_STRIPE_SECRET_KEY` (and, for checkout,
//   `MILO_STRIPE_PRICE_<PLAN>`) is set and non-empty. Every public
//   Stripe path returns `BillingError::NotConfigured` when unguarded.
//   The UI must render that as "billing unavailable", never as a
//   fake success.
// — `create_checkout_session` performs a REAL Stripe API call
//   (`POST https://api.stripe.com/v1/checkout/sessions`, form-encoded,
//   basic-auth with the secret key). No mock URL is ever returned.
// — `verify_webhook_signature` implements the Stripe `Stripe-Signature`
//   check (`t=<ts>,v1=<hmac-sha256(payload with "<ts>.<payload>",
//   key=webhook secret)>`) with a timestamp tolerance. It takes the
//   raw body bytes, the header value, and the secret — pure function.
// — Amounts are micros of EUR (1 EUR = 1_000_000 micros) to keep
//   integer arithmetic. Credits map 1:1 to micros for v1.
// — Every credit movement is HASH-CHAINED (added 17.10.2026). The
//   ledger is the money surface, so an edited `credits_micros` that
//   does not match the sum of the chained deltas is a detectable
//   tamper, not a silent theft. `verify_chain` is a pure function over
//   the persisted state; `verify_chain_file` is the I/O wrapper. Four
//   verdicts, and none of them claims more than it checked: `Verified`
//   (linked to genesis), `Truncated` (oldest entries evicted at
//   `MAX_TRANSACTIONS`; the surviving suffix is internally consistent
//   but cannot be linked to genesis), `Unanchored` (a file written
//   before chaining existed; its history is NOT claimed as verified),
//   `Broken` (a link, a hash, the head, or the balance disagrees).
//   A mutation on an `Unanchored` file starts the chain at the next
//   entry rather than fabricating hashes for unverified history.
// — RESERVATIONS (added 17.10.2026). `metering` holds the run's worst
//   case for its duration so a metered run cannot spend past the
//   balance mid-flight, then settles the measured amount and releases
//   the remainder. `consume` remains the single-debit primitive and
//   still exists for callers that settle in one step.

use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::file_lock::FileLock;

pub const BILLING_FILE_NAME: &str = "billing.json";
pub const MAX_TRANSACTIONS: usize = 500;
pub const MAX_REASON_BYTES: usize = 256;
pub const WEBHOOK_TOLERANCE_SECS: i64 = 300;
pub const STRIPE_API_BASE: &str = "https://api.stripe.com";

/// Domain separator for the credit chain's per-entry hash. A credit
/// hash can therefore never collide with an audit-log entry hash or
/// with a provenance hash over the same bytes.
pub const CHAIN_HASH_DOMAIN: &[u8] = b"milo-credits-chain-v1\x00";

/// `prev_hash` of the first chained entry.
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum number of live reservations held at once. The table is
/// bounded so a crashed client that never settles cannot grow the file
/// without limit; the oldest is evicted (and its hold released) past
/// this bound.
pub const MAX_RESERVATIONS: usize = 256;

/// Maximum bytes of a reservation id or run id stored in the ledger.
pub const MAX_RUN_ID_BYTES: usize = 128;

/// Credit plans (v1, fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    Starter,
    Pro,
    Team,
}

impl Plan {
    pub fn id(self) -> &'static str {
        match self {
            Self::Starter => "starter",
            Self::Pro => "pro",
            Self::Team => "team",
        }
    }

    pub fn credits_micros(self) -> i64 {
        match self {
            Self::Starter => 5_000_000,
            Self::Pro => 30_000_000,
            Self::Team => 150_000_000,
        }
    }

    pub fn price_label(self) -> &'static str {
        match self {
            Self::Starter => "€5",
            Self::Pro => "€25",
            Self::Team => "€99",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "starter" => Some(Self::Starter),
            "pro" => Some(Self::Pro),
            "team" => Some(Self::Team),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::Starter, Self::Pro, Self::Team]
    }
}

// ---------------------------------------------------------------------------
// CREDIT TOP-UPS (prepaid balance for metered model usage)
// ---------------------------------------------------------------------------
//
// A credit pack is a ONE-TIME purchase: a base face value plus an exact
// 5% platform fee, both in integer euro-cents — no float rounding, no
// hidden remainder. Credits are granted 1:1 with the BASE face value in
// micros; the fee is the platform margin and is shown in the UI before
// checkout. The checkout uses Stripe `price_data` (integer
// `unit_amount` in cents) so the charged amount is exactly the labeled
// total — no pre-created price id can drift from the label.

/// Platform fee on credit top-ups, in basis points (5.00%).
pub const CREDIT_FEE_BPS: u64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreditPack {
    #[serde(rename = "credits_5")]
    C5,
    #[serde(rename = "credits_10")]
    C10,
    #[serde(rename = "credits_25")]
    C25,
    #[serde(rename = "credits_50")]
    C50,
    #[serde(rename = "credits_100")]
    C100,
}

impl CreditPack {
    pub fn id(self) -> &'static str {
        match self {
            Self::C5 => "credits_5",
            Self::C10 => "credits_10",
            Self::C25 => "credits_25",
            Self::C50 => "credits_50",
            Self::C100 => "credits_100",
        }
    }

    /// Base face value in euro-cents (granted 1:1 as credits).
    pub fn base_cents(self) -> u64 {
        match self {
            Self::C5 => 500,
            Self::C10 => 1_000,
            Self::C25 => 2_500,
            Self::C50 => 5_000,
            Self::C100 => 10_000,
        }
    }

    /// Exact 5% platform fee in euro-cents. Integer math: for every pack
    /// the fee lands on a whole cent (25/50/125/250/500); the ceil-div
    /// only exists so a future odd base can never under-charge.
    pub fn fee_cents(self) -> u64 {
        (self.base_cents() * CREDIT_FEE_BPS).div_ceil(10_000)
    }

    /// Total charged in euro-cents: base + fee.
    pub fn total_cents(self) -> u64 {
        self.base_cents() + self.fee_cents()
    }

    /// Credits granted, in micros of EUR (1 cent = 10_000 micros).
    pub fn credits_micros(self) -> i64 {
        (self.base_cents() * 10_000).cast_signed()
    }

    pub fn base_label(self) -> String {
        format!("€{:.2}", self.base_cents() as f64 / 100.0)
    }

    pub fn fee_label(self) -> String {
        format!("€{:.2}", self.fee_cents() as f64 / 100.0)
    }

    pub fn total_label(self) -> String {
        format!("€{:.2}", self.total_cents() as f64 / 100.0)
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "credits_5" => Some(Self::C5),
            "credits_10" => Some(Self::C10),
            "credits_25" => Some(Self::C25),
            "credits_50" => Some(Self::C50),
            "credits_100" => Some(Self::C100),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::C5, Self::C10, Self::C25, Self::C50, Self::C100]
    }
}

// ============================================================================
// CUSTOM CREDIT TOP-UPS
// ============================================================================
//
// The packs are a convenience, not the product. A customer who wants €37
// of credits must not be told "pick one of five numbers", and a customer
// whose video render cost €23,40 must be able to buy exactly what the
// next one costs instead of over-buying a €100 pack to avoid a second
// checkout.
//
// Everything here is the SAME money path as a pack — same fee in basis
// points, same integer-cent arithmetic, same hosted Stripe checkout,
// same single grant pipeline in `confirm_and_grant`. There is no second
// wallet and no second conversion rule.
//
// THE BOUNDS ARE NOT POLITENESS
// ------------------------------
// A top-up is a pre-payment for work that has not happened. The floor
// keeps Stripe's per-transaction fee from exceeding the margin on a tiny
// purchase; the ceiling keeps one checkout inside a sane single charge.
// Both are refused as errors, never clamped silently: a customer who
// typed 400 and was quietly charged 500 has been overcharged, and a
// customer who typed €40,000 and was quietly charged €500 has been
// undercharged.

/// Smallest custom top-up, in euro-cents.
pub const MIN_TOPUP_CENTS: u64 = 500;

/// Largest custom top-up, in euro-cents.
///
/// €10,000. Well above the largest pack (€100) and below what a single
/// Stripe payment will accept, so the cap is a product decision rather
/// than a provider limit being rediscovered at checkout.
pub const MAX_TOPUP_CENTS: u64 = 1_000_000;

/// The platform fee on a custom top-up. The same rate a pack pays.
pub const TOPUP_FEE_BPS: u64 = CREDIT_FEE_BPS;

/// Refuse an amount outside the bounds.
///
/// A pure function so the UI, the CLI and the server apply the identical
/// rule: a bound checked in one place and not the other is a client that
/// can be talked into an amount the backend would refuse, or worse, one
/// that would accept it.
pub fn validate_topup_cents(cents: u64) -> std::result::Result<(), BillingError> {
    if !(MIN_TOPUP_CENTS..=MAX_TOPUP_CENTS).contains(&cents) {
        return Err(BillingError::InvalidAmount(format!(
            "{cents} cents is outside the top-up range [{MIN_TOPUP_CENTS}, {MAX_TOPUP_CENTS}]"
        )));
    }
    Ok(())
}

/// Exact fee on a custom top-up, in euro-cents.
///
/// `div_ceil`, like `CreditPack::fee_cents`: the company never rounds the
/// fee DOWN on a custom amount, because a custom amount can land on any
/// cent the customer types and an odd one would otherwise be free.
pub fn topup_fee_cents(base_cents: u64) -> u64 {
    base_cents.saturating_mul(TOPUP_FEE_BPS).div_ceil(10_000)
}

/// Total charged for a custom top-up, in euro-cents.
pub fn topup_total_cents(base_cents: u64) -> u64 {
    base_cents.saturating_add(topup_fee_cents(base_cents))
}

/// Credits granted for a custom top-up, in micros of EUR.
///
/// The identical rule a pack uses: one euro-cent is 10,000 credit
/// micros, granted on the BASE value and never on the fee. The fee is
/// platform revenue, not a purchase.
pub fn topup_credits_micros(base_cents: u64) -> i64 {
    base_cents.saturating_mul(10_000).cast_signed()
}

/// Human labels for a custom amount, computed together so a screen can
/// never show a total that belongs to a different number than the base
/// beside it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopupQuote {
    pub base_cents: u64,
    pub fee_cents: u64,
    pub total_cents: u64,
    pub credits_micros: i64,
    pub base_label: String,
    pub fee_label: String,
    pub total_label: String,
    pub credits_label: String,
}

impl TopupQuote {
    /// Quote a custom amount. Pure: writes nothing, reads nothing.
    pub fn of(base_cents: u64) -> std::result::Result<Self, BillingError> {
        validate_topup_cents(base_cents)?;
        let fee_cents = topup_fee_cents(base_cents);
        let credits_micros = topup_credits_micros(base_cents);
        Ok(Self {
            base_cents,
            fee_cents,
            total_cents: base_cents.saturating_add(fee_cents),
            credits_micros,
            base_label: format!("€{:.2}", base_cents as f64 / 100.0),
            fee_label: format!("€{:.2}", fee_cents as f64 / 100.0),
            total_label: format!("€{:.2}", topup_total_cents(base_cents) as f64 / 100.0),
            credits_label: format_credits(credits_micros),
        })
    }
}

/// One past purchase, derived from the ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditPurchase {
    pub at_unix: i64,
    /// Credits granted, micros of EUR.
    pub delta_micros: i64,
    /// Stripe Checkout Session id, the ledger reason minus its prefix.
    pub session_id: String,
    pub label: String,
}

/// Past credit purchases, newest first, derived from the hash chain.
///
/// DERIVED, NOT A SEPARATE TABLE. The purchase history is the ledger's
/// own grant entries carrying the `stripe:<session>` reason — the same
/// records the chain verifies. A second purchase table would be a second
/// answer to "what did this account buy", free to disagree with the
/// balance, and it would need its own reconciliation for a payment that
/// arrived without a matching row.
///
/// What this CANNOT tell you is whether a given purchase was a
/// subscription or a top-up: the `stripe:<id>` reason format predates
/// the distinction, and changing it would invalidate the idempotency
/// check that makes a duplicate webhook harmless. So the history says
/// "purchase" and shows the credits, rather than inventing a category.
pub async fn purchase_history(dir: &Path, limit: usize) -> Vec<CreditPurchase> {
    let limit = limit.clamp(1, 200);
    let st = load_state(dir).await;
    let mut out: Vec<CreditPurchase> = st
        .transactions
        .iter()
        .filter_map(|t| {
            let sid = t.reason.strip_prefix("stripe:")?;
            Some(CreditPurchase {
                at_unix: t.at_unix,
                delta_micros: t.delta_micros,
                session_id: sid.to_string(),
                label: format_credits(t.delta_micros),
            })
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.at_unix));
    out.truncate(limit);
    out
}

/// Display info for one credit pack, computed from the pack itself so
/// label and charge can never disagree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackInfo {
    pub id: String,
    pub base_label: String,
    pub fee_label: String,
    pub total_label: String,
    pub credits_label: String,
    pub credits_micros: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditTx {
    pub at_unix: i64,
    pub delta_micros: i64,
    pub reason: String,
    /// `entry_hash` of the preceding chained entry, or
    /// [`GENESIS_CHAIN_HASH`] for the first. Empty on entries written
    /// before chaining existed (legacy prefix).
    #[serde(default)]
    pub prev_hash: String,
    /// Domain-separated SHA-256 of this entry. Empty on a legacy
    /// prefix entry. Recomputable by [`chain_entry_hash`], which is
    /// what makes the chain verifiable rather than decorative.
    #[serde(default)]
    pub entry_hash: String,
}

impl CreditTx {
    /// Whether this entry participates in the hash chain. A legacy
    /// entry has neither hash and is skipped by [`verify_chain`].
    pub fn is_chained(&self) -> bool {
        !self.entry_hash.is_empty()
    }
}

/// A live hold on the credit balance for one metered run.
///
/// The hold is NOT a debit: `credits_micros` is unchanged while a
/// reservation is open. It reduces the balance available to other
/// runs, which is what stops two concurrent runs from each passing the
/// balance check and together overspending.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditReservation {
    /// Ledger-unique reservation id.
    pub id: String,
    /// The run that owns the hold.
    pub run_id: String,
    /// Held amount, in micros of EUR. Always `> 0`.
    pub amount_micros: i64,
    /// When the hold was taken.
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingState {
    pub plan: String,
    pub credits_micros: i64,
    #[serde(default)]
    pub transactions: Vec<CreditTx>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    pub updated_at_unix: i64,
    /// Live holds, oldest first. `#[serde(default)]` keeps every
    /// pre-reservation `billing.json` loadable without migration.
    #[serde(default)]
    pub reservations: Vec<CreditReservation>,
    /// `entry_hash` of the newest chained entry. Empty means the file
    /// predates chaining (see `ChainVerdict::Unanchored`).
    #[serde(default)]
    pub chain_head: String,
}

impl Default for BillingState {
    fn default() -> Self {
        Self {
            plan: "starter".into(),
            credits_micros: 0,
            transactions: Vec::new(),
            customer_id: None,
            updated_at_unix: 0,
            reservations: Vec::new(),
            chain_head: String::new(),
        }
    }
}

impl BillingState {
    /// Sum of every live hold.
    pub fn reserved_micros(&self) -> i64 {
        self.reservations
            .iter()
            .fold(0i64, |acc, r| acc.saturating_add(r.amount_micros))
    }

    /// Balance a new reservation may draw on: the balance minus every
    /// hold already outstanding. Saturating at zero — a ledger whose
    /// holds exceed its balance is over-committed, and the safe
    /// answer for "may I reserve?" is `0`, never a negative number a
    /// caller might read as headroom.
    pub fn available_micros(&self) -> i64 {
        self.credits_micros
            .saturating_sub(self.reserved_micros())
            .max(0)
    }

    /// The reservation owned by `run_id`, if any.
    pub fn reservation_for(&self, run_id: &str) -> Option<&CreditReservation> {
        self.reservations.iter().find(|r| r.run_id == run_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingStatus {
    pub plan: String,
    pub credits_micros: i64,
    pub credits_label: String,
    pub stripe_configured: bool,
    pub plans: Vec<PlanInfo>,
    /// One-time top-up packs, labels computed from the pack constants.
    pub packs: Vec<PackInfo>,
    /// Platform fee on top-ups in basis points (500 = 5.00%).
    pub fee_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanInfo {
    pub id: String,
    pub price_label: String,
    pub credits_label: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    #[error("billing is not configured (set MILO_STRIPE_SECRET_KEY and MILO_STRIPE_PRICE_<PLAN>)")]
    NotConfigured,
    #[error("unknown plan: {0}")]
    UnknownPlan(String),
    #[error("insufficient credits: have {have}, need {need}")]
    Insufficient { have: i64, need: i64 },
    #[error("invalid amount: {0}")]
    InvalidAmount(String),
    #[error("stripe error: {0}")]
    Stripe(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("invalid webhook signature")]
    BadSignature,
}

fn billing_path(dir: &Path) -> PathBuf {
    dir.join(BILLING_FILE_NAME)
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

/// Stripe private configuration (secret half). Presence-gated.
#[derive(Debug)]
pub struct StripeConfig {
    pub secret_key: String,
}

pub fn stripe_config() -> Option<StripeConfig> {
    non_empty_env("MILO_STRIPE_SECRET_KEY").map(|secret_key| StripeConfig { secret_key })
}

pub fn price_id_for(plan: Plan) -> Option<String> {
    let key = match plan {
        Plan::Starter => "MILO_STRIPE_PRICE_STARTER",
        Plan::Pro => "MILO_STRIPE_PRICE_PRO",
        Plan::Team => "MILO_STRIPE_PRICE_TEAM",
    };
    non_empty_env(key)
}

pub fn credits_label(micros: i64) -> String {
    let euros = micros as f64 / 1_000_000.0;
    format!("{euros:.2} cr")
}

/// Format a credit amount with cent precision, sign included.
///
/// `credits_label` prints a balance for the UI. This prints a signed
/// amount for a ledger line, where the sign is the whole point (a
/// debit must never render as a credit). Kept as one definition so
/// the desktop, the CLI, and the ledger summary cannot drift.
pub fn format_credits(micros: i64) -> String {
    let neg = micros < 0;
    let abs = micros.unsigned_abs();
    // Round to the nearest two decimals, half away from zero.
    //
    // Truncation lost the amount: 5_000 micro printed as "0.00 cr" — a
    // charge of half a cent that reads as no charge at all — and
    // 999_999 micro printed as "0.99 cr" instead of "1.00 cr".
    //
    // The companion `format_credits_exact` shows the exact figure only
    // BELOW 5_000, and 5_000 is precisely where a rounded two-decimal
    // form stops being 0.00. With truncation that boundary was 10_000,
    // so the two functions disagreed about where the readable form
    // starts losing money — and the region between them (5_000 to
    // 9_999) was displayed as a zero charge with no exact figure.
    let rounded = abs + 5_000;
    format!(
        "{}{}.{:02} cr",
        if neg { "-" } else { "" },
        rounded / 1_000_000,
        (rounded % 1_000_000) / 10_000
    )
}

/// Format a micro-USD amount for display, keeping the exact figure
/// when the two-decimal form would hide it.
///
/// Two decimals of a credit is 0.01 USD, and a metered run routinely
/// costs less than that: a reply priced in micro-USD per million
/// tokens lands in the low hundreds of micro. "spent 0.00 cr" next to
/// a balance that just dropped reads like the money was not taken -
/// and in a list of charges, a charge of 0.00 cr reads like a broken
/// charge rather than a small one.
///
/// So: the readable form, and the exact micro figure beside it ONLY
/// when the readable form would round the amount away. A charge of
/// 1.50 cr still reads "1.50 cr" and nothing else.
pub fn format_credits_exact(micros: i64) -> String {
    let rounded = format_credits(micros);
    if micros != 0 && micros.abs() < 5_000 {
        return format!("{rounded} ({} micro)", micros.abs());
    }
    rounded
}

/// Append one credit movement and extend the hash chain.
///
/// Every credit movement in the crate goes through here — grants,
/// Stripe confirmations, metered settlements, manual debits. There is
/// exactly one place where `credits_micros` and `transactions` are
/// changed together, which is what makes the balance reconciliation in
/// `verify_chain` hold by construction rather than by convention.
///
/// Chaining onto an `Unanchored` ledger starts the chain at genesis
/// for THIS entry. Legacy entries keep empty hashes: inventing hashes
/// for history that was never covered would produce a chain that
/// verifies and proves nothing.
fn push_tx(state: &mut BillingState, delta: i64, reason: &str) {
    let mut r = reason.to_string();
    if r.len() > MAX_REASON_BYTES {
        // BUGFIX: byte-truncation panics on non-char-boundaries
        // (non-ASCII reasons). Back off to a boundary. (UNVERIFIED.)
        let mut cut = MAX_REASON_BYTES;
        while cut > 0 && !r.is_char_boundary(cut) {
            cut -= 1;
        }
        r.truncate(cut);
    }
    let at_unix = chrono::Utc::now().timestamp();
    // The tail is the chain head. On an unanchored ledger the tail is
    // an empty hash, so a legacy predecessor falls back to genesis.
    let prev_hash = state
        .transactions
        .last()
        .map(|t| t.entry_hash.clone())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| GENESIS_CHAIN_HASH.to_string());
    let entry_hash = chain_entry_hash(at_unix, delta, &r, &prev_hash);
    state.transactions.push(CreditTx {
        at_unix,
        delta_micros: delta,
        reason: r,
        prev_hash,
        entry_hash,
    });
    state.chain_head = state
        .transactions
        .last()
        .map(|t| t.entry_hash.clone())
        .unwrap_or_default();
    while state.transactions.len() > MAX_TRANSACTIONS {
        state.transactions.remove(0);
    }
}

async fn load_state(dir: &Path) -> BillingState {
    let path = billing_path(dir);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return BillingState::default();
    };
    if raw.len() > 256 * 1024 {
        return BillingState::default();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// Read the persisted ledger without mutating it.
///
/// Public because a settlement must read the post-debit balance BACK
/// from the ledger rather than computing it locally: if the two
/// disagree, the ledger is authoritative and the caller needs to see
/// that. A missing or unreadable file yields the default state, which
/// is the same fail-closed zero balance the mutation paths see.
pub async fn read_state(dir: &Path) -> BillingState {
    load_state(dir).await
}

async fn save_state(dir: &Path, state: &BillingState) -> Result<()> {
    let raw = serde_json::to_vec_pretty(state)?;
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| anyhow!("create dir: {e}"))?;
    // BUGFIX: atomic publish (tmp + rename). A direct write could leave
    // a torn billing.json on crash/power loss; the loader defaults a
    // corrupt file to zero balance (visible credit loss). Same pattern
    // as scheduler persistence. (UNVERIFIED.)
    let path = billing_path(dir);
    let tmp = path.with_extension("json.tmp");
    tokio::fs::write(&tmp, &raw)
        .await
        .map_err(|e| anyhow!("write billing tmp: {e}"))?;
    tokio::fs::rename(&tmp, &path)
        .await
        .map_err(|e| anyhow!("publish billing file: {e}"))?;
    Ok(())
}

/// Process-wide mutation lock for the billing file. All read-modify-
/// write cycles (`grant`, `consume`, `confirm_and_grant`) hold it, so
/// concurrent confirmations cannot double-grant and concurrent spends
/// cannot overspend past the balance check. Billing calls are rare;
/// a single global lock has no measurable contention. (UNVERIFIED.)
fn mutation_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// The lock that guards the ledger against a SECOND PROCESS.
///
/// The in-process mutex above serialises THIS process. It cannot see
/// another one, and a second process is not exotic here: a `milo` run
/// in a terminal and the desktop app share one ledger, and two `milo`
/// runs can overlap.
///
/// That was MEASURED, not assumed. Two metered runs started at the
/// same time produced:
///
/// ```text
/// run1: credits: settlement failed: credit ledger: invalid amount:
///       run 'cli-16680-...' holds no reservation
/// ```
///
/// Run one's hold was gone: run two's save had overwritten the ledger
/// state that held it. Run one had consumed tokens and left NO charge
/// record at all. A money record lost to a race is exactly what this
/// subsystem exists to prevent, so the race is closed here rather than
/// documented away.
///
/// The lock is taken in addition to the mutex, never instead of it:
/// the mutex is the cheap in-process fast path, the file lock is what
/// the other process can see.
async fn ledger_lock(dir: &Path) -> Result<FileLock, BillingError> {
    FileLock::acquire(&crate::file_lock::lock_path(dir, "billing"))
        .await
        .map_err(|e| BillingError::Storage(format!("ledger lock: {e:#}")))
}

pub async fn status(dir: &Path) -> BillingStatus {
    let st = load_state(dir).await;
    let configured = stripe_config().is_some();
    BillingStatus {
        plan: st.plan,
        credits_micros: st.credits_micros,
        credits_label: credits_label(st.credits_micros),
        stripe_configured: configured,
        plans: Plan::all()
            .iter()
            .map(|p| PlanInfo {
                id: p.id().into(),
                price_label: p.price_label().into(),
                credits_label: credits_label(p.credits_micros()),
            })
            .collect(),
        packs: CreditPack::all()
            .iter()
            .map(|p| PackInfo {
                id: p.id().into(),
                base_label: p.base_label(),
                fee_label: p.fee_label(),
                total_label: p.total_label(),
                credits_label: credits_label(p.credits_micros()),
                credits_micros: p.credits_micros(),
            })
            .collect(),
        fee_bps: CREDIT_FEE_BPS,
    }
}

/// Grants credits (Stripe webhook / operator path). Requires a
/// non-empty reason; negative grants are rejected.
pub async fn grant(dir: &Path, amount_micros: i64, reason: &str) -> Result<BillingState> {
    // BUGFIX: serialize mutations (see `mutation_lock`). (UNVERIFIED.)
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    apply_grant(dir, amount_micros, reason).await
}

/// Grant implementation; caller must hold `mutation_lock`.
async fn apply_grant(dir: &Path, amount_micros: i64, reason: &str) -> Result<BillingState> {
    if amount_micros <= 0 || amount_micros > 1_000_000_000_000 {
        return Err(anyhow!("invalid grant amount"));
    }
    if reason.trim().is_empty() {
        return Err(anyhow!("grant requires a reason"));
    }
    let mut st = load_state(dir).await;
    st.credits_micros = st.credits_micros.saturating_add(amount_micros);
    st.updated_at_unix = chrono::Utc::now().timestamp();
    push_tx(&mut st, amount_micros, reason);
    save_state(dir, &st).await?;
    Ok(st)
}

/// Consumes credits for an ad-hoc, non-run debit. Fail-closed on
/// insufficient balance — the caller must surface the error and stop.
///
/// ## THIS IS NOT THE RUN PATH
///
/// A workspace-mutating run must NOT call this. Runs go through
/// [`crate::metering::MeteringGate::open`] / `MeterLease::settle`,
/// which hold the worst case *before* the first billable call and
/// settle against that hold afterwards. The difference is not
/// stylistic: a settlement-time check like this one discovers an empty
/// balance after the provider's money is already spent, and the caller
/// is then forced to choose between abandoning the user's work and
/// letting the balance go negative. `consume` exists for the cases
/// that genuinely have no run around them — a manual spend, an
/// administrative adjustment, a non-run feature charge.
///
/// The check is against the AVAILABLE balance (balance minus live
/// holds), not the raw balance. Without that, a single-debit caller
/// could take credits another run is holding for its worst case, and
/// the metered run would then settle into a negative balance.
///
/// Idempotent on `reason`: a repeated call with the same reason is a
/// no-op returning the current state, so a retry after a crash between
/// "debit" and "reply" cannot double-charge.
pub async fn consume(
    dir: &Path,
    amount_micros: i64,
    reason: &str,
) -> std::result::Result<BillingState, BillingError> {
    if amount_micros <= 0 || amount_micros > 1_000_000_000_000 {
        return Err(BillingError::InvalidAmount(format!("{amount_micros}")));
    }
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err(BillingError::InvalidAmount("reason required".into()));
    }
    // BUGFIX: serialize mutations (see `mutation_lock`): without the
    // lock, two concurrent spends could both pass the balance check
    // and overspend. (UNVERIFIED.)
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let mut st = load_state(dir).await;
    if st.transactions.iter().any(|t| t.reason == reason) {
        return Ok(st);
    }
    let available = st.available_micros();
    if available < amount_micros {
        return Err(BillingError::Insufficient {
            have: available,
            need: amount_micros,
        });
    }
    st.credits_micros -= amount_micros;
    st.updated_at_unix = chrono::Utc::now().timestamp();
    push_tx(&mut st, -amount_micros, reason);
    save_state(dir, &st)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    Ok(st)
}

// ============================================================================
// RESERVATIONS — the hold/settle/release cycle used by `metering`
// ============================================================================
//
// Why a two-phase cycle instead of one debit at the end:
//
//   The balance check at settlement time is not a budget. A run that
//   discovers at minute 40 that it has no credits has already spent
//   the provider's money, and the correct response to that fact is to
//   finish the run and record the debt, not to abort — which would
//   leave the user with neither the work nor the money. So the
//   guarantee has to come BEFORE the spend: reserve the worst case
//   up front (fail-closed if it does not fit), then settle the
//   measured amount and release the difference.
//
// Invariants, each enforced below:
//   * a reservation never changes `credits_micros`;
//   * `available_micros()` counts holds, so two concurrent runs
//     cannot both reserve the same credits;
//   * settlement debits at most the hold (a cost above the hold is
//     capped and reported, never an unbacked negative balance);
//   * every hold is keyed by `run_id`, so settle/release are
//     idempotent and order-independent;
//   * `reap_stale_reservations` is the crash reaper, so a client that
//     dies mid-run cannot freeze the user's balance forever.

/// Validate a caller-supplied run id and return it trimmed.
///
/// Control characters would end up in a transaction reason, which is a
/// terminal-visible and log-visible string; rejecting them here keeps
/// the ledger free of escape sequences and split lines.
fn validated_run_id(run_id: &str) -> std::result::Result<String, BillingError> {
    let r = run_id.trim();
    if r.is_empty() {
        return Err(BillingError::InvalidAmount("run id required".into()));
    }
    if r.len() > MAX_RUN_ID_BYTES {
        return Err(BillingError::InvalidAmount(format!(
            "run id exceeds {MAX_RUN_ID_BYTES} bytes"
        )));
    }
    if r.chars().any(char::is_control) {
        return Err(BillingError::InvalidAmount(
            "run id contains control characters".into(),
        ));
    }
    Ok(r.to_string())
}

/// Take a hold on `amount_micros` for `run_id`.
///
/// Fail-closed: an insufficient AVAILABLE balance returns
/// [`BillingError::Insufficient`] having written nothing. The hold is
/// not a transaction and creates no ledger entry, so a refused
/// reservation leaves the file byte-identical.
///
/// Re-reserving for a `run_id` that already holds is refused rather
/// than silently doubling the hold: the caller is a bug, and a
/// doubled hold would freeze credits that no settlement will release.
pub async fn reserve(
    dir: &Path,
    run_id: &str,
    amount_micros: i64,
) -> std::result::Result<BillingState, BillingError> {
    let run_id = validated_run_id(run_id)?;
    if amount_micros <= 0 || amount_micros > 1_000_000_000_000 {
        return Err(BillingError::InvalidAmount(format!("{amount_micros}")));
    }
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let mut st = load_state(dir).await;
    if st.reservation_for(&run_id).is_some() {
        return Err(BillingError::InvalidAmount(format!(
            "run '{run_id}' already holds a reservation"
        )));
    }
    let available = st.available_micros();
    if available < amount_micros {
        return Err(BillingError::Insufficient {
            have: available,
            need: amount_micros,
        });
    }
    st.reservations.push(CreditReservation {
        id: reservation_id(&run_id),
        run_id,
        amount_micros,
        at_unix: chrono::Utc::now().timestamp(),
    });
    // Bound the table. The oldest hold is evicted, NOT released: the
    // caller must settle or release it. Evicting silently would let a
    // runaway client inflate the table and starve every other run.
    while st.reservations.len() > MAX_RESERVATIONS {
        st.reservations.remove(0);
    }
    st.updated_at_unix = chrono::Utc::now().timestamp();
    save_state(dir, &st)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    Ok(st)
}

/// Settle `run_id`'s hold at `amount_micros` and release the rest.
///
/// Returns the post-settlement state. Idempotent: settling a run that
/// already settled returns the state unchanged and writes nothing, so
/// a retried settlement cannot double-charge.
///
/// `amount_micros` is clamped to the hold. A measured cost above the
/// reserved worst case means the cap that produced the reservation was
/// too low — that is an operator-visible misconfiguration, and the
/// honest handling is to charge the worst case the user agreed to and
/// report `capped`, not to mint an unbacked negative balance.
pub async fn settle_reservation(
    dir: &Path,
    run_id: &str,
    amount_micros: i64,
    reason: &str,
) -> std::result::Result<BillingState, BillingError> {
    let run_id = validated_run_id(run_id)?;
    if amount_micros < 0 {
        return Err(BillingError::InvalidAmount(format!("{amount_micros}")));
    }
    if reason.trim().is_empty() {
        return Err(BillingError::InvalidAmount("reason required".into()));
    }
    let reason: String = reason.chars().take(MAX_REASON_BYTES).collect();
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let mut st = load_state(dir).await;
    // Idempotency: the settlement reason embeds the run id, so a
    // second settle is detected by the same rule `consume` uses.
    if st.transactions.iter().any(|t| t.reason == reason) {
        return Ok(st);
    }
    let Some(pos) = st.reservations.iter().position(|r| r.run_id == run_id) else {
        // No hold. Either the run was never metered (free tier) or it
        // already released. Both are legitimate no-ops for the caller
        // that treats settlement as advisory — but the caller must
        // know the credits were NOT taken, so this is an error rather
        // than a silent `Ok`.
        return Err(BillingError::InvalidAmount(format!(
            "run '{run_id}' holds no reservation"
        )));
    };
    let held = st.reservations[pos].amount_micros;
    let charge = amount_micros.min(held);
    st.reservations.remove(pos);
    st.updated_at_unix = chrono::Utc::now().timestamp();
    if charge > 0 {
        st.credits_micros = st.credits_micros.saturating_sub(charge);
        push_tx(&mut st, -charge, &reason);
    }
    save_state(dir, &st)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    Ok(st)
}

/// Release `run_id`'s hold in full without charging anything.
///
/// The abort path: a run that crashed, was cancelled, or never made a
/// billable call must give the credits back. Idempotent in the sense
/// that a second call finds no hold and returns the state unchanged -
/// no error, because releasing an already-released hold is the
/// expected outcome of a retry.
pub async fn release_reservation(
    dir: &Path,
    run_id: &str,
) -> std::result::Result<BillingState, BillingError> {
    let run_id = validated_run_id(run_id)?;
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let mut st = load_state(dir).await;
    let Some(pos) = st.reservations.iter().position(|r| r.run_id == run_id) else {
        return Ok(st);
    };
    st.reservations.remove(pos);
    st.updated_at_unix = chrono::Utc::now().timestamp();
    save_state(dir, &st)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    Ok(st)
}

/// Release every hold older than `older_than_secs`. Returns what was
/// released.
///
/// The crash reaper. A client that dies between `reserve` and
/// `settle` — power loss, `kill -9`, a panic that escapes — leaves a
/// hold nothing will ever release. Without a reaper, one such event
/// silently and permanently reduces the user's spendable balance, and
/// the ledger would look correct while being wrong.
///
/// `older_than_secs <= 0` releases nothing: a zero TTL would release
/// every hold on every call and hand the same credits to two runs.
pub async fn reap_stale_reservations(
    dir: &Path,
    older_than_secs: i64,
) -> std::result::Result<Vec<CreditReservation>, BillingError> {
    if older_than_secs <= 0 {
        return Ok(Vec::new());
    }
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let mut st = load_state(dir).await;
    let cutoff = chrono::Utc::now()
        .timestamp()
        .saturating_sub(older_than_secs);
    // Capture the stale set BEFORE the retain: after the retain the
    // table no longer contains them.
    let stale: Vec<CreditReservation> = st
        .reservations
        .iter()
        .filter(|r| r.at_unix <= cutoff)
        .cloned()
        .collect();
    if stale.is_empty() {
        return Ok(Vec::new());
    }
    st.reservations.retain(|r| r.at_unix > cutoff);
    st.updated_at_unix = chrono::Utc::now().timestamp();
    save_state(dir, &st)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    Ok(stale)
}

/// Deterministic reservation id for a run.
///
/// Derived from the run id rather than randomly generated so a retry
/// of the same run produces the same id — the ledger stays readable
/// and a duplicate is visible as a duplicate instead of hiding behind
/// a fresh uuid.
#[expect(
    clippy::string_slice,
    reason = "the hash is hex, so byte 16 is a char boundary"
)]
fn reservation_id(run_id: &str) -> String {
    let h = chain_entry_hash(0, 0, run_id, GENESIS_CHAIN_HASH);
    format!("res_{}", &h[..16])
}

/// A created Stripe Checkout Session (hosted URL + id for later
/// confirmation). Both come from the live Stripe API — never mocked.
#[derive(Debug, Clone)]
pub struct CheckoutSession {
    pub id: String,
    pub url: String,
}

/// Shared session POST + response validation. Both the subscription
/// path (pre-created price id) and the credit-pack path (`price_data`)
/// funnel through here, so the URL/id checks exist exactly once.
async fn post_checkout_session(
    cfg: &StripeConfig,
    form: Vec<(String, String)>,
) -> std::result::Result<CheckoutSession, BillingError> {
    #[derive(Deserialize)]
    struct SessionOut {
        #[serde(default)]
        id: String,
        #[serde(default)]
        url: Option<String>,
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| BillingError::Network(format!("{e:#}")))?;
    let resp = client
        .post(format!("{STRIPE_API_BASE}/v1/checkout/sessions"))
        .basic_auth(cfg.secret_key.clone(), Some(""))
        .form(&form)
        .send()
        .await
        .map_err(|e| BillingError::Network(format!("{e:#}")))?;
    if !resp.status().is_success() {
        let code = resp.status();
        return Err(BillingError::Stripe(format!("checkout session: {code}")));
    }
    let out: SessionOut = resp
        .json()
        .await
        .map_err(|e| BillingError::Stripe(format!("{e:#}")))?;
    let url = out
        .url
        .filter(|u| u.starts_with("https://"))
        .ok_or_else(|| BillingError::Stripe("missing session url".into()))?;
    if !out.id.starts_with("cs_") || out.id.len() > 128 {
        return Err(BillingError::Stripe("missing session id".into()));
    }
    Ok(CheckoutSession { id: out.id, url })
}

/// Creates a real Stripe Checkout Session for `plan` and returns the
/// hosted `url` plus the session `id`. Requires `MILO_STRIPE_SECRET_KEY` +
/// `MILO_STRIPE_PRICE_<PLAN>` + a success/cancel URL pair
/// (`MILO_BILLING_SUCCESS_URL` / `MILO_BILLING_CANCEL_URL`, falling
/// back to loopback). The caller opens the URL in the system browser.
pub async fn create_checkout_session(
    plan: Plan,
    customer_email: Option<&str>,
) -> std::result::Result<CheckoutSession, BillingError> {
    let cfg = stripe_config().ok_or(BillingError::NotConfigured)?;
    let price = price_id_for(plan).ok_or(BillingError::NotConfigured)?;
    let success_url = non_empty_env("MILO_BILLING_SUCCESS_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/success".into());
    let cancel_url = non_empty_env("MILO_BILLING_CANCEL_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/cancel".into());
    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "subscription".into()),
        ("line_items[0][price]".into(), price),
        ("line_items[0][quantity]".into(), "1".into()),
        ("success_url".into(), success_url),
        ("cancel_url".into(), cancel_url),
        ("metadata[plan]".into(), plan.id().into()),
    ];
    if let Some(email) = customer_email {
        let e = email.trim().to_string();
        if !e.is_empty() && e.len() <= super::identity::MAX_EMAIL_BYTES {
            form.push(("customer_email".into(), e));
        }
    }
    post_checkout_session(&cfg, form).await
}

/// Creates a real one-time Stripe Checkout Session for a credit pack.
/// Uses inline `price_data` with the pack's exact integer cent total
/// (base + 5% fee) so the charge can never drift from the labeled
/// price. Requires only `MILO_STRIPE_SECRET_KEY` (no pre-created
/// price id): top-ups must stay self-contained.
pub async fn create_pack_checkout_session(
    pack: CreditPack,
    customer_email: Option<&str>,
) -> std::result::Result<CheckoutSession, BillingError> {
    let cfg = stripe_config().ok_or(BillingError::NotConfigured)?;
    let success_url = non_empty_env("MILO_BILLING_SUCCESS_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/success".into());
    let cancel_url = non_empty_env("MILO_BILLING_CANCEL_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/cancel".into());
    let product_name = format!(
        "Milo credits {} (incl. {} platform fee)",
        pack.base_label(),
        pack.fee_label()
    );
    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("line_items[0][price_data][currency]".into(), "eur".into()),
        (
            "line_items[0][price_data][product_data][name]".into(),
            product_name,
        ),
        (
            "line_items[0][price_data][unit_amount]".into(),
            pack.total_cents().to_string(),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("success_url".into(), success_url),
        ("cancel_url".into(), cancel_url),
        ("metadata[pack]".into(), pack.id().into()),
        (
            "metadata[credits_micros]".into(),
            pack.credits_micros().to_string(),
        ),
    ];
    if let Some(email) = customer_email {
        let e = email.trim().to_string();
        if !e.is_empty() && e.len() <= super::identity::MAX_EMAIL_BYTES {
            form.push(("customer_email".into(), e));
        }
    }
    post_checkout_session(&cfg, form).await
}

/// Creates a real one-time Stripe Checkout Session for a CUSTOM credit
/// amount.
///
/// Same integration as a pack, same hosted flow, same `price_data`
/// inline pricing so the charge can never drift from the label: the
/// `unit_amount` sent here is `topup_total_cents(base_cents)`, which is
/// the number `TopupQuote` showed the customer.
///
/// The amount is validated here, on the server, from the caller's value.
/// It is never taken from the UI's word and never from a session id.
///
/// `metadata.topup_base_cents` is the base the customer bought, and
/// `confirm_and_grant` recomputes the total from it and cross-checks it
/// against what Stripe says was actually charged. A mismatch refuses the
/// grant rather than paying out an amount nobody verified.
pub async fn create_credit_topup_checkout_session(
    base_cents: u64,
    customer_email: Option<&str>,
) -> std::result::Result<CheckoutSession, BillingError> {
    let cfg = stripe_config().ok_or(BillingError::NotConfigured)?;
    let quote = TopupQuote::of(base_cents)?;
    let success_url = non_empty_env("MILO_BILLING_SUCCESS_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/success".into());
    let cancel_url = non_empty_env("MILO_BILLING_CANCEL_URL")
        .unwrap_or_else(|| "http://127.0.0.1:17123/billing/cancel".into());
    let product_name = format!(
        "Milo Credits {} (incl. {} platform fee)",
        quote.base_label, quote.fee_label
    );
    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("line_items[0][price_data][currency]".into(), "eur".into()),
        (
            "line_items[0][price_data][product_data][name]".into(),
            product_name,
        ),
        (
            "line_items[0][price_data][unit_amount]".into(),
            quote.total_cents.to_string(),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("success_url".into(), success_url),
        ("cancel_url".into(), cancel_url),
        (
            "metadata[topup_base_cents]".into(),
            quote.base_cents.to_string(),
        ),
        (
            "metadata[credits_micros]".into(),
            quote.credits_micros.to_string(),
        ),
    ];
    if let Some(email) = customer_email {
        let e = email.trim().to_string();
        if !e.is_empty() && e.len() <= super::identity::MAX_EMAIL_BYTES {
            form.push(("customer_email".into(), e));
        }
    }
    post_checkout_session(&cfg, form).await
}

/// Confirms a Checkout Session against the live Stripe API and, when
/// `payment_status` is `paid`, grants the plan credits exactly once
/// (idempotent on the `stripe:<session_id>` reason). Webhook-less
/// local close of the payment loop: no server, no polling, no fake
/// credits — the user explicitly triggers the check after paying.
pub async fn confirm_and_grant(
    dir: &Path,
    session_id: &str,
) -> std::result::Result<BillingState, BillingError> {
    #[derive(Deserialize, Default)]
    struct Meta {
        #[serde(default)]
        plan: String,
        #[serde(default)]
        pack: String,
        #[serde(default)]
        credits_micros: String,
        #[serde(default)]
        topup_base_cents: String,
    }
    let id = session_id.trim().to_string();
    if !id.starts_with("cs_")
        || id.len() > 128
        || id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(BillingError::Stripe("invalid session id".into()));
    }
    let cfg = stripe_config().ok_or(BillingError::NotConfigured)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| BillingError::Network(format!("{e:#}")))?;
    let resp = client
        .get(format!("{STRIPE_API_BASE}/v1/checkout/sessions/{id}"))
        .basic_auth(cfg.secret_key, Some(""))
        .send()
        .await
        .map_err(|e| BillingError::Network(format!("{e:#}")))?;
    if !resp.status().is_success() {
        return Err(BillingError::Stripe(format!(
            "session retrieve: {}",
            resp.status()
        )));
    }
    #[derive(Deserialize)]
    struct Session {
        #[serde(default)]
        payment_status: String,
        #[serde(default)]
        metadata: Meta,
        /// What Stripe says was actually charged, in the smallest unit
        /// of the currency. Present because for a custom top-up this is
        /// the figure the grant is checked AGAINST — metadata is what we
        /// sent, this is what the customer was charged, and the two
        /// agreeing is the whole point.
        #[serde(default)]
        amount_total: Option<i64>,
    }
    let s: Session = resp
        .json()
        .await
        .map_err(|e| BillingError::Stripe(format!("{e:#}")))?;
    if s.payment_status != "paid" {
        return Err(BillingError::Stripe("payment not completed".into()));
    }
    // Three close paths, one grant pipeline:
    //  * subscription (metadata.plan) ↏ plan credits + plan label;
    //  * credit pack (metadata.pack) ↏ the PACK's own credits (the
    //    metadata amount is only cross-checked, never trusted as the
    //    source of truth — a mismatched pair is refused, not paid out);
    //  * custom top-up (metadata.topup_base_cents) ↏ credits derived
    //    from the amount STRIPE SAYS was charged, cross-checked against
    //    the metadata and against the recomputed total.
    let reason = format!("stripe:{id}");
    let (grant_micros, set_plan): (i64, Option<&'static str>) =
        if let Some(plan) = Plan::parse(&s.metadata.plan) {
            (plan.credits_micros(), Some(plan.id()))
        } else if let Some(pack) = CreditPack::parse(&s.metadata.pack) {
            let claimed = s.metadata.credits_micros.trim().parse::<i64>().ok();
            if let Some(c) = claimed {
                if c != pack.credits_micros() {
                    return Err(BillingError::Stripe(
                        "credit metadata does not match the pack".into(),
                    ));
                }
            }
            (pack.credits_micros(), None)
        } else if !s.metadata.topup_base_cents.trim().is_empty() {
            let base = s
                .metadata
                .topup_base_cents
                .trim()
                .parse::<u64>()
                .map_err(|_| BillingError::Stripe("malformed topup amount".into()))?;
            let quote = TopupQuote::of(base)
                .map_err(|e| BillingError::Stripe(format!("topup refused: {e}")))?;
            // What we SENT must equal what we PROMISED on screen.
            if let Ok(claimed) = s.metadata.credits_micros.trim().parse::<i64>() {
                if claimed != quote.credits_micros {
                    return Err(BillingError::Stripe(
                        "topup metadata does not match the quoted credits".into(),
                    ));
                }
            }
            // What Stripe says was charged must equal the recomputed
            // total. Without this the grant would trust a metadata
            // field, and a session created for a different amount would
            // pay out the amount its metadata claims.
            match s.amount_total {
                Some(total) if total == quote.total_cents.cast_signed() => {}
                Some(total) => {
                    return Err(BillingError::Stripe(format!(
                        "charged total {total} does not match the quoted {}",
                        quote.total_cents
                    )))
                }
                None => {
                    // An absent figure is not permission to guess. A
                    // top-up paid out on metadata alone is exactly the
                    // "credits issued for an unverified payment" this
                    // ledger exists to prevent.
                    return Err(BillingError::Stripe(
                        "session carries no amount_total; refusing to grant credits".into(),
                    ));
                }
            }
            (quote.credits_micros, None)
        } else {
            return Err(BillingError::Stripe("plan metadata missing".into()));
        };
    // BUGFIX: the idempotency re-check and the grant must be atomic
    // (see `mutation_lock`). The Stripe retrieve above stays outside
    // the lock (network I/O must never hold it). `apply_grant`
    // re-validates amount/reason; both hold by construction here.
    // (UNVERIFIED.)
    let _guard = mutation_lock().lock().await;
    let _file_guard = ledger_lock(dir).await?;
    let st = load_state(dir).await;
    if st.transactions.iter().any(|t| t.reason == reason) {
        return Ok(st);
    }
    let mut st = apply_grant(dir, grant_micros, &reason)
        .await
        .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    if let Some(plan_id) = set_plan {
        st.plan = plan_id.into();
        save_state(dir, &st)
            .await
            .map_err(|e| BillingError::Storage(format!("{e:#}")))?;
    }
    Ok(st)
}

/// Verifies a Stripe `Stripe-Signature` header over the raw webhook
/// body. Pure function (no I/O).
pub fn verify_webhook_signature(body: &[u8], header: &str, secret: &str, now_unix: i64) -> bool {
    // Header shape: `t=1492774577,v1=abc...,v0=...` (v1 is current).
    let mut ts: Option<i64> = None;
    let mut sigs: Vec<&str> = Vec::new();
    for part in header.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("t=") {
            ts = v.parse().ok();
        } else if let Some(v) = p.strip_prefix("v1=") {
            sigs.push(v);
        }
    }
    let (Some(ts), false) = (ts, sigs.is_empty()) else {
        return false;
    };
    if now_unix.abs_diff(ts) > WEBHOOK_TOLERANCE_SECS.unsigned_abs() {
        return false;
    }
    if secret.is_empty() || body.len() > 1024 * 1024 {
        return false;
    }
    let signed = format!("{ts}.{}", String::from_utf8_lossy(body));
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(signed.as_bytes());
    let expected = hex_bytes(mac.finalize().into_bytes());
    sigs.iter()
        .any(|s| constant_eq(s.as_bytes(), expected.as_slice()))
}

fn hex_bytes(bytes: impl AsRef<[u8]>) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.as_ref().len() * 2);
    for b in bytes.as_ref() {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0xf) as usize]);
    }
    out
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ============================================================================
// HASH-CHAINED CREDIT LEDGER
// ============================================================================
//
// The credit balance is the one number in this product that a user can
// lose real money over. A JSON file whose only integrity check is "does
// it parse" is not enough: hand-editing `credits_micros` from 0 to
// 500_000_000 is a one-line change with no trace. The chain makes that
// edit detectable, because the balance is proven against the deltas
// and each delta is proven against its predecessor's hash.
//
// Canonical byte encoding of one entry (all integers little-endian,
// strings length-prefixed). The encoding is part of the contract:
// changing it invalidates every existing ledger, so it is versioned
// in the domain string.
//
//     CHAIN_HASH_DOMAIN
//     || b"|at|"      || at_unix      (i64 LE)
//     || b"|delta|"   || delta_micros (i64 LE)
//     || b"|reason|"  || reason.len() (u64 LE) || reason bytes
//     || b"|prev|"    || prev_hash.len()(u64 LE) || prev_hash bytes

/// Domain-separated SHA-256 over one credit entry. Pure and
/// deterministic: the same entry always hashes the same way on every
/// platform, which is what makes the chain portable.
pub fn chain_entry_hash(at_unix: i64, delta_micros: i64, reason: &str, prev_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(CHAIN_HASH_DOMAIN);
    h.update(b"|at|");
    h.update(at_unix.to_le_bytes());
    h.update(b"|delta|");
    h.update(delta_micros.to_le_bytes());
    h.update(b"|reason|");
    h.update((reason.len() as u64).to_le_bytes());
    h.update(reason.as_bytes());
    h.update(b"|prev|");
    h.update((prev_hash.len() as u64).to_le_bytes());
    h.update(prev_hash.as_bytes());
    hex_lower(&h.finalize())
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

/// The integrity verdict for a persisted credit ledger.
///
/// Deliberately four-valued. A two-valued `bool` would have to report
/// `true` for a truncated or legacy ledger, which is exactly the kind
/// of quiet over-claim this repository treats as a defect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ChainVerdict {
    /// Every entry from genesis is chained, every hash recomputes, the
    /// head matches, and the balance equals the sum of the deltas.
    Verified {
        /// Number of entries that were chained and checked.
        chained: usize,
        /// Head hash of the chain.
        head: String,
    },
    /// Oldest entries were evicted at [`MAX_TRANSACTIONS`], so the
    /// surviving suffix cannot be linked back to genesis. Every
    /// surviving entry is internally consistent.
    Truncated {
        /// Number of surviving entries that were chained and checked.
        chained: usize,
        /// `at_unix` of the oldest surviving chained entry. Entries
        /// before it are gone, not merely unverified.
        root_at_unix: i64,
        /// Head hash of the surviving chain.
        head: String,
    },
    /// The file was written before chaining existed. Its history is
    /// explicitly NOT claimed as verified; the chain starts at the
    /// next mutation.
    Unanchored {
        /// Number of pre-chain entries.
        legacy_entries: usize,
    },
    /// Tampering or corruption. `at_seq`/`reason` locate it.
    Broken {
        /// `at_unix` of the offending entry, or 0 for a state-level
        /// disagreement (head or balance).
        at_unix: i64,
        /// Machine-stable reason code.
        reason: String,
    },
}

impl ChainVerdict {
    /// Whether the ledger is byte-for-byte verifiable from genesis.
    /// `Truncated` is deliberately `false`: the suffix is consistent
    /// but its link to genesis is gone.
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    /// Whether tampering was detected.
    pub fn is_broken(&self) -> bool {
        matches!(self, Self::Broken { .. })
    }

    /// One-line render for logs and CLI output.
    pub fn render(&self) -> String {
        match self {
            Self::Verified { chained, head } => {
                format!("credits: chain verified ({chained} entries, head {head})")
            }
            Self::Truncated {
                chained,
                root_at_unix,
                head,
            } => format!(
                "credits: chain truncated at max_transactions ({chained} surviving entries from {root_at_unix}, head {head})"
            ),
            Self::Unanchored { legacy_entries } => format!(
                "credits: chain unanchored ({legacy_entries} pre-chaining entr(y|ies)); next mutation starts the chain"
            ),
            Self::Broken { at_unix, reason } => {
                format!("credits: CHAIN BROKEN at {at_unix} - {reason}")
            }
        }
    }
}

/// `Display` is the short, sentence-level form. It deliberately omits
/// the `credits:` prefix [`ChainVerdict::render`] carries, because a
/// `Display` impl appears *inside* a larger message
/// (`MeterError::Chain(..)` ↏ `"metering: credit ledger integrity: …"`
///). Prefixing again would read as a stutter.
impl std::fmt::Display for ChainVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verified { chained, head } => {
                write!(f, "verified ({chained} entries, head {head})")
            }
            Self::Truncated {
                chained,
                root_at_unix,
                head,
            } => write!(
                f,
                "truncated at max_transactions ({chained} surviving entries from {root_at_unix}, head {head})"
            ),
            Self::Unanchored { legacy_entries } => write!(
                f,
                "unanchored ({legacy_entries} pre-chaining entr(y|ies)); next mutation starts the chain"
            ),
            Self::Broken { at_unix, reason } => {
                write!(f, "CHAIN BROKEN at {at_unix} - {reason}")
            }
        }
    }
}

/// Pure integrity check over an already-loaded ledger.
///
/// Checks, in order:
///   1. every chained entry's `prev_hash` equals its predecessor's
///      `entry_hash` (the first equals genesis, unless it is the root
///      of a truncated suffix);
///   2. every chained entry's `entry_hash` recomputes exactly;
///   3. `chain_head` equals the newest chained entry's hash;
///   4. `credits_micros` equals the sum of every delta.
///
/// Check 4 is the one that catches the hand-edited balance: a
/// forgery that also rewrites the head still fails, because the
/// balance must reconcile with the deltas.
pub fn verify_chain(state: &BillingState) -> ChainVerdict {
    let mut chained = 0usize;
    let mut expected_prev = GENESIS_CHAIN_HASH.to_string();
    let mut head = String::new();
    let mut root_at_unix = 0i64;
    let mut total = 0i64;

    for entry in &state.transactions {
        total = total.saturating_add(entry.delta_micros);
        if !entry.is_chained() {
            // Legacy pre-chain history: skipped, but its delta still
            // counts toward the balance reconciliation.
            continue;
        }
        if chained == 0 {
            // The oldest surviving chained entry is the chain root.
            // It can only link to genesis if the ledger starts there;
            // otherwise entries before it were evicted.
            if entry.prev_hash != GENESIS_CHAIN_HASH {
                root_at_unix = entry.at_unix;
            }
        } else if entry.prev_hash != expected_prev {
            return ChainVerdict::Broken {
                at_unix: entry.at_unix,
                reason: "chain_link_mismatch".into(),
            };
        }
        let recomputed = chain_entry_hash(
            entry.at_unix,
            entry.delta_micros,
            &entry.reason,
            &entry.prev_hash,
        );
        if !constant_eq(recomputed.as_bytes(), entry.entry_hash.as_bytes()) {
            return ChainVerdict::Broken {
                at_unix: entry.at_unix,
                reason: "entry_hash_mismatch".into(),
            };
        }
        expected_prev = entry.entry_hash.clone();
        head = entry.entry_hash.clone();
        chained += 1;
    }

    if chained == 0 {
        // The discriminator is the head: a genuine pre-chain file
        // never recorded one, while a chained file whose transactions
        // were deleted still carries the head they produced. Asking
        // the head before falling back to `Unanchored` is what makes
        // the wipe visible instead of silently downgraded.
        if !state.chain_head.is_empty() && state.chain_head != GENESIS_CHAIN_HASH {
            return ChainVerdict::Broken {
                at_unix: 0,
                reason: "chained_history_removed".into(),
            };
        }
        return ChainVerdict::Unanchored {
            legacy_entries: state.transactions.len(),
        };
    }
    if !constant_eq(state.chain_head.as_bytes(), head.as_bytes()) {
        return ChainVerdict::Broken {
            at_unix: 0,
            reason: "head_mismatch".into(),
        };
    }
    if state.credits_micros != total {
        return ChainVerdict::Broken {
            at_unix: 0,
            reason: "balance_reconciliation_failed".into(),
        };
    }
    if root_at_unix != 0 {
        ChainVerdict::Truncated {
            chained,
            root_at_unix,
            head,
        }
    } else {
        ChainVerdict::Verified { chained, head }
    }
}

/// Operator-facing reconciliation view of the credit ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerSummary {
    pub plan: String,
    /// Current balance, micros of EUR.
    pub credits_micros: i64,
    /// Balance minus live holds.
    pub available_micros: i64,
    /// Sum of live holds.
    pub reserved_micros: i64,
    /// Number of live holds.
    pub open_reservations: usize,
    /// Lifetime total granted (sum of positive deltas).
    pub granted_micros: i64,
    /// Lifetime total spent (absolute sum of negative deltas).
    pub spent_micros: i64,
    /// Transactions retained in the file.
    pub tx_count: usize,
    /// Chain integrity, with the four honest verdicts.
    pub chain: ChainVerdict,
}

impl LedgerSummary {
    /// Human-readable render. Shows the integrity verdict on its own
    /// line because a balance an operator cannot trust is not a
    /// balance worth reading.
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "plan: {}\nbalance: {} ({} micro)\n",
            self.plan,
            format_credits(self.credits_micros),
            self.credits_micros
        ));
        s.push_str(&format!(
            "held by {} open reservation(s): {} - spendable now: {}\n",
            self.open_reservations,
            format_credits(self.reserved_micros),
            format_credits(self.available_micros)
        ));
        // The micro figures are shown BESIDE the credit-formatted ones,
        // not instead of them, because two decimals of a credit is
        // 0.01 USD: a real metered run routinely costs less than that
        // (a DeepSeek reply is priced in the micro-USD per million
        // tokens), and "spent 0.00 cr" next to a balance that just
        // dropped reads like the money was not taken. The balance line
        // above already shows its exact figure; the lifetime line is
        // held to the same standard.
        s.push_str(&format!(
            "lifetime: granted {} ({} micro) / spent {} ({} micro) over {} transaction(s)\n",
            format_credits(self.granted_micros),
            self.granted_micros,
            format_credits(self.spent_micros),
            self.spent_micros,
            self.tx_count
        ));
        s.push_str(&self.chain.render());
        s
    }
}

/// Load, reconcile, and summarise the ledger in `dir`.
///
/// This is the function an operator, a support engineer, or a CI
/// integrity job calls. It never mutates and never repairs: a broken
/// chain is reported, not silently rewritten.
pub async fn ledger_summary(dir: &Path) -> LedgerSummary {
    let st = load_state(dir).await;
    let mut granted = 0i64;
    let mut spent = 0i64;
    for t in &st.transactions {
        if t.delta_micros > 0 {
            granted = granted.saturating_add(t.delta_micros);
        } else {
            spent = spent.saturating_add(t.delta_micros.saturating_neg());
        }
    }
    LedgerSummary {
        plan: st.plan.clone(),
        credits_micros: st.credits_micros,
        available_micros: st.available_micros(),
        reserved_micros: st.reserved_micros(),
        open_reservations: st.reservations.len(),
        granted_micros: granted,
        spent_micros: spent,
        tx_count: st.transactions.len(),
        chain: verify_chain(&st),
    }
}

/// Verify the persisted ledger in `dir`.
///
/// Returns `Unanchored` for a file with no chained entries and no
/// recorded head rather than an error: "not yet chained" is a state,
/// not a failure. A file whose `chain_head` survived while its
/// `transactions` are gone is `Broken` — the history was removed.
/// Returns `Ok(ChainVerdict::Broken { .. })` for a tampered file — the
/// verdict is the finding, not an exception, so a caller that only
/// wants the answer does not have to match on `Err`.
pub async fn verify_chain_file(dir: &Path) -> Result<ChainVerdict> {
    let path = billing_path(dir);
    let raw = match tokio::fs::read(&path).await {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // No ledger yet: nothing was ever granted, so there is
            // nothing to tamper with. Report the empty state honestly
            // rather than claiming a verified chain.
            return Ok(ChainVerdict::Unanchored { legacy_entries: 0 });
        }
        Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
    };
    if raw.len() > 256 * 1024 {
        return Ok(ChainVerdict::Broken {
            at_unix: 0,
            reason: "ledger_file_too_large".into(),
        });
    }
    let st: BillingState =
        serde_json::from_slice(&raw).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
    Ok(verify_chain(&st))
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn plans_parse() {
        assert_eq!(Plan::parse("pro"), Some(Plan::Pro));
        assert_eq!(Plan::parse("nope"), None);
    }

    #[test]
    fn bad_signature_rejected() {
        assert!(!verify_webhook_signature(
            b"{}",
            "t=1,v1=deadbeef",
            "s",
            1_700_000_000
        ));
    }

    #[test]
    fn labels_stable() {
        assert_eq!(Plan::Starter.id(), "starter");
        assert!(credits_label(1_500_000).contains("1.50"));
    }

    #[test]
    fn pack_fee_is_exact_five_percent() {
        // Integer cents, no float rounding: every pack's fee is exactly
        // base/20 (5%) and the total is the labeled charge.
        for p in CreditPack::all() {
            assert_eq!(p.fee_cents(), p.base_cents() / 20, "fee for {}", p.id());
            assert_eq!(p.total_cents(), p.base_cents() + p.base_cents() / 20);
        }
        assert_eq!(CreditPack::C5.total_label(), "€5.25");
        assert_eq!(CreditPack::C5.fee_label(), "€0.25");
        assert_eq!(CreditPack::C100.fee_label(), "€5.00");
    }

    #[test]
    fn pack_credits_map_one_to_one_with_base() {
        // The 5% fee is the platform margin; credits equal the BASE.
        assert_eq!(CreditPack::C10.credits_micros(), 10_000_000);
        assert_eq!(credits_label(CreditPack::C10.credits_micros()), "10.00 cr");
    }

    #[test]
    fn an_extreme_webhook_timestamp_is_rejected_not_a_panic() {
        // `t=-9223372036854775808` parses, and the old tolerance
        // subtraction overflowed on it (overflow-checks are on in
        // both dev and release; release aborts on panic). A hostile
        // header must be refused, not take down the process.
        assert!(!verify_webhook_signature(
            b"{}",
            "t=-9223372036854775808,v1=deadbeef",
            "s",
            1_700_000_000
        ));
    }

    #[test]
    fn a_small_amount_keeps_its_exact_figure() {
        // Two decimals of a credit is 0.01 USD, and a metered run
        // routinely costs less than that. "spent 0.00 cr" next to a
        // balance that just dropped reads like the money was not
        // taken, and in a list of charges it reads like a broken
        // charge rather than a small one.
        assert_eq!(format_credits_exact(286), "0.00 cr (286 micro)");
        assert_eq!(format_credits_exact(0), "0.00 cr");
        // A round amount needs no extra figure.
        assert_eq!(format_credits_exact(1_500_000), "1.50 cr");
        assert_eq!(format_credits_exact(5_000), "0.01 cr");
        // The rounding boundary: 0.005 cr is where the two-decimal
        // form starts to lose the amount.
        assert_eq!(format_credits_exact(4_999), "0.00 cr (4999 micro)");
        assert_eq!(format_credits_exact(5_001), "0.01 cr");
    }

    #[test]
    fn a_wiped_history_with_a_surviving_head_is_broken() {
        let mut st = BillingState::default();
        push_tx(&mut st, 2_000_000, "grant");
        st.credits_micros = 2_000_000;
        assert!(
            verify_chain(&st).is_verified(),
            "sanity: the funded state must verify"
        );
        st.transactions.clear();
        let verdict = verify_chain(&st);
        assert!(
            verdict.is_broken(),
            "deleting the transactions must be Broken, got {}",
            verdict.render()
        );
    }
}
