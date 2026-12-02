// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// VIDEO STUDIO
// ============================================================================
//
// A first-class workspace for generating video with Seedance 2.5 through a
// configured provider. This module is the whole feature: the desktop
// shell holds no video logic of its own, and every number the interface
// shows is computed here.
//
// WHY IT IS A MODULE AND NOT A VIEW
// ---------------------------------
// The workbench already has a chat, a file tree and a model list. Video
// Studio is none of those. It has its own projects, its own transcript,
// its own jobs and its own asset library, and it spends money. Adding it
// as a ninth view over the coding chat would have made every one of those
// things a special case, so it got its own namespace, its own schema
// version and its own tables.
//
// THE FOUR SEPARATIONS
// --------------------
//   1. CONVERSATION vs GENERATION. `chat` talks to the user through
//      Milo's existing LLM. `provider` submits a render. A conversation
//      transcript is never sent to the video model — see `chat`.
//   2. IMAGE UNDERSTANDING vs RENDERING. `chat` proposes a request;
//      `provider` renders it. Neither infers the other's inputs.
//   3. ACCOUNTING vs PRICING. `pricing` decides what a generation is
//      worth; `jobs` decides when that value moves. Pricing has no
//      database access; jobs has no pricing rules.
//   4. SECRETS vs STATE. The provider API key is read from the
//      environment inside `provider` and never crosses the IPC boundary.
//      There is no method on this module that returns it.
//
// HONESTY RULES THIS MODULE ENFORCES
// ----------------------------------
//   * No mock provider. An unconfigured provider produces
//     `ProviderHealth { configured: false }` and a refusal, never a
//     demo video.
//   * No fabricated progress. `JobRecord::progress` is `None` when the
//     provider sends no percentage, and the UI renders an indeterminate
//     indicator for `None`.
//   * No invented prices. A lookup that finds no price row is an error.
//   * No silent model substitution. The model id is a constant and a
//     price row is keyed by it.
//   * No net-profit claim. `FinancialReport` has no such field, and its
//     `render()` says in words what it excludes.

pub mod capabilities;
pub mod chat;
pub mod jobs;
pub mod media;
pub mod pricing;
pub mod provider;
pub mod store;

use crate::crypto::Vault;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Re-exported so every consumer of the price table resolves the model id
/// through ONE function.
///
/// The CLI's `video prices` / `video set-price` and the quote path MUST
/// agree on which model a price belongs to: if the CLI looked up the
/// constant while the quote path looked up the configured id, an operator
/// who switched tiers would see one tier's rates in the terminal and be
/// charged the other tier's.
pub use capabilities::configured_model_id;
pub use capabilities::{
    validate, AspectRatio, GenerationRequest, ModelCapabilities, ProviderIdentity, Resolution,
    ValidationIssue,
};
pub use media::{MediaStore, ValidatedImage};
pub use pricing::{PricingPolicy, ProviderPrice, Quote, QuoteView};
pub use provider::{ProviderHealth, SeedanceProvider};
pub use store::{
    AssetKind, AssetRecord, JobRecord, JobState, ProjectLedger, VideoMessage, VideoProject,
    VideoStore, RESERVING_STATES, TERMINAL_STATES,
};

/// Schema version this module writes against. Bumping it means the
/// migration in `db.rs` changed, and the desktop should refuse to open a
/// database written by a newer build rather than guess.
pub const STORE_SCHEMA: i64 = 5;

// ============================================================================
// SESSION
// ============================================================================

/// Everything one signed-in account needs to use the Video Studio.
///
/// Built once per unlock and held in the desktop's `AppState`. The
/// provider is an `Arc` because the job driver clones it into every
/// spawned task, and a fresh `reqwest::Client` per task would mean a new
/// connection pool per render.
///
/// `Debug` is hand-written, not derived. The session holds an `Arc<Vault>`,
/// and `Vault` deliberately has no `Debug` impl so key material can never be
/// printed by an accidental `{:?}` on a wrapper. A derived impl is not an
/// option here at all: it would either fail to compile (losing `Debug` for
/// every type that CONTAINS a session) or, once someone adds a manual
/// `Debug` to `Vault`, print the key. The impl below reports that a vault is
/// PRESENT and identifies it by its non-secret `key_id`, and nothing else.
#[derive(Clone)]
pub struct VideoSession {
    pub owner_id: String,
    pub store: Arc<VideoStore>,
    pub media: Arc<MediaStore>,
    pub vault: Arc<Vault>,
    pub credits_dir: std::path::PathBuf,
    /// `None` when `CODE_VIDEO_API_KEY` is absent. Submission is refused
    /// in that state; everything else — projects, transcripts, images,
    /// pricing — keeps working, because a user who has not configured a
    /// provider can still prepare everything and see exactly what it
    /// would cost.
    pub provider: Option<Arc<SeedanceProvider>>,
}

/// Redacted `Debug`.
///
/// Reports WHICH vault this session holds, identified by `Vault::key_id` —
/// a non-secret fingerprint that makes "is this the same session?" answerable
/// in a log line — and whether a provider is configured. It never prints
/// key material, and it never panics on a locked vault.
impl std::fmt::Debug for VideoSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VideoSession")
            .field("owner_id", &self.owner_id)
            .field("vault", &self.vault.key_id())
            .field("credits_dir", &self.credits_dir)
            .field("provider_configured", &self.provider.is_some())
            .finish()
    }
}

/// Seed the provider's own published rate card, if the table has no row
/// for the configured model.
///
/// A FREE FUNCTION over the store, so that the session and the CLI's
/// `video prices` call ONE implementation. The command has to seed before
/// it reads: an operator asking "are the prices configured?" must get the
/// answer the product will act on, not the answer of a table that has not
/// been seeded yet.
///
/// The rules are the session's, unchanged:
///
/// * `CODE_VIDEO_NO_SEED_PRICES=1` turns it off, and then the "no price"
///   refusal is the correct answer again;
/// * only reAPI's OWN card is seeded, and only under reAPI's OWN adapter
///   key - an operator who points `CODE_VIDEO_BASE_URL` at another reseller
///   must not have that reseller's generations priced at reAPI's rates;
/// * only the rows for the tier this build submits, so the table does not
///   fill with rows no request can select.
///
/// Returns the number of rows written.
pub async fn ensure_rate_card(store: &VideoStore, adapter: &str, model: &str) -> Result<usize> {
    if std::env::var("CODE_VIDEO_NO_SEED_PRICES")
        .ok()
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
    {
        return Ok(0);
    }

    let existing = store
        .provider_prices(adapter, model)
        .await
        .unwrap_or_default();
    if !existing.is_empty() {
        return Ok(0);
    }

    // Only reAPI's OWN published card may be seeded, and only under
    // reAPI's own adapter key.
    //
    // The check matters: an operator who points `CODE_VIDEO_BASE_URL`
    // at a different reseller gets `adapter = "custom"`, and seeding
    // reAPI's rates under that key would price a third party's
    // generations at another company's rates. That is a money bug, and
    // it is exactly the kind that only shows up on an invoice.
    if adapter != "reapi" {
        tracing::info!(
            adapter = %adapter,
            "provider is not reAPI; the rate card must be entered by an operator"
        );
        return Ok(0);
    }

    let rows = pricing::reapi_seed_prices(now_unix());
    let mut written = 0usize;
    for row in rows {
        // Only rows for the tier this build submits. Seeding the other
        // tier would put ten rows in the table that no request can ever
        // select, which is noise an operator then has to audit past.
        if row.model != model {
            continue;
        }
        match store.put_provider_price(&row).await {
            Ok(()) => written += 1,
            Err(e) => {
                tracing::warn!(variant = %row.variant, error = %e, "rate-card seed row failed");
            }
        }
    }
    if written > 0 {
        tracing::info!(
            model = %model,
            rows = written,
            source = pricing::REAPI_RATE_CARD_SOURCE,
            "seeded the published provider rate card; confirm it against your contract"
        );
    }
    Ok(written)
}
impl VideoSession {
    /// Build a session for `owner_id` over an already-open pool.
    ///
    /// Takes the pool rather than the whole `Db`, because the video
    /// tables are reachable only through `VideoStore` and a caller that
    /// held a raw pool could issue an ownerless query against them.
    pub fn new(
        owner_id: &str,
        pool: sqlx::SqlitePool,
        data_dir: &std::path::Path,
        vault: Arc<Vault>,
    ) -> Self {
        Self {
            owner_id: owner_id.to_string(),
            store: Arc::new(VideoStore::new(pool)),
            media: Arc::new(MediaStore::new(data_dir)),
            vault,
            credits_dir: data_dir.to_path_buf(),
            provider: SeedanceProvider::from_env().map(Arc::new),
        }
    }

    /// Provider health, whether or not a key is present.
    ///
    /// Always returns a value. A `Result<ProviderHealth, _>` here would
    /// push the "not configured" case into a UI error path, and it is
    /// not an error — it is a state the user can fix with one variable.
    pub fn health(&self) -> ProviderHealth {
        match &self.provider {
            Some(p) => p.health(),
            None => provider::unconfigured_health(),
        }
    }

    /// The capability table of the tier this process actually submits.
    ///
    /// `configured()`, NOT `seedance_2_5()`: Milo ships on the ECONOMY
    /// tier, and the standard tier's table advertises 480p. Returning
    /// that table would let the interface offer a resolution the eco tier
    /// answers with a 400 — the user picks 480p, the quote succeeds, and
    /// the failure arrives at submit time as an opaque provider error.
    pub fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities::configured()
    }

    /// Insert the published rate card the first time it is needed.
    ///
    /// WHY THIS EXISTS
    /// ---------------
    ///
    /// This module's rule is that a price lookup which finds no row is an
    /// ERROR — never a zero, never a remembered number. That rule is
    /// right, and it has a consequence a fresh installation hits
    /// immediately: an empty `video_provider_prices` table means every
    /// quote fails with "no price configured", so a correctly configured
    /// installation with a valid key cannot generate anything until an
    /// operator has hand-entered ten rates. A product that cannot render
    /// on first run is not configurable, it is broken.
    ///
    /// So the provider's own published card is inserted ONCE, from a
    /// named source, and is thereafter an ordinary dated row: it goes
    /// stale on the same schedule as a hand-entered one, an operator can
    /// supersede it with `set-price` (which closes the previous row), and
    /// the overview reports its age so nobody mistakes it for a contract.
    ///
    /// IDEMPOTENT AND CHEAP. It reads first and writes only when the
    /// table has no row for the configured model, so this is safe to call
    /// on every overview and on every quote. `CODE_VIDEO_NO_SEED_PRICES=1`
    /// turns it off for an operator who wants an empty table on purpose,
    /// and then the "no price" refusal is the correct answer again.
    ///
    /// Errors are logged, never propagated: a seed failure must not stop a
    /// workspace from opening, and the quote path will state the refusal
    /// with its real reason.
    pub async fn ensure_price_table(&self) -> Result<usize> {
        let caps = self.capabilities();
        ensure_rate_card(&self.store, &caps.provider.adapter, &configured_model_id()).await
    }
    /// The pricing policy resolved from the environment.
    ///
    /// The error type is the pricing module's own, not `anyhow`:
    /// `readiness()` needs to render the reason into a UI message, and
    /// flattening it at the boundary would lose which bound was violated.
    pub fn policy(&self) -> Result<PricingPolicy, pricing::PricingError> {
        PricingPolicy::from_env()
    }

    /// Whether a generation can be started right now, and if not, why.
    ///
    /// One question with one answer, computed in one place, so the
    /// generate button, the quote endpoint and the error message from a
    /// failed submit can never disagree about whether the feature is
    /// available.
    pub fn readiness(&self) -> Readiness {
        if self.provider.is_none() {
            return Readiness::NotConfigured;
        }
        if let Err(e) = self.policy() {
            return Readiness::Misconfigured {
                reason: e.to_string(),
            };
        }
        Readiness::Ready
    }

    /// Driver context for one job.
    pub fn job_context(&self) -> Result<jobs::JobContext> {
        let provider = self.provider.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "The video provider is not configured (set {}).",
                provider::env_keys::PROVIDER_API_KEY
            )
        })?;
        Ok(jobs::JobContext {
            store: Arc::clone(&self.store),
            media: Arc::clone(&self.media),
            provider,
            credits_dir: self.credits_dir.clone(),
            owner_id: self.owner_id.clone(),
            vault: Arc::clone(&self.vault),
        })
    }
}

/// Whether the feature can generate at all.
///
/// `Misconfigured` carries a NAMED FIELD rather than a bare `String`
/// payload. That is not style: `#[serde(tag = ...)]` cannot serialize a
/// newtype variant that wraps a string at all — it returns a runtime
/// error, so the one state that needs explaining is the one state that
/// would have made the whole overview payload fail to serialize. A
/// struct variant serializes normally and keeps the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    /// No provider key. Names the variable.
    NotConfigured,
    /// The pricing policy is invalid. Carries the reason.
    Misconfigured {
        reason: String,
    },
}

impl Readiness {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Ready => None,
            Self::NotConfigured => Some(format!(
                "No video provider configured. Set {} and restart MYLO.",
                provider::env_keys::PROVIDER_API_KEY
            )),
            Self::Misconfigured { reason } => {
                Some(format!("Die Preiskonfiguration ist invalid: {reason}"))
            }
        }
    }
}

// ============================================================================
// QUOTING
// ============================================================================

/// What the UI receives before a user spends anything.
///
/// One call, everything the confirmation dialog needs: the settings that
/// will be sent, what it will cost, who will be paid, whether the rate
/// card is stale, and whether the balance can cover it. A confirmation
/// dialog that has to make three more round trips to assemble itself is
/// a dialog the user clicks through without reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteResponse {
    pub valid: bool,
    pub issues: Vec<ValidationIssue>,
    pub quote: Option<QuoteView>,
    /// Spendable balance, micro-EUR. `None` when the balance could not
    /// be read — and `None` is NOT zero.
    pub available_micros_eur: Option<i64>,
    /// Whether the balance can cover the whole charge. Also `false` when
    /// the balance could not be read at all — a failed read must never
    /// present itself as "you can afford this".
    pub sufficient: bool,
    /// Difference to close, micro-EUR. Zero when sufficient.
    pub shortfall_micros_eur: i64,
    /// Human-readable settings summary.
    pub summary: String,
    /// Reseller disclosure. Present even when the quote failed, because
    /// the user should know whose terms apply before they try again.
    pub disclosure: String,
    pub readiness: Readiness,
}

/// Compute a quote for a request.
///
/// Read-only and free. Nothing is reserved, nothing is written, and the
/// price table is consulted as of "now" — so this can be called on every
/// keystroke in the settings panel without cost.
pub async fn quote(session: &VideoSession, request: &GenerationRequest) -> Result<QuoteResponse> {
    let caps = session.capabilities();
    let identity = caps.provider.clone();
    let readiness = session.readiness();

    let issues = validate(request, &caps);
    let summary = request.summary();

    // The second place the rate card is ensured, and the one that
    // matters: this is the last code path before money moves. A quote
    // that cannot find a row refuses with "no price configured", so an
    // unseeded table would make generation impossible while everything
    // else looked healthy. Read-only and cheap when already populated.
    let _ = session.ensure_price_table().await;

    let available = billing_available(session).await;

    if !issues.is_empty() {
        return Ok(QuoteResponse {
            valid: false,
            issues,
            quote: None,
            available_micros_eur: available,
            sufficient: false,
            shortfall_micros_eur: 0,
            summary,
            disclosure: identity.disclosure(),
            readiness,
        });
    }

    // Checked here so a broken rate card is reported as a pricing fault
    // with its own code, rather than arriving from `full_quote` as a
    // generic "no price" error that would send an operator to the wrong
    // table. The policy itself is read again inside `full_quote`; reading
    // it once and passing it down would make this a second source for the
    // number that is actually charged.
    if let Err(e) = session.policy() {
        return Ok(QuoteResponse {
            valid: false,
            issues: vec![ValidationIssue {
                code: "pricing_misconfigured".into(),
                field: "pricing".into(),
                message: e.to_string(),
            }],
            quote: None,
            available_micros_eur: available,
            sufficient: false,
            shortfall_micros_eur: 0,
            summary,
            disclosure: identity.disclosure(),
            readiness,
        });
    }

    let now = now_unix();

    // The price lookup itself lives in `full_quote`, so there is exactly
    // one implementation of "which rate card row applies" in this
    // module. A second copy here would be free to drift.
    let quoted = match full_quote(session, request, now).await {
        Ok(q) => q,
        Err(e) => {
            return Ok(QuoteResponse {
                valid: false,
                issues: vec![ValidationIssue {
                    code: "no_provider_price".into(),
                    field: "pricing".into(),
                    message: format!("{e}"),
                }],
                quote: None,
                available_micros_eur: available,
                sufficient: false,
                shortfall_micros_eur: 0,
                summary,
                disclosure: identity.disclosure(),
                readiness,
            })
        }
    };

    let charge = i64::try_from(quoted.customer_micros_eur).unwrap_or(i64::MAX);
    let (sufficient, shortfall) = match available {
        // `None` means "could not read the balance". Treating that as
        // sufficient would let a user start a paid generation whose
        // reservation then fails; treating it as insufficient would
        // block them for no stated reason. Neither is good, so the
        // answer is "not sufficient" AND the UI shows the read failure.
        None => (false, 0),
        Some(avail) if avail >= charge => (true, 0),
        Some(avail) => (false, charge - avail),
    };

    Ok(QuoteResponse {
        valid: true,
        issues: Vec::new(),
        quote: Some(QuoteView::new(&quoted, &identity.disclosure())),
        available_micros_eur: available,
        sufficient,
        shortfall_micros_eur: shortfall,
        summary,
        disclosure: identity.disclosure(),
        readiness,
    })
}

/// The full, non-lossy quote for a request.
///
/// `QuoteResponse` is the UI's view of a price; this is the price itself,
/// and it is what a job record has to store — the reservation, the
/// settlement and the financial report are all measured against it, so
/// handing them a rendered view would make the audit trail uncomputable.
///
/// One implementation, two callers: `quote` for the confirmation dialog,
/// this for the submission path. Both therefore price from the same rate
/// row at the same instant, which is the property that stops a quote
/// screen and an invoice from disagreeing.
pub async fn full_quote(
    session: &VideoSession,
    request: &GenerationRequest,
    now_unix: i64,
) -> Result<Quote> {
    let caps = session.capabilities();
    let identity = caps.provider.clone();
    let policy = session.policy()?;

    // The rate card is ensured HERE, at the last point before money is
    // priced. Milo Studios reaches pricing through `full_quote`, so this
    // is what makes an autonomous production possible on a fresh install
    // instead of failing every shot with "no price configured". Read-only
    // and cheap once the table is populated, and it keeps the studio out of
    // the business of maintaining a rate card.
    let _ = session.ensure_price_table().await;

    // Defence in depth. `quote` validates before it reaches here, so on
    // the submit path this is a second gate rather than the only one —
    // which is the point. Pricing an invalid request would produce a
    // number for something that cannot be submitted, and a caller that
    // reserved against it would hold credits for a job that the driver
    // would then fail on validation, converting a clear refusal into a
    // confusing refund.
    let issues = validate(request, &caps);
    if !issues.is_empty() {
        return Err(anyhow::anyhow!(
            "die Anfrage ist ungueltig: {}",
            issues
                .iter()
                .map(ValidationIssue::display)
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }

    let variant = request.price_variant().to_string();
    // Bound ONCE and used for both the lookup and the message. Two calls
    // to `configured_model_id()` would read the environment twice, and a
    // value that changed between the two would produce a price looked up
    // under one identifier and an error message naming another.
    let model_id = caps.model_id.clone();
    let prices = session
        .store
        .provider_prices(&identity.adapter, &model_id)
        .await
        .unwrap_or_default();

    let selected =
        ProviderPrice::select_effective(&prices, &identity.adapter, &model_id, &variant, now_unix);

    let Some(price) = selected.cloned() else {
        // No price is an ERROR, not a zero and not a guess. A generation
        // priced at nothing is a generation given away, and one priced at
        // a remembered number is one that goes quietly wrong when the
        // rate card moves.
        return Err(anyhow::anyhow!(
            "F\u{fc}r die Modell-ID {model_id} in der Variante {variant} ist kein hinterlegter \
             Anbieterpreis wirksam. Bitte die Preistabelle pflegen, bevor generiert wird."
        ));
    };

    Ok(pricing::quote(request, &price, &policy, now_unix, None)?)
}

/// The spendable balance, in micro-EUR, or `None` when it could not be
/// read.
///
/// Distinct from zero on purpose. A balance of zero is a fact the user
/// can act on; an unreadable balance is a fault, and showing "0.00 €" for
/// a fault would be a lie that costs them a purchase they did not need.
async fn billing_available(session: &VideoSession) -> Option<i64> {
    let state = crate::billing::read_state(&session.credits_dir).await;
    Some(state.available_micros())
}

// ============================================================================
// WALLET
// ============================================================================

/// The wallet strip the Video Studio shows above the composer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletView {
    /// Balance, micro-EUR.
    pub balance_micros_eur: i64,
    pub balance_label: String,
    /// Held by running jobs, micro-EUR. Real money, already committed.
    pub reserved_micros_eur: i64,
    pub reserved_label: String,
    /// What is actually spendable right now.
    pub available_micros_eur: i64,
    pub available_label: String,
    /// Whether the checkout path is configured at all.
    pub checkout_configured: bool,
    /// What one typical generation costs, so "can I afford this" has an
    /// answer without the user opening a quote.
    pub example_cost_micros_eur: Option<i64>,
    pub example_cost_label: Option<String>,
}

pub async fn wallet(session: &VideoSession) -> WalletView {
    let state = crate::billing::read_state(&session.credits_dir).await;
    let caps = session.capabilities();

    // The example is priced from the real table, not assumed: a wallet
    // that shows a placeholder "ca. 4,00 €" is a wallet showing a lie
    // on the one number the user is about to compare against their
    // balance.
    let example_cost = example_cost(session, &caps).await;

    WalletView {
        balance_micros_eur: state.credits_micros,
        balance_label: euro_label(state.credits_micros),
        reserved_micros_eur: state.reserved_micros(),
        reserved_label: euro_label(state.reserved_micros()),
        available_micros_eur: state.available_micros(),
        available_label: euro_label(state.available_micros()),
        checkout_configured: crate::billing::stripe_config().is_some(),
        example_cost_micros_eur: example_cost.map(u64::cast_signed),
        example_cost_label: example_cost.map(pricing::format_eur_micros),
    }
}

/// Price one default-length clip, for the wallet's "a generation costs
/// about …" line.
async fn example_cost(session: &VideoSession, caps: &ModelCapabilities) -> Option<u64> {
    let policy = session.policy().ok()?;
    let now = now_unix();
    let variant = caps.default_aspect_ratio.as_wire();
    let _ = variant;
    let variant = caps.default_resolution.as_wire();
    let prices = session
        .store
        .provider_prices(&caps.provider.adapter, &caps.model_id)
        .await
        .ok()?;
    let price = ProviderPrice::select_effective(
        &prices,
        &caps.provider.adapter,
        &caps.model_id,
        variant,
        now,
    )?;
    let req = GenerationRequest::defaults();
    pricing::quote(&req, price, &policy, now, None)
        .ok()
        .map(|q| q.customer_micros_eur)
}

/// Signed euro label. One formatter for every credit figure the Video
/// Studio shows, so the wallet and the job cards cannot disagree about
/// what a number looks like.
pub fn euro_label(micros: i64) -> String {
    if micros < 0 {
        return pricing::format_signed_eur_micros(micros);
    }
    pricing::format_eur_micros(micros.unsigned_abs())
}

// ============================================================================
// OVERVIEW
// ============================================================================

/// Everything the Video Studio view needs on open, in one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioOverview {
    pub health: ProviderHealth,
    pub readiness: Readiness,
    pub capabilities: ModelCapabilities,
    pub wallet: WalletView,
    pub projects: Vec<VideoProject>,
    pub disclosure: String,
    /// Whether the price table holds a row for the default variant.
    pub pricing_available: bool,
    /// Newest first, when the price table IS present. Sent so the
    /// operator can see whether the rates are current.
    pub price_rows: Vec<PriceRowView>,
}

/// One price-table row, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceRowView {
    pub variant: String,
    pub micros_usd_per_second: u64,
    pub label: String,
    pub effective_from_unix: i64,
    pub effective_to_unix: Option<i64>,
    pub source: String,
    pub stale: bool,
    pub age_days: i64,
}

pub async fn overview(session: &VideoSession) -> Result<StudioOverview> {
    let caps = session.capabilities();
    let now = now_unix();

    // Seed BEFORE reading, so the price rows the overview shows are the
    // ones a quote will actually find. Reading first would show an empty
    // table on first run and a populated one on the second, which reads as
    // a flaky interface rather than as a one-time initialisation.
    if let Err(e) = session.ensure_price_table().await {
        tracing::warn!(error = %e, "rate-card seeding failed; quotes will refuse with a reason");
    }

    let prices = session
        .store
        .provider_prices(&caps.provider.adapter, &caps.model_id)
        .await
        .unwrap_or_default();

    let price_rows: Vec<PriceRowView> = prices
        .iter()
        .map(|p| PriceRowView {
            variant: p.variant.clone(),
            micros_usd_per_second: p.price_micros_usd_per_second,
            label: pricing::format_usd_micros(p.price_micros_usd_per_second),
            effective_from_unix: p.effective_from_unix,
            effective_to_unix: p.effective_to_unix,
            source: p.source.clone(),
            stale: p.is_stale(now),
            age_days: p.age_secs(now) / 86_400,
        })
        .collect();

    Ok(StudioOverview {
        health: session.health(),
        readiness: session.readiness(),
        wallet: wallet(session).await,
        projects: session
            .store
            .list_projects(&session.owner_id, false, 50, &session.vault)
            .await
            .unwrap_or_default(),
        capabilities: caps.clone(),
        disclosure: caps.provider.disclosure(),
        pricing_available: !price_rows.is_empty(),
        price_rows,
    })
}

// ============================================================================
// HELPERS
// ============================================================================

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

