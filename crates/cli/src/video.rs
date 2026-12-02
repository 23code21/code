// Milo â€” Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
#![allow(clippy::print_stdout, clippy::print_stderr)]
// ============================================================================
// VIDEO â€” the operator surface for the Video Studio
// ============================================================================
// ============================================================================
// VIDEO â€” the operator surface for the Video Studio
// ============================================================================
//
// WHY A CLI SURFACE AT ALL
//
// `video_studio` is a feature whose failure modes are financial and
// operational, not visual. The questions an operator has to be able to
// answer from a terminal â€” without opening the desktop, and without a
// WebView â€” are:
//
//   1. "Is the provider configured, and what does the model actually
//      support right now?"            â†’ `video status`
//   2. "What is the rate card, how old is it, and is any row stale?"
//                                     â†’ `video prices`
//   3. "The provider changed its price â€” put the new rate in, effective
//      today, with a source."         â†’ `video set-price`
//   4. "What did we sell, what did the provider cost, what is the gross
//      contribution, and what is still reserved?"   â†’ `video report`
//   5. "Is anything stuck after a crash?"            â†’ `video reconcile`
//
// The last three need the vault, because project titles, transcript rows
// and generation requests are encrypted columns. Rather than weaken that
// or pretend, those subcommands refuse with the reason and accept a
// master password the same way the desktop does. The first three need no
// secret and therefore ask for none â€” an operator should not have to
// unlock a vault to read a rate card.
//
// WHY IT IS IN THE CLI CRATE AND NOT CORE
//
// `code_core::video_studio` owns the rules. This file owns argv, exit
// codes and formatting. There is no business rule here: the price it
// prints comes from `pricing`, the verdict from `pricing::FinancialReport`,
// the balance from `billing`. A second implementation of any of those in
// this file would let the terminal and the app disagree about money.
//
// ============================================================================
// HONESTY RULES THIS FILE FOLLOWS
// ============================================================================
//
//  * `report` prints GROSS CONTRIBUTION and says in words what it does not
//    include. It never prints the word "profit".
//  * A `--json` consumer gets the real struct, not a rendered string.
//  * Nothing here fabricates a price, a provider or a job.
//  * A subcommand that needs a locked vault exits with a message naming
//    the flag, not with an empty table.

use anyhow::{anyhow, Result};
use clap::{Args, Subcommand};
use code_core::video_studio::{
    capabilities::ModelCapabilities, configured_model_id, pricing::ProviderPrice, PricingPolicy,
    SeedanceProvider,
};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Exit code for "the command could not be answered honestly": a locked
/// vault, a misconfigured provider, a stale price table. Distinct from a
/// generic error so a CI job can gate on it without parsing text.
pub const EXIT_VIDEO_BLOCKED: u8 = 9;

/// The account the desktop writes video rows under.
///
/// Named once, in both front-ends, because an owner id that differs
/// between the app and the terminal is how an operator ends up looking at
/// an empty report next to a full app.
const VIDEO_OWNER: &str = "local";

#[derive(Args, Debug, Clone)]
pub struct VideoArgs {
    /// Data directory. Defaults to the same one the desktop uses, so the
    /// terminal reads the ledger and the price table the app will charge
    /// from rather than a copy of them.
    #[arg(long, default_value = "")]
    pub dir: String,

/// Master password for the subcommands that read encrypted columns.
    /// Falls back to `CODE_MASTER_PASSWORD`. Never passed as a value in
    /// a shell history on a shared machine â€” the env var is the better
    /// habit and both are documented.
    #[arg(long, default_value = "")]
    pub master_password: String,

    #[command(subcommand)]
    pub action: VideoAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum VideoAction {
    /// Provider configuration, the verified capability table and the
    /// active pricing policy. Reads no secret and no database.
    Status,

    /// The provider rate card: variant, rate, effective window, source
    /// and age. A stale row is marked, not hidden.
    Prices,

    /// Record a provider rate. Operator-only and the reason the code
    /// never invents a price: a missing row is an error, and this is how
    /// it stops being one.
    SetPrice {
        /// Price variant, e.g. `720p` or `480p-refvid`. Must match
        /// `GenerationRequest::price_variant` for the requests it prices.
        #[arg(long)]
        variant: String,
        /// Cost of ONE SECOND of output, in micro-USD.
        #[arg(long)]
        usd_per_second_micros: u64,
        /// Where this number was read. Free text on purpose: a URL, a
        /// contract reference, a support ticket. It is shown to the user
        /// in the quote, so "somewhere" is not an acceptable answer.
        #[arg(long)]
        source: String,
        /// Unix seconds the rate becomes effective. Defaults to now.
        #[arg(long, default_value_t = 0)]
        effective_from_unix: i64,
        /// Close the currently open row for this variant first, so a rate
        /// change is a change and not a second row that quietly wins.
        #[arg(long, default_value_t = false)]
        supersede: bool,
    },

    /// Financial report over the stored jobs: sold, consumed, provider
    /// cost, refunds, gross contribution, open reservations and provider
    /// reconciliation. Needs the vault.
    Report {
        /// How many jobs to fold in.
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },

    /// Walk jobs left behind by a crash or a restart: resume what the
    /// provider still knows, release holds nothing claims.
    Reconcile,

    /// Release credit holds abandoned by a killed process. Same reaper the
    /// agent run path uses, pointed at the same TTL.
    Reap {
        /// Age in seconds above which a hold counts as abandoned.
        /// `0` means: use the policy TTL.
        #[arg(long, default_value_t = 0)]
        older_than_secs: i64,
    },
}

/// Run one `video` subcommand.
pub async fn cmd_video(args: VideoArgs, json: bool) -> Result<u8> {
    let dir = resolve_dir(&args.dir)?;

    match args.action {
        VideoAction::Status => cmd_status(&dir, json),
        VideoAction::Prices => cmd_prices(&dir, json).await,
        VideoAction::SetPrice {
            variant,
            usd_per_second_micros,
            source,
            effective_from_unix,
            supersede,
        } => {
            cmd_set_price(
                &dir,
                &variant,
                usd_per_second_micros,
                &source,
                effective_from_unix,
                supersede,
                json,
            )
            .await
        }
        VideoAction::Report { limit } => {
            let (db, vault) = open_locked(&dir, &args.master_password).await?;
            cmd_report(&dir, &db, &vault, limit, json).await
        }
        VideoAction::Reconcile => {
            let (db, vault) = open_locked(&dir, &args.master_password).await?;
            cmd_reconcile(&dir, &db, std::sync::Arc::new(vault), json).await
        }
        VideoAction::Reap { older_than_secs } => cmd_reap(&dir, older_than_secs, json).await,
    }
}

// ============================================================================
// PATHS AND GATES
// ============================================================================

fn resolve_dir(explicit: &str) -> Result<PathBuf> {
    if !explicit.trim().is_empty() {
        return Ok(PathBuf::from(explicit.trim()));
    }
    if let Ok(v) = std::env::var("CODE_VIDEO_DIR") {
        let t = v.trim();
        if !t.is_empty() {
            return Ok(PathBuf::from(t));
        }
    }
    data_dir()
}

fn data_dir() -> Result<PathBuf> {
    let base = std::env::var("CODE_DATA_DIR")
        .ok()
        .map(PathBuf::from)
        .or_else(dirs_data_dir)
        .ok_or_else(|| anyhow!("cannot resolve data dir (set CODE_DATA_DIR)"))?;
    Ok(base.join("code"))
}

fn dirs_data_dir() -> Option<PathBuf> {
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

fn password(explicit: &str) -> Result<String> {
    let from_env = std::env::var("CODE_MASTER_PASSWORD").unwrap_or_default();
    let pw = if explicit.trim().is_empty() {
        from_env
    } else {
        explicit.to_string()
    };
    if pw.trim().is_empty() {
        return Err(anyhow!(
            "this subcommand reads encrypted video data. Pass --master-password or set \
             CODE_MASTER_PASSWORD (the same one code asks for at unlock)."
        ));
    }
    Ok(pw)
}

/// Open the database and the vault together, or explain why not.
///
/// Returns both because every caller needs both, and a caller that
/// opened one and then failed on the other would leave a pool behind.
async fn open_locked(
    dir: &Path,
    explicit_pw: &str,
) -> Result<(code_core::db::Db, code_core::crypto::Vault)> {
    let pw = password(explicit_pw)?;
    let vault_path = dir.join("vault.json");
    if !code_core::vault::VaultManager::exists(&vault_path).await {
        return Err(anyhow!(
            "no vault at {} â€” the desktop creates it on first unlock",
            vault_path.display()
        ));
    }
    let vault = code_core::vault::VaultManager::unlock(&vault_path, &pw)
        .await
        .map_err(|e| anyhow!("vault unlock failed: {e:#}"))?;
    let db = code_core::db::Db::open(dir.join("code.db")).await?;
    Ok((db, vault))
}

// ============================================================================
// STATUS
// ============================================================================

fn cmd_status(dir: &Path, json: bool) -> Result<u8> {
    // `configured()` and not `seedance_2_5()`: the tier Milo actually
    // submits decides which resolutions exist, so a status line built
    // from the standard table next to an eco deployment would advertise a
    // resolution the provider would reject.
    let caps = ModelCapabilities::configured();
    let identity = caps.provider.clone();
    let provider = SeedanceProvider::from_env();
    let health = provider
        .as_ref()
        .map(SeedanceProvider::health)
        .unwrap_or_else(code_core::video_studio::provider::unconfigured_health);

    // The policy is read, not assumed. An invalid one is reported as
    // invalid: a status line that quietly showed the defaults would be a
    // second, wrong answer about what customers are charged.
    let policy = PricingPolicy::from_env();

    let unsupported: Vec<serde_json::Value> = caps
        .unsupported
        .iter()
        .map(|u| json!({ "name": u.name, "reason": u.reason }))
        .collect();

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "video_status",
                "provider_configured": provider.is_some(),
                "health": health,
                "identity": {
                    "adapter": identity.adapter,
                    "reseller": identity.reseller,
                    "model_vendor": identity.model_vendor,
                    "model_label": identity.model_label,
                    "terms_url": identity.terms_url,
                    "is_reseller": identity.is_reseller,
                    "disclosure": identity.disclosure(),
                },
                "capabilities": caps,
                "unsupported": unsupported,
                "policy": policy.as_ref().ok(),
                "policy_error": policy.as_ref().err().map(ToString::to_string),
                "price_multiplier_label": policy.as_ref().map(PricingPolicy::multiplier_label).ok(),
                "credits_dir": dir.display().to_string(),
            }))?
        );
    } else {
        println!("Video Studio");
        println!(
            "  Provider      {}",
            if provider.is_some() {
                "configured"
            } else {
                "NOT CONFIGURED"
            }
        );
        println!("  Base URL      {}", health.base_url);
        println!(
            "  Model         {} ({}, via {})",
            identity.model_label, identity.model_vendor, identity.reseller
        );
        println!("  Disclosure    {}", identity.disclosure());
        println!(
            "  Duration      {}â€“{} s (default {})",
            caps.min_duration_secs, caps.max_duration_secs, caps.default_duration_secs
        );
        println!(
            "  Resolutions   {}",
            caps.resolutions
                .iter()
                .map(|r| r.as_wire())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "  Aspect ratios {}",
            caps.aspect_ratios
                .iter()
                .map(|r| r.as_wire())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("  Audio         {}", caps.supports_generate_audio);
        println!("  References    {} images", caps.max_reference_images);
        for u in &caps.unsupported {
            println!("  not available: {} - {}", u.name, u.reason);
        }
        match &policy {
            Ok(p) => {
                println!("  Price policy  {}", p.multiplier_label());
                if p.max_charge_micros_eur > 0 {
                    println!(
                        "  Upper limit   {} per generation",
                        code_core::video_studio::pricing::format_eur_micros(
                            p.max_charge_micros_eur
                        )
                    );
                }
            }
            Err(e) => println!("  Price policy  INVALID: {e}"),
        }
        println!("  Source        {}", caps.source_url);
        if provider.is_none() {
            println!();
            println!(
                "  Without {} nothing is generated. Projects, history, uploads and the",
                code_core::video_studio::provider::env_keys::PROVIDER_API_KEY
            );
            println!("  price calculation still work.");
        }
    }

    // A misconfigured price policy means every quote is wrong, which is
    // worse than "not configured". It exits non-zero.
    if policy.is_err() {
        return Ok(EXIT_VIDEO_BLOCKED);
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// PRICES
// ============================================================================

async fn cmd_prices(dir: &Path, json: bool) -> Result<u8> {
    let db = code_core::db::Db::open(dir.join("code.db")).await?;
    let store = code_core::video_studio::VideoStore::new(db.video_pool());
    let adapter = code_core::video_studio::capabilities::ProviderIdentity::current().adapter;
    // Seed BEFORE reading, the way the studio session does.
    //
    // Without this the command reported the state of a table that had not
    // been seeded yet, and told the operator to enter ten rates by hand that
    // the product enters itself.
    let _ =
        code_core::video_studio::ensure_rate_card(&store, &adapter, &configured_model_id()).await;
    let rows = store
        .provider_prices(&adapter, &configured_model_id())
        .await
        .map_err(|e| anyhow!("cannot read the price table: {e:#}"))?;
    let now = now_unix();
    let policy = PricingPolicy::from_env().ok();

    if json {
        let out: Vec<serde_json::Value> = rows
            .iter()
            .map(|p| {
                json!({
                    "variant": p.variant,
                    "usd_per_second_micros": p.price_micros_usd_per_second,
                    "usd_per_second_label": code_core::video_studio::pricing::format_usd_micros(
                        p.price_micros_usd_per_second
                    ),
                    "effective_from_unix": p.effective_from_unix,
                    "effective_to_unix": p.effective_to_unix,
                    "source": p.source,
                    "recorded_at_unix": p.recorded_at_unix,
                    "stale": p.is_stale(now),
                    "age_days": p.age_secs(now) / 86_400,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                    "type": "video_prices",
                    "provider": adapter,
            "model": configured_model_id(),
                    "rows": out,
                    "count": rows.len(),
                }))?
        );
    } else if rows.is_empty() {
        println!("No provider prices are stored.");
        println!("Without an effective line no generation is priced - that is deliberate,",);
        println!("not a bug: the published card is written on first use, and");
        println!("'video set-price' enters a rate of your own.");
    } else {
        println!("Provider prices ({adapter} / {}):", configured_model_id());
        for p in &rows {
            let stale = if p.is_stale(now) {
                "  âš  stale"
            } else {
                ""
            };
            println!(
                "  {:<16} {:>14} /s  from {}  {}",
                p.variant,
                code_core::video_studio::pricing::format_usd_micros(p.price_micros_usd_per_second),
                p.effective_from_unix,
                p.source
            );
            println!("{:<18}{} days old{}", "", p.age_secs(now) / 86_400, stale);
        }
        if let Some(pol) = policy {
            println!("  Price policy: {}", pol.multiplier_label());
        }
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// SET PRICE
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn cmd_set_price(
    dir: &Path,
    variant: &str,
    usd_per_second_micros: u64,
    source: &str,
    effective_from_unix: i64,
    supersede: bool,
    json: bool,
) -> Result<u8> {
    let variant = variant.trim();
    if variant.is_empty() || variant.len() > 64 {
        return Err(anyhow!("--variant must be 1..64 bytes"));
    }
    if usd_per_second_micros == 0 {
        // A zero rate row is a generation given away, and it would be
        // discovered only by the revenue report.
        return Err(anyhow!(
            "--usd-per-second-micros must be greater than zero; a zero rate is not a free tier"
        ));
    }
    let source = source.trim();
    if source.is_empty() || source.len() > 512 {
        return Err(anyhow!(
            "--source is required (1..512 bytes): it is shown to the user in the quote"
        ));
    }

    let identity = code_core::video_studio::capabilities::ProviderIdentity::current();
    let now = now_unix();
    let from = if effective_from_unix > 0 {
        effective_from_unix
    } else {
        now
    };

    let db = code_core::db::Db::open(dir.join("code.db")).await?;
    let store = code_core::video_studio::VideoStore::new(db.video_pool());

    if supersede {
        let existing = store
            .provider_prices(&identity.adapter, &configured_model_id())
            .await
            .map_err(|e| anyhow!("cannot read the price table: {e:#}"))?;
        for p in &existing {
            if p.variant == variant && p.effective_to_unix.is_none() && p.effective_from_unix < from
            {
                let mut closed = p.clone();
                closed.effective_to_unix = Some(from);
                store
                    .put_provider_price(&closed)
                    .await
                    .map_err(|e| anyhow!("cannot close the open row: {e:#}"))?;
            }
        }
    }

    let price = ProviderPrice {
        provider: identity.adapter.clone(),
        model: configured_model_id(),
        variant: variant.to_string(),
        price_micros_usd_per_second: usd_per_second_micros,
        effective_from_unix: from,
        effective_to_unix: None,
        source: source.to_string(),
        recorded_at_unix: now,
    };
    store
        .put_provider_price(&price)
        .await
        .map_err(|e| anyhow!("cannot record the price: {e:#}"))?;

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "video_price_set",
                "price": price,
            }))?
        );
    } else {
        println!(
            "Price set: {variant} = {} per second, effective from {from}",
            code_core::video_studio::pricing::format_usd_micros(usd_per_second_micros)
        );
        println!("Source: {source}");
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// REPORT
// ============================================================================

async fn cmd_report(
    dir: &Path,
    db: &code_core::db::Db,
    vault: &code_core::crypto::Vault,
    limit: usize,
    json: bool,
) -> Result<u8> {
    let store = code_core::video_studio::VideoStore::new(db.video_pool());
    let rows = code_core::video_studio::jobs::financial_rows(&store, VIDEO_OWNER, vault, limit)
        .await
        .map_err(|e| anyhow!("cannot read the job ledger: {e:#}"))?;

    let policy = PricingPolicy::from_env().ok();
    let mut report = code_core::video_studio::pricing::FinancialReport::from_jobs(&rows);
    if let Some(p) = policy.as_ref() {
        report = report.with_policy(p);
    }
// Open reservations are a LIVE fact, not a historical one: a hold
    // that exists right now is money the company owes back. Read from
    // the ledger rather than inferred from job rows, so the number here
    // and the number in `credits status` cannot differ.
    let state = code_core::billing::read_state(dir).await;
    #[allow(clippy::cast_sign_loss)]
    let reserved = state.reserved_micros().max(0) as u64;
    report.observe_open(reserved);

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "video_report",
                "report": report,
                "rendered": report.render(),
                "jobs_examined": rows.len(),
                "policy": policy,
                "open_reservations_micros": state.reserved_micros(),
                "available_micros": state.available_micros(),
                "chain": code_core::billing::verify_chain(&state),
            }))?
        );
    } else {
        println!("{}", report.render());
        println!();
        println!(
            "open reservations: {} Â· available: {}",
            code_core::billing::format_credits(state.reserved_micros()),
            code_core::billing::format_credits(state.available_micros())
        );
        println!(
            "Ledger: {}",
            code_core::billing::verify_chain(&state).render()
        );
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// RECONCILE
// ============================================================================

async fn cmd_reconcile(
    dir: &Path,
    db: &code_core::db::Db,
    vault: std::sync::Arc<code_core::crypto::Vault>,
    json: bool,
) -> Result<u8> {
    let session =
        code_core::video_studio::VideoSession::new(VIDEO_OWNER, db.video_pool(), dir, vault);
    // Without a provider there is nothing to resume against, and saying
    // so is more useful than a report of zeroes that reads like "all
    // clear".
    let ctx = session.job_context().map_err(|e| {
        anyhow!(
            "{e:#} - reconcile needs a configured provider ({})",
            code_core::video_studio::provider::env_keys::PROVIDER_API_KEY
        )
    })?;
    let report = code_core::video_studio::jobs::reconcile(&ctx, &session.vault)
        .await
        .map_err(|e| anyhow!("reconcile failed: {e:#}"))?;

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "video_reconcile",
                "report": report,
                "rendered": report.render(),
            }))?
        );
    } else {
        println!("{}", report.render());
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// REAP
// ============================================================================

async fn cmd_reap(dir: &Path, older_than_secs: i64, json: bool) -> Result<u8> {
    if older_than_secs < 0 {
        return Err(anyhow!(
            "--older-than-secs must be positive (0 means: use the policy TTL)"
        ));
    }
    let ttl = if older_than_secs == 0 {
        code_core::metering::MeterPolicy::default().reservation_ttl_secs
    } else {
        older_than_secs
    };
    let released = code_core::billing::reap_stale_reservations(dir, ttl)
        .await
        .map_err(|e| anyhow!("reap failed: {e}"))?;
    let freed: i64 = released
        .iter()
        .fold(0i64, |a, r| a.saturating_add(r.amount_micros));

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "video_reaped",
                "older_than_secs": ttl,
                "released_count": released.len(),
                "released_micros": freed,
            }))?
        );
    } else if released.is_empty() {
        println!("no orphaned reservations (nothing older than {ttl}s)");
    } else {
        println!(
            "{} reservation(s) released, {} back in the balance",
            released.len(),
            code_core::billing::format_credits(freed)
        );
        for r in &released {
            println!(
                "  {} hielt {}",
                r.run_id,
                code_core::billing::format_credits(r.amount_micros)
            );
        }
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// HELPERS
// ============================================================================

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}



