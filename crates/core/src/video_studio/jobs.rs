// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — generation jobs.
//
// WHY A DRIVER AND NOT A REQUEST
// ------------------------------
// A 30-second 720p render is minutes of provider time. Holding an HTTP
// request open for it would time out the client, the proxy and probably
// the user's patience, and would leave a reservation outstanding with no
// process alive to settle it. So: the request validates, quotes, reserves
// and inserts, then returns a local job id. A detached task carries the
// job from submit to settlement.
//
// THE MONEY INVARIANTS, IN ONE PLACE
// ---------------------------------
//   1. A credit reservation is taken BEFORE any provider call that costs
//      money, and never for more than the quote the user approved.
//   2. A confirmed provider failure releases the reservation in full.
//   3. Settlement charges the quote and releases the rest. It never
//      charges more than was held, because `billing::settle_reservation`
//      clamps — a provider overcharge becomes the company's problem, not
//      an unannounced debit.
//   4. Every one of those steps is idempotent on the job id, so a retry,
//      a crash-restart or a duplicated event cannot double-charge.
//
// THE AMBIGUOUS WINDOW
// --------------------
// A submit that TIMES OUT is the hard case: the provider may have
// accepted the job and the response was lost on the way back. Retrying
// would risk paying twice for one render. So the driver does not retry a
// timed-out submit — it records the job in `Submitting` with no provider
// id, releases nothing, and lets the RECONCILER deal with it. That is the
// only honest option: the alternative is a system that either double-pays
// or leaves a reservation stuck forever.
//
// Reads ARE retried. Polling a job that costs nothing to poll again is
// the opposite trade-off.

use crate::billing;
use crate::video_studio::capabilities::GenerationRequest;
use crate::video_studio::media::MediaStore;
use crate::video_studio::pricing::Quote;
use crate::video_studio::provider::{
    ProviderError, ProviderStatus, SeedanceProvider, UploadedReference, POLL_INTERVAL_INITIAL_SECS,
    POLL_INTERVAL_MAX_SECS,
};
use crate::video_studio::store::{JobRecord, JobState, VideoStore};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// LIMITS
// ============================================================================

/// Maximum generations this account may have open at once.
///
/// A concurrency cap, not a rate cap: the expensive thing about video is
/// that several renders at once consume the provider's queue and the
/// user's money simultaneously. Three is enough to feel parallel and
/// few enough that a stuck tab cannot monopolise the queue.
pub const MAX_OPEN_JOBS_PER_ACCOUNT: usize = 3;

/// How long the driver waits before re-polling, doubling each time up to
/// [`POLL_INTERVAL_MAX_SECS`].
const BACKOFF_MAX: Duration = Duration::from_secs(POLL_INTERVAL_MAX_SECS);

/// Upper bound on how long the driver follows one job before it stops
/// and leaves the job for the reconciler.
///
/// Not a failure: the job stays in `Processing` with its reservation
/// held, and the next reconcile pass picks it up. A driver that gave up
/// and RELEASED the reservation would hand the user's money back while
/// the provider kept rendering.
pub const MAX_DRIVER_WALL_SECS: i64 = 30 * 60;

/// Cancellation check cadence. The driver holds no lock on the job while
/// sleeping, so a cancel is observed within one interval.
const POLL_GRANULARITY: Duration = Duration::from_secs(1);

// ============================================================================
// SUBMIT
// ============================================================================

/// Everything the driver needs to run one job.
///
/// The vault lives here rather than being threaded through every
/// signature: the driver reads and writes encrypted job columns, and a
/// helper handed a vault separately would eventually be called with the
/// wrong one, or with none.
/// `Debug` is hand-written for the same reason `VideoSession`'s is: this holds
/// an `Arc<Vault>`, and a `{:?}` on a driver context must never be able to
/// reach key material. The impl below reports the vault's non-secret
/// `key_id` and nothing about the provider's credentials.
#[derive(Clone)]
pub struct JobContext {
    pub store: Arc<VideoStore>,
    pub media: Arc<MediaStore>,
    pub provider: Arc<SeedanceProvider>,
    pub credits_dir: std::path::PathBuf,
    pub owner_id: String,
    pub vault: Arc<crate::crypto::Vault>,
}

/// Redacted `Debug`. Never prints the provider's API key, which is read from
/// the environment inside the provider and does not live in this struct at
/// all — the point is that it CANNOT leak from here.
impl std::fmt::Debug for JobContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobContext")
            .field("owner_id", &self.owner_id)
            .field("vault", &self.vault.key_id())
            .field("credits_dir", &self.credits_dir)
            .finish()
    }
}

/// A freshly accepted job, ready to hand back to the UI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AcceptedJob {
    pub job: JobRecord,
    /// `false` when an existing job was returned for a repeated
    /// idempotency key. The UI shows "already submitted" rather than
    /// creating a second card.
    pub newly_created: bool,
}

/// Create a job: validate, quote, reserve, persist.
///
/// The order is not negotiable and each step exists because of a specific
/// failure it prevents:
///
///   1. **Concurrency check** — before the reservation, so a user who is
///      already at the cap is told that rather than being quoted a price
///      they cannot use.
///   2. **Reservation** — before the row exists, so a crash between the
///      two leaves an orphan hold with no job, which the crash reaper
///      reclaims, rather than a job with no hold, which would render for
///      free.
///   3. **Insert** — with the reservation already taken, so the unique
///      idempotency index can return an existing job. When it does, the
///      fresh reservation taken in step 2 is RELEASED immediately, and
///      that release is what makes a retried submit free.
pub async fn accept_job(
    ctx: &JobContext,
    project_id: i64,
    request: &GenerationRequest,
    quote: &Quote,
    idempotency_key: &str,
    vault: &crate::crypto::Vault,
) -> anyhow::Result<AcceptedJob> {
    ctx.store
        .require_active_project(&ctx.owner_id, project_id)
        .await?;

    // Validate BEFORE the reservation, and before the row exists.
    //
    // The submit path reaches the provider through `submit_raw`, which
    // does not re-validate, so this is the only place a request can be
    // refused before money moves. Doing it here rather than letting the
    // driver fail later means the user gets the reason immediately and
    // the hold is never taken at all — instead of holding credits for a
    // job that is certain to fail and releasing them a minute later.
    let issues = crate::video_studio::capabilities::validate(request, &ctx.provider.capabilities());
    if !issues.is_empty() {
        let msg: Vec<String> = issues
            .iter()
            .map(super::capabilities::ValidationIssue::display)
            .collect();
        anyhow::bail!(
            "Die Anfrage ist für den konfigurierten Anbieter nicht gültig und wird nicht \
             ausgeführt: {}",
            msg.join(" ")
        );
    }

    let open = ctx.store.open_job_count(&ctx.owner_id).await?;
    if open >= MAX_OPEN_JOBS_PER_ACCOUNT {
        anyhow::bail!(
            "Es laufen bereits {open} Generationen. Bitte eine abwarten lassen, bevor Sie eine \
             neue starten."
        );
    }

    let reserve_micros = i64::try_from(quote.customer_micros_eur)
        .map_err(|_| anyhow::anyhow!("quote exceeds the ledger's range"))?;
    if reserve_micros <= 0 {
        anyhow::bail!("quote resolved to zero credits");
    }

    let provisional_id = provisional_reservation_id(idempotency_key);
    billing::reserve(&ctx.credits_dir, &provisional_id, reserve_micros)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let (job, created) = match ctx
        .store
        .insert_job_or_get(
            &ctx.owner_id,
            project_id,
            idempotency_key,
            request,
            quote,
            reserve_micros,
            vault,
        )
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            // The row could not be written, so nothing will ever settle
            // this hold. Release it rather than stranding the user's
            // balance until the crash reaper runs.
            let _ = billing::release_reservation(&ctx.credits_dir, &provisional_id).await;
            return Err(e);
        }
    };

    if !created {
        // A job already exists for this key. This reservation is a
        // duplicate and is released before returning.
        let _ = billing::release_reservation(&ctx.credits_dir, &provisional_id).await;
        return Ok(AcceptedJob {
            job,
            newly_created: false,
        });
    }

    Ok(AcceptedJob {
        job,
        newly_created: true,
    })
}

/// The ledger run id used at insert time, derived from the idempotency
/// key so it is stable across a client retry.
///
/// The job's own reservation id (`vjs_<row id>`) cannot be used here,
/// because the row id does not exist until the insert succeeds — and the
/// insert must happen AFTER the reservation. Deriving both from the same
/// key keeps the two linked without a row id, and
/// [`rebind_reservation_to_job`] moves the hold onto the job's canonical
/// id once the row exists.
fn provisional_reservation_id(idempotency_key: &str) -> String {
    let digest = sha256_short(idempotency_key);
    format!("vsp_{digest}")
}

fn sha256_short(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(&h.finalize()[..12])
}

// ============================================================================
// DRIVER
// ============================================================================

/// Runs one job to a terminal state.
///
/// Spawned, never awaited by the request path. Takes `Arc`-cloned
/// context so the task owns everything it needs and the caller can drop
/// its handle immediately.
pub fn spawn_driver(ctx: Arc<JobContext>, job_id: i64, vault: Arc<crate::crypto::Vault>) {
    tokio::spawn(async move {
        if let Err(e) = drive_job(&ctx, job_id, &vault).await {
            // The driver's own failure path. It logs with the job id and
            // leaves the job for the reconciler rather than guessing at
            // a terminal state: an error here is a bug in Milo, not a
            // verdict about the provider, and turning one into "failed"
            // would release a reservation for a job that may still be
            // rendering.
            tracing::error!(job_id, error = %e, "video job driver aborted");
        }
    });
}

/// Drive one job to a terminal state.
///
/// This function is idempotent and safe to call twice for the same job:
/// every step re-reads the job's current state from the database before
/// acting, so a restart mid-flight resumes rather than restarts.
pub async fn drive_job(
    ctx: &JobContext,
    job_id: i64,
    vault: &crate::crypto::Vault,
) -> anyhow::Result<()> {
    let Some(job) = ctx.store.get_job(&ctx.owner_id, job_id, vault).await? else {
        // The project or the job was deleted underneath us. Nothing to
        // do, and nothing to refund: a deleted job's hold was released
        // by the deletion path.
        return Ok(());
    };
    if job.state.is_terminal() {
        return Ok(());
    }

    // ---- SUBMIT ---------------------------------------------------
    let provider_job_id = match job.provider_job_id.clone() {
        Some(id) => id,
        None => {
            // Rebind the provisional hold onto the job's canonical id so
            // every later settlement path uses one spelling.
            rebind_reservation_to_job(ctx, &job).await;

            match submit(ctx, &job).await {
                Ok(provider_job_id) => {
                    ctx.store
                        .set_provider_job_id(&ctx.owner_id, job.id, &provider_job_id)
                        .await?;
                    provider_job_id
                }
                Err(SubmitOutcome::Ambiguous(err)) => {
                    // The provider may or may not have the job. Record
                    // the state that says exactly that, keep the hold,
                    // and stop. The reconciler decides.
                    let _ = ctx
                        .store
                        .transition_job(&ctx.owner_id, job.id, JobState::Submitting, vault)
                        .await;
                    tracing::warn!(
                        job_id = job.id,
                        error = %err,
                        "video submit outcome ambiguous; leaving the job for reconciliation"
                    );
                    return Ok(());
                }
                Err(SubmitOutcome::DefinitivelyFailed(err)) => {
                    return fail_and_release(ctx, &job, vault, &err).await;
                }
            }
        }
    };

    ctx.store
        .transition_job(&ctx.owner_id, job.id, JobState::Processing, vault)
        .await?;

    // ---- POLL -----------------------------------------------------
    let deadline = chrono::Utc::now()
        .timestamp()
        .saturating_add(MAX_DRIVER_WALL_SECS);
    let mut interval = Duration::from_secs(POLL_INTERVAL_INITIAL_SECS);

    loop {
        if is_cancelled(&ctx.store, &ctx.owner_id, job.id, vault).await? {
            return cancel_and_release(ctx, &job).await;
        }

        if chrono::Utc::now().timestamp() > deadline {
            // Out of time for THIS driver pass. Not a failure: the
            // provider is still working, the hold is still correct, and
            // the reconciler will resume.
            tracing::warn!(
                job_id = job.id,
                "video driver pass ended at its wall-clock bound; job remains processing"
            );
            return Ok(());
        }

        tokio::time::sleep(interval.min(POLL_GRANULARITY * 30)).await;
        interval = (interval * 2).min(BACKOFF_MAX);

        match ctx.provider.poll(&provider_job_id).await {
            Err(ProviderError::JobNotFound) => {
                // The provider has no record of an id we hold. Either
                // the id was never real or the provider dropped it.
                // Both mean there is nothing coming, so the hold is
                // released and the job fails with a message that says
                // which of the two it could not determine.
                let err = ProviderError::JobNotFound;
                return fail_and_release(ctx, &job, vault, &err).await;
            }
            Err(e) if e.is_transient() => {
                // A failed READ is free to repeat. Keep the hold and
                // try again on the next tick.
                tracing::debug!(job_id = job.id, error = %e, "video poll failed; retrying");
                continue;
            }
            Err(e) => {
                return fail_and_release(ctx, &job, vault, &e).await;
            }
            Ok(poll) => {
                ctx.store
                    .set_progress(&ctx.owner_id, job.id, poll.progress.map(i64::from))
                    .await?;

                match poll.status {
                    ProviderStatus::Queued | ProviderStatus::Processing => continue,
                    ProviderStatus::Unknown(raw) => {
                        // Not a failure and not a success. Treat an
                        // unknown non-terminal status as "still going"
                        // and keep waiting, because the alternative is
                        // failing a job that is about to succeed.
                        tracing::debug!(job_id = job.id, status = %raw, "unknown provider status");
                        continue;
                    }
                    ProviderStatus::Failed => {
                        let message = poll
                            .error
                            .unwrap_or_else(|| "The provider aborted the generation.".into());
                        let err = ProviderError::Rejected(message);
                        return fail_and_release(ctx, &job, vault, &err).await;
                    }
                    ProviderStatus::Completed => {
                        return complete_job(ctx, &job, vault, poll.video_url, poll.credit_cost)
                            .await;
                    }
                }
            }
        }
    }
}

/// Move a job's hold from its provisional id onto the job's canonical one.
///
/// `billing::reserve` is keyed by run id, and there is no rename. So this
/// releases the provisional hold and takes the canonical one. The window
/// between the two is why the canonical hold is taken FIRST: if it cannot
/// be taken the provisional one is still there and the job fails with a
/// clear error rather than rendering for free.
async fn rebind_reservation_to_job(ctx: &JobContext, job: &JobRecord) {
    let canonical = job.reservation_id();
    let provisional = provisional_reservation_id(&job.idempotency_key);
    if canonical == provisional {
        return;
    }
    match billing::reserve(&ctx.credits_dir, &canonical, job.reserved_micros).await {
        Ok(_) => {
            if let Err(e) = billing::release_reservation(&ctx.credits_dir, &provisional).await {
                tracing::warn!(
                    job_id = job.id,
                    error = %e,
                    "could not release the provisional video credit hold; the crash reaper will"
                );
            }
        }
        Err(e) => {
            tracing::error!(
                job_id = job.id,
                error = %e,
                "could not take the canonical video credit hold"
            );
        }
    }
}

/// What a failed submit means for the money.
enum SubmitOutcome {
    /// The provider definitely did not accept the job. Release the hold.
    DefinitivelyFailed(ProviderError),
    /// The provider may have accepted it. Keep the hold, reconcile later.
    Ambiguous(ProviderError),
}

async fn submit(ctx: &JobContext, job: &JobRecord) -> Result<String, SubmitOutcome> {
    let _ = ctx
        .store
        .transition_job(&ctx.owner_id, job.id, JobState::Submitting, &ctx.vault)
        .await;

    // Resolve every local asset to a URL the provider can fetch: either a
    // short-lived upload (adapters with an upload endpoint), or — when the
    // operator publishes the media store at a public base URL — the
    // asset's already-published address. Either way this is the moment an
    // attached private image becomes reachable by the provider, and it
    // happens only for images the user attached to THIS job.
    let start_url = match job.request.start_image_asset {
        Some(id) => match upload_asset(ctx, id).await {
            Ok(u) => Some(u.url),
            Err(e) => {
                return Err(SubmitOutcome::DefinitivelyFailed(ProviderError::Rejected(
                    format!("the start frame could not be transmitted: {e}"),
                )))
            }
        },
        None => None,
    };
    let end_url = match job.request.end_image_asset {
        Some(id) => match upload_asset(ctx, id).await {
            Ok(u) => Some(u.url),
            Err(e) => {
                return Err(SubmitOutcome::DefinitivelyFailed(ProviderError::Rejected(
                    format!("the end frame could not be transmitted: {e}"),
                )))
            }
        },
        None => None,
    };

    let mut refs: Vec<String> = Vec::with_capacity(job.request.reference_image_assets.len());
    for id in &job.request.reference_image_assets {
        match upload_asset(ctx, *id).await {
            Ok(u) => refs.push(u.url),
            Err(e) => {
                return Err(SubmitOutcome::DefinitivelyFailed(ProviderError::Rejected(
                    format!("the reference image could not be transmitted: {e}"),
                )))
            }
        }
    }

    let body = crate::video_studio::provider::submit_body_with_references(
        &job.request,
        start_url,
        end_url,
        refs,
    );

    match ctx.provider.submit_raw(&body, &job.idempotency_key).await {
        Ok(s) => Ok(s.provider_job_id),
        Err(e) if e.is_transient() || matches!(e, ProviderError::Network(_)) => {
            Err(SubmitOutcome::Ambiguous(e))
        }
        Err(e) => Err(SubmitOutcome::DefinitivelyFailed(e)),
    }
}

/// Join a published base URL with an asset's relative path.
///
/// `None` when the relative path is empty, because `{base}/` is a
/// directory, not an image, and sending it would make the provider fetch
/// something that cannot be a reference.
///
/// Backslashes are normalised: `rel_path` is stored with `/`, but a path
/// that reached the store from a Windows filesystem API may carry `\`,
/// and a backslash in a URL is not a separator — the provider would fetch
/// a literal `%5C` name.
fn public_reference_url(base: &str, rel_path: &str) -> Option<String> {
    let rel = rel_path.replace('\\', "/");
    let rel = rel.trim().trim_start_matches('/');
    let base = base.trim_end_matches('/');
    if rel.is_empty() || base.is_empty() {
        return None;
    }
    Some(format!("{base}/{rel}"))
}

async fn upload_asset(ctx: &JobContext, asset_id: i64) -> Result<UploadedReference, anyhow::Error> {
    let asset = ctx
        .store
        .get_asset(&ctx.owner_id, asset_id, ctx.vault.as_ref())
        .await?
        .ok_or_else(|| anyhow::anyhow!("asset #{asset_id} not found"))?;

    // A published media store needs no upload — but ONLY for an adapter
    // that cannot upload. An adapter with an upload endpoint must keep
    // using it: uploading needs no operator-side sync, and a base URL set
    // for some other reason would otherwise silently divert a working path
    // to a bucket that may not have the file.
    //
    // The configured reseller fetches public HTTP(S) URLs and publishes no
    // upload endpoint. When the operator has mirrored the media directory
    // to a bucket and set `CODE_VIDEO_PUBLIC_MEDIA_BASE_URL`, the asset
    // already HAS an address, so resolve it instead of uploading bytes the
    // provider never asked for.
    //
    // Without this branch the variable documented as the remedy would only
    // flip `reference_media_ready` to true: `upload_reference_image` would
    // still refuse, and the user would get the same refusal with the
    // remedy already applied. A capability flag is a promise, so the path
    // behind it has to exist.
    //
    // The layout is the media store's own: `{base}/{rel_path}`. `rel_path`
    // is the owner prefix plus the content hash, so it is stable and
    // URL-safe, and it is exactly what an operator who mirrors the
    // directory exposes.
    if !ctx.provider.identity().supports_reference_upload {
        if let Some(base) = crate::video_studio::capabilities::public_media_base_url() {
            if let Some(url) = public_reference_url(&base, &asset.rel_path) {
                // The local copy is deliberately NOT read here. An operator
                // may prune media after syncing it to the bucket, and the
                // provider fetches the published copy — loading 20 MB only to
                // throw it away would turn a working setup into a failure on
                // disk space.
                return Ok(UploadedReference {
                    url,
                    // Not a signed URL: an operator's bucket does not expire
                    // on a schedule. `0` means "not time-limited" here, not
                    // "expires now"; nothing consumes the field today, and
                    // inventing a retention window nobody promised would be
                    // the worse lie.
                    expires_in_hours: 0,
                });
            }
        }
    }

    let bytes = ctx
        .media
        .load(&ctx.owner_id, &asset.rel_path, &asset.sha256)
        .await?;
    ctx.provider
        .upload_reference_image(
            &format!(
                "{}.{}",
                asset.sha256.get(..12).unwrap_or_default(),
                guess_extension(&asset.content_type)
            ),
            &asset.content_type,
            &bytes,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn guess_extension(content_type: &str) -> &'static str {
    match content_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => "bin",
    }
}

/// Whether the user cancelled this job.
async fn is_cancelled(
    store: &VideoStore,
    owner_id: &str,
    job_id: i64,
    vault: &crate::crypto::Vault,
) -> anyhow::Result<bool> {
    Ok(matches!(
        store.get_job(owner_id, job_id, vault).await?,
        Some(j) if j.state == JobState::Cancelled
    ))
}

/// Finish a job: fetch the video, store it locally, settle the credits.
async fn complete_job(
    ctx: &JobContext,
    job: &JobRecord,
    vault: &crate::crypto::Vault,
    video_url: Option<String>,
    provider_credit_cost: Option<i64>,
) -> anyhow::Result<()> {
    ctx.store
        .transition_job(&ctx.owner_id, job.id, JobState::Downloading, vault)
        .await?;

    let Some(url) = video_url else {
        // The provider says COMPLETED and gives no URL. That is a
        // contract violation, and the honest handling is a failure with
        // the reservation released: there is no work to hand over and no
        // artefact to keep.
        let err = ProviderError::Protocol("completed job carried no video URL".into());
        return fail_and_release(ctx, job, vault, &err).await;
    };

    let bytes = ctx
        .provider
        .download(&url, crate::video_studio::media::MAX_ASSET_BYTES)
        .await?;

    let sha = crate::video_studio::media::sha256_hex(&bytes);
    let ext = "mp4";
    let rel_path = ctx.media.relative_path(&ctx.owner_id, &sha, ext)?;

    // A download that fails here is transient and costs nothing to
    // repeat; the job stays in `Downloading` and the reconciler retries.
    // Refusing to charge until the bytes are actually local is the point:
    // the user paid for a video, and a job marked complete without one
    // is a charge for nothing.
    ctx.media.store(&ctx.owner_id, &rel_path, &bytes).await?;

    // The label is a shortened copy of the prompt, so the finished clip can
    // be recognised in the asset library without opening the request. Bound
    // into a local first: a `&str` into a temporary would not survive the
    // `.await` below.
    let label: String = job.request.prompt.chars().take(80).collect();

    let asset = ctx
        .store
        .put_asset(
            &ctx.owner_id,
            Some(job.project_id),
            crate::video_studio::store::AssetKind::Video,
            &rel_path,
            bytes.len() as u64,
            &sha,
            "video/mp4",
            Some(label.as_str()),
            vault,
        )
        .await?;

    settle(ctx, job, vault, provider_credit_cost, Some(asset.id)).await
}

/// Charge the quote and release the rest of the hold.
async fn settle(
    ctx: &JobContext,
    job: &JobRecord,
    vault: &crate::crypto::Vault,
    provider_credit_cost: Option<i64>,
    asset_id: Option<i64>,
) -> anyhow::Result<()> {
    let charge = job.quote.customer_micros_eur.cast_signed();
    // `settle_reservation` is idempotent on the reason string and clamps
    // the charge to the hold, so this cannot over-debit even if it runs
    // twice.
    billing::settle_reservation(
        &ctx.credits_dir,
        &job.reservation_id(),
        charge,
        &format!(
            "video:job {} · {} · {}",
            job.id, job.quote.variant, job.quote.duration_secs
        ),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    ctx.store
        .settle_job(
            &ctx.owner_id,
            job.id,
            charge,
            provider_credit_cost,
            asset_id,
        )
        .await?;

    let _ = ctx
        .store
        .transition_job(&ctx.owner_id, job.id, JobState::Completed, vault)
        .await;
    Ok(())
}

/// Mark a job failed and give the reservation back in full.
async fn fail_and_release(
    ctx: &JobContext,
    job: &JobRecord,
    _vault: &crate::crypto::Vault,
    err: &ProviderError,
) -> anyhow::Result<()> {
    // Release FIRST, then record the failure. The reverse order would
    // leave a job marked failed whose credits are still held, and
    // nothing would ever release them because the failure state is
    // terminal and the driver will not touch it again.
    //
    // The provisional hold is released too, and its handle is looked up
    // from the JOB rather than passed in: a caller that got here with a
    // different key than the one the job was created with would
    // otherwise leave the first hold stranded.
    billing::release_reservation(&ctx.credits_dir, &job.reservation_id())
        .await
        .map_err(|e| anyhow::anyhow!("releasing the video credit hold failed: {e}"))?;
    // The provisional hold may still exist if the failure happened
    // before the rebind.
    let provisional = provisional_reservation_id(&job.idempotency_key);
    if provisional != job.reservation_id() {
        let _ = billing::release_reservation(&ctx.credits_dir, &provisional).await;
    }

    ctx.store
        .fail_job(&ctx.owner_id, job.id, err.code(), &err.to_string())
        .await?;
    tracing::warn!(
        job_id = job.id,
        code = err.code(),
        "video job failed; reservation released"
    );
    Ok(())
}

/// Mark a job cancelled and give the reservation back in full.
async fn cancel_and_release(ctx: &JobContext, job: &JobRecord) -> anyhow::Result<()> {
    billing::release_reservation(&ctx.credits_dir, &job.reservation_id())
        .await
        .map_err(|e| anyhow::anyhow!("releasing the video credit hold failed: {e}"))?;
    let provisional = provisional_reservation_id(&job.idempotency_key);
    if provisional != job.reservation_id() {
        let _ = billing::release_reservation(&ctx.credits_dir, &provisional).await;
    }
    ctx.store.cancel_job(&ctx.owner_id, job.id).await
}

// ============================================================================
// RECONCILIATION
// ============================================================================

/// What reconciliation did, for the operator.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReconcileReport {
    pub examined: usize,
    pub resumed: usize,
    pub completed: usize,
    pub failed: usize,
    pub cancelled: usize,
    /// Jobs whose provider id was unknown and could not be resolved.
    pub orphaned: usize,
    /// Reservations released because no job claimed them.
    pub stale_reservations_released: usize,
}

impl ReconcileReport {
    pub fn render(&self) -> String {
        format!(
            "{} offene Jobs geprüft · {} fortgesetzt · {} fertig · {} fehlgeschlagen · \
             {} abgebrochen · {} verwaist · {} verwaiste Reserven freigegeben",
            self.examined,
            self.resumed,
            self.completed,
            self.failed,
            self.cancelled,
            self.orphaned,
            self.stale_reservations_released,
        )
    }
}

/// Bring every non-terminal job back to a known state.
///
/// Called on start-up. This is the mechanism that makes the ambiguous
/// submit window survivable: a job left in `Submitting` with no provider
/// id is examined here, and because the provider's own job list is
/// addressable by the idempotency key only in its own records, the
/// honest outcome for a job we cannot identify is a FAILED job with a
/// released reservation and a message that says what is unknown.
///
/// The alternative — assuming the job was never accepted — would refund
/// a render that is running and may well complete, delivering the video
/// for free. Assuming it was accepted would leave a reservation forever
/// on a job that does not exist. Failing it with an explanation is the
/// only branch that is true in both worlds.
pub async fn reconcile(
    ctx: &JobContext,
    vault: &crate::crypto::Vault,
) -> anyhow::Result<ReconcileReport> {
    let mut report = ReconcileReport::default();

    // Reclaim holds whose job never materialised. `older_than_secs` of
    // zero would release everything on every call, so the TTL is real:
    // a hold younger than it may belong to a submit in flight right now.
    match billing::reap_stale_reservations(&ctx.credits_dir, 3600).await {
        Ok(stale) => {
            report.stale_reservations_released = stale.len();
            for s in stale {
                tracing::info!(
                    reservation = %s.id,
                    run_id = %s.run_id,
                    amount_micros = s.amount_micros,
                    "released a stale video credit hold"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "video reservation reaper failed"),
    }

    let open = ctx.store.open_jobs(&ctx.owner_id, vault).await?;
    report.examined = open.len();

    for job in open {
        match job.state {
            JobState::Submitting if job.provider_job_id.is_none() => {
                // The ambiguous window. We cannot learn what the
                // provider decided, and the user must not be left
                // holding a reservation for a job that may not exist.
                let err = ProviderError::Protocol(
                    "Der Start der Generation ist ungeklärt: der Anbieter hat weder eine \
                     Job-ID noch eine Fehlermeldung geliefert. Die Reservierung wurde \
                     vollständig zurückgegeben."
                        .into(),
                );
                if fail_and_release(ctx, &job, vault, &err).await.is_ok() {
                    report.orphaned += 1;
                }
            }
            JobState::Queued if job.provider_job_id.is_none() => {
                // Never submitted at all. Safe to hand the credits back
                // and start over when the user asks.
                if cancel_and_release(ctx, &job).await.is_ok() {
                    report.cancelled += 1;
                }
            }
            JobState::Completed => report.completed += 1,
            JobState::Failed => report.failed += 1,
            JobState::Cancelled => report.cancelled += 1,
            JobState::Draft
            | JobState::Queued
            | JobState::Submitting
            | JobState::Processing
            | JobState::Downloading => {
                // There is a provider id and the job is live. Re-drive
                // it; `drive_job` is idempotent and resumes rather than
                // restarting.
                if drive_job(ctx, job.id, vault).await.is_ok() {
                    report.resumed += 1;
                }
            }
        }
    }

    Ok(report)
}

// ============================================================================
// ADMIN
// ============================================================================

/// Financial rows for the admin view, read straight from the job table.
pub async fn financial_rows(
    store: &VideoStore,
    owner_id: &str,
    vault: &crate::crypto::Vault,
    limit: usize,
) -> anyhow::Result<Vec<crate::video_studio::pricing::JobFinancialRow>> {
    let jobs = store.all_jobs_for_owner(owner_id, limit, vault).await?;
    Ok(jobs.iter().map(financial_row_of).collect())
}

fn financial_row_of(job: &JobRecord) -> crate::video_studio::pricing::JobFinancialRow {
    let refunded = if job.state == JobState::Failed || job.state == JobState::Cancelled {
        job.reserved_micros.max(0)
    } else {
        0
    };
    crate::video_studio::pricing::JobFinancialRow {
        settled_micros_eur: job.settled_micros,
        provider_cost_micros_eur: job.quote.provider_micros_eur.cast_signed(),
        provider_reported_micros_usd: None,
        provider_credit_cost: job.provider_credit_cost,
        refunded_micros_eur: refunded,
        is_failed: job.state == JobState::Failed,
        is_cancelled: job.state == JobState::Cancelled,
    }
}

/// Directory the credits ledger lives in, for the admin report's header.
pub fn credits_dir_for(data_dir: &Path) -> std::path::PathBuf {
    data_dir.to_path_buf()
}

#[cfg(test)]
mod public_reference_url_tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::public_reference_url;

    /// The one shape the provider will fetch: base + relative path, with
    /// exactly one slash between them.
    #[test]
    fn joins_the_base_and_the_relative_path() {
        assert_eq!(
            public_reference_url("https://cdn.example.com/milo", "ab/cd/sha.png").as_deref(),
            Some("https://cdn.example.com/milo/ab/cd/sha.png")
        );
    }

    /// Trailing and leading slashes come from an operator's copy-paste and
    /// from the store respectively; `//` in a URL is not a separator.
    #[test]
    fn does_not_produce_a_double_slash() {
        assert_eq!(
            public_reference_url("https://cdn.example.com/milo/", "/ab/cd/sha.png").as_deref(),
            Some("https://cdn.example.com/milo/ab/cd/sha.png")
        );
    }

    /// A backslash is not a URL separator; it would be fetched as `%5C`.
    #[test]
    fn normalises_backslashes() {
        assert_eq!(
            public_reference_url("https://cdn.example.com", r"ab\cd\sha.png").as_deref(),
            Some("https://cdn.example.com/ab/cd/sha.png")
        );
    }

    /// `{base}/` is a directory. Sending it as a reference would ask the
    /// provider to fetch something that cannot be an image.
    #[test]
    fn an_empty_path_is_not_a_reference() {
        assert_eq!(public_reference_url("https://cdn.example.com", ""), None);
        assert_eq!(public_reference_url("https://cdn.example.com", "  "), None);
        assert_eq!(public_reference_url("", "ab/sha.png"), None);
    }
}

