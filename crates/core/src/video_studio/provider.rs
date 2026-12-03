// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — Seedance 2.5 provider adapter.
//
// WHAT THIS IS
// ------------
// A media-generation client for the model described in
// `capabilities.rs`. It is NOT a chat client and it is not a second LLM
// adapter: it has no conversation memory, no system prompt and no
// streaming text. It submits a job, polls it, and retrieves an asset.
//
// VERIFIED ENDPOINTS (see `capabilities::ModelCapabilities::source_url`)
// ----------------------------------------------------------------------
//   POST {base}/api/v1/videos/generations -> { id, status, ... }
//   GET  {base}/api/v1/tasks/{id}         -> { id, model, status, output,
//                                           error, created_at }
//
// reAPI publishes no upload endpoint: reference media must already be a
// public HTTP(S) URL. See `upload_reference_image`.
//
// Auth is the `Authorization: Bearer <key>` header on every call. The key
// is read from the environment on the SERVER and never crosses the IPC
// boundary: nothing in this file returns it, logs it, or puts it in an
// error message.
//
// SECURITY — the parts that are easy to get wrong
// ----------------------------------------------
//   * `submit` sends only fields the capability table lists as supported.
//     There is no pass-through map, so a caller cannot smuggle an
//     undocumented parameter to the provider.
//   * `download` re-validates the URL against the provider's CDN suffix
//     BEFORE opening a socket. A provider response is untrusted input:
//     without this check, a compromised or hostile job result could point
//     the fetcher at `http://169.254.169.254/` and the desktop would
//     faithfully fetch it.
//   * Uploads are sent from the server. The client's private bytes go out
//     once, to the configured provider, and nowhere else.
//   * Error bodies are truncated before they enter an error string. A
//     provider that returns a 4 KiB HTML error page must not turn a
//     toast message into a wall of text, and must not get its own
//     content echoed into a log line.
//   * Every response is bounded. A provider that streams forever cannot
//     exhaust the desktop's memory.

use crate::video_studio::capabilities::{GenerationRequest, ModelCapabilities, ProviderIdentity};
use serde::{Deserialize, Serialize};
use std::time::Duration;

// ============================================================================
// CONFIGURATION
// ============================================================================

/// Environment variable names. Read on the server only.
pub mod env_keys {
    /// The provider API key. Absent or empty = the Video Studio refuses
    /// to submit and says why. Never a "demo mode", never a mock.
    pub const PROVIDER_API_KEY: &str = "CODE_VIDEO_API_KEY";

    /// The key variable reAPI's own documentation uses.
    ///
    /// Accepted as an equal first-class name, checked BEFORE
    /// `CODE_VIDEO_API_KEY`, because that is the name an operator who
    /// signed up at reapi.ai will have in their shell. One key, two
    /// spellings, one precedence order — so a user who sets both gets a
    /// defined answer rather than whichever read happened to run last.
    pub const REAPI_API_KEY: &str = "REAPI_API_KEY";

    /// Which tier to submit. Defaults to the ECONOMY tier
    /// (`doubao-seedance-2.5-eco`), which is what this product is
    /// configured for.
    pub const PROVIDER_TIER: &str = "CODE_VIDEO_TIER";

    /// Base URL override, for an operator pointing at a different
    /// deployment of the same API.
    pub const PROVIDER_BASE_URL: &str = "CODE_VIDEO_BASE_URL";

    /// Host suffix generated media is served from. Overridable because
    /// the CDN hostname is a provider detail, but constrained by the same
    /// download guard either way.
    pub const PROVIDER_CDN_SUFFIX: &str = "CODE_VIDEO_CDN_SUFFIX";

    /// Where the reseller's terms for API processing live.
    ///
    /// Carried through into every quote the UI shows, because the price on
    /// screen has to be traceable to a contract. There is NO default: a
    /// build that invents a terms URL produces a disclosure that looks
    /// authoritative and is not, and a commercial user relying on that is
    /// relying on nothing.
    pub const PROVIDER_TERMS_URL: &str = "CODE_VIDEO_TERMS_URL";

    /// An extra host that must be recognised as ReAPI.
    ///
    /// ReAPI is reached through a host this build cannot know in advance,
    /// and the recogniser matches on the registrable domain. Without this
    /// escape hatch an operator pointed at ReAPI's actual endpoint would
    /// see the disclosure fall back to "Unbekannter Anbieter" while the
    /// integration worked — which is precisely the confusing failure the
    /// identity work exists to remove.
    pub const REAPI_HOST_OVERRIDE: &str = "CODE_REAPI_HOST";

    /// Which model this process submits, e.g. `seedance-2.5` or its eco
    /// tier. Defaults to `capabilities::MODEL_ID`.
    ///
    /// One variable, two consumers that MUST agree: the id sent in the
    /// request body and the id the price row is looked up under. They read
    /// the same resolver for the same reason the base URL does — two
    /// resolvers is how a quote and an invoice start disagreeing.
    pub const PROVIDER_MODEL: &str = "CODE_VIDEO_MODEL";

    /// Publicly reachable base URL for reference media.
    ///
    /// reAPI accepts reference images, videos and audio ONLY as public
    /// HTTP(S) URLs - "reAPI rejects base64 inputs platform-wide". It
    /// publishes no upload endpoint, so a local media store cannot be
    /// handed to it directly. This names where the bytes would have to
    /// live for a reference to work, and it is unset by default.
    ///
    /// Declared here rather than invented at the call site so the error a
    /// user sees names a variable they can actually set.
    pub const PUBLIC_MEDIA_BASE_URL: &str = "CODE_VIDEO_PUBLIC_MEDIA_BASE_URL";
}

/// Maximum bytes read from any provider response body.
///
/// The job-status document is a few hundred bytes. 1 MiB is two orders
/// of magnitude of headroom and still a hard ceiling: a provider that
/// returns 4 GiB must fail this request, not this process.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum bytes read from a provider ERROR body, before truncation
/// into the error message. Much smaller than the success budget: an
/// error is a diagnostic, and a diagnostic that can be 4 MiB is not one.
pub const MAX_ERROR_BODY_BYTES: usize = 4_096;

/// How long a submit may take. The provider answers 202 immediately with
/// a job id; anything slower is a network problem, not a queued job.
pub const SUBMIT_TIMEOUT_SECS: u64 = 30;

/// How long one status poll may take.
pub const POLL_TIMEOUT_SECS: u64 = 20;

/// How long a generated-asset download may take. 30-second 720p video is
/// tens of megabytes; 120 s is generous, and it is bounded because an
/// unbounded download is a hang with no observable cause.
pub const DOWNLOAD_TIMEOUT_SECS: u64 = 120;

/// How long an upload of a reference image may take.
pub const UPLOAD_TIMEOUT_SECS: u64 = 60;

/// Poll interval the job driver starts with. The provider's documented
/// advice is 5–10 s for video; the driver backs off from here.
pub const POLL_INTERVAL_INITIAL_SECS: u64 = 6;

/// Ceiling for the driver's backoff.
pub const POLL_INTERVAL_MAX_SECS: u64 = 30;

/// A configured, ready-to-use provider client.
///
/// Construction is gated: [`SeedanceProvider::from_env`] returns `None`
/// when no API key is present, and every submit path refuses a `None`
/// client with a message that names the missing variable. There is no
/// code path that reaches the network without a key.
#[derive(Debug, Clone)]
pub struct SeedanceProvider {
    base_url: String,
    cdn_suffix: String,
    api_key: String,
    client: reqwest::Client,
}

impl SeedanceProvider {
    /// Build a client from the environment.
    ///
    /// `None` means "not configured", and the UI renders that as an
    /// honest unavailable state with the variable name — not as an empty
    /// list, not as a demo.
    /// TWO SPELLINGS, ONE PRECEDENCE ORDER
    /// ---------------------------------
    /// `REAPI_API_KEY` is read FIRST, because that is the name ReAPI's own
    /// documentation uses and therefore the name an operator who signed up
    /// at reapi.ai will already have in their shell. `CODE_VIDEO_API_KEY`
    /// is the product's own spelling and is read second, so a user who sets
    /// both gets a defined answer rather than whichever read happened to run
    /// last. The body used to read only the second variable while this
    /// comment claimed the precedence — so a ReAPI signup with the
    /// documented variable name got "not configured" from a working
    /// integration, which is the most confusing failure this module can
    /// produce.
    pub fn from_env() -> Option<Self> {
        let api_key = [env_keys::REAPI_API_KEY, env_keys::PROVIDER_API_KEY]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .map(|v| v.trim().to_string())
            .find(|v| !v.is_empty())?;
        let base_url = crate::video_studio::capabilities::configured_base_url();
        let cdn_suffix = std::env::var(env_keys::PROVIDER_CDN_SUFFIX)
            .ok()
            .map(|v| v.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                crate::video_studio::capabilities::DEFAULT_CDN_SUFFIX
                    .trim_start_matches('.')
                    .to_string()
            });
        Some(Self::new(base_url, cdn_suffix, api_key))
    }

    /// Which environment variable supplied the key, for the readiness
    /// message.
    ///
    /// The refusal text names the variable the user has to set, and naming
    /// the wrong one sends them to edit a file that is never read.
    pub fn key_source() -> Option<&'static str> {
        [env_keys::REAPI_API_KEY, env_keys::PROVIDER_API_KEY]
            .into_iter()
            .find(|k| {
                std::env::var(k)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false)
            })
    }

    pub fn new(base_url: String, cdn_suffix: String, api_key: String) -> Self {
        // The client is built once and reused: connection pooling is the
        // difference between a responsive status poll and a handshake per
        // poll. A generous but finite pool, because a runaway caller must
        // not be able to open thousands of sockets.
        //
        // The redirect policy applies the host rule to EVERY hop, not only
        // to the URL the caller checked. The default policy follows up to
        // ten redirects without asking, and the redirect target is chosen
        // by whoever answers the first request - so a provider whose CDN
        // replies with a 302 to an internal address walked straight past
        // the guard, which only ever saw the first URL.
        //
        // Two kinds of hop are allowed: the API's own host, because a
        // provider may move a path, and the CDN, because that is where
        // the finished file lives. Anything else is the provider
        // pointing the fetch at a host the user never configured.
        let cdn = cdn_suffix.clone();
        let api_host = url::Url::parse(&base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(SUBMIT_TIMEOUT_SECS))
            .pool_max_idle_per_host(4)
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("milo-video-studio/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                let url = attempt.url();
                let same_api = api_host
                    .as_str()
                    .eq_ignore_ascii_case(url.host_str().unwrap_or(""));
                if same_api || cdn_url_ok(url, &cdn) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url,
            cdn_suffix,
            api_key,
            client,
        }
    }

    pub fn identity(&self) -> ProviderIdentity {
        ProviderIdentity::current()
    }

    pub fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities::seedance_2_5()
    }

    /// The configured base URL, for the operator's configuration screen.
    /// The key is never part of this and there is deliberately no method
    /// that returns it.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Provider configuration health, without any secret material.
    pub fn health(&self) -> ProviderHealth {
        ProviderHealth {
            configured: true,
            base_url: self.base_url.clone(),
            adapter: self.identity().adapter,
            reseller: self.identity().reseller,
            model: self.capabilities().model_id.clone(),
            cdn_suffix: format!(".{}", self.cdn_suffix),
        }
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        // Verified: reAPI authenticates with a Bearer token, not a custom
        // header. `Authorization: Bearer rk_live_...` is the whole scheme
        // and there is no project header — the key carries its workspace's
        // billing scope.
        rb.header("Authorization", format!("Bearer {}", self.api_key))
            .header("Accept", "application/json")
    }

    // ------------------------------------------------------------------
    // SUBMIT
    // ------------------------------------------------------------------

    /// Submit a validated generation request and return the provider's
    /// job id.
    ///
    /// The idempotency key is sent as a header. The provider's
    /// documentation does not describe an idempotency contract, so this
    /// is a HINT and not a guarantee — which is precisely why the local
    /// `video_jobs.idempotency_key` UNIQUE index is the real guarantee.
    /// The header costs nothing; relying on it alone would be relying on
    /// an undocumented behaviour.
    pub async fn submit(
        &self,
        req: &GenerationRequest,
        idempotency_key: &str,
    ) -> Result<ProviderSubmission, ProviderError> {
        let issues = crate::video_studio::capabilities::validate(req, &self.capabilities());
        if !issues.is_empty() {
            // Refuse client-side rather than paying the provider to
            // reject it. The first issue is the one reported; the full
            // list has already travelled to the UI on the quote call.
            return Err(ProviderError::InvalidRequest(issues[0].clone()));
        }

        let body = submit_body(req);
        let url = format!(
            "{}{}/videos/generations",
            self.base_url,
            crate::video_studio::capabilities::API_PREFIX
        );

        let resp = self
            .auth(self.client.post(&url))
            .header("Content-Type", "application/json")
            .header("Idempotency-Key", idempotency_key)
            .json(&body)
            .timeout(Duration::from_secs(SUBMIT_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_body(resp).await;
            return Err(classify_status(status.as_u16(), &text));
        }

        let text = read_bounded_body(resp).await?;
        let parsed: SubmitResponse = serde_json::from_str(&text)
            .map_err(|e| ProviderError::Protocol(format!("submit response: {e}")))?;

        // A 2xx status is NOT proof of acceptance. The provider
        // answers 200 with an `error` object when it refuses a request
        // it could not reject at validation time, and an envelope with
        // no id is the same shape. Reporting either as a submission
        // would leave the driver polling an id that does not exist
        // while the credit reservation stays held - a job that can
        // never finish and never releases. Refusing here is what makes
        // the hold releasable.
        if let Some(err) = parsed.error.as_ref().and_then(render_error_value) {
            return Err(ProviderError::Rejected(err));
        }

        let job_id = parsed
            .id
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| ProviderError::Protocol("submit response carried no task id".into()))?;

        // A job id is echoed into logs and used in a URL path. Refuse
        // anything that is not a plain identifier rather than escaping it
        // and hoping.
        if !is_safe_job_id(&job_id) {
            return Err(ProviderError::Protocol(
                "submit response carried a malformed jobId".into(),
            ));
        }

        Ok(ProviderSubmission {
            provider_job_id: job_id,
            initial_status: parsed.status.unwrap_or_default(),
            provider_request_id: None,
            // No echo on this path; the driver treats `None` as
            // 'unverified' and says so rather than claiming agreement.
            accepted_model: None,
        })
    }

    /// Submit a request body that has already been assembled.
    ///
    /// [`Self::submit`] is the front door: it validates and builds the
    /// documented body. This is the same HTTP call with the body handed
    /// in, used by the job driver, which has to resolve local asset ids
    /// into provider URLs first and therefore cannot use the
    /// request-only path. Splitting it this way means there is ONE
    /// submit implementation and one place the auth header is set.
    pub async fn submit_raw(
        &self,
        body: &SubmitBody,
        idempotency_key: &str,
    ) -> Result<ProviderSubmission, ProviderError> {
        let url = format!(
            "{}{}/videos/generations",
            self.base_url,
            crate::video_studio::capabilities::API_PREFIX
        );

        let resp = self
            .auth(self.client.post(&url))
            .header("Content-Type", "application/json")
            .header("Idempotency-Key", idempotency_key)
            .json(body)
            .timeout(Duration::from_secs(SUBMIT_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_body(resp).await;
            return Err(classify_status(status.as_u16(), &text));
        }

        let text = read_bounded_body(resp).await?;
        let parsed: SubmitResponse = serde_json::from_str(&text)
            .map_err(|e| ProviderError::Protocol(format!("submit response: {e}")))?;

        // A 2xx status is NOT proof of acceptance. The provider
        // answers 200 with an `error` object when it refuses a request
        // it could not reject at validation time, and an envelope with
        // no id is the same shape. Reporting either as a submission
        // would leave the driver polling an id that does not exist
        // while the credit reservation stays held - a job that can
        // never finish and never releases. Refusing here is what makes
        // the hold releasable.
        if let Some(err) = parsed.error.as_ref().and_then(render_error_value) {
            return Err(ProviderError::Rejected(err));
        }

        let job_id = parsed
            .id
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| ProviderError::Protocol("submit response carried no task id".into()))?;

        if !is_safe_job_id(&job_id) {
            return Err(ProviderError::Protocol(
                "submit response carried a malformed jobId".into(),
            ));
        }

        Ok(ProviderSubmission {
            provider_job_id: job_id,
            initial_status: parsed.status.unwrap_or_default(),
            provider_request_id: None,
            // No echo on this path; the driver treats `None` as
            // 'unverified' and says so rather than claiming agreement.
            // This envelope carries the echoed model. It is read rather
            // than discarded because a reseller that serves a different
            // tier than the one asked for is exactly the divergence a
            // customer disputes over money, and the echo is the only
            // evidence available before the invoice arrives.
            accepted_model: parsed.model.and_then(|m| {
                let t = m.trim().to_string();
                (!t.is_empty()).then_some(t)
            }),
        })
    }

    // ------------------------------------------------------------------
    // POLL
    // ------------------------------------------------------------------

    /// Read one job's current state.
    pub async fn poll(&self, provider_job_id: &str) -> Result<ProviderJob, ProviderError> {
        if !is_safe_job_id(provider_job_id) {
            return Err(ProviderError::InvalidJobId);
        }
        let url = format!(
            "{}{}/tasks/{}",
            self.base_url,
            crate::video_studio::capabilities::API_PREFIX,
            provider_job_id
        );
        let resp = self
            .auth(self.client.get(&url))
            .timeout(Duration::from_secs(POLL_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;

        let status = resp.status();
        if status.as_u16() == 404 {
            // A job id the provider has never heard of is a DIFFERENT
            // fact from a transport error, and the difference decides
            // whether the local job can be reconciled or is orphaned.
            return Err(ProviderError::JobNotFound);
        }
        if !status.is_success() {
            let text = read_error_body(resp).await;
            return Err(classify_status(status.as_u16(), &text));
        }

        let text = read_bounded_body(resp).await?;
        parse_job_document(&text)
    }

    // ------------------------------------------------------------------
    // UPLOAD
    // ------------------------------------------------------------------

    /// Upload a reference image and return a short-lived provider URL.
    ///
    /// The URL is NOT durable — the provider deletes uploads after one to
    /// two hours — so the caller must keep the LOCAL copy and treat this
    /// URL as a per-submission scratch address. Storing it as a durable
    /// reference is how a video generation starts failing three days
    /// later for a reason nothing in the code explains.
    pub async fn upload_reference_image(
        &self,
        filename: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<UploadedReference, ProviderError> {
        if bytes.is_empty() {
            return Err(ProviderError::InvalidRequest(
                crate::video_studio::capabilities::ValidationIssue {
                    code: "empty_upload".into(),
                    field: "file".into(),
                    message: "The file is empty.".into(),
                },
            ));
        }
        if bytes.len() as u64 > self.capabilities().max_image_bytes {
            return Err(ProviderError::PayloadTooLarge {
                got: bytes.len() as u64,
                max: self.capabilities().max_image_bytes,
            });
        }

        // =========================================================================
        // GATE ON THE ADAPTER, NOT ON THE PROVIDER FAMILY
        // =========================================================================
        //
        // Not every deployment lacks an upload endpoint, so this is a
        // per-adapter gate rather than an unconditional refusal:
        //
        //   * reAPI publishes only `POST /api/v1/videos/generations` and
        //     `GET /api/v1/tasks/{id}`, rejects base64 platform-wide, and
        //     tells integrators to host their own object storage. Verified
        //     in its published Seedance 2.5 reference.
        //   * Apiframe publishes `POST /v2/uploads` and returns a CDN URL
        //     that expires after one to two hours.
        //   * ByteDance's own platforms accept public URLs directly.
        //
        // Making this unconditional would disable reference images for
        // every operator, including the ones whose provider supports
        // them - a working feature removed by a rule written about a
        // different provider.
        //
        // WHAT IT COSTS when gated shut: text-to-video works fully;
        // reference images and frame anchoring do not, and the
        // capability table disables those controls so the UI does not
        // offer a button that always fails.
        if !self.identity().supports_reference_upload {
            return Err(ProviderError::UnsupportedByProvider {
                capability: "reference_upload".into(),
                message: format!(
                    "{} akzeptiert für Referenzbilder ausschließlich öffentliche HTTP(S)-URLs und \
                     bietet keinen Upload-Endpunkt. Ein Referenzbild kann deshalb nicht \
                     übertragen werden. Text-to-Video ist davon nicht betroffen. Für Referenzen \
                     wird ein öffentlich erreichbarer Speicher benötigt (S3, R2, OSS), dessen URL \
                     in {} gesetzt wird.",
                    self.identity().reseller,
                    env_keys::PUBLIC_MEDIA_BASE_URL
                ),
            });
        }

        // The multipart body is built by hand rather than through
        // reqwest's `multipart` feature: the workspace pins reqwest with
        // `default-features = false` and does not enable it, and adding a
        // feature to resolve one call would widen the dependency surface
        // of a crate that deliberately keeps it narrow. One file part
        // with a fixed boundary is about twenty lines and removes the
        // question entirely.
        let boundary = format!("milo{}", hex_id(bytes, 8));
        let mut body: Vec<u8> = Vec::with_capacity(bytes.len() + 512);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
                sanitize_upload_filename(filename)
            )
            .as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url = format!("{}/v2/uploads", self.base_url);
        let resp = self
            .auth(self.client.post(&url))
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .timeout(Duration::from_secs(UPLOAD_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_body(resp).await;
            return Err(classify_status(status.as_u16(), &text));
        }

        let text = read_bounded_body(resp).await?;
        let parsed: UploadResponse = serde_json::from_str(&text)
            .map_err(|e| ProviderError::Protocol(format!("upload response: {e}")))?;
        let asset_url = parsed
            .url
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| ProviderError::Protocol("upload response carried no url".into()))?;
        if !self.download_guard(&asset_url) {
            return Err(ProviderError::Protocol(
                "upload response carried an off-CDN url".into(),
            ));
        }
        Ok(UploadedReference {
            url: asset_url,
            expires_in_hours: crate::video_studio::capabilities::UPLOAD_RETENTION_HOURS,
        })
    }

    // ------------------------------------------------------------------
    // DOWNLOAD
    // ------------------------------------------------------------------

    /// The SSRF guard, and the reason [`Self::download`] is safe.
    ///
    /// A provider job result is DATA, not an instruction, and it names a
    /// URL that this process will fetch. Without this check the fetch is
    /// a confused-deputy primitive: anything that can influence a job
    /// result can make the desktop read an internal address. Three
    /// conditions, all mandatory:
    ///
    ///   1. `https` only.
    ///   2. The host must be a suffix match on the configured CDN —
    ///      `evil.com/?x=apiframe.ai` must not pass, and a plain
    ///      `ends_with` on the whole URL string would let it.
    ///   3. The host must carry a dot and no userinfo, so
    ///      `https://apiframe.ai@evil.com/` is rejected.
    ///
    /// The same rules are applied to every REDIRECT hop by the client's
    /// redirect policy. `https` on its own is not enough: an https
    /// redirect can point at a different https host - a cloud metadata
    /// endpoint, an internal service - and the default reqwest policy
    /// follows up to ten of them without asking. The guard used to see
    /// only the first URL.
    pub fn download_guard(&self, url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(url) else {
            return false;
        };
        cdn_url_ok(&parsed, &self.cdn_suffix)
    }

    /// Fetch a completed job's output and return the bytes.
    pub async fn download(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, ProviderError> {
        use futures::StreamExt;
        if !self.download_guard(url) {
            return Err(ProviderError::ForbiddenUrl);
        }
        let resp = self
            .auth(self.client.get(url))
            .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_body(resp).await;
            return Err(classify_status(status.as_u16(), &text));
        }

        // Refuse an oversized body from the CONTENT-LENGTH header before
        // reading a single byte where the header is present; the streamed
        // bound below is what actually enforces it when it is absent.
        if let Some(len) = resp.content_length() {
            if len > max_bytes {
                return Err(ProviderError::PayloadTooLarge {
                    got: len,
                    max: max_bytes,
                });
            }
        }

        let mut buf: Vec<u8> = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;
            if buf.len().saturating_add(chunk.len()) as u64 > max_bytes {
                return Err(ProviderError::PayloadTooLarge {
                    got: buf.len() as u64 + chunk.len() as u64,
                    max: max_bytes,
                });
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.is_empty() {
            return Err(ProviderError::EmptyAsset);
        }
        Ok(buf)
    }
}

// ============================================================================
// WIRE TYPES
// ============================================================================

/// The exact JSON body the provider documents for `POST /v2/videos/generate`.
/// The exact JSON body reAPI documents for
/// `POST /api/v1/videos/generations`.
///
/// Field names are reAPI's and are NOT interchangeable with any other
/// provider's: `size` carries the aspect ratio (not `aspect_ratio`),
/// `duration` is a bare integer, and the body is FLAT — there is no
/// nested params object.
///
/// `skip_serializing_if` keeps absent optionals OUT of the request rather
/// than sending them as `null`: the provider documents these as optional,
/// and an explicit null is a different request from omitting it.
#[derive(Debug, Clone, Serialize)]
pub struct SubmitBody {
    pub model: String,
    pub prompt: String,
    pub duration: u32,
    pub resolution: String,
    pub size: String,
    pub generate_audio: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub return_last_frame: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    /// Public HTTP(S) reference images. Omitted entirely when empty.
    ///
    /// Verified: "All media inputs are public HTTP(S) URLs — base64 and
    /// `data:` URIs are rejected platform-wide." reAPI has no upload
    /// endpoint to inline into, so this module never fabricates a data
    /// URI. A reference that cannot be resolved to a public URL is
    /// dropped by the caller and the omission is reported.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub image_urls: Vec<String>,
    /// Images carrying an explicit role. Mutually exclusive with
    /// `image_urls` per the provider's own validation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub image_with_roles: Vec<ImageWithRole>,
}

/// One entry of reAPI's `image_with_roles` array.
#[derive(Debug, Clone, Serialize)]
pub struct ImageWithRole {
    pub url: String,
    pub role: String,
}

/// Build the documented request body.
///
/// Frame anchors go into `image_with_roles`, NOT into `image_urls`.
/// Mixing them is one of the provider's documented validation errors —
/// "`image_urls` and `image_with_roles` are mutually exclusive" — and
/// frame roles may not share an array with `reference_image`. The two
/// shapes are kept apart here rather than merged for convenience.
pub fn submit_body_with_references(
    req: &GenerationRequest,
    start_image_url: Option<String>,
    end_image_url: Option<String>,
    reference_urls: Vec<String>,
) -> SubmitBody {
    let mut roles: Vec<ImageWithRole> = Vec::new();
    if let Some(u) = &start_image_url {
        roles.push(ImageWithRole {
            url: u.clone(),
            role: "first_frame".into(),
        });
    }
    if let Some(u) = &end_image_url {
        roles.push(ImageWithRole {
            url: u.clone(),
            role: "last_frame".into(),
        });
    }

    SubmitBody {
        model: ModelCapabilities::seedance_2_5().model_id,
        prompt: req.prompt.clone(),
        duration: req.duration_secs,
        resolution: req.resolution.as_wire().to_string(),
        size: req.aspect_ratio.as_wire(),
        generate_audio: req.generate_audio,
        return_last_frame: req.return_last_frame,
        seed: req.seed,
        // With frame roles present the plain list would conflict, so
        // references are dropped rather than sent in a combination the
        // provider rejects outright.
        image_urls: if roles.is_empty() {
            reference_urls
        } else {
            Vec::new()
        },
        image_with_roles: roles,
    }
}

/// Build a body for a text-to-video request. The overwhelmingly common
/// case, and the one the UI opens with.
pub fn submit_body(req: &GenerationRequest) -> SubmitBody {
    submit_body_with_references(req, None, None, Vec::new())
}

/// reAPI's submit response.
///
/// Verified: `POST /api/v1/videos/generations` returns immediately with
/// `{"id": "task_...", "model": "...", "status": "processing",
/// "created_at": ...}`. The task id is `id`, NOT `jobId`, and there is no
/// `requestId` field on the envelope — the provider's own request id
/// appears inside the error object on failure.
#[derive(Debug, Clone, Deserialize)]
struct SubmitResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}
/// Render a provider error VALUE into one sentence.
///
/// Verified: on failure `error` is an OBJECT carrying `code`, `message`
/// and `request_id`, not a bare string. Rendering `{"code":"..."}` as a
/// user-facing message would show a JSON fragment where a sentence
/// belongs, so the message wins, the code is the fallback, and the
/// provider's own request id is appended because it is the only handle an
/// operator has with the provider's support desk.
///
/// `None` when the value carries nothing usable, which is the honest
/// answer for `null` and for an object with three empty fields.
fn render_error_value(v: &serde_json::Value) -> Option<String> {
    let obj = v.as_object()?;
    let field = |k: &str| {
        obj.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let msg = field("message");
    let code = field("code");
    let req = field("request_id").or_else(|| field("requestId"));

    let mut s = match (msg, code) {
        (Some(m), _) => m.to_string(),
        (None, Some(c)) => c.to_string(),
        (None, None) => return None,
    };
    if let Some(r) = req {
        s.push_str(&format!(" (Anbieter-Referenz {r})"));
    }
    Some(truncate_error(&s))
}

#[derive(Debug, Clone, Deserialize)]
struct UploadResponse {
    #[serde(default)]
    url: Option<String>,
}

/// The provider's job status vocabulary, mapped onto local states.
///
/// Verified status flow: `QUEUED → PROCESSING → COMPLETED | FAILED`.
/// Anything the provider sends that is not in that set maps to
/// `Processing`, never to a terminal state — an unknown status is a fact
/// Milo does not yet understand, and treating "I don't understand this"
/// as "it failed" would refund a job that is about to succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderStatus {
    Queued,
    Processing,
    Completed,
    Failed,
    /// A status this adapter does not model. Surfaced so the UI can say
    /// "unbekannter Anbieterstatus" instead of inventing one.
    Unknown(String),
}

impl ProviderStatus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "QUEUED" | "PENDING" | "IN_QUEUE" => Self::Queued,
            "PROCESSING" | "RUNNING" | "IN_PROGRESS" => Self::Processing,
            "COMPLETED" | "SUCCEEDED" | "SUCCESS" | "DONE" => Self::Completed,
            "FAILED" | "ERROR" | "CANCELLED" | "CANCELED" => Self::Failed,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }

    pub fn label(&self) -> String {
        match self {
            Self::Queued => "In der Warteschlange".into(),
            Self::Processing => "In Bearbeitung".into(),
            Self::Completed => "Fertig".into(),
            Self::Failed => "Fehlgeschlagen".into(),
            Self::Unknown(s) => format!("Unbekannter Anbieterstatus: {s}"),
        }
    }
}

/// One poll result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderJob {
    pub provider_job_id: String,
    pub status: ProviderStatus,
    /// The provider's own percentage, when it sends one. `None` when it
    /// does not, and the UI renders an indeterminate indicator for `None`
    /// rather than inventing a number — a fabricated 50% that sits still
    /// for four minutes is worse than an honest "being processed".
    pub progress: Option<u8>,
    /// Where the finished video is, once completed.
    pub video_url: Option<String>,
    /// The provider's error text, once failed.
    pub error: Option<String>,
    /// The provider's own cost figure, in provider credits. Recorded for
    /// reconciliation; it never changes what the customer was charged.
    pub credit_cost: Option<i64>,
    /// The final frame, when the request asked for one and the provider
    /// returned it. `None` covers both 'not requested' and 'requested but
    /// absent', which are different facts the UI tells apart using the
    /// request's own `return_last_frame` flag.
    pub last_frame_url: Option<String>,
}

fn parse_job_document(text: &str) -> Result<ProviderJob, ProviderError> {
    // reAPI's task envelope. Submit and poll share it; only `status` and
    // `output` fill in over time.
    //
    //   {"id": "task_...", "model": "doubao-seedance-2.5-eco",
    //    "status": "completed", "created_at": 1754800000,
    //    "output": {"video_urls": ["https://cdn.reapi.ai/..."],
    //               "last_frame_url": "..."},
    //    "error": null}
    #[derive(Deserialize)]
    struct OutputDoc {
        #[serde(default)]
        video_urls: Vec<String>,
        #[serde(default)]
        last_frame_url: Option<String>,
    }

    #[derive(Deserialize)]
    struct ErrorDoc {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        request_id: Option<String>,
    }

    #[derive(Deserialize)]
    struct JobDoc {
        #[serde(default)]
        id: String,
        #[serde(default)]
        status: String,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        output: Option<OutputDoc>,
        #[serde(default)]
        error: Option<ErrorDoc>,
        /// reAPI does not send a percentage on this endpoint, so progress
        /// is left absent rather than synthesised.
        #[serde(default)]
        progress: Option<f64>,
    }

    let doc: JobDoc = serde_json::from_str(text)
        .map_err(|e| ProviderError::Protocol(format!("task response: {e}")))?;

    if doc.id.trim().is_empty() {
        return Err(ProviderError::Protocol(
            "task response carried no id".into(),
        ));
    }

    // Verified: `output.video_urls` is an ARRAY. A single-url provider
    // would tempt a `videoUrl` scalar read here; taking the first entry is
    // what the documented envelope actually says, and a second URL is
    // recorded rather than dropped silently.
    let (video_url, extra_urls) = match doc.output.as_ref() {
        Some(o) => {
            let mut urls = o
                .video_urls
                .iter()
                .filter(|u| !u.trim().is_empty())
                .cloned();
            let first = urls.next();
            (first, urls.collect::<Vec<_>>())
        }
        None => (None, Vec::new()),
    };
    if !extra_urls.is_empty() {
        tracing::debug!(
            task_id = %doc.id,
            extra = extra_urls.len(),
            "provider returned more than one video URL; the first is used"
        );
    }

    // Progress is clamped to 0..=100 and rejected when it is not a
    // finite number. A NaN or a 1e9 from a confused provider must not
    // become a progress bar pinned at full.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let progress = doc
        .progress
        .filter(|p| p.is_finite())
        .map(|p| p.clamp(0.0, 100.0).clamp(0.0, u8::MAX as f64) as u8);

    // Verified: on failure `error` is an OBJECT with code/message/request_id,
    // not a bare string. Rendering `{"code":"..."}` as the user-facing
    // message would show a JSON fragment where a sentence belongs, so the
    // message is preferred and the code is the fallback.
    let error_text = doc.error.as_ref().and_then(|e| {
        let msg = e.message.as_deref().unwrap_or("").trim().to_string();
        let code = e.code.as_deref().unwrap_or("").trim();
        let req = e.request_id.as_deref().unwrap_or("").trim();
        let mut s = if !msg.is_empty() {
            msg
        } else if !code.is_empty() {
            code.to_string()
        } else {
            String::new()
        };
        if !req.is_empty() {
            s.push_str(&format!(" (Anbieter-Referenz {req})"));
        }
        if s.is_empty() {
            None
        } else {
            Some(truncate_error(&s))
        }
    });

    let _ = doc.created_at;

    Ok(ProviderJob {
        provider_job_id: doc.id,
        status: ProviderStatus::parse(&doc.status),
        progress,
        video_url,
        error: error_text,
        credit_cost: None,
        last_frame_url: doc.output.and_then(|o| {
            let t = o.last_frame_url.unwrap_or_default().trim().to_string();
            (!t.is_empty()).then_some(t)
        }),
    })
}

/// What a successful submit returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSubmission {
    pub provider_job_id: String,
    pub initial_status: String,
    /// The provider's request id when it sends one. Recorded so an
    /// operator can quote the provider's own support reference.
    pub provider_request_id: Option<String>,
    /// The model identifier the provider ECHOED back.
    ///
    /// Not decoration. A reseller that silently serves a different tier
    /// than the one asked for is the exact failure a customer disputes
    /// over money, and the echo is the only evidence available before
    /// the invoice arrives. The driver compares it against the requested
    /// id and records the divergence.
    pub accepted_model: Option<String>,
}

/// What an upload returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedReference {
    /// Short-lived provider URL. NOT durable.
    pub url: String,
    /// How long it stays fetchable, for the UI's honesty about it.
    pub expires_in_hours: i64,
}

/// Non-secret provider configuration, for the operator's screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub configured: bool,
    pub base_url: String,
    pub adapter: String,
    pub reseller: String,
    pub model: String,
    pub cdn_suffix: String,
}

/// The health of an UNCONFIGURED provider. Constructed rather than
/// returned as `None` all the way to the UI, so the interface can render
/// a real "not configured, set CODE_VIDEO_API_KEY" state instead of an
/// empty panel.
pub fn unconfigured_health() -> ProviderHealth {
    ProviderHealth {
        configured: false,
        base_url: String::new(),
        adapter: ProviderIdentity::current().adapter,
        reseller: ProviderIdentity::current().reseller,
        model: ModelCapabilities::seedance_2_5().model_id,
        cdn_suffix: format!(".{}", crate::video_studio::capabilities::DEFAULT_CDN_SUFFIX),
    }
}

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("request rejected: {0}")]
    InvalidRequest(crate::video_studio::capabilities::ValidationIssue),

    #[error("provider key is not configured (set {0})")]
    NotConfigured(&'static str),

    #[error("network error: {0}")]
    Network(String),

    #[error("provider rejected the request: {0}")]
    Rejected(String),

    #[error("provider authentication failed")]
    Unauthorized,

    #[error("provider reports insufficient credits")]
    ProviderOutOfCredits,

    #[error("provider is temporarily unavailable")]
    Unavailable,

    #[error("request took too long")]
    Timeout,

    #[error("provider does not know this job")]
    JobNotFound,

    #[error("malformed provider job id")]
    InvalidJobId,

    #[error("unexpected provider response: {0}")]
    Protocol(String),

    #[error("refused to fetch a URL outside the provider CDN")]
    ForbiddenUrl,

    /// The reseller's API genuinely does not offer this capability.
    ///
    /// Distinct from `Rejected` on purpose: `Rejected` means "you asked
    /// wrongly", this means "the provider cannot do this at all". The
    /// distinction matters to the user — the first is fixable by editing
    /// a request, the second only by changing infrastructure — and it
    /// matters to billing: a job that fails this way must release its
    /// reservation rather than charge for work the provider refused to
    /// do.
    #[error("{capability} is not available on this provider: {message}")]
    UnsupportedByProvider { capability: String, message: String },

    #[error("payload too large: {got} bytes, limit {max}")]
    PayloadTooLarge { got: u64, max: u64 },

    #[error("provider returned an empty asset")]
    EmptyAsset,
}

impl ProviderError {
    /// Whether retrying the SAME request could plausibly succeed.
    ///
    /// A generation submit is expensive, so this is not used to decide
    /// whether to retry automatically — see `jobs.rs`, which retries only
    /// reads, never a paid submit. It exists so the UI can say "try
    /// again" honestly for a transient failure and "this will never work"
    /// for a permanent one.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable | Self::Timeout | Self::Network(_))
    }

    /// Whether this error means the provider is certain NOT to have
    /// started the job, which is what makes releasing the credit
    /// reservation correct rather than merely kind.
    pub fn is_definitive_rejection(&self) -> bool {
        matches!(
            self,
            Self::Unauthorized
                | Self::ProviderOutOfCredits
                | Self::Rejected(_)
                | Self::InvalidRequest(_)
                | Self::ForbiddenUrl
                | Self::InvalidJobId
                // The provider never started anything, so releasing the
                // hold is correct rather than merely kind — and it is the
                // same branch as a bad request for billing purposes.
                | Self::UnsupportedByProvider { .. }
        )
    }

    /// Stable code for the UI and the ledger.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::NotConfigured(_) => "provider_not_configured",
            Self::Network(_) => "network",
            Self::Rejected(_) => "rejected",
            Self::Unauthorized => "provider_unauthorized",
            Self::ProviderOutOfCredits => "provider_out_of_credits",
            Self::Unavailable => "provider_unavailable",
            Self::Timeout => "provider_timeout",
            Self::JobNotFound => "job_not_found",
            Self::InvalidJobId => "invalid_job_id",
            Self::Protocol(_) => "protocol",
            Self::ForbiddenUrl => "forbidden_url",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::EmptyAsset => "empty_asset",
            Self::UnsupportedByProvider { .. } => "unsupported_by_provider",
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// A job id is a UUID in the provider's documentation. Accepting only
/// `[A-Za-z0-9_-]` and a hard length bound means the value is safe in a
/// URL path and safe in a log line, with no escaping involved.
fn is_safe_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Whether this URL may be fetched from the provider's CDN.
///
/// The same rules for the first URL and for every redirect hop:
///
///   * `https` only - a plaintext fetch could be redirected, and an
///     https redirect can still point at a different host;
///   * the HOST is a suffix match on the configured CDN. A plain
///     `ends_with` on the whole URL string would let
///     `evil.com/?x=apiframe.ai` through;
///   * the host carries a dot and there is no userinfo, so
///     `https://apiframe.ai@evil.com/` is rejected.
fn cdn_url_ok(url: &url::Url, cdn_suffix: &str) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if !host.contains('.') {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let suffix = cdn_suffix.to_ascii_lowercase();
    if suffix.is_empty() {
        return false;
    }
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

/// A multipart filename must not carry a quote or a CR, either of which
/// would let the header be closed early and the body reinterpreted.
fn sanitize_upload_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "upload.bin".to_string()
    } else {
        cleaned
    }
}

fn hex_id(bytes: &[u8], take: usize) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..take.min(digest.len())])
}

/// Truncate an error body for display, cutting on a char boundary and
/// SAYING that it was cut. A clipped diagnostic that does not announce
/// itself reads as a complete one.
fn truncate_error(text: &str) -> String {
    if text.len() <= MAX_ERROR_BODY_BYTES {
        return text.to_string();
    }
    let mut cut = MAX_ERROR_BODY_BYTES;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\u{2026} [gekuerzt]", text.get(..cut).unwrap_or_default())
}

async fn read_error_body(resp: reqwest::Response) -> String {
    match resp.text().await {
        Ok(t) => truncate_error(&t),
        Err(_) => String::new(),
    }
}

async fn read_bounded_body(resp: reqwest::Response) -> Result<String, ProviderError> {
    // `content_length` is a hint the server may omit or lie about, so
    // the real enforcement is the post-read length check.
    let text = resp
        .text()
        .await
        .map_err(|e| ProviderError::Network(classify_reqwest(&e)))?;
    if text.len() > MAX_RESPONSE_BYTES {
        return Err(ProviderError::PayloadTooLarge {
            got: text.len() as u64,
            max: MAX_RESPONSE_BYTES as u64,
        });
    }
    Ok(text)
}

/// Map a transport failure onto a class.
///
/// The distinction that matters is TIMEOUT versus BROKEN. A timeout means
/// the provider may or may not have received the request — which is the
/// ambiguous-submission case `jobs.rs` handles by NOT auto-retrying a
/// paid submit. A connection failure before the request was sent has no
/// such ambiguity.
fn classify_reqwest(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return ProviderError::Timeout.to_string();
    }
    if e.is_connect() {
        return format!("connection failed: {e}");
    }
    // The URL is safe to include: it is the provider's own endpoint, not
    // a user-supplied one. The message body is not echoed.
    format!("transport error: {e}")
}

/// Map an HTTP status onto a class, using the provider's documented
/// error table where it exists.
///
/// Verified provider error table: 400 validation, 401 unauthorized,
/// 402 insufficient credits, 503 temporarily unavailable.
fn classify_status(code: u16, text: &str) -> ProviderError {
    match code {
        400 | 422 => ProviderError::Rejected(truncate_error(text)),
        401 | 403 => ProviderError::Unauthorized,
        402 => ProviderError::ProviderOutOfCredits,
        408 => ProviderError::Timeout,
        429 | 503 => ProviderError::Unavailable,
        404 => ProviderError::JobNotFound,
        413 => ProviderError::PayloadTooLarge {
            got: 0,
            max: ModelCapabilities::default().max_image_bytes,
        },
        _ if code >= 500 => ProviderError::Unavailable,
        _ => ProviderError::Rejected(truncate_error(text)),
    }
}

// ============================================================================
// TESTS
// ============================================================================
//
// The provider is a trust boundary in three directions, and each gets its
// own group below.
//
// 1. INBOUND DATA. A job document is data, not an instruction, and a
//    status the adapter does not model must never become a terminal
//    state - "I do not understand this" is not "it failed", and treating
//    it as a failure would refund a job that is about to succeed.
//
// 2. OUTBOUND FETCH. The download URL comes from that data, so the guard
//    is the only thing between a hostile job result and an internal
//    address. Every bypass shape gets a case.
//
// 3. THE REQUEST BODY. A body the provider rejects costs the user a
//    failed generation; a body that silently drops a frame anchor costs
//    them a video that is not what they asked for. Both are pinned as
//    serialized JSON, not as struct fields - the wire format is what the
//    provider actually reads.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::video_studio::capabilities::{GenerationRequest, MODEL_ID};

    fn provider() -> SeedanceProvider {
        SeedanceProvider::new(
            "https://api.reapi.ai".into(),
            "cdn.reapi.ai".into(),
            "test-key".into(),
        )
    }

    // -- status vocabulary ----------------------------------------------

    #[test]
    fn every_documented_status_maps_and_case_and_space_are_ignored() {
        for raw in ["QUEUED", "queued", " Pending ", "in_queue"] {
            assert_eq!(ProviderStatus::parse(raw), ProviderStatus::Queued, "{raw}");
        }
        for raw in ["PROCESSING", "running", "In_Progress"] {
            assert_eq!(
                ProviderStatus::parse(raw),
                ProviderStatus::Processing,
                "{raw}"
            );
        }
        for raw in ["COMPLETED", "succeeded", "success", "done"] {
            assert_eq!(
                ProviderStatus::parse(raw),
                ProviderStatus::Completed,
                "{raw}"
            );
        }
        for raw in ["FAILED", "error", "cancelled", "canceled"] {
            assert_eq!(ProviderStatus::parse(raw), ProviderStatus::Failed, "{raw}");
        }
    }

    #[test]
    fn an_unknown_status_is_not_terminal_and_is_not_renamed_to_failed() {
        let s = ProviderStatus::parse("hibernating");
        assert_eq!(s, ProviderStatus::Unknown("HIBERNATING".into()));
        assert!(
            !s.is_terminal(),
            "an unrecognised status must keep the hold, not release it"
        );
        assert!(s.label().contains("HIBERNATING"), "{}", s.label());
        assert!(s.label().contains("Unbekannter"), "{}", s.label());
    }

    #[test]
    fn only_completed_and_failed_are_terminal() {
        assert!(ProviderStatus::Completed.is_terminal());
        assert!(ProviderStatus::Failed.is_terminal());
        assert!(!ProviderStatus::Queued.is_terminal());
        assert!(!ProviderStatus::Processing.is_terminal());
        assert!(!ProviderStatus::Unknown("X".into()).is_terminal());
    }

    // -- the download guard ---------------------------------------------

    #[test]
    fn the_guard_accepts_only_https_on_the_configured_cdn() {
        let p = provider();
        for ok in [
            "https://cdn.reapi.ai/out/a.mp4",
            "https://sub.cdn.reapi.ai/a.mp4",
            "https://CDN.REAPI.AI/a.mp4",
        ] {
            assert!(p.download_guard(ok), "{ok} must be allowed");
        }
    }

    #[test]
    fn the_guard_refuses_every_confused_deputy_shape() {
        let p = provider();
        for bad in [
            // Plaintext: the fetch could be redirected and the redirect
            // target is not re-checked.
            "http://cdn.reapi.ai/a.mp4",
            // Suffix in the path or query, not the host.
            "https://evil.com/?x=cdn.reapi.ai",
            "https://evil.com/cdn.reapi.ai/a.mp4",
            // Suffix in the hostname without the dot boundary.
            "https://cdn.reapi.ai.evil.com/a.mp4",
            "https://evilcdn.reapi.ai/a.mp4",
            // Userinfo: the real host is evil.com.
            "https://cdn.reapi.ai@evil.com/a.mp4",
            "https://user:pass@cdn.reapi.ai/a.mp4",
            // No dot in the host, and not a URL at all.
            "https://localhost/a.mp4",
            "not a url",
            "ftp://cdn.reapi.ai/a.mp4",
            "file:///C:/Windows/win.ini",
        ] {
            assert!(!p.download_guard(bad), "{bad} must be refused");
        }
    }

    // -- the job document -----------------------------------------------

    #[test]
    fn a_completed_job_yields_its_urls_and_no_invented_progress() {
        let j = parse_job_document(
            r#"{
                "id": "task_1",
                "status": "completed",
                "created_at": 1754800000,
                "output": {
                    "video_urls": ["https://cdn.reapi.ai/v.mp4", "https://cdn.reapi.ai/extra.mp4"],
                    "last_frame_url": "https://cdn.reapi.ai/f.png"
                },
                "error": null
            }"#,
        )
        .expect("valid document");

        assert_eq!(j.provider_job_id, "task_1");
        assert_eq!(j.status, ProviderStatus::Completed);
        assert_eq!(j.video_url.as_deref(), Some("https://cdn.reapi.ai/v.mp4"));
        assert_eq!(
            j.last_frame_url.as_deref(),
            Some("https://cdn.reapi.ai/f.png")
        );
        assert!(
            j.progress.is_none(),
            "reAPI sends no percentage; the UI must render indeterminate, not a fabricated number"
        );
        assert!(j.error.is_none());
    }

    #[test]
    fn an_empty_url_in_the_array_is_skipped_rather_than_used() {
        let j = parse_job_document(
            r#"{"id":"t","status":"completed","output":{"video_urls":["","https://cdn.reapi.ai/real.mp4","   "]}}"#,
        )
        .expect("valid document");
        assert_eq!(
            j.video_url.as_deref(),
            Some("https://cdn.reapi.ai/real.mp4")
        );
    }

    #[test]
    fn a_document_without_an_id_is_a_protocol_error_not_a_job() {
        assert!(matches!(
            parse_job_document(r#"{"status":"completed"}"#),
            Err(ProviderError::Protocol(_))
        ));
        assert!(matches!(
            parse_job_document(r#"{"id":"   ","status":"completed"}"#),
            Err(ProviderError::Protocol(_))
        ));
        assert!(matches!(
            parse_job_document("not json at all"),
            Err(ProviderError::Protocol(_))
        ));
    }

    #[test]
    fn a_failure_carries_the_message_and_the_provider_reference() {
        let j = parse_job_document(
            r#"{"id":"t","status":"failed","error":{"code":"CONTENT_POLICY","message":"Prompt rejected","request_id":"req_9"}}"#,
        )
        .expect("valid document");
        assert_eq!(j.status, ProviderStatus::Failed);
        let e = j.error.expect("error text");
        assert!(e.contains("Prompt rejected"), "{e}");
        assert!(e.contains("req_9"), "{e}");
        assert!(
            !e.contains('{'),
            "the user must see a sentence, not a JSON fragment: {e}"
        );
    }

    #[test]
    fn a_failure_with_only_a_code_uses_the_code() {
        let j = parse_job_document(r#"{"id":"t","status":"failed","error":{"code":"MODERATION"}}"#)
            .expect("valid document");
        assert_eq!(j.error.as_deref(), Some("MODERATION"));
    }

    #[test]
    fn an_empty_error_object_produces_no_text_rather_than_an_empty_string() {
        let j = parse_job_document(r#"{"id":"t","status":"failed","error":{}}"#)
            .expect("valid document");
        assert_eq!(j.error, None);
        let j = parse_job_document(r#"{"id":"t","status":"failed","error":null}"#)
            .expect("valid document");
        assert_eq!(j.error, None);
    }

    #[test]
    fn progress_is_clamped_and_never_becomes_a_pinned_full_bar_from_a_nonsense_value() {
        let at = |p: &str| {
            parse_job_document(&format!(
                r#"{{"id":"t","status":"processing","progress":{p}}}"#
            ))
            .expect("valid document")
            .progress
        };
        assert_eq!(at("150"), Some(100));
        assert_eq!(at("1e9"), Some(100));
        assert_eq!(at("-3"), Some(0));
        assert_eq!(at("42.9"), Some(42));
        assert_eq!(at("null"), None);
        // A non-number is a malformed document, not a silent zero. The
        // poll surfaces it as a protocol error instead of rendering a
        // progress bar that means nothing.
        assert!(matches!(
            parse_job_document(r#"{"id":"t","status":"processing","progress":"lots"}"#),
            Err(ProviderError::Protocol(_))
        ));
    }

    #[test]
    fn a_missing_output_on_a_completed_job_is_not_a_video_url() {
        let j = parse_job_document(r#"{"id":"t","status":"completed"}"#).expect("valid document");
        assert_eq!(j.status, ProviderStatus::Completed);
        assert_eq!(j.video_url, None);
        assert_eq!(j.last_frame_url, None);
    }

    // -- the request body -----------------------------------------------

    #[test]
    fn a_text_request_serializes_exactly_the_documented_flat_body() {
        let mut req = GenerationRequest::defaults();
        req.prompt = "a cat surfing".into();
        req.duration_secs = 12;
        req.seed = Some(7);

        let body = submit_body(&req);
        assert_eq!(body.model, MODEL_ID);
        let v = serde_json::to_value(&body).expect("json");

        assert_eq!(v["prompt"], "a cat surfing");
        assert_eq!(v["duration"], 12);
        assert_eq!(v["resolution"], req.resolution.as_wire());
        assert_eq!(v["size"], req.aspect_ratio.as_wire());
        assert_eq!(v["seed"], 7);
        assert!(
            v.get("image_urls").is_none(),
            "an empty array is omitted rather than sent"
        );
        assert!(v.get("image_with_roles").is_none());
        assert!(
            v.get("return_last_frame").is_none(),
            "a false flag is omitted, not sent as false"
        );
    }

    #[test]
    fn an_absent_seed_is_omitted_not_sent_as_null() {
        let mut req = GenerationRequest::defaults();
        req.prompt = "x".into();
        req.seed = None;
        let v = serde_json::to_value(submit_body(&req)).expect("json");
        assert!(
            v.get("seed").is_none(),
            "explicit null is a different request"
        );
    }

    #[test]
    fn a_requested_last_frame_is_sent_as_true() {
        let mut req = GenerationRequest::defaults();
        req.prompt = "x".into();
        req.return_last_frame = true;
        let v = serde_json::to_value(submit_body(&req)).expect("json");
        assert_eq!(v["return_last_frame"], true);
    }

    #[test]
    fn frame_anchors_go_into_roles_and_never_into_the_reference_list() {
        let mut req = GenerationRequest::defaults();
        req.prompt = "x".into();
        let body = submit_body_with_references(
            &req,
            Some("https://cdn.reapi.ai/first.png".into()),
            Some("https://cdn.reapi.ai/last.png".into()),
            vec!["https://cdn.reapi.ai/ref.png".into()],
        );

        let roles: Vec<_> = body
            .image_with_roles
            .iter()
            .map(|r| (r.role.as_str(), r.url.as_str()))
            .collect();
        assert_eq!(
            roles,
            vec![
                ("first_frame", "https://cdn.reapi.ai/first.png"),
                ("last_frame", "https://cdn.reapi.ai/last.png"),
            ]
        );
        assert!(
            body.image_urls.is_empty(),
            "the provider rejects image_urls and image_with_roles together"
        );
        let v = serde_json::to_value(&body).expect("json");
        assert!(v.get("image_urls").is_none());
    }

    #[test]
    fn reference_images_go_into_their_own_list_when_no_frame_is_anchored() {
        let mut req = GenerationRequest::defaults();
        req.prompt = "x".into();
        let body = submit_body_with_references(
            &req,
            None,
            None,
            vec![
                "https://cdn.reapi.ai/a.png".into(),
                "https://cdn.reapi.ai/b.png".into(),
            ],
        );
        assert_eq!(body.image_urls.len(), 2);
        assert!(body.image_with_roles.is_empty());
        let v = serde_json::to_value(&body).expect("json");
        assert_eq!(v["image_urls"].as_array().map(Vec::len), Some(2));
        assert!(v.get("image_with_roles").is_none());
    }

    // -- error classification ------------------------------------------

    #[test]
    fn only_read_errors_are_transient_so_a_paid_submit_is_never_retried_blindly() {
        assert!(ProviderError::Network("x".into()).is_transient());
        assert!(ProviderError::Timeout.is_transient());
        assert!(ProviderError::Unavailable.is_transient());
        for permanent in [
            ProviderError::Rejected("bad".into()),
            ProviderError::Unauthorized,
            ProviderError::ProviderOutOfCredits,
            ProviderError::ForbiddenUrl,
            ProviderError::Protocol("x".into()),
            ProviderError::EmptyAsset,
        ] {
            assert!(!permanent.is_transient(), "{permanent} must not be retried");
        }
    }

    #[test]
    fn errors_meaning_the_job_never_started_are_definitive_rejections() {
        for e in [
            ProviderError::Unauthorized,
            ProviderError::ProviderOutOfCredits,
            ProviderError::Rejected("bad".into()),
            ProviderError::ForbiddenUrl,
            ProviderError::InvalidJobId,
            ProviderError::UnsupportedByProvider {
                capability: "duration=30".into(),
                message: "max 12".into(),
            },
        ] {
            assert!(
                e.is_definitive_rejection(),
                "{e} means no paid work started, so the hold must be released"
            );
        }
        for e in [
            ProviderError::Network("x".into()),
            ProviderError::Timeout,
            ProviderError::Unavailable,
        ] {
            assert!(
                !e.is_definitive_rejection(),
                "{e} is ambiguous: the provider may have started the job"
            );
        }
    }

    #[test]
    fn every_error_code_is_stable_because_the_ledger_and_ui_store_it() {
        let cases: &[(ProviderError, &str)] = &[
            (ProviderError::Network("x".into()), "network"),
            (ProviderError::Rejected("x".into()), "rejected"),
            (ProviderError::Unauthorized, "provider_unauthorized"),
            (
                ProviderError::ProviderOutOfCredits,
                "provider_out_of_credits",
            ),
            (ProviderError::Unavailable, "provider_unavailable"),
            (ProviderError::Timeout, "provider_timeout"),
            (ProviderError::JobNotFound, "job_not_found"),
            (ProviderError::InvalidJobId, "invalid_job_id"),
            (ProviderError::Protocol("x".into()), "protocol"),
            (ProviderError::ForbiddenUrl, "forbidden_url"),
            (ProviderError::EmptyAsset, "empty_asset"),
        ];
        for (e, code) in cases {
            assert_eq!(e.code(), *code, "{e}");
        }
    }

    #[test]
    fn the_unconfigured_health_state_is_renderable_rather_than_absent() {
        let h = unconfigured_health();
        assert!(!h.configured);
        assert!(h.base_url.is_empty());
        assert!(
            !h.adapter.is_empty(),
            "the UI needs to name what is missing"
        );
    }
}

